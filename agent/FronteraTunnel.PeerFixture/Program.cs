using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Microsoft.Win32.SafeHandles;

// TEST FIXTURE. Never shipped and never registered outside an isolated test machine.
// Stands in for the Agent's service: starts the peer fixture, proves who answered and shuts it down.
//   FronteraPeerFixtureOwner.exe --test <peer_vectors.txt>   ordinary user, no service
//   FronteraPeerFixtureOwner.exe [boot]                      as the LocalSystem service FronteraPeerFixtureOwner
internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length == 2 && args[0] == "--test")
        {
            try
            {
                Console.WriteLine($"Frontera peer link (managed) passed {PeerTests.Run(args[1])} checks");
                return 0;
            }
            catch (Exception error) { Console.Error.WriteLine(error); return 1; }
        }
        ServiceBase.Run(new OwnerService(args.Length == 1 ? args[0] : null));
        return 0;
    }
}

internal sealed class OwnerService : ServiceBase
{
    internal const string Name = "FronteraPeerFixtureOwner";
    private readonly string _bootPlan;
    private readonly CancellationTokenSource _stopped = new CancellationTokenSource();
    private Task _work = Task.CompletedTask;

    internal OwnerService(string bootPlan) { ServiceName = Name; CanShutdown = true; CanHandleSessionChangeEvent = true; AutoLog = false; _bootPlan = bootPlan; }

    protected override void OnStart(string[] args)
    {
        var plan = args.Length == 1 ? args[0] : _bootPlan;
        _work = Task.Run(async () =>
        {
            // The peer trusts only a fully started owner.
            using (var self = new ServiceController(Name)) self.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
            await FixturePlan.RunAsync(plan, _stopped.Token).ConfigureAwait(false);
            Stop();
        });
    }

    protected override void OnStop() { _stopped.Cancel(); }
    protected override void OnSessionChange(SessionChangeDescription change) { IntegratedPlan.SessionChanged(); }
    protected override void OnShutdown() { _stopped.Cancel(); }
}

// Runs one plan and writes plain result lines: "<name> pass|FAIL <detail>". No account names or screen data.
internal static class FixturePlan
{
    private static readonly string Folder = Path.GetDirectoryName(Path.GetFullPath(typeof(FixturePlan).Assembly.Location));
    private static readonly List<string> Lines = new List<string>();

    internal static async Task RunAsync(string plan, CancellationToken stopped)
    {
        var results = Path.Combine(Folder, "results");
        Directory.CreateDirectory(results);
        var file = Path.Combine(results, (plan ?? "none") + ".txt");
        try
        {
            switch (plan)
            {
                case "suite": await SuiteAsync(stopped).ConfigureAwait(false); break;
                case "boot": await BootAsync(stopped).ConfigureAwait(false); break;
                case "hold": await HoldAsync(file, true, stopped).ConfigureAwait(false); break;
                case "hold-nojob": await HoldAsync(file, false, stopped).ConfigureAwait(false); break;
                case "screens": ScreensPlan.Static(Note, stopped); break;
                case "watch": ScreensPlan.Watch(file, Note, stopped); break;
                case "handoff": ScreensPlan.Handoff(file, Note, stopped); break;
                case "integrated": IntegratedPlan.Run(file, Note, stopped); break;
                case "typing": ScreensPlan.Typing(Note, stopped); break;
                case "hold-helper": ScreensPlan.Hold(file, stopped); break;
                default: Note("plan", false, "unknown"); break;
            }
        }
        catch (Exception error) { Note("plan", false, error.GetType().Name + " " + error.Message); }
        Lines.Add("end");
        File.WriteAllLines(file, Lines);
    }

    private static void Note(string name, bool passed, string detail = "")
    {
        Lines.Add($"{name} {(passed ? "pass" : "FAIL")} {detail}".TrimEnd());
        try { File.WriteAllLines(Path.Combine(Folder, "results", "progress.txt"), Lines); }
        catch (IOException) { /* Somebody is reading it. */ }
    }

    private static readonly FronteraPeerGate Gate = new FronteraPeerGate();

    private static async Task<FronteraPeerResult> LaunchAsync(string fault = null, string pin = null, bool job = true,
        Func<FronteraPeerLaunch, WindowsPeerSystem, Task> whileReady = null, CancellationToken stopped = default, FronteraPeerGate gate = null)
    {
        var launch = FronteraPeerRecord.Random(FronteraPeerRecord.LaunchBytes);
        var system = new WindowsPeerSystem(Folder, launch, pin ?? File.ReadAllText(Path.Combine(Folder, "pin.txt")).Trim(), fault, job);
        var port = new FronteraPeerLaunch(system);
        return await new FronteraPeerOwner(launch, gate ?? Gate).RunAsync(port, whileReady == null ? (Func<CancellationToken, Task>)null : _ => whileReady(port, system), stopped)
            .ConfigureAwait(false);
    }

    private static async Task SuiteAsync(CancellationToken stopped)
    {
        var first = await LaunchAsync(whileReady: async (port, system) =>
        {
            Note("peer-session-0-localservice-no-uiaccess", port.VerifyPeer());
            Note("peer-has-no-privilege-and-low-integrity", port.VerifyConfined());
            Note("peer-has-no-gui-objects", system.GuiObjects(out var objects) && objects == 0, "objects=" + objects); // It also checks its own desktop before Ready.
            Note("pipe-refuses-other-localservice", system.OtherLocalServiceIsRefused());
            Note("second-pipe-with-this-name-refused", system.SecondPipeIsRefused());
            Note("second-start-refused", system.SecondStartIsRefused());
            var waiting = await LaunchAsync(stopped: stopped).ConfigureAwait(false);
            Note("next-launch-waits-for-this-one", waiting.Failure == FronteraPeerFailure.Busy && port.VerifyPeer(), Detail(waiting));
            // Another program that ignores our gate. Its refused start must not touch the peer that is running.
            var other = await LaunchAsync(stopped: stopped, gate: new FronteraPeerGate()).ConfigureAwait(false);
            Note("refused-start-leaves-the-running-peer", other.Failure == FronteraPeerFailure.Start && other.Exited && port.VerifyPeer(), Detail(other));
        }, stopped: stopped).ConfigureAwait(false);
        Note("clean-launch", Clean(first), Detail(first));

        foreach (var (fault, failure, authenticated) in new[]
        {
            ("wrong-challenge", FronteraPeerFailure.Protocol, false), ("wrong-launch", FronteraPeerFailure.Protocol, false),
            ("wrong-sequence", FronteraPeerFailure.Protocol, false), ("partial-ready", FronteraPeerFailure.Timeout, false),
            ("silent", FronteraPeerFailure.Timeout, false), ("exit-early", FronteraPeerFailure.Disconnected, false),
            ("no-drain", FronteraPeerFailure.Disconnected, true), ("trailing", FronteraPeerFailure.Protocol, true),
            ("exit-before-drain", FronteraPeerFailure.Disconnected, true), ("never-exits", FronteraPeerFailure.Exit, true),
        })
        {
            var result = await LaunchAsync(fault, stopped: stopped).ConfigureAwait(false);
            Note("fault-" + fault, result.Phase == FronteraPeerPhase.Failed && result.Failure == failure && result.Authenticated == authenticated && result.Exited, Detail(result));
        }
        var badPin = await LaunchAsync(pin: new string('0', 64), stopped: stopped).ConfigureAwait(false);
        Note("wrong-image-pin", badPin.Phase == FronteraPeerPhase.Failed && badPin.Failure == FronteraPeerFailure.Start && !badPin.Authenticated, Detail(badPin));

        for (var round = 0; round < 10; round++) await LaunchAsync(stopped: stopped).ConfigureAwait(false);
        var before = Handles();
        int clean = 0;
        long slowest = 0;
        for (var round = 0; round < 100 && !stopped.IsCancellationRequested; round++)
        {
            var result = await LaunchAsync(stopped: stopped).ConfigureAwait(false);
            if (Clean(result)) clean++;
            slowest = Math.Max(slowest, result.ElapsedMs);
        }
        var after = Handles();
        Note("hundred-launches", clean == 100, $"clean={clean} slowestMs={slowest}");
        Note("handles-after-hundred", after <= before + 10, $"before={before} after={after}");
        Note("no-peer-left", WindowsPeerSystem.PeerProcesses() == 0);
    }

    private static async Task BootAsync(CancellationToken stopped)
    {
        Lines.Add("run " + File.ReadAllText(Path.Combine(Folder, "results", "armed.txt")).Trim());
        var before = WindowsPeerSystem.SignedInUsers(out var sessionsBefore);
        var result = await LaunchAsync(whileReady: (port, system) =>
        {
            Note("peer-has-no-gui-objects", system.GuiObjects(out var objects) && objects == 0, "objects=" + objects);
            return Task.CompletedTask;
        }, stopped: stopped).ConfigureAwait(false);
        var after = WindowsPeerSystem.SignedInUsers(out var sessionsAfter);
        Note("before-any-sign-in", before == 0 && after == 0 && sessionsBefore > 0 && sessionsAfter > 0, $"users={before},{after} sessions={sessionsBefore},{sessionsAfter}");
        Note("boot-launch", Clean(result), Detail(result) + " uptimeMs=" + WindowsPeerSystem.Uptime());
        Note("no-peer-left", WindowsPeerSystem.PeerProcesses() == 0);
    }

    // Holds Ready until something ends this process. The test then checks that the peer ends too.
    private static Task HoldAsync(string file, bool job, CancellationToken stopped) => LaunchAsync(job: job, whileReady: async (port, system) =>
    {
        File.WriteAllText(file, "holding owner=" + Process.GetCurrentProcess().Id + " peer=" + system.ProcessId);
        await Task.Delay(50000, stopped).ConfigureAwait(false);
    }, stopped: stopped);

    private static bool Clean(FronteraPeerResult result) => result.Phase == FronteraPeerPhase.Closed && result.Authenticated && result.Drained && result.Exited;
    private static string Detail(FronteraPeerResult result)
        => $"{result.Phase} {result.Failure} ms={result.ElapsedMs} auth={result.Authenticated} drained={result.Drained} exited={result.Exited}";

    private static int Handles()
    {
        for (var round = 0; round < 3; round++) { GC.Collect(); GC.WaitForPendingFinalizers(); }
        using (var process = Process.GetCurrentProcess()) return process.HandleCount;
    }
}

// The Agent's own Windows calls, with the faults and the questions that only a test needs.
internal sealed class WindowsPeerSystem : FronteraPeerWindows
{
    private const string PeerService = "FronteraPeerFixture";
    private const uint ClientAccess = 0x00100183;
    private readonly string _fault;
    private readonly bool _useJob;

    internal WindowsPeerSystem(string folder, byte[] launch, string pin, string fault, bool useJob)
        : base(PeerService, Path.Combine(folder, "peer_fixture.exe"), @"\\.\pipe\8West.Frontera.PeerFixture.", launch, image => Matches(image, pin))
    {
        _fault = fault;
        _useJob = useJob;
    }

    private static bool Matches(Stream image, string pin)
    {
        using (var sha = SHA256.Create())
            return string.Equals(BitConverter.ToString(sha.ComputeHash(image)).Replace("-", ""), pin, StringComparison.OrdinalIgnoreCase);
    }

    protected override string[] Arguments => _fault == null ? base.Arguments : new[] { LaunchText, _fault };
    public override bool Contain() => !_useJob || base.Contain();

    // ---- what the suite asks while the peer is Ready ----

    internal bool SecondPipeIsRefused() { using (var second = CreatePipe(PipeName, ServiceSid)) return second.IsInvalid; }

    internal bool SecondStartIsRefused()
    {
        using (var service = new ServiceController(PeerService))
            try { service.Start(new[] { LaunchText }); return false; }
            catch (InvalidOperationException error) { return (error.InnerException as Win32Exception)?.NativeErrorCode == 1056; }
    }

    // LocalService without this service's own identity must not reach the pipe, also when no client is connected.
    internal bool OtherLocalServiceIsRefused()
    {
        if (!LogonUser("LocalService", "NT AUTHORITY", null, 5, 0, out var token)) return false;
        using (token) // The only owner of this handle.
        using (var other = CreatePipe(PipeName + ".other", ServiceSid))
            return !other.IsInvalid && WindowsIdentity.RunImpersonated(token, () =>
            {
                using (var client = CreateFile(PipeName + ".other", ClientAccess, 0, IntPtr.Zero, 3, 0x40000000, IntPtr.Zero))
                    return client.IsInvalid && Marshal.GetLastWin32Error() == 5;
            });
    }

    // False when Windows could not say, which never passes.
    internal bool GuiObjects(out uint objects)
    {
        objects = 0;
        for (uint kind = 0; kind < 2; kind++) // drawing objects, then windows and menus
        {
            SetLastError(0);
            var count = GetGuiResources(Owned, kind);
            if (count == 0 && Marshal.GetLastWin32Error() != 0) return false;
            objects += count;
        }
        return true;
    }

    // Session 0 only. Somebody's own copy elsewhere is not the service.
    internal static int PeerProcesses()
    {
        var count = 0;
        foreach (var process in Process.GetProcessesByName("peer_fixture"))
            using (process)
                try { if (process.SessionId == 0) count++; }
                catch (InvalidOperationException) { /* It has just ended. */ }
        return count;
    }

    internal static long Uptime() => (long)GetTickCount64();

    // Minus one when any session could not be read. An incomplete answer is never "nobody".
    internal static int SignedInUsers(out int sessions)
    {
        sessions = 0;
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var list, out var count)) return -1;
        try
        {
            var users = 0;
            var size = Marshal.SizeOf(typeof(SessionInfo));
            for (var index = 0; index < count; index++)
            {
                var session = (SessionInfo)Marshal.PtrToStructure(IntPtr.Add(list, index * size), typeof(SessionInfo));
                if (!WTSQuerySessionInformation(IntPtr.Zero, session.Id, 5, out var name, out var bytes)) return -1; // user name, only to see if there is one
                sessions++;
                if (bytes > 2) users++;
                WTSFreeMemory(name);
            }
            return users;
        }
        finally { WTSFreeMemory(list); }
    }

    [StructLayout(LayoutKind.Sequential)] private struct SessionInfo { internal uint Id; internal IntPtr Station; internal int State; }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool LogonUser(string user, string domain, string password, int type, int provider, out SafeAccessTokenHandle token);
    [DllImport("user32.dll", SetLastError = true)] private static extern uint GetGuiResources(SafeProcessHandle process, uint kind);
    [DllImport("kernel32.dll")] private static extern void SetLastError(uint error);
    [DllImport("kernel32.dll")] private static extern ulong GetTickCount64();
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr list, out int count);
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool WTSQuerySessionInformation(IntPtr server, uint session, int field, out IntPtr value, out int bytes);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr memory);
}
