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

    internal OwnerService(string bootPlan) { ServiceName = Name; CanShutdown = true; AutoLog = false; _bootPlan = bootPlan; }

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
                default: Note("plan", false, "unknown"); break;
            }
        }
        catch (Exception error) { Note("plan", false, error.GetType().Name + " " + error.Message); }
        Lines.Add("end");
        File.WriteAllLines(file, Lines);
    }

    private static void Note(string name, bool passed, string detail = "") => Lines.Add($"{name} {(passed ? "pass" : "FAIL")} {detail}".TrimEnd());

    private static readonly FronteraPeerGate Gate = new FronteraPeerGate();

    private static async Task<FronteraPeerResult> LaunchAsync(string fault = null, string pin = null, bool job = true,
        Func<WindowsPeerPort, Task> whileReady = null, CancellationToken stopped = default, FronteraPeerGate gate = null)
    {
        var launch = FronteraPeerRecord.Random(FronteraPeerRecord.LaunchBytes);
        var port = new WindowsPeerPort(Folder, launch, pin ?? File.ReadAllText(Path.Combine(Folder, "pin.txt")).Trim(), fault, job);
        return await new FronteraPeerOwner(launch, gate ?? Gate).RunAsync(port, whileReady == null ? (Func<CancellationToken, Task>)null : _ => whileReady(port), stopped)
            .ConfigureAwait(false);
    }

    private static async Task SuiteAsync(CancellationToken stopped)
    {
        var first = await LaunchAsync(whileReady: async port =>
        {
            Note("peer-session-0-localservice-restricted-no-uiaccess", port.VerifyPeer());
            Note("peer-has-no-gui-objects", port.GuiObjects(out var objects) && objects == 0, "objects=" + objects); // It also checks its own desktop before Ready.
            Note("pipe-refuses-other-localservice", port.OtherLocalServiceIsRefused());
            Note("second-pipe-with-this-name-refused", port.SecondPipeIsRefused());
            Note("second-start-refused", port.SecondStartIsRefused());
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
        Note("no-peer-left", WindowsPeerPort.PeerProcesses() == 0);
    }

    private static async Task BootAsync(CancellationToken stopped)
    {
        Lines.Add("run " + File.ReadAllText(Path.Combine(Folder, "results", "armed.txt")).Trim());
        var before = WindowsPeerPort.SignedInUsers(out var sessionsBefore);
        var result = await LaunchAsync(whileReady: port =>
        {
            Note("peer-has-no-gui-objects", port.GuiObjects(out var objects) && objects == 0, "objects=" + objects);
            return Task.CompletedTask;
        }, stopped: stopped).ConfigureAwait(false);
        var after = WindowsPeerPort.SignedInUsers(out var sessionsAfter);
        Note("before-any-sign-in", before == 0 && after == 0 && sessionsBefore > 0 && sessionsAfter > 0, $"users={before},{after} sessions={sessionsBefore},{sessionsAfter}");
        Note("boot-launch", Clean(result), Detail(result) + " uptimeMs=" + WindowsPeerPort.Uptime());
        Note("no-peer-left", WindowsPeerPort.PeerProcesses() == 0);
    }

    // Holds Ready until something ends this process. The test then checks that the peer ends too.
    private static Task HoldAsync(string file, bool job, CancellationToken stopped) => LaunchAsync(job: job, whileReady: async port =>
    {
        File.WriteAllText(file, "holding owner=" + Process.GetCurrentProcess().Id + " peer=" + port.ProcessId);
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

internal sealed class WindowsPeerPort : IFronteraPeerPort
{
    private const string PeerService = "FronteraPeerFixture";
    private const uint OverlappedFirstDuplex = 0x40080003, RejectRemoteClients = 8, ClientAccess = 0x00100183;
    private const uint LookOnly = 0x00100000 | 0x1000; // synchronize, query limited
    private const uint Own = LookOnly | 0x0400 | 0x0001 | 0x0100; // plus query, terminate, set quota
    private readonly string _image, _pin, _name, _launchText, _fault;
    private readonly bool _useJob;
    private readonly SecurityIdentifier _serviceSid;
    private FileStream _pinned;
    private NamedPipeServerStream _pipe;
    private SafeProcessHandle _process; // Set only once the process is proven to be ours.
    private volatile bool _accepted; // Windows took this start, so the service that runs now is ours until it stops.
    private SafeFileHandle _job;
    private long _created;
    private int _disconnected;

    internal uint ProcessId { get; private set; }

    internal WindowsPeerPort(string folder, byte[] launch, string pin, string fault, bool useJob)
    {
        _image = Path.Combine(folder, "peer_fixture.exe");
        _pin = pin;
        _fault = fault;
        _useJob = useJob;
        _launchText = BitConverter.ToString(launch).Replace("-", "").ToLowerInvariant();
        _name = @"\\.\pipe\8West.Frontera.PeerFixture." + _launchText;
        _serviceSid = (SecurityIdentifier)new NTAccount("NT SERVICE", PeerService).Translate(typeof(SecurityIdentifier));
    }

    public async Task<Stream> StartAsync(CancellationToken cancellation)
    {
        if (!PinImage()) return null;
        var handle = CreatePipe(_name, _serviceSid);
        if (handle.IsInvalid) { handle.Dispose(); return null; }
        _pipe = new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
        var connected = _pipe.WaitForConnectionAsync();

        cancellation.ThrowIfCancellationRequested();
        using (var service = new ServiceController(PeerService))
            service.Start(_fault == null ? new[] { _launchText } : new[] { _launchText, _fault }); // Throws when it is already running.
        _accepted = true;

        // Windows may report the wrong process until the service is running. Cancellation does not end this wait, because
        // a service that was started must still be held and ended.
        var clock = Stopwatch.StartNew();
        uint id;
        while ((id = RunningProcess(PeerService, out var stopped)) == 0)
        {
            if (stopped) return null;
            await Task.Delay(clock.ElapsedMilliseconds < FronteraPeerOwner.StartupMs ? 5 : 250).ConfigureAwait(false);
        }
        // Look first. Only a process that proves to be this peer is owned, and only an owned one can be contained or ended.
        // Its number cannot be reused while either handle is open.
        using (var candidate = OpenProcess(LookOnly, false, id))
        {
            if (candidate.IsInvalid || RunningProcess(PeerService, out _) != id || !IsPeer(candidate)
                || !GetProcessTimes(candidate, out _created, out _, out _, out _)) return null;
            var owned = OpenProcess(Own, false, id);
            if (owned.IsInvalid || !GetProcessTimes(owned, out var created, out _, out _, out _) || created != _created) { owned.Dispose(); return null; }
            ProcessId = id;
            _process = owned;
        }
        if (_useJob && !Contain()) return null;
        await connected.ConfigureAwait(false);
        return _pipe;
    }

    private bool IsPeer(SafeProcessHandle process)
    {
        if (WaitForSingleObject(process, 0) != 0x102 || !string.Equals(ImageOf(process), _image, StringComparison.OrdinalIgnoreCase)
            || !OpenProcessToken(process, 0x000A, out var token)) return false;
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
            return identity.User.Value == "S-1-5-19" && TokenNumber(token, 12) == 0 && TokenNumber(token, 26) == 0
                && identity.Groups.Cast<SecurityIdentifier>().Contains(_serviceSid) && RestrictedSids(token).Contains(_serviceSid);
    }

    public bool VerifyPeer()
    {
        return VerifySameProcess() && RunningProcess(PeerService, out _) == ProcessId
            && GetNamedPipeClientSessionId(_pipe.SafePipeHandle, out var session) && session == 0 && IsPeer(_process);
    }

    public bool VerifySameProcess() => _process != null && GetNamedPipeClientProcessId(_pipe.SafePipeHandle, out var id) && id == ProcessId
        && GetProcessTimes(_process, out var created, out _, out _, out _) && created == _created;

    public async Task<bool> WaitForExitAsync(int milliseconds, CancellationToken cancellation)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            if (!_accepted) return true;
            if ((_process == null || WaitForSingleObject(_process, 0) == 0) && RunningProcess(PeerService, out var stopped) == 0 && stopped) return true;
            if (clock.ElapsedMilliseconds >= milliseconds || cancellation.IsCancellationRequested) return false;
            await Task.Delay(5).ConfigureAwait(false);
        }
    }

    public void Disconnect() { if (_pipe != null && Interlocked.Exchange(ref _disconnected, 1) == 0) _pipe.Dispose(); }
    public void Terminate() { if (_process != null && !_process.IsClosed) TerminateProcess(_process, 99); }

    public void Dispose()
    {
        Disconnect();
        _job?.Dispose(); // The job ends its process when this last handle closes.
        _process?.Dispose();
        _pinned?.Dispose();
    }

    // Keeps the exact image open without write or delete sharing while the peer runs.
    private bool PinImage()
    {
        for (var path = new DirectoryInfo(Path.GetDirectoryName(_image)); path != null; path = path.Parent)
            if ((path.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        if ((File.GetAttributes(_image) & FileAttributes.ReparsePoint) != 0 || !OnlyAdministratorsWrite(new DirectoryInfo(Path.GetDirectoryName(_image)).GetAccessControl())
            || !OnlyAdministratorsWrite(new FileInfo(_image).GetAccessControl())) return false;
        _pinned = new FileStream(_image, FileMode.Open, FileAccess.Read, FileShare.Read);
        using (var sha = SHA256.Create())
            return string.Equals(BitConverter.ToString(sha.ComputeHash(_pinned)).Replace("-", ""), _pin, StringComparison.OrdinalIgnoreCase);
    }

    private static bool OnlyAdministratorsWrite(FileSystemSecurity security)
    {
        var trusted = new[] { "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" };
        const FileSystemRights writes = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes
            | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        return trusted.Contains(security.GetOwner(typeof(SecurityIdentifier)).Value)
            && security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().All(rule =>
                rule.AccessControlType == AccessControlType.Deny || (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0
                || trusted.Contains(rule.IdentityReference.Value) || ((uint)rule.FileSystemRights & ((uint)writes | 0x50000000)) == 0);
    }

    private static SafePipeHandle CreatePipe(string name, SecurityIdentifier peer)
    {
        var sddl = $"D:P(A;;GA;;;SY)(A;;0x{ClientAccess:x8};;;{peer.Value})";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out var descriptor, IntPtr.Zero)) throw new Win32Exception();
        try
        {
            var security = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = descriptor };
            return CreateNamedPipe(name, OverlappedFirstDuplex, RejectRemoteClients, 1, 4096, 4096, 0, ref security);
        }
        finally { LocalFree(descriptor); }
    }

    private bool Contain()
    {
        _job = CreateJobObject(IntPtr.Zero, null);
        var limits = new JobLimits { Flags = 0x2000 | 0x0008, ActiveProcesses = 1 }; // kill on close, one process
        return !_job.IsInvalid && SetInformationJobObject(_job, 9, ref limits, Marshal.SizeOf(typeof(JobLimits))) && AssignProcessToJobObject(_job, _process);
    }

    // ---- what the suite asks while the peer is Ready ----

    internal bool SecondPipeIsRefused() { using (var second = CreatePipe(_name, _serviceSid)) return second.IsInvalid; }

    internal bool SecondStartIsRefused()
    {
        using (var service = new ServiceController(PeerService))
            try { service.Start(new[] { _launchText }); return false; }
            catch (InvalidOperationException error) { return (error.InnerException as Win32Exception)?.NativeErrorCode == 1056; }
    }

    // LocalService without this service's own identity must not reach the pipe, also when no client is connected.
    internal bool OtherLocalServiceIsRefused()
    {
        if (!LogonUser("LocalService", "NT AUTHORITY", null, 5, 0, out var token)) return false;
        using (token) // The only owner of this handle.
        using (var other = CreatePipe(_name + ".other", _serviceSid))
            return !other.IsInvalid && WindowsIdentity.RunImpersonated(token, () =>
            {
                using (var client = CreateFile(_name + ".other", ClientAccess, 0, IntPtr.Zero, 3, 0x40000000, IntPtr.Zero))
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
            var count = GetGuiResources(_process, kind);
            if (count == 0 && Marshal.GetLastWin32Error() != 0) return false;
            objects += count;
        }
        return true;
    }

    internal static int PeerProcesses()
    {
        var all = Process.GetProcessesByName("peer_fixture");
        foreach (var process in all) process.Dispose();
        return all.Length;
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

    private static uint RunningProcess(string name, out bool stopped)
    {
        stopped = false;
        using (var service = new ServiceController(name))
        using (var handle = service.ServiceHandle)
        {
            if (!QueryServiceStatusEx(handle, 0, out var status, Marshal.SizeOf(typeof(ServiceStatus)), out _)) return 0;
            stopped = status.State == 1;
            return status.Type == 0x10 && status.State == 4 ? status.ProcessId : 0;
        }
    }

    private static string ImageOf(SafeProcessHandle process)
    {
        var name = new StringBuilder(32768);
        var size = (uint)name.Capacity;
        return QueryFullProcessImageName(process, 0, name, ref size) ? name.ToString() : null;
    }

    private static int TokenNumber(SafeFileHandle token, int field)
        => GetTokenInformation(token, field, out var value, 4, out _) ? value : -1;

    private static List<SecurityIdentifier> RestrictedSids(SafeFileHandle token)
    {
        var sids = new List<SecurityIdentifier>();
        GetTokenInformation(token, 11, IntPtr.Zero, 0, out var bytes);
        if (bytes <= 0 || bytes > 65536) return sids;
        var storage = Marshal.AllocHGlobal(bytes);
        try
        {
            if (!GetTokenInformation(token, 11, storage, bytes, out bytes)) return sids;
            for (int index = 0, count = Marshal.ReadInt32(storage); index < count; index++)
                sids.Add(new SecurityIdentifier(Marshal.ReadIntPtr(storage, IntPtr.Size + index * 2 * IntPtr.Size)));
            return sids;
        }
        finally { Marshal.FreeHGlobal(storage); }
    }

    [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { internal int Length; internal IntPtr Descriptor; internal int Inherit; }
    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus { internal uint Type, State, Accepted, ExitCode, SpecificExitCode, CheckPoint, WaitHint, ProcessId, Flags; }
    [StructLayout(LayoutKind.Sequential)] private struct SessionInfo { internal uint Id; internal IntPtr Station; internal int State; }
    [StructLayout(LayoutKind.Sequential)]
    private struct JobLimits // JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        internal long ProcessTime, JobTime;
        internal uint Flags;
        internal UIntPtr MinimumSet, MaximumSet;
        internal uint ActiveProcesses;
        internal UIntPtr Affinity;
        internal uint Priority, Scheduling;
        internal ulong Io1, Io2, Io3, Io4, Io5, Io6;
        internal UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text, uint revision, out IntPtr descriptor, IntPtr size);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafePipeHandle CreateNamedPipe(string name, uint open, uint mode, uint instances, uint output, uint input, uint timeout, ref SecurityAttributes security);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint process);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint session);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint process);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder name, ref uint size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(SafeProcessHandle process, uint code);
    [DllImport("kernel32.dll")] private static extern ulong GetTickCount64();
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafeFileHandle CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref JobLimits limits, int size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeFileHandle token);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(SafeFileHandle token, int field, out int value, int size, out int needed);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(SafeFileHandle token, int field, IntPtr value, int size, out int needed);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool LogonUser(string user, string domain, string password, int type, int provider, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatusEx(SafeHandle service, int level, out ServiceStatus status, int size, out int needed);
    [DllImport("user32.dll", SetLastError = true)] private static extern uint GetGuiResources(SafeProcessHandle process, uint kind);
    [DllImport("kernel32.dll")] private static extern void SetLastError(uint error);
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr list, out int count);
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool WTSQuerySessionInformation(IntPtr server, uint session, int field, out IntPtr value, out int bytes);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr memory);
}
