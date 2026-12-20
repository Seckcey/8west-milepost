using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;
using Foreground = EightWest.Agent.FronteraTunnelForeground;

// TEST FIXTURE. The Agent's own code for sessions that follow the Windows screen, from the heartbeat's offer to the end, with the real
// media service, the real helpers and the real encryption. On the other side are the real broker, relay and viewer page of
// server/internal/managed/console_integration_test.go. Only Milepost is played there.
internal static class IntegratedPlan
{
    private static readonly string Folder = Path.GetDirectoryName(Path.GetFullPath(typeof(IntegratedPlan).Assembly.Location));
    private static readonly Stopwatch Clock = Stopwatch.StartNew();
    private static readonly object Gate = new object();
    private static FronteraConsoleService _service;
    private static WorkerFronteraRun _run;

    private static long Now => 1000 + Clock.ElapsedMilliseconds;
    private static long Unix => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    // What the Agent's service does when Windows reports that something about a session has changed.
    internal static void SessionChanged() { Volatile.Read(ref _run)?.Signal(windows: true); }

    private sealed class Memory : IFronteraPauseStore
    {
        private byte[] _content;
        public byte[] Read() => _content;
        public void Write(byte[] content) => _content = content;
    }

    // The older kind of session has no part in this.
    private sealed class NoDesktop : IFronteraTunnelForegroundHost
    {
        public void SignalConsoleChange() { }
        public bool TrustedHelperInstalled => false;
        public bool StopVisible => false;
        public bool SignedCleanupSupported => false;
        public Foreground.Peer ReadPeer() => default;
        public Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation) => Task.FromResult<Foreground.Launch>(null);
        public Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation) => Task.FromResult<byte[]>(null);
        public Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation) => Task.CompletedTask;
        public Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation) => Task.FromResult(new FronteraTunnelRunDrain(true, true, true));
    }

    private static string Digest(Stream image) { using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(image)).Replace("-", "").ToLowerInvariant(); }
    private static string Pin(string file) { using (var image = File.OpenRead(Path.Combine(Folder, file))) return Digest(image); }

    internal static void Run(string file, Action<string, bool, string> note, CancellationToken stopped)
    {
        var live = file + ".live";
        File.WriteAllText(live, "");
        void Write(string line) { lock (Gate) File.AppendAllText(live, Now + " " + line + "\r\n"); }
        var stop = Path.Combine(Folder, "results", "stop.txt");
        File.Delete(stop);
        var about = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(File.ReadAllText(Path.Combine(Folder, "integration", "origin.json")));
        string origin = (string)about["origin"], bearer = (string)about["bearer"], candidate = (string)about["candidate"];
        long agent = Convert.ToInt64(about["agent_id"]);
        string peer = Pin("console_peer.exe"), helper = Pin("helper_fixture.exe");
        var verifier = FronteraStopSignatureVerifier.LoadForOfflineTest(Path.Combine(Folder, "BouncyCastle.Cryptography.dll"));
        note("signature-check", verifier != null, "");
        if (verifier == null) return;

        FronteraTunnelOffer offer = null;
        long asked = -20_000;
        FronteraTunnelOffer Offer()
        {
            lock (Gate)
            {
                if (Now - asked < 20_000) return offer;
                asked = Now;
            }
            try
            {
                using (var client = new WebClient())
                {
                    var heartbeat = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(client.DownloadString(origin + "/offer"));
                    var matches = FronteraTunnelOffer.TryRead(heartbeat, origin, bearer, agent, Now, out var next)
                        && next.MatchesInstalled(candidate);
                    lock (Gate) offer = matches ? next.BindEpoch(offer) : null;
                    if (!matches) Write("offer refused");
                }
            }
            catch (WebException error) { Write("no offer: " + error.Status); lock (Gate) asked = Now - 19_000; }
            lock (Gate) return offer;
        }

        FronteraConsoleHost host = null;
        var pause = new FronteraPauseSetting(new Memory(), null);
        var display = new FronteraDisplayWatch(() => host?.SignalConsoleChange());
        host = new FronteraConsoleHost(() => true,
            (launch, approved) => new FronteraPeerLaunch(new FronteraPeerWindows("FronteraConsolePeerFixture", Path.Combine(Folder, "console_peer.exe"), @"\\.\pipe\8West.Frontera.PeerFixture.", launch,
                image => approved == candidate && Digest(image) == peer)),
            epoch => new FronteraConsoleScreens(() => epoch.ReadTime().Elapsed, FronteraTunnelWindows.ReadPhysicalSnapshot, ScreensPlan.Launcher(helper), () => display.State, line => Write("screens " + line)),
            () => candidate, new FronteraInputRecovery(new Memory(), () => new string('b', 32)), Write);
        var rule = new FronteraReadinessRule(() => Now, pause.Read, () => candidate, () => host.Occupancy, pause.Hold, FronteraTunnelWindows.ApprovalsAreSeparate);
        var readiness = new FronteraConsoleReadiness(() => Now, FronteraTunnelWindows.ReadPhysicalSnapshot, rule, () => Volatile.Read(ref _run)?.Wake());
        _service = new FronteraConsoleService(host, readiness, () => candidate, display);
        var run = new WorkerFronteraRun(new NoDesktop(), Offer, () => new FronteraTunnelRunTime(Now, Unix), exchange: null, expirySource: null, stopVerifier: verifier, follow: () => _service);
        Volatile.Write(ref _run, run);
        readiness.Start();
        run.Start();

        string state = null;
        var occupancy = FronteraOccupancy.None;
        int handles = 0, sessions = 0;
        while (!stopped.IsCancellationRequested && !File.Exists(stop))
        {
            var word = rule.Read().Word;
            if (word != state) Write("state " + (state = word));
            var now = host.Occupancy;
            if (now != occupancy)
            {
                if (now == FronteraOccupancy.None)
                {
                    sessions++;
                    Write("ended: " + host.LastEnd);
                    using (var self = Process.GetCurrentProcess()) Write("left: helpers=" + Count("helper_fixture") + " peers=" + Count("console_peer") + " handles=" + (handles = self.HandleCount));
                }
                Write("host " + (occupancy = now));
            }
            Thread.Sleep(20);
        }
        run.Stop();
        _service.Dispose();
        var settled = Stopwatch.StartNew();
        while ((host.Occupancy != FronteraOccupancy.None || Count("helper_fixture") + Count("console_peer") != 0) && settled.ElapsedMilliseconds < 12_000) Thread.Sleep(50);
        note("nothing-left", host.Occupancy == FronteraOccupancy.None && Count("helper_fixture") + Count("console_peer") == 0, "sessions=" + sessions + " handles=" + handles);
        File.AppendAllText(live, "end\r\n");
    }

    private static int Count(string name)
    {
        var found = Process.GetProcessesByName(name);
        foreach (var one in found) one.Dispose();
        return found.Length;
    }
}
