using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Op = EightWest.Agent.FronteraControlOp;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Report = EightWest.Agent.FronteraConsoleReport;
using Wire = EightWest.Agent.FronteraTunnelWire;

// Whole sessions that follow the Windows screen: the Agent's own readiness, scheduler, run, host and attempt, with a played
// broker that keeps the real one's rules, a played Windows and a played media peer.
internal static partial class Program
{
    private sealed class PlayedConsole
    {
        private enum Step { Asked, Proven, Registered }
        private readonly object _gate = new object();
        private readonly AttemptWorld _world;
        private readonly FronteraConsoleReadiness _readiness;
        private FronteraTunnelOffer _offer;
        private string _lease, _retired, _key;
        private byte[] _launch;
        private string _binding;
        private bool _online, _attempt, _begun, _asks;
        private Step _step;
        private long _revision;
        private int _count;

        internal volatile string Candidate = ConsoleCandidate, Offered = ConsoleCandidate;
        internal volatile bool Older, Expired;
        internal Func<string> Found; // What a full look at the installation says.
        internal int LockFlag, LockReports, Registrations, Launches;
        internal readonly List<Report> Said = new List<Report>();
        internal readonly NoDesktop Desktop = new NoDesktop();
        internal volatile FronteraConsoleService Service;

        internal PlayedConsole(AttemptWorld world)
        {
            _world = world;
            Found = () => Candidate;
            var rule = new FronteraReadinessRule(() => world.Now, () => world.Pause.Read(), () => Candidate, () => world.Host.Occupancy, world.Pause.Hold);
            _readiness = new FronteraConsoleReadiness(() => world.Now, Look, rule, () => world.Worker?.Wake());
            Service = new FronteraConsoleService(world.Host, _readiness, () => Candidate);
        }
        internal void Start() => _readiness.Start();

        // Somebody asks for a session in Milepost, as soon as the PC says that one may begin.
        internal PlayedConsole Ask() { lock (_gate) _asks = true; return this; }
        internal Report[] Heard { get { lock (_gate) return Said.ToArray(); } }
        internal string Story { get { var all = Heard; return string.Join(" ", all.Select(it => it.State).Where((it, at) => at == 0 || all[at - 1].State != it)); } }

        private FronteraSessionEvidence Look()
        {
            var list = new[] { new FronteraSessionEntry(2, FronteraSessionEntry.Active, true) };
            return new FronteraSessionEvidence { ConsoleBefore = 2, ConsoleAfter = 2, InfoSession = 2, Protocol = 0, State = FronteraSessionEntry.Active, LockFlag = Volatile.Read(ref LockFlag), InfoHasUser = true, Before = list, After = list,
                Token = FronteraTokenStatus.Present, Logon = new FronteraLogonIdentity(2, "S-1-5-21-1", "logon1", 11) };
        }

        internal FronteraTunnelOffer Offer()
        {
            lock (_gate)
            {
                var next = Older ? Program.Offer(_world.Now) : ConsoleOffer(_world.Now, Offered);
                if (_offer == null || _offer.Candidate != next.Candidate) _offer = next.BindEpoch(_offer);
                return _offer;
            }
        }

        internal int BadHeaders;
        internal Wire.ExchangeReply Broker(Wire.Request request, CancellationToken cancellation)
        {
            _world.OnAsked?.Invoke(request.Operation);
            lock (_gate)
            {
                Wire.TryDecode(request.CopyBody(), out var fields);
                lock (_world.Asked) _world.Asked.Add(request.Operation.ToString());
                Dictionary<string, object> response;
                try { response = Answer(request, fields) ?? Reply("unavailable"); }
                catch (Exception error) { _world.Fail(error); response = Reply("unavailable"); }
                var stamp = _world.Unix.ToString();
                if (Equals(response["state"], "launch") && BadHeaders > 0)
                    stamp = --BadHeaders == 1 ? null : stamp + ", " + stamp;
                return new Wire.ExchangeReply(HttpStatusCode.OK, Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(response)), stamp);
            }
        }

        private Dictionary<string, object> Answer(Wire.Request request, Dictionary<string, object> fields)
        {
            if (request.Operation == FronteraTunnelOperation.RegistrationStatus)
            {
                Hold(!fields.ContainsKey("payload") && Equals(fields["lease"], _retired ?? _lease), "cleaning up asks about the registration that was given up");
                if (Expired) { _online = _attempt = false; _lease = null; }
                return Reply(Expired ? "expired" : "pending", "lease", fields["lease"], "nonce", fields["nonce"], "binding", Proof.Hex(Proof.Hash(Hex(request.PublicKey))), "generation", fields["generation"], "retired_generation", fields["retired_generation"]);
            }
            if (Older) { Desktop.Asked = true; return null; }
            Hold(Equals(fields["payload"], Payload), request.Operation + " says what it is for");
            switch (request.Operation)
            {
                case FronteraTunnelOperation.RegistrationOpen:
                    if (_lease != null && _key != request.PublicKey) return null; // Only one at a time.
                    Hold(Equals(fields["candidate_sha256"], ConsoleCandidate), "with the parts that are installed");
                    _key = request.PublicKey;
                    if (_lease == null) { _lease = _retired = Proof.Hex(FronteraPeerRecord.Random(32)); Registrations++; }
                    return Reply("opened", "lease", _lease, "nonce", fields["nonce"], "binding", Proof.Hex(Proof.Hash(Hex(_key))), "generation", fields["generation"], "payload", Payload, "candidate_sha256", ConsoleCandidate);
                case FronteraTunnelOperation.Poll: return Poll(request, fields);
            }
            Hold(_attempt && Equals(fields["attempt"], _world.AttemptId), "for the session that was launched");
            switch (request.Operation)
            {
                case FronteraTunnelOperation.Prove:
                    _step = Step.Proven;
                    _world.Hard = Int("now") + _world.Now + 60_000;
                    _binding = Wire.Base64Url(Proof.BuildScopeBinding(_launch, 2, Hex(_world.AttemptId), Hex(Text("raw_session")), Base64(Text("authority")), _world.Hard, Text("viewer"), Text("host"), Text("socket"), Hex(ConsoleCandidate), _revision));
                    return Reply("register_required", "attempt", _world.AttemptId, "session", Text("session"), "registration", Object("binding", _binding, "nonce", Text("registration_nonce"), "registerByMs", _world.Unix + 12_000,
                        "authorityPublicKey", Text("authority"), "hardExpiryMs", _world.Hard, "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "hostSocketTarget", Text("socket"), "payload", Payload, "admission_revision", _revision));
                case FronteraTunnelOperation.RegisterHost:
                    _step = Step.Registered;
                    return Reply("connected", "bootstrap", Object("role", "host", "sid", Text("session"), "binding", _binding, "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"),
                        "sourceOrigin", Text("host"), "socketTarget", Text("socket"), "authorityPublicKey", Text("authority"), "hardExpiryMs", _world.Hard, "tickets", Object("control", Text("control"), "media", Text("media")), "payload", Payload));
                case FronteraTunnelOperation.ChallengeMedia:
                    var renewal = ConsoleChallenge("renew", request.PublicKey);
                    renewal[renewal.Length - 1] ^= (byte)++_count;
                    return Reply("renewal", "challenge", Proof.Hex(renewal));
                default: return Reply("renewed");
            }
        }

        private Dictionary<string, object> Poll(Wire.Request request, Dictionary<string, object> fields)
        {
            if (!Equals(fields["lease"], _lease)) return null;
            var said = new Report((string)fields["console_state"], (long)fields["admission_revision"], (long)fields["report_seq"], fields.TryGetValue("attempt", out var named) ? (string)named : null);
            Hold(said.Valid, "a report is exact");
            if (_online && (said.Sequence <= Said.Last().Sequence || said.Revision < Said.Last().Revision)) return null;
            Said.Add(said);
            var answer = Reply("registered", "payload", Payload, "admission_revision", said.Revision, "report_seq", said.Sequence);
            if (!_online) { _online = true; return answer; }
            if (_attempt)
            {
                Hold(said.Attempt == null || said.Attempt == _world.AttemptId, "and names the session that was launched");
                if (_step != Step.Registered && (said.Revision != _revision || !(said.Admits || said.State == Report.Starting))) _attempt = false;
                else if (_step == Step.Registered && said.State == Report.Active) _begun = true;
                else if (_step == Step.Registered && (_begun || said.State != Report.Starting)) _attempt = false; // It is over, and the PC says so.
                if (_attempt && _step == Step.Asked)
                {
                    _launch = ConsoleChallenge("launch", request.PublicKey);
                    _launch[_launch.Length - 1] ^= (byte)Launches;
                    return ConsoleLaunch(_launch, _world.AttemptId, said.Revision, said.Sequence);
                }
            }
            if (!_attempt && _asks && said.Admits)
            {
                // The launch follows with the next poll.
                _asks = _begun = false;
                _attempt = true;
                _step = Step.Asked;
                _revision = said.Revision;
                _world.AttemptId = Proof.Hex(FronteraPeerRecord.Random(16));
                Launches++;
            }
            return answer;
        }
    }

    // The host of the older kind. Nothing of a session that follows the Windows screen may ever reach it.
    private sealed class NoDesktop : IFronteraTunnelForegroundHost
    {
        internal volatile bool Asked;
        internal int Used;
        public void SignalConsoleChange() { }
        public bool TrustedHelperInstalled => true;
        public bool StopVisible => true;
        public bool SignedCleanupSupported => true;
        public Foreground.Peer ReadPeer() => default;
        public Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation) { Interlocked.Increment(ref Used); return Task.FromResult<Foreground.Launch>(null); }
        public Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation) { Interlocked.Increment(ref Used); return Task.FromResult<byte[]>(null); }
        public Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation) => Task.CompletedTask;
        public Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation) => Task.FromResult(new FronteraTunnelRunDrain(true, true, true));
    }

    // ---- the cases

    private static async Task<AttemptWorld> ConsoleBegun(AttemptWorld world)
    {
        world.Console.Ask();
        await world.Active().ConfigureAwait(false);
        await world.Until(() => world.Console.Heard.Last().State == Report.Active, "the broker hears that it has begun").ConfigureAwait(false);
        return world;
    }

    private static async Task ConsoleClock()
    {
        foreach (var seconds in new[] { -900, -2, 2, 350, 900 })
        using (var world = new AttemptWorld(console: true) { PcOffset = seconds * 1000 })
        {
            world.Console.BadHeaders = 2;
            await ConsoleBegun(world).ConfigureAwait(false);
            Hold(world.Console.BadHeaders == 0 && world.Console.Launches == 1, "same launch survives lost and duplicate time");
            foreach (long step in new[] { 1_800_000L, -1_800_000L })
            {
                Interlocked.Exchange(ref world.PcOffset, step);
                await Task.Delay(850).ConfigureAwait(false); // another signed grant
                Hold(world.Screens.MayLook && !world.Peer.Has(Op.Stop), "wall change while renewing at " + seconds);
            }
            world.Binding.Run.Stop();
            await world.Until(() => world.Console.Heard.Last().State == "locked", "the end is reported").ConfigureAwait(false);
            Hold(world.Host.TryGetLastStopOutcome(world.Binding, out var media, out var confirmed) && media && confirmed,
                "Stop remains signed and confirmed at " + seconds);
        }
    }

    // Two sessions, one after the other, under one registration.
    private static async Task ConsoleWhole()
    {
        using (var world = new AttemptWorld(console: true))
        {
            await ConsoleBegun(world).ConfigureAwait(false);
            Hold(world.Console.Story.EndsWith("locked starting active", StringComparison.Ordinal), "ready, launched and begun: " + world.Console.Story);
            var starting = world.Console.Heard.Where(it => it.State == Report.Starting).ToArray();
            Hold(starting.All(it => it.Attempt == world.AttemptId && it.Revision == starting[0].Revision) && world.Console.Heard.Last().Attempt == world.AttemptId, "one session, under one number");
            Hold(world.Host.Occupancy == FronteraOccupancy.Active && world.Binding.Console, "the host says the same");
            Hold(world.Peer.Approved == ConsoleCandidate && world.Binding.Candidate == ConsoleCandidate, "its programs have to be of the approved installation");
            var polls = world.Console.Heard.Length;
            var clock = System.Diagnostics.Stopwatch.StartNew();
            await world.Until(() => world.Console.Heard.Length >= polls + 3, "it goes on telling").ConfigureAwait(false);
            Hold(clock.ElapsedMilliseconds > 1800 && clock.ElapsedMilliseconds < 5000, "once a second, not three times in " + clock.ElapsedMilliseconds);

            var first = world.AttemptId;
            world.Binding.Run.Stop();
            await world.Until(() => world.Console.Heard.Last().State == "locked", "the end is told").ConfigureAwait(false); // Clearing away can take less than one poll.
            Hold(world.Console.Story.EndsWith("active locked", StringComparison.Ordinal) || world.Console.Story.EndsWith("active cleanup locked", StringComparison.Ordinal), "and nothing else: " + world.Console.Story);
            Hold(world.Host.TryGetLastStopOutcome(world.Binding, out var hadMedia, out var confirmed) && hadMedia && confirmed && world.Host.Occupancy == FronteraOccupancy.None, "a clean end: " + world.Host.LastEnd);
            world.Console.Ask();
            await world.Until(() => world.Peers.Count == 2 && world.Screens.MayLook, "the next session").ConfigureAwait(false);
            Hold(world.AttemptId != first && world.Console.Registrations == 1 && world.Console.Launches == 2 && world.Console.Desktop.Used == 0 && world.Console.LockReports == 0, "under the same registration, and the older kind has no part in it");
        }
    }

    private static async Task ConsoleNotReady()
    {
        using (var world = new AttemptWorld(console: true))
        {
            Hold(world.Pause.Pause().Paused, "paused before anything was offered");
            world.Console.Ask();
            world.Worker.Start();
            await world.Until(() => world.Console.Heard.Length >= 2, "a paused PC registers all the same").ConfigureAwait(false);
            Hold(world.Console.Heard.All(it => it.State == "paused"), "and says so: " + world.Console.Story);
            Volatile.Write(ref world.Console.LockFlag, 1);
            await Task.Delay(400).ConfigureAwait(false);
            var before = world.Console.Heard.Last().Revision;
            var clock = System.Diagnostics.Stopwatch.StartNew();
            Hold(!world.Pause.Resume(world.Pause.Read().Revision).Paused, "resumed");
            await world.Until(() => world.Console.Heard.Last().State == "ordinary", "an open desktop is told as one").ConfigureAwait(false);
            Hold(clock.ElapsedMilliseconds < 700 && world.Console.Heard.Last().Revision > before, "at once, under another number, not after " + clock.ElapsedMilliseconds);
            await Task.Delay(1500).ConfigureAwait(false);
            Hold(world.Peers.Count == 0 && world.Console.Launches == 0 && world.Host.Occupancy == FronteraOccupancy.None, "nothing begins on it");
            Volatile.Write(ref world.Console.LockFlag, 0);
            world.Worker.Signal(windows: true);
            await world.Until(() => world.Screens.MayLook, "a locked one it does begin on").ConfigureAwait(false);
            Hold(world.Console.Registrations == 1, "under the registration that it had all the while");
        }
    }

    // BEGIN is on its way. Whatever changes now, the session does not begin, also when everything looks the same again.
    private static async Task ConsoleCalledOff()
    {
        foreach (var change in new Action<AttemptWorld>[]
        {
            it => it.Pause.Pause(),
            it => it.Pause.Resume(it.Pause.Pause().Revision),
            it => it.Worker.Signal(windows: true),
            it => { Volatile.Write(ref it.Console.LockFlag, 1); Thread.Sleep(250); Volatile.Write(ref it.Console.LockFlag, 0); },
        })
            using (var world = new AttemptWorld(console: true) { Configure = peer => peer.HoldsBegun = true })
            {
                world.Console.Ask();
                world.Worker.Start();
                await world.Until(() => world.Peer?.Has(Op.Begin) == true, "the bootstrap is delivered").ConfigureAwait(false);
                change(world);
                world.Peer.LetBegin.TrySetResult(true);
                await world.Until(() => world.Peer.Has(Op.Stop), "the session does not begin").ConfigureAwait(false);
                await Task.Delay(300).ConfigureAwait(false);
                Hold(!world.Peer.Has(Op.Permit) && world.Screens.Permits == 0 && world.Console.Heard.All(it => it.State != Report.Active), "nothing was seen, and nothing ever says that it has begun");
            }
    }

    private static async Task ConsoleUndisturbed()
    {
        using (var world = new AttemptWorld(console: true))
        {
            await ConsoleBegun(world).ConfigureAwait(false);
            int Revokes() => world.Peer.All().Count(it => it.Op == Op.Revoke);
            int revokes = Revokes(), invalidated = world.Screens.Invalidated;
            var permits = world.Screens.Permits;
            for (var beat = 0; beat < 20; beat++) { world.Worker.Signal(); Hold(world.Screens.MayLook, "a heartbeat takes nothing away"); await Task.Delay(10).ConfigureAwait(false); }
            Hold(world.Pause.Pause().Paused, "a pause during a session");
            world.Worker.Signal();
            await world.Until(() => world.Screens.Permits > permits + 10, "leaves it alone").ConfigureAwait(false);
            Volatile.Write(ref world.Console.LockFlag, 1); // What the session may show then is decided for each screen, not here.
            await Task.Delay(1500).ConfigureAwait(false);
            Hold(Revokes() == revokes && world.Screens.Invalidated == invalidated && !world.Peer.Has(Op.Stop) && world.Console.Heard.Last().State == Report.Active, "and so does what only matters for the next one");
            Hold(world.Screens.MayLook, "still looking");
            world.Worker.Signal(windows: true);
            Hold(world.Screens.Invalidated == invalidated + 1, "a change that Windows reports does count");
            await world.Until(() => Revokes() > revokes && world.Screens.MayLook, "for a moment").ConfigureAwait(false);
            world.Binding.Run.Stop();
            await world.Stopped(true, "the session").ConfigureAwait(false);
            await world.Until(() => world.Console.Heard.Last().State == "paused", "then the pause counts").ConfigureAwait(false);
        }
    }

    private static async Task ConsoleWrongManifest()
    {
        using (var world = new AttemptWorld(console: true) { Configure = peer => peer.NoPayload = true })
        {
            world.Console.Ask();
            world.Worker.Start();
            await world.Until(() => world.Peer?.Has(Op.Stop) == true, "a relay that does not sign the kind of session ends it").ConfigureAwait(false);
            Hold(!world.Screens.MayLook && world.Screens.Permits == 0, "before anybody saw anything");
            await world.Until(() => world.Host.Occupancy == FronteraOccupancy.None, "and nothing of it is left", 16_000).ConfigureAwait(false);
            Hold(!world.Host.TryGetLastStopOutcome(world.Binding, out _, out var confirmed) || !confirmed, "and it never counts as a clean one");
        }
    }

    private static async Task ConsolePartsChanged()
    {
        foreach (var found in new[] { null, new string('b', 64) }) // Found only at the last look, while everything still says the approved ones.
            using (var world = new AttemptWorld(console: true))
            {
                world.Console.Found = () => found;
                world.Console.Ask();
                world.Worker.Start();
                await world.Until(() => world.Console.Launches > 0, "the session is asked for").ConfigureAwait(false);
                await Task.Delay(700).ConfigureAwait(false);
                Hold(world.Peers.Count == 0, "other parts than the approved ones never start");
            }
        using (var world = new AttemptWorld(console: true))
        {
            await ConsoleBegun(world).ConfigureAwait(false);
            world.Console.Candidate = null;
            await world.Until(() => world.Peer.Has(Op.Stop) && !world.Screens.MayLook, "a part that has changed ends the session", 1000).ConfigureAwait(false);
            Hold(world.Binding.Run.Retirement == FronteraTunnelRetirement.OfferLost, "and its registration");
            world.Console.Candidate = new string('a', 64);
            world.Console.Expired = true;
            await Task.Delay(4000).ConfigureAwait(false);
            Hold(world.Console.Registrations == 1 && world.Peers.Count == 1, "other parts than the approved ones never register");
        }
    }

    // The relay never confirmed the Stop. Nothing is left here, and still nothing begins until the broker has let the registration
    // expire. What became of the first session stays what it is.
    private static async Task ConsoleUnconfirmed()
    {
        using (var world = new AttemptWorld(console: true) { Configure = peer => peer.RelayConfirms = false })
        {
            await ConsoleBegun(world).ConfigureAwait(false);
            var first = world.Binding;
            world.Binding.Run.Stop();
            await world.Stopped(false, "a session without a confirmed end").ConfigureAwait(false);
            await world.Until(() => first.Run.Retirement == FronteraTunnelRetirement.RegistrationLost, "its registration is given up").ConfigureAwait(false);
            world.Console.Ask();
            await world.Until(() => { lock (world.Asked) return world.Asked.Count(it => it == "RegistrationStatus") >= 2; }, "the broker is asked whether it has expired").ConfigureAwait(false);
            Hold(world.Console.Registrations == 1 && world.Peers.Count == 1, "nothing begins before that");
            world.Configure = null;
            world.Console.Expired = true;
            await world.Until(() => world.Peers.Count == 2 && world.Screens.MayLook, "then the next one does").ConfigureAwait(false);
            Hold(world.Console.Registrations == 2 && !ReferenceEquals(world.Binding, first) && world.Worker.HadUnconfirmedStopCleanup, "under a new registration, and the first one stays unconfirmed");
        }
    }

    // A session ends while somebody types, and nobody can say whether a key is still down. The PC goes on asking Milepost for work, the
    // next session can look at once, and it may type as soon as a helper has seen that nothing is down.
    private static async Task ConsoleKeyHeld()
    {
        using (var world = new AttemptWorld(console: true))
        {
            await ConsoleBegun(world).ConfigureAwait(false);
            await world.Until(() => world.Screens.Input.Control, "somebody types").ConfigureAwait(false);
            var first = world.Binding;
            world.Screens.Settles = default;
            world.Screens.Gone = Task.FromResult(false);
            world.Binding.Run.Stop();
            await world.Stopped(false, "a session that may have left a key down").ConfigureAwait(false);
            world.Console.Ask();
            await world.Until(() => { lock (world.Asked) return world.Asked.Count(it => it == "RegistrationStatus") >= 2; }, "the broker is asked whether the registration has expired").ConfigureAwait(false);
            Hold(world.Console.Registrations == 1 && world.Peers.Count == 1 && world.Host.Occupancy == FronteraOccupancy.None, "which is all that the next session waits for");
            var said = world.Console.Heard.Length;
            world.Console.Expired = true;
            await world.Until(() => world.Peers.Count == 2 && world.Screens.MayLook, "then it begins").ConfigureAwait(false);
            Hold(world.Console.Heard[said].State != Report.Cleanup && world.Console.Registrations == 2, "under a new registration that says at once that this PC is ready: " + world.Console.Story);
            await world.Until(() => world.Screens.Permits > 5, "somebody can look").ConfigureAwait(false);
            Hold(!world.Screens.Input.Control && world.Recovery.Open != 0, "and not type yet");
            world.Screens.KeysClear = true;
            await world.Until(() => world.Screens.Input.Control && world.Screens.MayLook, "until nothing is down").ConfigureAwait(false);
            Hold(!ReferenceEquals(first, world.Binding) && world.Worker.HadUnconfirmedStopCleanup, "and the first Stop stays what it was");
            world.Binding.Run.Stop();
            await world.Stopped(true, "the second session").ConfigureAwait(false);
            Hold(world.Recovery.Open == 0, "with nothing left open");
        }
    }

    // The same again and again, without any restart.
    private static async Task ConsoleTenRecoveries()
    {
        using (var world = new AttemptWorld(console: true))
        {
            world.Console.Expired = true;
            world.OnScreens = screens => { screens.KeysClear = true; screens.Settles = new FronteraTunnelRunDrain(true, false, true); screens.Gone = Task.FromResult(false); };
            world.Worker.Start();
            for (var round = 1; round <= 10; round++)
            {
                world.Console.Ask();
                await world.Until(() => world.Peers.Count == round && world.Screens.MayLook && world.Screens.Input.Control, "session " + round + " can look and type", 20_000).ConfigureAwait(false);
                Hold(Marked(world.Marker, world.AttemptId), "which is written down for it");
                world.Binding.Run.Stop();
                await world.Stopped(false, "session " + round + ", which leaves something open").ConfigureAwait(false);
                Hold(Written(world.Marker).StartsWith("FRONTERA-INPUT-2 2 ", StringComparison.Ordinal), "again");
            }
            Hold(world.Console.Registrations == 10 && world.Console.Desktop.Used == 0, "ten sessions, and Windows was never restarted");
        }
    }

    // One offer is for one kind of session. The other kind has no part in it, whatever is installed.
    private static async Task ConsoleKinds()
    {
        using (var world = new AttemptWorld(console: true))
        {
            world.Console.Older = true;
            world.Worker.Start();
            await world.Until(() => world.Console.Desktop.Asked && Volatile.Read(ref world.Console.LockReports) > 0, "an offer of the older kind is for the older kind, with its report that the PC is locked").ConfigureAwait(false);
            Hold(world.Peers.Count == 0 && world.Console.Registrations == 0, "and never for this one");
        }
        using (var world = new AttemptWorld(console: true))
        {
            world.Console.Service = null; // The parts are not installed.
            world.Worker.Start();
            await Task.Delay(700).ConfigureAwait(false);
            lock (world.Asked) Hold(world.Asked.Count == 0 && world.Console.LockReports == 0, "without the parts an offer of this kind is none at all");
        }
        using (var world = new AttemptWorld(console: true))
        {
            world.Console.Offered = new string('a', 64);
            world.Worker.Start();
            await Task.Delay(700).ConfigureAwait(false);
            lock (world.Asked) Hold(world.Asked.Count == 0, "nor is one for other parts than the installed ones");
        }
    }
}
