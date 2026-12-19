using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;
using Control = EightWest.Agent.FronteraControlMessage;
using Disposition = EightWest.Agent.FronteraObservationDisposition;
using Op = EightWest.Agent.FronteraControlOp;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Record = EightWest.Agent.FronteraControlRecord;
using Wire = EightWest.Agent.FronteraTunnelWire;

// One whole attempt on the Agent's side, through the real scheduler, run, proof collector and pipe. The broker, the media peer
// and Windows are played. Every case has its own world and they all run at the same time, because the limits are real seconds.
internal static partial class Program
{
    private static int _attemptChecks;

    private static void Hold(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera console attempt: " + what);
        Interlocked.Increment(ref _attemptChecks);
    }

    internal static int TestConsoleAttempts()
    {
        _attemptChecks = 0;
        ThreadPool.SetMinThreads(128, 128); // The worlds only wait, but each needs its threads at the same moment.
        LeaseRules();
        var cases = new (string Name, Func<Task> Run)[]
        {
            ("whole", AttemptWhole), ("screens", AttemptScreens), ("doubt", AttemptDoubt), ("identity", AttemptIdentity), ("approval", AttemptApproval),
            ("overtaken", AttemptOvertaken), ("crash", AttemptCrash), ("stuck", AttemptStuck), ("silent relay", AttemptSilentRelay), ("gone helper", AttemptHelpers),
            ("wrong signature", () => AttemptFault("a grant without a real signature", peer => peer.Forge = true)),
            ("old lease", () => AttemptFault("a grant with the lease of the one before", peer => peer.RepeatLease = true)),
            ("skipped grant", () => AttemptFault("a grant that skips one", peer => peer.SkipGrant = true)),
            ("wrong manifest", () => AttemptFault("a manifest for other keys", peer => peer.WrongManifest = true, reachesActive: false)),
            ("unknown permit", () => AttemptFault("a screen for a permit that was never given", peer => peer.UnknownPermit = true)),
            ("screen goes back", () => AttemptFault("a screen number that goes back", peer => peer.GoesBack = true)),
            ("helper not clean", () => AttemptUnclean("a helper that kept something", world => world.Screens.Settles = new FronteraTunnelRunDrain(true, true, false))),
            ("helper silent", () => AttemptUnclean("a helper that never answers", world => world.Screens.Silent = true)),
            ("peer not clean", () => AttemptUnclean("a peer that kept something", world => world.Configure = peer => peer.Clean = false)),
            ("relay refuses", () => AttemptUnclean("a relay that does not confirm", world => world.Configure = peer => peer.RelayConfirms = false)),
        };
        var failures = new List<string>();
        Task.WhenAll(cases.Select(it => Task.Run(async () =>
        {
            try { await it.Run().ConfigureAwait(false); }
            catch (Exception error) { lock (failures) failures.Add("\"" + it.Name + "\": " + error.Message); }
        }))).GetAwaiter().GetResult();
        if (failures.Count != 0) throw new InvalidOperationException("Frontera console attempt, " + failures.Count + " of " + cases.Length + " cases failed.\n" + string.Join("\n", failures));
        return _attemptChecks;
    }

    // ---- the played parts

    private sealed class FakeScreens : IFronteraConsoleScreens
    {
        private readonly object _gate = new object();
        private readonly Func<long> _now;
        private Action _changed;
        private uint _given, _gone;
        internal FronteraConsoleObservation Seen = Sight(1);
        internal Disposition Disposition = Disposition.Current;
        internal bool Blind, Silent, Disposed;
        internal long Late;
        internal uint Peer;
        internal FronteraTunnelRunDrain Settles = new FronteraTunnelRunDrain(true, true, true);
        internal FronteraScreenStamp Allowed;
        internal FronteraConsoleObservation AllowedSeen;
        internal long Until;
        internal int Permits, Settled, Looks;
        internal Action InLook; // Happens once, after Windows was looked at and before anything came of it.

        internal FakeScreens(Func<long> now) { _now = now; }

        internal static FronteraConsoleObservation Sight(uint context, uint helper = 5)
            => new FronteraConsoleObservation(true, 2, FronteraConsoleLock.Locked, 1, false, FronteraConsoleDesktop.Winlogon, false, context, helper, 3, 1280, 800, FronteraStopCoverage.MilepostOnly);

        public void Start(uint peer, Action changed) { Peer = peer; _changed = changed; }
        public FronteraScreenLook Look()
        {
            var look = Blind ? null : new FronteraScreenLook(Disposition, Seen, _now() - Late);
            Looks++;
            Interlocked.Exchange(ref InLook, null)?.Invoke();
            return look;
        }
        public FronteraScreenHelper TakeHelper()
        {
            lock (_gate)
            {
                if (_given == Seen.Helper || _gone != 0) return null;
                _given = Seen.Helper;
                return new FronteraScreenHelper(_given, 77, 0x100, 4096000, 0x104);
            }
        }
        public uint TakeGone() { lock (_gate) { var gone = _gone; _gone = 0; return gone; } }
        internal void Replace(uint helper) { lock (_gate) { _gone = _given; Seen = Sight(Seen.Context + 1, helper); } _changed?.Invoke(); }
        public void Permit(FronteraScreenStamp stamp, FronteraConsoleObservation seen, long until)
        {
            lock (_gate) { Allowed = stamp; AllowedSeen = seen; Until = until; Permits++; }
            Hold(stamp.Mapping != 0 && until > _now() && until <= _now() + 250, "a helper gets leave for a moment only");
        }
        public void Revoke() { lock (_gate) Allowed = default; }
        internal bool MayLook { get { lock (_gate) return Allowed.Mapping != 0 && _now() < Until; } }
        public async Task<FronteraTunnelRunDrain> SettleAsync(long until)
        {
            Hold(!MayLook, "nobody may look any more when the accounts are asked for");
            Interlocked.Increment(ref Settled);
            if (Silent) await Task.Delay(Timeout.Infinite).ConfigureAwait(false);
            return Settles;
        }
        public void Dispose() { Disposed = true; }
    }

    private sealed class FakePeer : IFronteraPeerPort
    {
        private readonly AttemptWorld _world;
        private readonly byte[] _launch;
        private readonly string _name = "8West.Frontera.AttemptTests." + Guid.NewGuid().ToString("N");
        private readonly NamedPipeServerStream _server;
        private readonly SemaphoreSlim _writing = new SemaphoreSlim(1, 1);
        private NamedPipeClientStream _pipe;
        private Task _life = Task.CompletedTask;
        private byte[] _attempt;
        private uint _sent, _received;
        private string _digest;
        private int _ended;
        internal bool Forge, RepeatLease, SkipGrant, WrongManifest, UnknownPermit, GoesBack, NeverFinishes;
        internal bool Clean = true, RelayConfirms = true, RelayAnswers = true, Exits = true;
        internal readonly List<Control> Heard = new List<Control>();
        internal int Grants, Terminated, Disposed;
        internal uint Generation = 1, Mapping;
        internal Control Permitted;

        internal FakePeer(AttemptWorld world, byte[] launch)
        {
            _world = world;
            _launch = launch;
            _server = new NamedPipeServerStream(_name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096);
        }

        public uint ProcessId => 4242;
        public bool VerifyPeer() => true;
        public bool VerifySameProcess() => true;
        public async Task<Stream> StartAsync(CancellationToken cancellation)
        {
            _life = Task.Run(LiveAsync);
            await _server.WaitForConnectionAsync().ConfigureAwait(false);
            return _server;
        }
        public async Task<bool> WaitForExitAsync(int milliseconds, CancellationToken cancellation) => Exits && await Task.WhenAny(_life, Task.Delay(milliseconds)).ConfigureAwait(false) == _life;
        public void Disconnect() => _server.Dispose();
        public void Terminate() { Interlocked.Increment(ref Terminated); _killed.TrySetResult(true); Crash(); }
        public void Dispose() { Disconnect(); Interlocked.Increment(ref Disposed); }
        private readonly TaskCompletionSource<bool> _killed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        internal void Crash() => _pipe?.Dispose();
        internal bool Has(Op op) { lock (Heard) return Heard.Any(it => it.Op == op); }
        internal Control Last(Op op) { lock (Heard) return Heard.LastOrDefault(it => it.Op == op); }
        internal Control[] All() { lock (Heard) return Heard.ToArray(); }

        private async Task<byte[]> ReadAsync(int size)
        {
            var bytes = new byte[size];
            for (var done = 0; done < size;)
            {
                var read = await _pipe.ReadAsync(bytes, done, size - done).ConfigureAwait(false);
                if (read == 0) throw new EndOfStreamException();
                done += read;
            }
            return bytes;
        }
        private async Task SayAsync(Control message)
        {
            await _writing.WaitAsync().ConfigureAwait(false);
            try
            {
                var bytes = Record.Encode(message, _launch, _attempt, ++_sent);
                Hold(bytes != null, "the played peer writes valid records");
                await _pipe.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
            }
            finally { _writing.Release(); }
        }

        private async Task LiveAsync()
        {
            using (_pipe = new NamedPipeClientStream(".", _name, PipeDirection.InOut, PipeOptions.Asynchronous))
                try
                {
                    _pipe.Connect(5000);
                    var challenge = await ReadAsync(60).ConfigureAwait(false);
                    Hold(FronteraPeerRecord.TryDecode(challenge, FronteraPeerOp.Challenge, _launch, null, out var random), "the link is verified first");
                    var ready = FronteraPeerRecord.Encode(FronteraPeerOp.Ready, _launch, random);
                    await _pipe.WriteAsync(ready, 0, ready.Length).ConfigureAwait(false);
                    var order = new FronteraControlOrder();
                    while (true)
                    {
                        var start = await ReadAsync(8).ConfigureAwait(false);
                        var rest = await ReadAsync(Record.Size(start) - 8).ConfigureAwait(false);
                        var bytes = start.Concat(rest).ToArray();
                        if (_attempt == null) _attempt = bytes.Skip(28).Take(16).ToArray();
                        Hold(Record.TryDecode(bytes, _launch, _attempt, ++_received, out var message), "the Agent writes valid records");
                        Hold(Proof.Hex(_attempt) == _world.AttemptId, "for this attempt");
                        lock (Heard) Heard.Add(message);
                        await AnswerAsync(message).ConfigureAwait(false);
                        if (message.Op == Op.Finish) break;
                    }
                    if (NeverFinishes) { await _killed.Task.ConfigureAwait(false); return; }
                    await SayAsync(new Control(Op.Finished)).ConfigureAwait(false);
                    var close = await ReadAsync(60).ConfigureAwait(false);
                    Hold(FronteraPeerRecord.TryDecode(close, FronteraPeerOp.Close, _launch, random, out _), "Close follows Finished");
                    var drained = FronteraPeerRecord.Encode(FronteraPeerOp.Drained, _launch, random);
                    await _pipe.WriteAsync(drained, 0, drained.Length).ConfigureAwait(false);
                }
                catch (Exception error) when (error is IOException || error is ObjectDisposedException || error is OperationCanceledException) { /* Somebody ended it. */ }
                catch (Exception error) { _world.Fail(error); }
        }

        private async Task AnswerAsync(Control message)
        {
            switch (message.Op)
            {
                case Op.Open:
                    Wire.TryBase64Url(Text("kx"), 32, out var kx);
                    Wire.TryBase64Url(Text("sign"), 32, out var sign);
                    await SayAsync(new Control(Op.Keys) { ExchangeKey = kx, SigningKey = sign }).ConfigureAwait(false);
                    return;
                case Op.Begin:
                    Hold(message.Session == Text("session") && message.ControlTicket == Text("control") && message.MediaTicket == Text("media") && message.HardExpiry == (ulong)_world.Hard, "the bootstrap is the broker's own");
                    await SayAsync(new Control(Op.Begun) { BeginNonce = message.BeginNonce }).ConfigureAwait(false);
                    await SayAsync(new Control(Op.Evidence) { Kind = 1, Envelope = Manifest(message) }).ConfigureAwait(false);
                    _ = Task.Run(GrantsAsync);
                    return;
                case Op.Permit:
                    Permitted = message;
                    if (Mapping != 0 && message.Seen.Equals(_shown)) return;
                    await SwitchAsync().ConfigureAwait(false);
                    _shown = message.Seen;
                    if (GoesBack && Generation > 2) Generation = 1;
                    await SayAsync(new Control(Op.Screen) { Version = UnknownPermit ? 900 : message.Version, Generation = Generation, Mapping = Mapping = Generation }).ConfigureAwait(false);
                    if (GoesBack) _shown = default;
                    return;
                case Op.Revoke: await SwitchAsync().ConfigureAwait(false); return;
                case Op.Stop: await EndAsync().ConfigureAwait(false); return;
            }
        }
        private FronteraConsoleObservation _shown;

        private async Task SwitchAsync()
        {
            Mapping = 0;
            _shown = default;
            await SayAsync(new Control(Op.Screen) { Generation = ++Generation }).ConfigureAwait(false);
        }

        private static byte[] Encode(object payload) => Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(payload));
        private static string Key(byte fill, byte second = 0) { var bytes = Enumerable.Repeat(fill, 32).ToArray(); bytes[1] = second; return Wire.Base64Url(bytes); }
        internal static string Sign(object payload, bool forge = false)
        {
            var body = Encode(payload);
            var signature = OwnerProofProvider.TestSignature(body);
            if (forge) signature[5] ^= 1;
            return Encoding.ASCII.GetString(Encode(Object("body", Wire.Base64Url(body), "signature", Wire.Base64Url(signature))));
        }
        private string Manifest(Control begin)
        {
            var payload = Object("type", "frontera-manifest-v2", "sid", begin.Session, "binding", begin.Binding, "purpose", "staff", "viewerOrigin", begin.ViewerOrigin, "hostOrigin", Text("host"),
                "viewerKx", Key(209), "hostKx", WrongManifest ? Key(210) : Text("kx"), "viewerSign", Key(214), "hostSign", Text("sign"), "hardExpiryMs", (long)begin.HardExpiry);
            _digest = Wire.Base64Url(Proof.Hash(Encode(payload)));
            return Sign(payload);
        }
        private string Lease(string role, int number, bool forge)
            => Sign(Object("type", "frontera-lease-v2", "digest", _digest, "role", role, "seq", (long)number, "nonce", Key((byte)(role == "host" ? 31 : 32), (byte)number), "ttlMs", 3000L, "expiresMs", _world.Unix + 3000), forge);

        private async Task GrantsAsync()
        {
            try
            {
                string viewer = null;
                for (var number = 1; !_world.Over.IsCancellationRequested && Volatile.Read(ref _ended) == 0; number++)
                {
                    var bad = number == 2; // The first one is always right, so every fault meets a running session.
                    if (!(RepeatLease && bad)) viewer = Lease("viewer", number, Forge && bad);
                    await SayAsync(new Control(Op.Granted) { Sequence = (ulong)(SkipGrant && bad ? number + 1 : number), LeftMs = 2900, Wall = (ulong)(_world.Unix + 2900), Envelope = Lease("host", number, false), Other = viewer }).ConfigureAwait(false);
                    Interlocked.Increment(ref Grants);
                    await Task.Delay(700, _world.Over).ConfigureAwait(false);
                }
            }
            catch (Exception) { /* The link is over. */ }
        }

        // What the relay and the peer do after a Stop.
        private async Task EndAsync()
        {
            if (Interlocked.Exchange(ref _ended, 1) != 0) return;
            if (_digest == null) return;
            await SayAsync(new Control(Op.Settled) { Generation = Generation, Kinds = 15, Complete = Clean }).ConfigureAwait(false);
            if (!RelayAnswers) return;
            await SayAsync(new Control(Op.Evidence) { Kind = 2, Envelope = Sign(Object("type", "frontera-stop-v2", "digest", _digest, "challenge", Key(220), "deadlineMs", _world.Unix + 2500)) }).ConfigureAwait(false);
            await Task.Delay(30).ConfigureAwait(false);
            var confirmed = Clean && RelayConfirms;
            await SayAsync(new Control(Op.Evidence) { Kind = 3, Envelope = Sign(Object("type", "frontera-ended-v2", "digest", _digest, "confirmed", confirmed, "reason", confirmed ? "stop_confirmed" : "stop_unconfirmed", "endedMs", _world.Unix)) }).ConfigureAwait(false);
            await SayAsync(new Control(Op.Ended) { Signed = true, Confirmed = confirmed, Wall = (ulong)_world.Unix, Why = confirmed ? "stop_confirmed" : "stop_unconfirmed" }).ConfigureAwait(false);
        }
    }

    private sealed class AttemptWorld : IDisposable
    {
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly CancellationTokenSource _over = new CancellationTokenSource(40_000);
        private readonly bool _policy;
        private byte[] _launch;
        private string _binding;
        private bool _proven;
        private int _renewal;
        private Exception _fault;
        internal readonly FronteraConsoleHost Host;
        internal readonly WorkerFronteraRun Worker;
        internal readonly List<FakePeer> Peers = new List<FakePeer>();
        internal FakeScreens Screens;
        internal FronteraForegroundEpochBinding Binding;
        internal Action<FakePeer> Configure;
        internal bool Withdrawn;
        internal readonly List<string> Asked = new List<string>();
        internal long Hard;
        internal string AttemptId = Text("attempt");

        internal AttemptWorld(bool policy = true)
        {
            _policy = policy;
            Screens = new FakeScreens(() => Now);
            Host = new FronteraConsoleHost(() => true, launch => { var peer = new FakePeer(this, launch); Configure?.Invoke(peer); lock (Peers) Peers.Add(peer); return peer; }, binding => { Binding = binding; return Screens; });
            Worker = new WorkerFronteraRun(Host, () => Withdrawn ? null : CurrentOffer(), () => new FronteraTunnelRunTime(Now, Unix), Broker, expirySource: null, stopVerifier: new OwnerProofProvider());
        }

        internal long Now => 10 + _clock.ElapsedMilliseconds;
        internal long Unix => Int("now") + Now;
        internal CancellationToken Over => _over.Token;
        internal FakePeer Peer { get { lock (Peers) return Peers.LastOrDefault(); } }
        internal void Fail(Exception error) { if (_fault == null) _fault = error; }
        private FronteraTunnelOffer _offer;
        private FronteraTunnelOffer CurrentOffer()
        {
            if (_offer != null) return _offer;
            if (!_policy) return _offer = Offer();
            Hold(FronteraTunnelOffer.TryRead(Heartbeat(PolicyGeneration, 90), Text("viewer"), Text("bearer"), Int("agent"), 1, out _offer), "an approved offer");
            return _offer;
        }

        internal async Task Until(Func<bool> reached, string what, int milliseconds = 12_000)
        {
            var limit = Stopwatch.StartNew();
            while (!reached())
            {
                if (_fault != null) throw new InvalidOperationException("A played part failed: " + _fault.Message, _fault);
                if (limit.ElapsedMilliseconds > milliseconds) throw new TimeoutException("never happened: " + what + ". The run stopped at " + (Binding?.Run.StopStage ?? "nothing") + ", the peer heard " + string.Join(" ", Peer?.All().Select(it => it.Op.ToString()).Distinct() ?? new string[0]) + " and gave " + (Peer?.Grants ?? 0) + " grants. The broker was asked " + string.Join(" ", Asked.Take(12)));
                await Task.Delay(5).ConfigureAwait(false);
            }
            Interlocked.Increment(ref _attemptChecks);
        }
        internal async Task<AttemptWorld> Active()
        {
            Worker.Start();
            await Until(() => Screens.MayLook, "the helper may look at the first screen").ConfigureAwait(false);
            return this;
        }
        internal async Task Stopped(bool confirmed, string what)
        {
            await Until(() => Binding != null && Host.TryGetLastStopOutcome(Binding, out _, out _) && !Host.HasPendingObservation(Binding), what + " settles", 16_000).ConfigureAwait(false);
            Hold(Host.TryGetLastStopOutcome(Binding, out var hadMedia, out var isConfirmed) && hadMedia && isConfirmed == confirmed, what + (confirmed ? " is confirmed" : " is never confirmed"));
            Hold(Screens.Disposed && !Screens.MayLook && Peer.Disposed == 1, "nothing of it is left");
        }
        private Wire.ExchangeReply Broker(Wire.Request request, CancellationToken cancellation)
        {
            Wire.TryDecode(request.CopyBody(), out var fields);
            lock (Asked) Asked.Add(request.Operation.ToString());
            Dictionary<string, object> response;
            switch (request.Operation)
            {
                case FronteraTunnelOperation.RegistrationOpen:
                    response = Reply("opened", "lease", new string('c', 64), "nonce", fields["nonce"], "binding", Proof.Hex(Proof.Hash(Hex(request.PublicKey))), "generation", fields["generation"]);
                    break;
                case FronteraTunnelOperation.Poll:
                    if (_proven) { response = Reply("registered"); break; }
                    _launch = ReplaceFingerprint(Text("launch"), request.PublicKey);
                    if (_policy) UsePolicyGeneration(_launch);
                    response = Reply("launch", "attempt", AttemptId, "user_id", Int("staff"), "role", "tech", "challenge", Proof.Hex(_launch));
                    if (_policy) response["support"] = PolicyReceipt(response);
                    break;
                case FronteraTunnelOperation.Prove:
                    _proven = true;
                    Hard = Int("now") + Now + 60_000;
                    Wire.TryBase64Url(Text("session"), 16, out var sid);
                    Wire.TryBase64Url(Text("authority"), 32, out var authority);
                    _binding = Wire.Base64Url(Proof.BuildScopeBinding(_launch, 2, Hex(AttemptId), sid, authority, Hard, Text("viewer"), Text("host"), Text("socket")));
                    response = Reply("register_required", "attempt", AttemptId, "session", Text("session"), "registration", Object("binding", _binding, "nonce", Text("registration_nonce"), "registerByMs", Unix + 12_000,
                        "authorityPublicKey", Text("authority"), "hardExpiryMs", Hard, "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "hostSocketTarget", Text("socket")));
                    break;
                case FronteraTunnelOperation.RegisterHost:
                    response = Reply("connected", "bootstrap", Object("role", "host", "sid", Text("session"), "binding", _binding, "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"),
                        "sourceOrigin", Text("host"), "socketTarget", Text("socket"), "authorityPublicKey", Text("authority"), "hardExpiryMs", Hard, "tickets", Object("control", Text("control"), "media", Text("media"))));
                    break;
                case FronteraTunnelOperation.ChallengeMedia:
                    var renewal = ReplaceFingerprint(Text("renew"), request.PublicKey);
                    renewal[renewal.Length - 1] ^= (byte)++_renewal;
                    response = Reply("renewal", "challenge", Proof.Hex(renewal));
                    break;
                default: response = Reply("renewed"); break;
            }
            return new Wire.ExchangeReply(HttpStatusCode.OK, Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(response)));
        }
        public void Dispose()
        {
            Worker.Stop();
            _over.Cancel();
            Peer?.Crash();
            Host.Dispose();
        }
    }

    // ---- the cases

    private static async Task AttemptWhole()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            var peer = world.Peer;
            Hold(world.Screens.Peer == peer.ProcessId, "helpers share with the verified peer only");
            await world.Until(() => peer.Grants >= 4 && world.Screens.Permits > 15, "three seconds on one screen").ConfigureAwait(false);
            Hold(world.Screens.MayLook && world.Screens.Allowed.Generation == peer.Generation && world.Screens.Allowed.Mapping == peer.Mapping, "the helper looks at the screen that the peer announced");
            var permits = peer.All().Where(it => it.Op == Op.Permit).ToArray();
            Hold(permits.Select(it => it.Version).SequenceEqual(Enumerable.Range(1, permits.Length).Select(it => (ulong)it)), "permits count up");
            Hold(permits.All(it => it.AgeMs < 250 && it.ValidMs > 0 && it.ValidMs <= 3000 && it.View && !it.Control), "each one is fresh, short, and for looking only");
            Hold(peer.Has(Op.Helper) && peer.All().Count(it => it.Op == Op.Helper) == 1, "the peer hears about the helper once");
            world.Withdrawn = true;
            world.Worker.Signal();
            await world.Until(() => peer.Has(Op.Stop), "a Stop reaches the peer").ConfigureAwait(false);
            Hold(!world.Screens.MayLook, "and the helper was shut out before");
            await world.Stopped(true, "a clean Stop").ConfigureAwait(false);
            Hold(world.Screens.Settled == 1 && peer.Terminated == 0 && peer.Has(Op.Finish), "everybody gave back what they had, and nobody was forced");
            Hold(!peer.All().SkipWhile(it => it.Op != Op.Stop).Any(it => it.Op == Op.Permit), "no permit follows a Stop");
        }
    }

    private static async Task AttemptScreens()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
            for (uint page = 2; page < 14; page++)
            {
                var before = world.Screens.Allowed.Generation;
                world.Screens.Seen = FakeScreens.Sight(page);
                if (page % 2 == 0) world.Host.SignalConsoleChange(); // Windows says so, or the next look finds it.
                if (page % 2 == 0) Hold(!world.Screens.MayLook || world.Screens.AllowedSeen.Context == page, "a change that Windows reports shuts the helper out at once");
                await world.Until(() => world.Screens.MayLook && world.Screens.AllowedSeen.Context == page, "the next screen opens").ConfigureAwait(false);
                Hold(world.Screens.Allowed.Generation > before && world.Screens.AllowedSeen.Equals(world.Screens.Seen), "as a new one, with exactly what Windows shows");
            }
    }

    private static async Task AttemptDoubt()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            foreach (var doubt in new Action[] { () => world.Screens.Blind = true, () => world.Screens.Late = 260, () => world.Screens.Late = -50, () => world.Screens.Disposition = Disposition.Suspend })
            {
                var revokes = world.Peer.All().Count(it => it.Op == Op.Revoke);
                doubt();
                await world.Until(() => !world.Screens.MayLook && world.Peer.All().Count(it => it.Op == Op.Revoke) > revokes, "doubt takes the leave back").ConfigureAwait(false);
                var permits = world.Screens.Permits;
                await Task.Delay(300).ConfigureAwait(false);
                Hold(world.Screens.Permits == permits, "and gives none meanwhile");
                world.Screens.Blind = false;
                world.Screens.Late = 0;
                world.Screens.Disposition = Disposition.Current;
                await world.Until(() => world.Screens.MayLook, "until it is over").ConfigureAwait(false);
            }
            world.Screens.Late = 200;
            await Task.Delay(150).ConfigureAwait(false);
            Hold(world.Peer.Permitted.AgeMs >= 200 && world.Peer.Permitted.AgeMs < 250, "the peer hears how old a look is");
        }
    }

    // A change or a Stop in the middle of a decision that was made from the look before it.
    private static async Task AttemptOvertaken()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            for (var round = 0; round < 20; round++)
            {
                int permits = -1, looks = 0;
                world.Screens.InLook = () =>
                {
                    world.Host.SignalConsoleChange();
                    permits = world.Screens.Permits;
                    looks = world.Screens.Looks;
                    Hold(!world.Screens.MayLook, "a change takes the leave back at once");
                    world.Screens.InLook = () => Hold(world.Screens.Permits == permits && !world.Screens.MayLook, "nothing comes of a look that a change has overtaken");
                };
                await world.Until(() => permits >= 0 && world.Screens.Looks > looks && world.Screens.MayLook, "the look after it counts").ConfigureAwait(false);
            }
            var stopped = false;
            world.Screens.InLook = () => { world.Binding.Run.Stop(); stopped = true; };
            await world.Until(() => stopped, "a Stop in the middle of a look").ConfigureAwait(false);
            var given = world.Screens.Permits;
            for (var moment = 0; moment < 60; moment++) { Hold(!world.Screens.MayLook, "nobody may look after a Stop"); await Task.Delay(5).ConfigureAwait(false); }
            Hold(world.Screens.Permits == given, "and no leave is given any more");
            await world.Stopped(true, "a Stop in the middle of a look").ConfigureAwait(false);
        }
    }

    private static async Task AttemptIdentity()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            world.Screens.Disposition = Disposition.End;
            await world.Until(() => world.Peer.Has(Op.Stop), "another person at the computer ends the attempt").ConfigureAwait(false);
            await world.Stopped(true, "which").ConfigureAwait(false);
        }
    }

    private static async Task AttemptApproval()
    {
        using (var world = new AttemptWorld(policy: false))
        {
            world.Worker.Start();
            await world.Until(() => world.Peer?.Has(Op.Finish) == true, "an attempt without advance approval is given up").ConfigureAwait(false);
            Hold(!world.Peer.Has(Op.Begin) && !world.Peer.Has(Op.Permit) && world.Screens.Permits == 0, "before anything could be seen");
        }
    }

    private static async Task AttemptCrash()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            world.Peer.Crash();
            await world.Until(() => !world.Screens.MayLook, "a lost peer shuts the helper out", 1000).ConfigureAwait(false);
            await world.Stopped(false, "a session whose peer crashed").ConfigureAwait(false);
        }
    }

    private static async Task AttemptStuck()
    {
        using (var world = new AttemptWorld { Configure = peer => peer.NeverFinishes = true })
        {
            await world.Active().ConfigureAwait(false);
            world.Withdrawn = true;
            world.Worker.Signal();
            await world.Stopped(false, "a peer that never finishes").ConfigureAwait(false);
            Hold(world.Peer.Terminated > 0, "it was ended by force");
        }
    }

    private static async Task AttemptSilentRelay()
    {
        using (var world = new AttemptWorld { Configure = peer => peer.RelayAnswers = false })
        {
            await world.Active().ConfigureAwait(false);
            var clock = Stopwatch.StartNew();
            world.Withdrawn = true;
            world.Worker.Signal();
            await world.Stopped(false, "a Stop that the relay never answers").ConfigureAwait(false);
            Hold(clock.ElapsedMilliseconds >= 7500 && clock.ElapsedMilliseconds < 11_500, "after listening for eight seconds, not " + clock.ElapsedMilliseconds);
        }
    }

    private static async Task AttemptHelpers()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            world.Screens.Replace(6);
            await world.Until(() => world.Screens.MayLook && world.Screens.AllowedSeen.Helper == 6, "the next helper takes over").ConfigureAwait(false);
            var heard = world.Peer.All();
            var gone = Array.FindIndex(heard, it => it.Op == Op.HelperGone);
            Hold(gone >= 0 && heard[gone].Helper == 5 && Array.FindIndex(heard, it => it.Op == Op.Helper && it.Helper == 6) > gone, "after the peer heard that the first one has ended");
        }
    }

    private static async Task AttemptFault(string what, Action<FakePeer> fault, bool reachesActive = true)
    {
        using (var world = new AttemptWorld { Configure = fault })
        {
            world.Worker.Start();
            if (reachesActive) await world.Until(() => world.Peer?.Has(Op.Permit) == true, "the session begins").ConfigureAwait(false);
            await world.Until(() => world.Peer?.Has(Op.Stop) == true, what + " ends the attempt").ConfigureAwait(false);
            Hold(!world.Screens.MayLook && (reachesActive || !world.Peer.Has(Op.Permit)), "and the helper is shut out");
        }
    }

    private static async Task AttemptUnclean(string what, Action<AttemptWorld> change)
    {
        using (var world = new AttemptWorld())
        {
            change(world);
            await world.Active().ConfigureAwait(false);
            world.Withdrawn = true;
            world.Worker.Signal();
            await world.Stopped(false, what).ConfigureAwait(false);
        }
    }

    // Every field that a grant rests on, one at a time.
    private static void LeaseRules()
    {
        const long unix = 1_800_000_000_000, hard = unix + 600_000;
        string Key(byte fill) => Wire.Base64Url(Enumerable.Repeat(fill, 32).ToArray());
        var begin = new FronteraTunnelForeground.BeginData(new string('1', 32), Text("session"), Key(1), Text("authority"), hard, Text("viewer"), Text("socket"), Key(3), Key(4));
        Dictionary<string, object> Manifest() => Object("type", "frontera-manifest-v2", "sid", begin.Session, "binding", begin.Binding, "purpose", "staff", "viewerOrigin", begin.ViewerOrigin, "hostOrigin", Wire.HostOrigin,
            "viewerKx", Key(5), "hostKx", Key(6), "viewerSign", Key(7), "hostSign", Key(8), "hardExpiryMs", hard);
        FronteraLeaseCheck Check(bool ready = true)
        {
            var made = new FronteraLeaseCheck(begin, Key(6), Key(8), new OwnerProofProvider());
            if (ready) Hold(made.TryManifest(FakePeer.Sign(Manifest())), "the right manifest is accepted");
            return made;
        }
        foreach (var field in Manifest().Keys)
        {
            var wrong = Manifest();
            wrong[field] = field == "hardExpiryMs" ? (object)(hard - 1) : field.EndsWith("Kx", StringComparison.Ordinal) || field.EndsWith("Sign", StringComparison.Ordinal) ? (field.StartsWith("viewer", StringComparison.Ordinal) ? Key(6) : Key(9)) : "x";
            Hold(!Check(false).TryManifest(FakePeer.Sign(wrong)), "a manifest with another " + field + " is refused");
        }
        Hold(!Check(false).TryManifest(FakePeer.Sign(Manifest(), forge: true)) && !Check(false).TryManifest("{}") && !Check(false).TryManifest(null) && !Check().TryManifest(FakePeer.Sign(Manifest())), "so is one that is not signed, and a second one");

        var digest = Wire.Base64Url(Proof.Hash(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(Manifest()))));
        Dictionary<string, object> Lease(string role, long number, byte nonce) => Object("type", "frontera-lease-v2", "digest", digest, "role", role, "seq", number, "nonce", Key(nonce), "ttlMs", 3000L, "expiresMs", unix + 2000);
        Control Grant(ulong number, string host, string viewer, uint left = 2500) => new Control(Op.Granted) { Sequence = number, LeftMs = left, Wall = (ulong)unix, Envelope = host, Other = viewer };
        string Host(long number = 1, byte nonce = 21) => FakePeer.Sign(Lease("host", number, nonce));
        string Viewer(long number = 1, byte nonce = 41) => FakePeer.Sign(Lease("viewer", number, nonce));
        var good = Check();
        Hold(good.TryGrant(Grant(1, Host(), Viewer()), unix, out var lasts) && lasts == 2000, "a grant lasts no longer than its leases");
        Hold(good.TryGrant(Grant(2, Host(2, 22), Viewer(5, 42), 700), unix, out lasts) && lasts == 700, "nor than the peer says");
        foreach (var bad in new[] { Grant(2, Host(3, 23), Viewer(6, 43)), Grant(4, Host(3, 24), Viewer(6, 44)), Grant(3, Host(2, 25), Viewer(6, 45)), Grant(3, Host(3, 26), Viewer(5, 46)), Grant(3, Host(3, 21), Viewer(6, 47)), Grant(3, Viewer(6, 48), Host(3, 27)) })
            Hold(!good.TryGrant(bad, unix, out _), "an old number, lease, nonce or role is refused");
        Hold(!Check(false).TryGrant(Grant(1, Host(), Viewer()), unix, out _), "nothing is granted before the manifest");
        Hold(!Check().TryGrant(Grant(1, Host(), Viewer()), unix + 2000, out _) && Check().TryGrant(Grant(1, Host(), Viewer()), unix + 1999, out lasts) && lasts == 1, "a lease ends on the millisecond");
        foreach (var change in new (string, object)[] { ("type", "x"), ("digest", Key(1)), ("role", "viewer"), ("seq", 0L), ("seq", "1"), ("nonce", "x"), ("ttlMs", 0L), ("ttlMs", 3001L), ("expiresMs", unix), ("expiresMs", hard + 1), ("extra", 1L) })
        {
            var wrong = Lease("host", 1, 21);
            wrong[change.Item1] = change.Item2;
            Hold(!Check().TryGrant(Grant(1, FakePeer.Sign(wrong), Viewer()), unix, out _), "a lease with another " + change.Item1 + " is refused");
        }
        Hold(!Check().TryGrant(Grant(1, FakePeer.Sign(Lease("host", 1, 21), forge: true), Viewer()), unix, out _) && !Check().TryGrant(Grant(1, Host(), FakePeer.Sign(Lease("viewer", 1, 41), forge: true)), unix, out _), "both signatures count");
    }
}
