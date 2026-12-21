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

    /// <param name="only">Names of cases, separated by commas. Then each of them runs this many times at once, to catch what happens rarely.</param>
    internal static int TestConsoleAttempts(string only = null, int copies = 1)
    {
        _attemptChecks = 0;
        ThreadPool.SetMinThreads(128, 128); // The worlds only wait, but each needs its threads at the same moment.
        LeaseRules();
        ConsoleLeaseRules();
        RecoveryRules();
        RecoveryScope();
        RecoveryDamaged();
        ReasonRules();
        var cases = new (string Name, Func<Task> Run)[]
        {
            ("whole", AttemptWhole), ("screens", AttemptScreens), ("doubt", AttemptDoubt), ("identity", AttemptIdentity), ("approval", AttemptApproval),
            ("overtaken", AttemptOvertaken), ("crash", AttemptCrash), ("stuck", AttemptStuck), ("silent relay", AttemptSilentRelay), ("gone helper", AttemptHelpers),
            ("typing", AttemptTyping), ("typing without a marker", AttemptUnmarked), ("typing in doubt", AttemptTypingInDoubt), ("typing without Stop", AttemptNoStop), ("local Stop", AttemptLocalStop),
            ("wrong signature", () => AttemptFault("a grant without a real signature", peer => peer.Forge = true)),
            ("old lease", () => AttemptFault("a grant with the lease of the one before", peer => peer.RepeatLease = true)),
            ("skipped grant", () => AttemptFault("a grant that skips one", peer => peer.SkipGrant = true)),
            ("wrong manifest", () => AttemptFault("a manifest for other keys", peer => peer.WrongManifest = true, reachesActive: false)),
            ("unknown permit", () => AttemptFault("a screen for a permit that was never given", peer => peer.UnknownPermit = true)),
            ("screen goes back", () => AttemptFault("a screen number that goes back", peer => peer.GoesBack = true)),
            ("helper not clean", () => AttemptUnclean("a helper that kept something", world => world.Screens.Settles = new FronteraTunnelRunDrain(true, true, false))),
            ("helper crashed before", () => AttemptUnclean("a session with a helper that crashed", world => world.Screens.Settles = new FronteraTunnelRunDrain(false, false, false))),
            ("key held", () => AttemptUnclean("a helper that may hold a key", world => { world.Screens.Settles = new FronteraTunnelRunDrain(false, false, false); world.Screens.Gone = Task.FromResult(false); })),
            ("recovery", AttemptRecovers), ("recovery refused", AttemptStaysViewing), ("recovery elsewhere", AttemptOtherSession), ("reasons", AttemptReasons), ("a silent line", AttemptSilentLine), ("a silent relay", AttemptSilentRelayGoesOn),
            ("helper silent", () => AttemptUnclean("a helper that never answers", world => world.Screens.Silent = true)),
            ("peer not clean", () => AttemptUnclean("a peer that kept something", world => world.Configure = peer => peer.Clean = false)),
            ("wrong account", () => AttemptUnclean("a peer whose account is about another screen", world => world.Configure = peer => peer.WrongAccount = true)),
            ("contradiction", () => AttemptUnclean("a peer that contradicts the relay's signature", world => world.Configure = peer => peer.Contradicts = true, relay: "clean")),
            ("another time", () => AttemptUnclean("a peer that names another end than the signed one", world => world.Configure = peer => peer.OtherTime = true, relay: "clean")),
            ("another reason", () => AttemptUnclean("a peer that names another reason than the signed one", world => world.Configure = peer => peer.OtherReason = true, relay: "clean")),
            ("stopped long before", () => AttemptUnclean("a peer that had stopped long before it said so", world => world.Configure = peer => peer.StoppedBefore = 2_600_000)),
            ("peer stopped first", AttemptPeerFirst), ("word before the Stop's time", AttemptWordBeforeTime),
            ("stops in the future", () => AttemptUnclean("a peer that has not stopped yet", world => world.Configure = peer => peer.StoppedBefore = -900_000, relay: null)),
            ("judged too late", () => AttemptUnclean("a Stop that its own judge calls late", world => world.Screens.InSettle = () => Interlocked.Exchange(ref world.Jump, 2600))),
            ("long wait", AttemptLongWait), ("same registration", AttemptRegistration),
            ("stale name", AttemptStaleName), ("clock fault", AttemptClockFault), ("pause", AttemptPause),
            ("console clock", ConsoleClock), ("console whole", ConsoleWhole), ("console not ready", ConsoleNotReady), ("console called off", ConsoleCalledOff), ("console pause and heartbeats", ConsoleUndisturbed),
            ("console manifest", ConsoleWrongManifest), ("console parts changed", ConsolePartsChanged), ("console unconfirmed", ConsoleUnconfirmed), ("console key held", ConsoleKeyHeld), ("ten recoveries", ConsoleTenRecoveries), ("console kinds", ConsoleKinds),
            ("relay refuses", () => AttemptUnclean("a relay that does not confirm", world => world.Configure = peer => peer.RelayConfirms = false)),
        };
        if (only != null) cases = cases.Where(it => only.Split(',').Contains(it.Name)).SelectMany(it => Enumerable.Repeat(it, copies)).ToArray();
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
        private Action _fresh, _doubt;
        private uint _given, _gone;
        internal FronteraConsoleObservation Seen = Sight(1);
        internal Disposition Disposition = Disposition.Current;
        internal bool Blind, Silent, Disposed;
        internal volatile bool KeysClear, KeysOpen; // A helper has seen twice that nothing is down; one has gone without saying so.
        internal volatile IReadOnlyList<FronteraSessionEntry> Sessions = Listed(2); // All that Windows has.
        internal FronteraObservationReason Ends; // Why there is nothing to go on with.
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

        public void Start(uint peer, Action fresh, Action doubt, Action localStop) { Peer = peer; _fresh = fresh; _doubt = doubt; LocalStop = localStop; }
        internal Action LocalStop;
        internal void Fresh() => _fresh();
        internal void Doubt() => _doubt();
        public FronteraScreenLook Look()
        {
            var look = Blind ? null : new FronteraScreenLook(Disposition, Seen, _now() - Late, reason: Ends, logon: 11, keysClear: KeysClear, keysOpen: KeysOpen, sessions: Sessions);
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
                return new FronteraScreenHelper(_given, 77, 0x100, 4096000, 0x104, FronteraPeerRecord.Random(16));
            }
        }
        public FronteraGoneHelper TakeGoneHelper() { lock (_gate) { var gone = _gone; _gone = 0; return new FronteraGoneHelper(gone, gone != 0 && Planned); } }
        internal volatile bool Planned;
        internal FronteraInputAuthority Input;
        internal void Replace(uint helper) { lock (_gate) { _gone = _given; Seen = Sight(Seen.Context + 1, helper); } _doubt?.Invoke(); }
        public Task<bool> Gone { get; internal set; } = Task.FromResult(true);
        internal long Authority;
        public void Permit(FronteraScreenStamp stamp, FronteraScreenLook look, long authority, FronteraInputAuthority input)
        {
            Authority = authority;
            Input = input;
            var until = Math.Min(authority, look.At + 250);
            Hold(!Ended, "nothing is allowed after the end");
            lock (_gate) { Allowed = stamp; AllowedSeen = look.Seen; Until = until; Permits++; }
            Hold(stamp.Mapping != 0 && until > _now() && until <= _now() + 250, "a helper gets leave for a moment only");
        }
        public void Revoke() { lock (_gate) Allowed = default; }
        internal int Compares, Invalidated;
        internal Action InSettle;
        internal long SettleWithin;
        internal int AnswersAfter; // Milliseconds after it was asked. Then the helper says that every key was let go.
        public ulong KeysAccountedAt { get; private set; }
        public string Why { get; internal set; }
        public string Windows => "observation=none token=present active_sessions=1 authentication_changed=false logon_changed=false";
        public void Invalidate() => Interlocked.Increment(ref Invalidated);
        internal bool Ended;
        public void End() { lock (_gate) { Allowed = default; Ended = true; } }
        public void Compare(long authority)
        {
            Interlocked.Increment(ref Compares);
            Hold(!Ended && Allowed.Mapping == 0 && authority > _now() - 20 && authority <= _now() + 3100, "nothing is compared while somebody looks, or after the attempt's own authority");
        }
        internal bool MayLook { get { lock (_gate) return Allowed.Mapping != 0 && _now() < Until; } }
        public async Task<FronteraTunnelRunDrain> SettleAsync(long until)
        {
            Hold(!MayLook && Ended, "nobody may look any more when the accounts are asked for");
            SettleWithin = until - _now();
            Interlocked.Increment(ref Settled);
            InSettle?.Invoke();
            if (AnswersAfter != 0)
            {
                await Task.Delay(AnswersAfter).ConfigureAwait(false);
                KeysAccountedAt = FronteraSharedClock.Now;
            }
            if (Silent) await Task.Delay(Timeout.Infinite).ConfigureAwait(false);
            return Settles;
        }
        public void Dispose() { Disposed = true; }
    }

    private sealed class FakePeer : IFronteraPeerPort
    {
        internal string Approved; // The installation that it has to come from.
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
        internal string Digest => _digest;
        internal static string ViewerSign => Key(214);
        internal bool NoPayload; // The relay's signed manifest does not say which kind of session it is.
        internal bool Forge, RepeatLease, SkipGrant, WrongManifest, UnknownPermit, GoesBack, NeverFinishes;
        internal bool StaleScreen, WrongAccount, Contradicts, HoldsBegun, OtherTime, OtherReason;
        internal int SaysSoAfter; // Its word about its own Stop takes so many milliseconds to arrive.
        internal string Trigger = "remote_stop", Summary = "origin=peer lease_remaining_ms=1200"; // What it says about why.
        internal long StoppedBefore; // In microseconds. Below zero it claims a moment that has not come yet.
        internal int Suspended;
        internal ulong SuspendedUntil;
        internal FronteraConsoleObservation SuspendedSeen;
        internal readonly TaskCompletionSource<bool> LetBegin = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<Control> _release = new TaskCompletionSource<Control>(TaskCreationOptions.RunContinuationsAsynchronously);
        private uint _told;
        private Control _heldBack;
        internal string RelayHeard;
        internal bool Clean = true, RelayConfirms = true, RelayAnswers = true, Exits = true;
        internal volatile bool StopsGranting;
        internal volatile Task Quiet = Task.CompletedTask; // Nothing comes through from the relay until then.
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
        public bool VerifyConfined() => true;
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
        private bool _closing;
        internal bool Crashed;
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
                if (_closing && (message.Op == Op.Granted || message.Op == Op.Screen || message.Op == Op.Begun)) return; // Like the real one, which has stopped by then.
                _closing |= message.Op == Op.Closing;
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
                    if (_world.Console != null)
                        Hold(message.SampledUs <= FronteraSharedClock.Now && Math.Abs((long)message.RelayMs - _world.Unix) < 5000,
                            "BEGIN carries relay time with the shared sample");
                    Hold(message.Session == Text("session") && message.ControlTicket == Text("control") && message.MediaTicket == Text("media") && message.HardExpiry == (ulong)_world.Hard, "the bootstrap is the broker's own");
                    if (HoldsBegun) { _ = Task.Run(async () => { await LetBegin.Task.ConfigureAwait(false); await StartMediaAsync(message).ConfigureAwait(false); }); return; }
                    await StartMediaAsync(message).ConfigureAwait(false);
                    return;
                case Op.Release: _release.TrySetResult(message); return;
                case Op.Stop: _ = Task.Run(EndAsync); return;
                case Op.Revoke:
                    if (_heldBack != null)
                    {
                        // The name of the screen from before the doubt was still on its way. The Agent hears it only after it has given
                        // new leave for a screen that looks the same, and before it hears about the switch.
                        var late = _heldBack;
                        _heldBack = null;
                        var looks = _world.Screens.Looks;
                        await _world.Until(() => _world.Screens.Looks >= looks + 2, "new leave is given").ConfigureAwait(false);
                        await SayAsync(late).ConfigureAwait(false);
                        for (var moment = 0; moment < 25; moment++) { Hold(!_world.Screens.MayLook, "an old name opens nothing"); await Task.Delay(5).ConfigureAwait(false); }
                        StaleSaid++;
                    }
                    await SwitchAsync().ConfigureAwait(false);
                    return;
                case Op.Permit:
                    if (!message.View)
                    {
                        Hold(!message.Control && message.Until + 5000 > SuspendedUntil && message.Until > FronteraSharedClock.Now, "an attempt without a screen goes on for as long as its authority: " + message.Control + ", until " + ((long)message.Until - (long)FronteraSharedClock.Now) + " from now, " + ((long)message.Until - (long)SuspendedUntil) + " after the last");
                        SuspendedUntil = message.Until;
                        SuspendedSeen = message.Seen;
                        Suspended++;
                        return;
                    }
                    Permitted = message;
                    if (Mapping != 0 && message.Seen.Equals(_shown)) return;
                    await SwitchAsync().ConfigureAwait(false);
                    _shown = message.Seen;
                    if (StaleScreen && HoldNext)
                    {
                        HoldNext = false;
                        _told = Generation;
                        _heldBack = new Control(Op.Screen) { Version = message.Version, Generation = Generation, Mapping = Mapping = Generation };
                        Held = true;
                        return;
                    }
                    if (GoesBack && Generation > 2) Generation = 1;
                    await SayAsync(new Control(Op.Screen) { Version = UnknownPermit ? 900 : message.Version, Generation = Generation, Mapping = Mapping = Generation }).ConfigureAwait(false);
                    _told = Generation;
                    if (GoesBack) _shown = default;
                    return;
            }
        }
        private FronteraConsoleObservation _shown;
        internal bool HoldNext, Held;
        internal int StaleSaid;

        private async Task StartMediaAsync(Control message)
        {
            await SayAsync(new Control(Op.Begun) { BeginNonce = message.BeginNonce }).ConfigureAwait(false);
            await SayAsync(new Control(Op.Evidence) { Kind = 1, Envelope = Manifest(message) }).ConfigureAwait(false);
            _ = Task.Run(GrantsAsync);
        }

        private async Task SwitchAsync()
        {
            Mapping = 0;
            _shown = default;
            await SayAsync(new Control(Op.Screen) { Generation = ++Generation }).ConfigureAwait(false);
            _told = Generation;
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
            if (_world.Console != null && !NoPayload) payload["payload"] = Payload;
            _digest = Wire.Base64Url(Proof.Hash(Encode(payload)));
            return Sign(payload);
        }
        private string Lease(string role, int number, bool forge)
            => Sign(Object("type", "frontera-lease-v2", "digest", _digest, "role", role, "seq", (long)number, "nonce", Key((byte)(role == "host" ? 31 : 32), (byte)number), "ttlMs", LeaseMs, "expiresMs", _world.Unix + LeaseMs), forge);
        private long LeaseMs => _world.Console != null ? 10_000 : 3000; // Each kind has what its relay signs at most.

        private async Task GrantsAsync()
        {
            try
            {
                string viewer = null;
                for (var number = 1; !_world.Over.IsCancellationRequested && Volatile.Read(ref _ended) == 0 && !StopsGranting; number++)
                {
                    var bad = number == 2; // The first one is always right, so every fault meets a running session.
                    if (!(RepeatLease && bad)) viewer = Lease("viewer", number, Forge && bad);
                    await SayAsync(new Control(Op.Granted) { Sequence = (ulong)(SkipGrant && bad ? number + 1 : number), Until = FronteraSharedClock.Now + (ulong)(LeaseMs - 100) * 1000, Wall = (ulong)(_world.Unix + LeaseMs - 100), Envelope = Lease("host", number, false), Other = viewer }).ConfigureAwait(false);
                    Interlocked.Increment(ref Grants);
                    await Task.Delay(700, _world.Over).ConfigureAwait(false);
                    await Quiet.ConfigureAwait(false);
                }
            }
            catch (Exception) { /* The link is over. */ }
        }

        // What the relay and the peer do after a Stop.
        internal async Task EndAsync()
        {
            if (Interlocked.Exchange(ref _ended, 1) != 0) return;
            if (_digest == null) return;
            if (SaysSoAfter != 0) await Task.Delay(SaysSoAfter).ConfigureAwait(false);
            await SayAsync(new Control(Op.Closing) { Until = (ulong)((long)FronteraSharedClock.Now - StoppedBefore), Trigger = Trigger, Summary = Summary }).ConfigureAwait(false);
            await SayAsync(new Control(Op.Account) { Generation = WrongAccount ? _told + 1 : _told, Complete = Clean }).ConfigureAwait(false);
            if (!RelayAnswers) return;
            await SayAsync(new Control(Op.Evidence) { Kind = 2, Envelope = Sign(Object("type", "frontera-stop-v2", "digest", _digest, "challenge", Key(220), "deadlineMs", _world.Unix + 2500)) }).ConfigureAwait(false);
            // The real peer signs only after this, and the relay confirms only what the peer has signed.
            await Task.WhenAny(_release.Task, Task.Delay(2600)).ConfigureAwait(false);
            var confirmed = Clean && RelayConfirms && _release.Task.IsCompleted && _release.Task.Result.Complete;
            RelayHeard = confirmed ? "clean" : "not clean";
            var ended = _world.Unix;
            await SayAsync(new Control(Op.Evidence) { Kind = 3, Envelope = Sign(Object("type", "frontera-ended-v2", "digest", _digest, "confirmed", confirmed, "reason", confirmed ? "stop_confirmed" : "stop_unconfirmed", "endedMs", ended)) }).ConfigureAwait(false);
            await SayAsync(new Control(Op.Ended) { Signed = true, Confirmed = confirmed && !Contradicts, Wall = (ulong)(OtherTime ? ended - 1 : ended), Why = OtherReason ? "local_stop" : confirmed ? "stop_confirmed" : "stop_unconfirmed" }).ConfigureAwait(false);
        }
    }

    private sealed class AttemptWorld : IDisposable
    {
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly CancellationTokenSource _over = new CancellationTokenSource(120_000);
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
        internal Action<FakeScreens> OnScreens; // For each new attempt.
        internal bool Withdrawn;
        internal volatile bool Broken;
        internal readonly FronteraPauseSetting Pause = new FronteraPauseSetting(new Memory(), null);
        internal readonly Memory Marker = new Memory();
        internal readonly FronteraInputRecovery Recovery;
        internal readonly List<string> Ended = new List<string>(); // One line for each session that is over.
        private void Note(string line) { lock (Ended) Ended.Add(line); }
        internal string LastEnded { get { lock (Ended) return Ended.LastOrDefault(); } }
        internal Action<FronteraTunnelOperation> OnAsked; // Happens before the broker answers.
        internal readonly List<string> Asked = new List<string>();
        internal long Hard;
        internal string AttemptId = Text("attempt");

        internal readonly PlayedConsole Console; // Null for the cases that speak the older kind.

        /// <param name="console">Speaks frontera_console_v2 from end to end, with the Agent's own readiness loop.</param>
        /// <param name="marker">What an earlier session has left written down.</param>
        /// <param name="unreadable">The disk does not answer when the service begins.</param>
        internal AttemptWorld(bool policy = true, bool console = false, string marker = null, bool unreadable = false)
        {
            _policy = policy;
            Marker.Broken = unreadable;
            if (marker != null) Marker.Content = Encoding.ASCII.GetBytes(marker);
            Recovery = new FronteraInputRecovery(Marker, () => Boot);
            if (console)
            {
                Screens = new FakeScreens(() => Now);
                Host = new FronteraConsoleHost(() => Console.Candidate != null, (launch, approved) => { var peer = new FakePeer(this, launch) { Approved = approved }; Configure?.Invoke(peer); lock (Peers) Peers.Add(peer); return peer; },
                    binding => { Binding = binding; if (Screens.Ended) Screens = new FakeScreens(() => Now); OnScreens?.Invoke(Screens); return Screens; }, () => Console.Found(), Recovery, Note);
                Console = new PlayedConsole(this);
                Worker = new WorkerFronteraRun(Console.Desktop, () => Withdrawn ? null : Console.Offer(), () => new FronteraTunnelRunTime(Now, Unix + Interlocked.Read(ref PcOffset)), Console.Broker, expirySource: null, stopVerifier: new OwnerProofProvider(),
                    readConsole: () => FronteraTunnelWindows.ConsoleState.Locked, reportLocked: (offer, token, current) => Interlocked.Increment(ref Console.LockReports),
                    admission: () => { var now = Pause.Read(); return now.Paused ? (long?)null : now.Revision; }, follow: () => Console.Service);
                Console.Start();
                return;
            }
            Screens = new FakeScreens(() => Now);
            Host = new FronteraConsoleHost(() => true, (launch, approved) => { var peer = new FakePeer(this, launch) { Approved = approved }; Configure?.Invoke(peer); lock (Peers) Peers.Add(peer); return peer; }, binding => { Binding = binding; return Screens; }, recovery: Recovery, note: Note);
            Worker = new WorkerFronteraRun(Host, () => Withdrawn ? null : CurrentOffer(), () => Broken ? default : new FronteraTunnelRunTime(Now, Unix), Broker, expirySource: null, stopVerifier: new OwnerProofProvider(),
                admission: () => { var now = Pause.Read(); return now.Paused ? (long?)null : now.Revision; });
        }

        internal long Now => 10 + _clock.ElapsedMilliseconds;
        internal long Unix => Int("now") + Now + Interlocked.Read(ref Jump);
        internal long PcOffset; // Independent of the relay and the synthetic peer.
        internal long Jump; // What somebody has set the PC's clock forward by.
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
                if (limit.ElapsedMilliseconds > milliseconds) throw new TimeoutException("never happened: " + what + ". The run stopped at " + (Binding?.Run.StopStage ?? "nothing") + ", the peer heard " + string.Join(" ", Peer?.All().Select(it => it.Op.ToString()).Distinct() ?? new string[0]) + " and gave " + (Peer?.Grants ?? 0) + " grants. Retired: " + Binding?.Run.Retirement + ", holding " + Binding?.Run.IsHoldingHostCompletion + ". The broker was asked " + string.Join(" ", Asked.Take(12)));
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
            Hold(Host.TryGetLastStopOutcome(Binding, out var hadMedia, out var isConfirmed) && hadMedia && isConfirmed == confirmed, what + (confirmed ? " is confirmed" : " is never confirmed") + ". Had media " + hadMedia + ", relay heard " + Peer.RelayHeard + ", retired " + Binding.Run.Retirement + ", settled " + Screens.Settled + ", " + Host.LastEnd);
            Hold(Screens.Disposed && !Screens.MayLook && Peer.Disposed == 1, "nothing of it is left");
            // A scheduler that asks only now gets the same answer as one that asked in time.
            var late = await Host.DrainAsync(AttemptId, Now + 1000, CancellationToken.None).ConfigureAwait(false);
            if (Peer.StoppedBefore == 0) Hold(late.WorkSettled == (Screens.Settles.WorkSettled && !Screens.Silent && Peer.Clean && !Peer.WrongAccount && !Peer.Crashed && !Broken) && late.BuffersReturned == (Screens.Settles.BuffersReturned && !Screens.Silent),
                what + ": what came back is not forgotten: " + late.WorkSettled + " " + late.BuffersReturned);
            Hold((await Host.DrainAsync(new string('9', 32), Now + 1000, CancellationToken.None).ConfigureAwait(false)).Confirmed, "only an attempt that never got this far has nothing to give back");
        }
        private Wire.ExchangeReply Broker(Wire.Request request, CancellationToken cancellation)
        {
            Wire.TryDecode(request.CopyBody(), out var fields);
            lock (Asked) Asked.Add(request.Operation.ToString());
            OnAsked?.Invoke(request.Operation);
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
            Console?.Service?.Dispose();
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
            Hold(permits.All(it => it.Until > it.SeenAt && it.Until - it.SeenAt <= 3_250_000 && it.View && it.Control), "each one is fresh and short, and for looking and typing");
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
                var invalidated = world.Screens.Invalidated;
                if (page % 2 == 0) world.Host.SignalConsoleChange(); // Windows says so, or the next look finds it.
                Hold(world.Screens.Invalidated == invalidated + (page % 2 == 0 ? 1 : 0), "and then no look from before it counts");
                if (page % 2 == 0) Hold(!world.Screens.MayLook || world.Screens.AllowedSeen.Context == page, "a change that Windows reports shuts the helper out at once");
                await world.Until(() => world.Screens.MayLook && world.Screens.AllowedSeen.Context == page, "the next screen opens").ConfigureAwait(false);
                Hold(world.Screens.Allowed.Generation > before && world.Screens.AllowedSeen.Equals(world.Screens.Seen), "as a new one, with exactly what Windows shows");
            }
    }

    private static async Task AttemptDoubt()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            foreach (var doubt in new Action[] { () => { world.Screens.Blind = true; world.Screens.Doubt(); Hold(!world.Screens.MayLook, "doubt works before it returns"); }, () => world.Screens.Blind = true, () => world.Screens.Late = 260, () => world.Screens.Late = -50, () => world.Screens.Disposition = Disposition.Suspend })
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
            var age = FronteraSharedClock.Now - world.Peer.Permitted.SeenAt;
            Hold(age >= 200_000 && age < 600_000, "the peer hears when Windows was looked at, not when it was told");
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

    // The offer stays, and only the session ends. After a clean one the PC goes on under its registration. After one that the relay
    // never confirmed, everything here may be settled, and the registration has to run out all the same.
    private static async Task AttemptRegistration()
    {
        foreach (var confirms in new[] { true, false })
            using (var world = new AttemptWorld { Configure = peer => peer.RelayConfirms = confirms })
            {
                await world.Active().ConfigureAwait(false);
                world.Binding.Run.Stop();
                await world.Stopped(confirms, "a session that was stopped here").ConfigureAwait(false);
                int Polls() { lock (world.Asked) return world.Asked.Count(it => it == "Poll"); }
                var polls = Polls();
                if (confirms)
                {
                    await world.Until(() => Polls() > polls, "the PC goes on asking for the next session", 15_000).ConfigureAwait(false); // It does that every ten seconds.
                    Hold(world.Binding.Run.Retirement == FronteraTunnelRetirement.None, "under the registration it has");
                    continue;
                }
                await world.Until(() => world.Binding.Run.Retirement == FronteraTunnelRetirement.RegistrationLost, "that registration is given up").ConfigureAwait(false);
                polls = Polls();
                await Task.Delay(11_000).ConfigureAwait(false);
                Hold(Polls() == polls && !world.Binding.Run.CanReleaseEpoch(brokerRegistrationExpired: false), "nobody asks for another session under it");
                Hold(world.Binding.Run.CanReleaseEpoch(brokerRegistrationExpired: true), "until the broker has let it expire");
            }
    }

    // An approval prompt, a sleeping display or another helper can take longer than any lease. That ends no attempt.
    private static async Task AttemptLongWait()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            world.Screens.Disposition = Disposition.Suspend;
            await world.Until(() => world.Peer.Suspended > 0, "the peer hears that the attempt goes on").ConfigureAwait(false);
            var first = world.Peer.SuspendedUntil;
            await world.Until(() => world.Peer.SuspendedUntil > first + 4_000_000, "for longer than the lease it began with").ConfigureAwait(false);
            Hold(!world.Peer.Has(Op.Stop) && !world.Screens.MayLook && world.Screens.Compares > 20, "while nobody sees anything");
            Hold(world.Peer.SuspendedSeen.Equals(world.Screens.Seen), "and it knows who is signed in all the same");
            world.Screens.Late = 400;
            await world.Until(() => world.Peer.SuspendedSeen.Equals(default), "unless nobody has looked for a while").ConfigureAwait(false);
            world.Screens.Late = 0;
            world.Screens.Disposition = Disposition.Current;
            await world.Until(() => world.Screens.MayLook, "and then it continues").ConfigureAwait(false);
            world.Withdrawn = true;
            world.Worker.Signal();
            await world.Stopped(true, "a session that waited").ConfigureAwait(false);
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
            world.Peer.Crashed = true;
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

    private static async Task AttemptUnclean(string what, Action<AttemptWorld> change, string relay = "not clean")
    {
        using (var world = new AttemptWorld())
        {
            change(world);
            await world.Active().ConfigureAwait(false);
            world.Withdrawn = true;
            world.Worker.Signal();
            await world.Stopped(false, what).ConfigureAwait(false);
            Hold(relay == null || world.Peer.RelayHeard == relay, what + ": the relay and the technician hear that too");
            Hold(world.Peer.Terminated == 0, "and the peer still ends by itself");
            // What is certain about the past stays as it is. Once everything has ended, somebody may connect again all the same.
            await world.Until(() => world.Binding.Run.CanReleaseEpoch(brokerRegistrationExpired: true) && world.Host.Occupancy == FronteraOccupancy.None, "the next connection is possible").ConfigureAwait(false);
            Hold(world.Host.TryGetLastStopOutcome(world.Binding, out _, out var confirmed) && !confirmed, what + ": and that Stop is never confirmed afterwards");
        }
    }

    // The time for letting go began when the first one stopped, and not when the other one heard of it.
    private static async Task AttemptPeerFirst()
    {
        using (var world = new AttemptWorld { Configure = peer => peer.StoppedBefore = 1_500_000 })
        {
            await world.Active().ConfigureAwait(false);
            await world.Peer.EndAsync().ConfigureAwait(false);
            await world.Until(() => world.Screens.Settled == 1, "the helpers are asked what came back").ConfigureAwait(false);
            Hold(world.Screens.SettleWithin > 0 && world.Screens.SettleWithin <= 1000, "and have only what is left of it: " + world.Screens.SettleWithin);
        }
    }

    // The helper has answered within the Agent's own limit, and only after that does the peer say that it had stopped long before.
    // What counts is when the answer came, and not when anybody heard of the Stop.
    private static async Task AttemptWordBeforeTime()
    {
        foreach (var (stopped, inTime) in new[] { (2_900_000L, false), (1_900_000L, true) }) // Before the peer says so. The answer is about 200 ms older than that.
        {
            var world = new AttemptWorld { Configure = peer => { peer.StoppedBefore = stopped; peer.SaysSoAfter = 1200; } };
            world.Screens.AnswersAfter = 1000;
            using (await world.Active().ConfigureAwait(false))
            {
                await world.Until(() => world.Screens.Input.Control && Marked(world.Marker, world.AttemptId), "the technician may type").ConfigureAwait(false);
                world.Withdrawn = true;
                world.Worker.Signal();
                await world.Stopped(inTime, inTime ? "a Stop that everybody has kept in time" : "a Stop that began before anybody knew").ConfigureAwait(false);
                Hold(world.Screens.KeysAccountedAt != 0 && world.Screens.SettleWithin > 2000, "the helper was asked before anybody knew, and has answered in time for that");
                Hold(world.Recovery.Open != 0 == !inTime && Written(world.Marker) == Noted(inTime ? 0 : 2, world.AttemptId, 2) && world.Host.Occupancy == FronteraOccupancy.None, inTime ? "a word in time clears it" : "a word that was too late for the first Stop never clears it");
            }
        }
    }

    // A screen is named, then there is doubt, then everything looks the same again. Only now does the name arrive.
    private static async Task AttemptStaleName()
    {
        using (var world = new AttemptWorld { Configure = peer => peer.StaleScreen = true })
        {
            await world.Active().ConfigureAwait(false);
            for (var round = 0; round < 8; round++)
            {
                var peer = world.Peer;
                peer.Held = false;
                var said = peer.StaleSaid;
                peer.HoldNext = true;
                world.Screens.Doubt();
                await world.Until(() => peer.Held, "a name is held back").ConfigureAwait(false);
                world.Screens.Doubt();
                await world.Until(() => peer.StaleSaid == said + 1, "it arrives after new leave was given").ConfigureAwait(false);
                await world.Until(() => world.Screens.MayLook, "a new name does").ConfigureAwait(false);
            }
        }
    }

    // The service's clock breaks in the middle of a session. Nothing is confirmed any more, and everything still ends.
    private static async Task AttemptClockFault()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            var clock = Stopwatch.StartNew();
            world.Broken = true;
            await world.Until(() => !world.Screens.MayLook && world.Peer.Has(Op.Stop), "a broken clock ends the attempt").ConfigureAwait(false);
            await world.Until(() => world.Screens.Disposed && world.Peer.Disposed == 1, "and the teardown does not wait for it", 16_000).ConfigureAwait(false);
            Hold(clock.ElapsedMilliseconds < 14_000, "in its usual time");
            Hold(!world.Host.TryGetLastStopOutcome(world.Binding, out _, out var confirmed) || !confirmed, "without any confirmation");
        }
    }

    // The peer has the bootstrap but has not answered yet. A pause that was acknowledged by then wins, also when it has been
    // lifted again before the scheduler ever looked.
    private static async Task AttemptPause()
    {
        foreach (var lifted in new[] { false, true })
            using (var world = new AttemptWorld { Configure = peer => peer.HoldsBegun = true })
            {
                world.Worker.Start();
                await world.Until(() => world.Peer?.Has(Op.Begin) == true, "the bootstrap is delivered").ConfigureAwait(false);
                var paused = world.Pause.Pause();
                Hold(paused.Paused && paused.Saved, "the pause is acknowledged");
                if (lifted) Hold(!world.Pause.Resume(paused.Revision).Paused, "and lifted at once");
                world.Peer.LetBegin.TrySetResult(true);
                await world.Until(() => world.Peer.Has(Op.Stop), "the session does not begin").ConfigureAwait(false);
                Hold(!world.Peer.Has(Op.Permit) && world.Screens.Permits == 0, "and nothing was ever seen");
            }
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            Hold(world.Pause.Pause().Paused, "a pause during a session");
            var permits = world.Screens.Permits;
            await world.Until(() => world.Screens.Permits > permits + 8 && world.Screens.MayLook, "leaves it alone").ConfigureAwait(false);
            Hold(!world.Peer.Has(Op.Stop), "until it ends by itself");
        }
    }

    private sealed class Memory : IFronteraPauseStore
    {
        internal volatile byte[] Content;
        internal volatile bool Full, Broken, Forgets; // It takes nothing; it does not even say what it has; it only says that it took it.
        internal volatile bool Locked; // Nobody may read it until it is written anew.
        internal int Writes;
        public byte[] Read() => Broken || Locked ? throw new IOException() : Content;
        public void Write(byte[] content)
        {
            if (Full) throw new IOException();
            Locked = false;
            if (!Forgets) Content = content;
            Interlocked.Increment(ref Writes);
        }
    }

    private static readonly string Boot = new string('b', 32), OtherBoot = new string('c', 32);

    private static bool Marked(Memory marker, string attempt) => Written(marker)?.StartsWith("FRONTERA-INPUT-2 1 ", StringComparison.Ordinal) == true && Written(marker).Contains(" " + attempt + " ");

    // Leave to type comes from the Agent, with who the technician is, and it is written down before.
    private static async Task AttemptTyping()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            await world.Until(() => world.Screens.Input.Control, "the technician may type").ConfigureAwait(false);
            Wire.TryBase64Url(FakePeer.ViewerSign, 32, out var sign);
            Wire.TryBase64Url(world.Peer.Digest, 32, out var digest);
            Hold(world.Screens.Input.ViewerSign.SequenceEqual(sign) && world.Screens.Input.ManifestDigest.SequenceEqual(digest), "the helper hears who that is from the manifest that the Agent has checked itself");
            Hold(Marked(world.Marker, world.AttemptId) && world.Recovery.Open != 0, "and it was written down");
            await world.Until(() => world.Screens.Permits > 10, "for a while").ConfigureAwait(false);
            Hold(world.Marker.Writes == 1, "once");
            world.Screens.Disposition = Disposition.Suspend;
            await world.Until(() => !world.Screens.MayLook, "doubt").ConfigureAwait(false);
            await Task.Delay(250).ConfigureAwait(false);
            Hold(!world.Peer.Last(Op.Permit).Control && !world.Peer.Last(Op.Permit).View, "takes both back");
            world.Screens.Disposition = Disposition.Current;
            await world.Until(() => world.Screens.MayLook && world.Screens.Input.Control, "and both come again").ConfigureAwait(false);
            world.Withdrawn = true;
            world.Worker.Signal();
            await world.Stopped(true, "a clean Stop").ConfigureAwait(false);
            Hold(world.Recovery.Open == 0 && Written(world.Marker) == Noted(0, world.AttemptId, 2) && world.Host.Occupancy == FronteraOccupancy.None, "everything was let go, and that is written down as well");
        }
    }

    // Nobody may type when it could not be written down before. Looking is not affected.
    private static async Task AttemptUnmarked()
    {
        var world = new AttemptWorld();
        world.Marker.Full = true;
        using (await world.Active().ConfigureAwait(false))
        {
            await world.Until(() => world.Screens.Permits > 10, "the technician can look").ConfigureAwait(false);
            Hold(!world.Screens.Input.Control && world.Peer.All().Where(it => it.Op == Op.Permit).All(it => !it.Control), "and cannot type");
            world.Withdrawn = true;
            world.Worker.Signal();
            await world.Stopped(true, "a clean Stop without typing").ConfigureAwait(false);
            Hold(world.Marker.Content == null && world.Host.Occupancy == FronteraOccupancy.None, "and leaves nothing open");
        }
    }

    // A helper never said that everything was let go. That stays written down, and it holds up nobody who connects.
    private static async Task AttemptTypingInDoubt()
    {
        var world = new AttemptWorld();
        world.Screens.Settles = new FronteraTunnelRunDrain(true, false, true);
        world.Screens.Gone = Task.FromResult(false);
        using (await world.Active().ConfigureAwait(false))
        {
            await world.Until(() => world.Screens.Input.Control, "the technician may type").ConfigureAwait(false);
            world.Withdrawn = true;
            world.Worker.Signal();
            await world.Stopped(false, "a key that nobody let go of").ConfigureAwait(false);
            Hold(world.Recovery.Open != 0 && Written(world.Marker) == Noted(2, world.AttemptId, 2) && world.Host.Occupancy == FronteraOccupancy.None, "it stays written down, and the PC is free");
            Hold(world.Binding.Run.CanReleaseEpoch(brokerRegistrationExpired: true), "and so is its registration, once the broker has let it expire");
            Hold(new FronteraInputRecovery(world.Marker, () => Boot).Open != 0, "a restart of the service does not forget it");
            Hold(new FronteraInputRecovery(world.Marker, () => OtherBoot).Open == 0, "a restart of Windows does");
            Hold(world.Host.TryGetLastStopOutcome(world.Binding, out _, out var confirmed) && !confirmed, "and that Stop was never confirmed");
        }
    }

    // Something from an earlier session is open: after a crash of the service, in the file of the version before, or in one that nobody
    // can read. Looking works at once. Typing comes back by itself when a helper has seen twice that nothing is down, with a new screen.
    private static async Task AttemptRecovers()
    {
        var earlier = new string('e', 32);
        await Task.WhenAll(new[] { Noted(1, earlier, 4), Noted(2, earlier, 4), "FRONTERA-INPUT-1 1 " + earlier + " " + Boot + "\n", "nobody can read this" }.Select(async left =>
        {
            using (var world = await new AttemptWorld(marker: left).Active().ConfigureAwait(false))
            {
                await world.Until(() => world.Screens.Permits > 10, "somebody can look at once").ConfigureAwait(false);
                Hold(!world.Screens.Input.Control && world.Peer.All().Where(it => it.Op == Op.Permit).All(it => it.View && !it.Control), "and cannot type, and the peer hears the same");
                Hold(Written(world.Marker) == left && world.Host.Occupancy == FronteraOccupancy.Active, "what was open stays open meanwhile");
                var before = world.Screens.Allowed.Generation;
                world.Screens.KeysClear = true;
                await world.Until(() => world.Screens.Input.Control && world.Screens.MayLook, "nothing is down, so the technician may type").ConfigureAwait(false);
                Hold(world.Screens.Allowed.Generation > before && world.Screens.Allowed.Mapping == world.Peer.Mapping, "on a new screen that has to be painted first");
                Hold(Marked(world.Marker, world.AttemptId), "and that was written down before");
                var heard = world.Peer.All().SkipWhile(it => it.Op != Op.Permit).ToArray();
                var typing = Array.FindIndex(heard, it => it.Op == Op.Permit && it.Control);
                Hold(heard.Take(typing).Last(it => it.Op != Op.Helper).Op == Op.Revoke, "the screen that was only for looking ends before it");
                world.Screens.KeysClear = false; // From here on this attempt accounts for itself.
                var permits = world.Screens.Permits;
                await world.Until(() => world.Screens.Permits > permits + 5, "it goes on").ConfigureAwait(false);
                Hold(world.Screens.Input.Control, "with typing");
                world.Withdrawn = true;
                world.Worker.Signal();
                await world.Stopped(true, "a clean Stop").ConfigureAwait(false);
                Hold(world.Recovery.Open == 0, "with nothing left open");
                Hold(world.LastEnded.Contains(" input_record=was_damaged ") == !left.StartsWith("FRONTERA", StringComparison.Ordinal), "and the log keeps that a file could not be read: " + world.LastEnded);
            }
        })).ConfigureAwait(false);
    }

    // Somebody has typed in another session, or nobody can say in which one. As long as Windows still has another one, looking at this
    // one proves nothing about it. Looking works all the time, and typing comes back without a restart of Windows.
    private static async Task AttemptOtherSession()
    {
        var earlier = new string('e', 32);
        await Task.WhenAll(new[] { Noted(2, earlier, 4, session: 3), Noted(1, earlier, 4, session: 3, logon: 0), "nobody can read this", "" }.Select(async left =>
        {
            using (var world = new AttemptWorld(marker: left))
            {
                world.Screens.KeysClear = true;
                world.Screens.Sessions = Listed(2, 3);
                await world.Active().ConfigureAwait(false);
                foreach (var sessions in new[] { Listed(2, 3), null })
                {
                    world.Screens.Sessions = sessions;
                    var permits = world.Screens.Permits;
                    await world.Until(() => world.Screens.Permits > permits + 15, "somebody can look all the time").ConfigureAwait(false);
                    Hold(!world.Screens.Input.Control && world.Peer.All().Where(it => it.Op == Op.Permit).All(it => it.View && !it.Control) && Written(world.Marker) == left, "and cannot type while another session may have a key down");
                }
                world.Screens.Sessions = Listed(2);
                await world.Until(() => world.Screens.Input.Control && world.Screens.MayLook, "that session has ended, so the technician may type").ConfigureAwait(false);
                Hold(Marked(world.Marker, world.AttemptId) && world.Peers.Count == 1, "in the same attempt");
                world.Withdrawn = true;
                world.Worker.Signal();
                await world.Stopped(true, "a clean Stop").ConfigureAwait(false);
            }
        }).Concat(new Func<Task>[]
        {
            // The disk did not answer for a moment when the service began. What it has kept is still true.
            async () =>
            {
                var left = Noted(2, earlier, 4);
                using (var world = new AttemptWorld(marker: left, unreadable: true))
                {
                    Hold(world.Recovery.Damaged, "nobody can read it");
                    await world.Active().ConfigureAwait(false);
                    await world.Until(() => world.Screens.Permits > 10, "somebody can look").ConfigureAwait(false);
                    Hold(!world.Screens.Input.Control && Written(world.Marker) == left, "and not type");
                    world.Marker.Broken = false;
                    var permits = world.Screens.Permits;
                    await world.Until(() => world.Screens.Permits > permits + 10, "the disk answers again").ConfigureAwait(false);
                    Hold(!world.Screens.Input.Control && Written(world.Marker) == left, "which alone says nothing about the keys");
                    world.Screens.KeysClear = true;
                    await world.Until(() => world.Screens.Input.Control && world.Screens.MayLook, "until nothing is down").ConfigureAwait(false);
                    Hold(Written(world.Marker).EndsWith(" 6\n", StringComparison.Ordinal), "and the record goes on as if nothing had happened: " + Written(world.Marker));
                    world.Withdrawn = true;
                    world.Worker.Signal();
                    await world.Stopped(true, "a clean Stop").ConfigureAwait(false);
                }
            },
            // Nobody has looked at the keys. The session ends, and the file is still what it was.
            async () =>
            {
                using (var world = await new AttemptWorld(marker: "nobody can read this").Active().ConfigureAwait(false))
                {
                    await world.Until(() => world.Screens.Permits > 10, "somebody can look").ConfigureAwait(false);
                    world.Withdrawn = true;
                    world.Worker.Signal();
                    await world.Stopped(true, "a clean Stop").ConfigureAwait(false);
                    Hold(Written(world.Marker) == "nobody can read this" && world.LastEnded.Contains(" input_recovery_pending=true input_record=damaged "), "and the log says so: " + world.LastEnded);
                }
            },
        }.Select(it => it()))).ConfigureAwait(false);
    }

    // Whatever keeps the proof from being written down keeps typing away, and nothing else. A session that never typed leaves what was
    // open as it found it.
    private static async Task AttemptStaysViewing()
    {
        var left = Noted(2, new string('e', 32), 4);
        foreach (var what in new[] { "a key that is down", "a full disk", "a helper that has gone without a word" })
        {
            var world = new AttemptWorld(marker: what == "a helper that has gone without a word" ? null : left);
            world.Screens.KeysClear = what != "a key that is down";
            world.Screens.KeysOpen = what == "a helper that has gone without a word";
            world.Marker.Full = what == "a full disk";
            using (await world.Active().ConfigureAwait(false))
            {
                await world.Until(() => world.Screens.Permits > 15, what + ": somebody can look").ConfigureAwait(false);
                Hold(!world.Screens.Input.Control && world.Peer.All().Where(it => it.Op == Op.Permit).All(it => !it.Control), what + ": and cannot type");
                Hold(Written(world.Marker) == (world.Screens.KeysOpen ? null : left), what + ": and what is open stays as it is");
                if (world.Screens.KeysOpen) world.Screens.KeysOpen = false;
                else if (world.Marker.Full) world.Marker.Full = false;
                else
                {
                    world.Withdrawn = true;
                    world.Worker.Signal();
                    await world.Stopped(true, "a clean Stop of somebody who only looked").ConfigureAwait(false);
                    Hold(Written(world.Marker) == left && world.Recovery.Open == 4 && world.Host.Occupancy == FronteraOccupancy.None, "says nothing about what somebody else has left");
                    continue;
                }
                await world.Until(() => world.Screens.Input.Control && world.Screens.MayLook, what + ": and as soon as that is over, typing works").ConfigureAwait(false);
            }
        }
    }

    // A screen on which nobody could stop the technician is never one for typing, whatever else is right.
    private static async Task AttemptNoStop()
    {
        var world = new AttemptWorld();
        world.Screens.Seen = new FronteraConsoleObservation(true, 2, FronteraConsoleLock.Unlocked, 1, false, FronteraConsoleDesktop.Default, false, 0, 5, 3, 1280, 800, FronteraStopCoverage.MilepostOnly);
        using (await world.Active().ConfigureAwait(false))
        {
            await world.Until(() => world.Screens.Permits > 5, "a desktop without its own panel").ConfigureAwait(false);
            Hold(!world.Screens.Input.Control && world.Peer.All().Where(it => it.Op == Op.Permit).All(it => !it.Control) && world.Marker.Writes == 0, "takes no typing");
            world.Screens.Seen = new FronteraConsoleObservation(true, 2, FronteraConsoleLock.Unlocked, 1, false, FronteraConsoleDesktop.Default, false, 0, 5, 3, 1280, 800, FronteraStopCoverage.LocalVerified);
            await world.Until(() => world.Screens.Input.Control && world.Screens.AllowedSeen.Coverage == FronteraStopCoverage.LocalVerified, "with its panel it does").ConfigureAwait(false);
        }
    }

    // Somebody at the computer presses Stop. That does not wait for the next look.
    private static async Task AttemptLocalStop()
    {
        using (var world = await new AttemptWorld().Active().ConfigureAwait(false))
        {
            world.Screens.LocalStop();
            Hold(!world.Screens.MayLook && world.Screens.Ended, "it counts before it returns");
            await world.Until(() => world.Peer.Has(Op.Stop), "and the peer hears it").ConfigureAwait(false);
            world.Withdrawn = true;
            await world.Stopped(true, "a local Stop").ConfigureAwait(false);
        }
    }

    private static string Key(byte fill) => Wire.Base64Url(Enumerable.Repeat(fill, 32).ToArray());

    // What is written down about keys, as it is in the file.
    private static string Noted(int state, string attempt, long revision, string boot = null, uint session = 2, ulong logon = 11)
        => "FRONTERA-INPUT-2 " + state + " " + (boot ?? Boot) + " " + session + " " + logon.ToString("x16") + " " + attempt + " " + revision + "\n";
    private static string Written(Memory store) => store.Content == null ? null : Encoding.ASCII.GetString(store.Content);
    private static Memory Holding(string content) => new Memory { Content = Encoding.ASCII.GetBytes(content) };
    // These sessions and the one of the services, as Windows lists them.
    private static FronteraSessionEntry[] Listed(params uint[] sessions) => new[] { new FronteraSessionEntry(0, 4, false) }.Concat(sessions.Select(it => new FronteraSessionEntry(it, it == 2 ? 0 : 4, true))).ToArray();
    private static bool Seen(FronteraInputRecovery it, long number) => it.Recover(number, 2, 11, Listed(2));

    private static void RecoveryRules()
    {
        string one = new string('1', 32), two = new string('2', 32), three = new string('3', 32);
        bool May(FronteraInputRecovery it, string attempt) => it.Begin(attempt, 2, 11);

        // One attempt after the other, each of which accounts for everything.
        var store = new Memory();
        var first = new FronteraInputRecovery(store, () => Boot);
        Hold(first.Open == 0 && store.Content == null, "a new PC has nothing open");
        Hold(May(first, one) && first.Open == 1 && May(first, one) && store.Writes == 1, "one attempt is written down once");
        Hold(Written(store) == Noted(1, one, 1), "with what the design names and nothing else: " + Written(store));
        Hold(!May(first, two), "and no other one next to it");
        first.End(two);
        first.Leave(two);
        Hold(first.Open == 1 && store.Writes == 1, "only its own end counts");
        first.End(one);
        Hold(first.Open == 0 && Written(store) == Noted(0, one, 2), "everything was let go, and that is written down as well");
        Hold(first.Begin(two, 1, 0) && Written(store) == Noted(1, two, 3, session: 1, logon: 0), "nobody has signed in yet, so there is no sign-in to name");
        first.End(two);

        // One that cannot account for everything. It holds up nobody who looks, and everybody who wants to type.
        Hold(May(first, three), "another one");
        var number = first.Open;
        first.Leave(three);
        Hold(first.Open == number + 1 && Written(store) == Noted(2, three, number + 1), "what nobody has accounted for stays open under a number of its own");
        Hold(!May(first, one) && !May(first, three), "and nobody may type, not even that one again");
        Hold(!Seen(first, 0) && !Seen(first, number) && !Seen(first, number + 2) && first.Open == number + 1 && Written(store) == Noted(2, three, number + 1), "whoever has seen another number clears nothing");
        Hold(Seen(first, number + 1) && first.Open == 0 && Written(store) == Noted(0, three, number + 2), "whoever has seen this one does");
        Hold(May(first, one) && Written(store) == Noted(1, one, number + 3), "then the next one may type, and the numbers go on");
        Hold(!Seen(first, number + 1) && first.Open == number + 3, "a late answer about the old one never clears the newer one");

        // A restart of the service, in the middle of typing and after it.
        var again = new FronteraInputRecovery(store, () => Boot);
        Hold(again.Open == number + 3 && !May(again, two) && !May(again, one), "a restart of the service forgets nothing");
        Hold(Seen(again, again.Open) && May(again, two), "and needs no restart of Windows either");

        // The record of the version before, as it is on a PC that has one.
        var old = Holding("FRONTERA-INPUT-1 1 " + one + " " + Boot + "\n");
        var upgraded = new FronteraInputRecovery(old, () => Boot);
        Hold(upgraded.Open != 0 && !May(upgraded, two) && old.Writes == 0, "an open record of the version before is open");
        Hold(Seen(upgraded, upgraded.Open) && May(upgraded, two) && Written(old).StartsWith("FRONTERA-INPUT-2 1 ", StringComparison.Ordinal), "and is cleared like any other");
        Hold(new FronteraInputRecovery(Holding("FRONTERA-INPUT-1 0 " + one + " " + Boot + "\n"), () => Boot).Open == 0, "a closed one is closed");
        foreach (var earlier in new[] { "FRONTERA-INPUT-1 1 " + one + " " + Boot + "\n", Noted(1, one, 7), Noted(2, one, 7) })
        {
            var fresh = new FronteraInputRecovery(Holding(earlier), () => OtherBoot);
            Hold(fresh.Open == 0 && May(fresh, two), "Windows has started anew, so whatever was open before is over");
        }

        // Nobody can say which start of Windows this is.
        foreach (var unknown in new Func<string>[] { () => null, () => "", () => "x", () => throw new IOException() })
        {
            var nobody = new FronteraInputRecovery(Holding(Noted(1, one, 7)), unknown);
            Hold(nobody.Open != 0 && !Seen(nobody, nobody.Open) && nobody.Open != 0 && !May(new FronteraInputRecovery(new Memory(), unknown), one), "then nothing is taken back, and nobody may type");
        }
        string later = null;
        var late = new FronteraInputRecovery(Holding(Noted(1, one, 7)), () => later);
        Hold(late.Open != 0, "nobody can say it yet");
        later = OtherBoot;
        Hold(late.Open == 0 && May(late, two), "and as soon as somebody can, that counts");

        // A disk that takes nothing, or only says so.
        store = new Memory();
        var end = new FronteraInputRecovery(store, () => Boot);
        Hold(May(end, one), "an attempt");
        store.Full = true;
        end.End(one);
        Hold(end.Open != 0 && !May(end, two) && !Seen(end, end.Open) && end.Open != 0, "an end that could not be written down is none");
        store.Full = false;
        Hold(Seen(end, end.Open) && end.Open == 0 && new FronteraInputRecovery(store, () => Boot).Open == 0, "until it is");
        var full = new Memory { Full = true };
        var refused = new FronteraInputRecovery(full, () => Boot);
        Hold(!May(refused, one) && !May(refused, one) && refused.Open == 0, "on a full disk nobody may type, however often that is asked");
        full.Full = false;
        Hold(May(refused, one) && refused.Open != 0, "until there is room again");
        var lies = new Memory { Forgets = true };
        Hold(!May(new FronteraInputRecovery(lies, () => Boot), one) && lies.Writes == 1, "what cannot be read back was not written down");
        var unreadable = new FronteraInputRecovery(new Memory { Broken = true }, () => Boot);
        Hold(unreadable.Open != 0 && unreadable.Damaged && !May(unreadable, one) && !Seen(unreadable, unreadable.Open) && !unreadable.Replace(one, 2, 11, Listed(2)), "a file that cannot be read can say anything");
        Hold(Noted(2, one, long.MaxValue, session: uint.MaxValue, logon: ulong.MaxValue).Length <= 256, "the longest one still fits");
        var last = new FronteraInputRecovery(Holding(Noted(0, one, long.MaxValue)), () => Boot);
        Hold(!May(last, two), "without a number that is left, nobody may type");
    }

    // Who has looked at one session knows nothing about the keys of another one.
    private static void RecoveryScope()
    {
        string one = new string('1', 32), two = new string('2', 32);
        // What is written down, what Windows shows now, and all the sessions that it has.
        bool After(string noted, uint session, ulong logon, IReadOnlyList<FronteraSessionEntry> sessions, string becomes = null)
        {
            var store = Holding(noted);
            var it = new FronteraInputRecovery(store, () => Boot);
            var number = it.Open;
            var cleared = it.Recover(number, session, logon, sessions);
            Hold(number > 0 && (it.Open == 0) == cleared && (cleared || (Written(store) == noted && it.Open == number && !it.Begin(two, session, logon))), "either it is over, or it stays exactly as it was: " + Written(store));
            if (becomes != null) Hold(Written(store) == becomes, "it becomes " + becomes + ", not " + Written(store));
            return cleared;
        }
        foreach (var state in new[] { 1, 2 })
        {
            string noted = Noted(state, one, 7), early = Noted(state, one, 7, logon: 0);
            Hold(After(noted, 2, 11, Listed(2), Noted(0, one, 8)) && After(noted, 2, 11, null) && After(noted, 2, 11, Listed(2, 3)), "the same session and the same sign-in");
            Hold(After(early, 2, 11, null, Noted(0, one, 8, logon: 0)) && After(early, 2, 0, null), "before anybody has signed in there is only the session, and it stays the same one afterwards");
            Hold(!After(noted, 2, 12, Listed(2)) && !After(noted, 2, 0, Listed(2)), "another sign-in, or none, is not the one that it was about");
            Hold(!After(noted, 0, 11, Listed(0)) && !After(noted, 0, 0, Listed(2)), "and no session at all is none");
            foreach (var (record, logon) in new[] { (noted, 11UL), (noted, 12UL), (noted, 0UL), (early, 11UL), (early, 0UL) })
            {
                Hold(!After(record, 3, logon, Listed(2, 3)), "another session says nothing as long as Windows still has the first one, also when nobody is at it");
                Hold(!After(record, 3, logon, null) && !After(record, 3, logon, new FronteraSessionEntry[0]) && !After(record, 3, logon, Listed(4)), "nor when nobody knows all of them");
                Hold(After(record, 3, logon, Listed(3), record == noted ? Noted(0, one, 8) : Noted(0, one, 8, logon: 0)), "once Windows has it no more, its keys went with it");
            }
        }
        // The version before has not said which session it was.
        var older = "FRONTERA-INPUT-1 1 " + one + " " + Boot + "\n";
        Hold(After(older, 3, 12, null, Noted(0, one, 2, session: 3, logon: 12)) && !After(older, 0, 0, Listed(2)), "an older record is over with the first look that finds nothing down, and then names that session");
        var nowhere = new FronteraInputRecovery(new Memory(), () => Boot);
        Hold(!nowhere.Begin(one, 0, 0) && nowhere.Open == 0, "nobody types without a session");
    }

    // Nobody has written a file like these. Whatever it once said, nobody types before somebody has looked, and before this session is
    // the only one that it can have been about. Then it is replaced, and Windows does not have to start anew for that.
    private static void RecoveryDamaged()
    {
        string one = new string('1', 32), two = new string('2', 32);
        bool May(FronteraInputRecovery it, string attempt) => it.Begin(attempt, 2, 11);
        var listening = Listed(2).Concat(new[] { new FronteraSessionEntry(65536, FronteraSessionEntry.Listening, false) }).ToArray();
        foreach (var text in new[] { "", "FRONTERA-INPUT-1 1 " + one + "\n", "FRONTERA-INPUT-1 2 " + one + " " + Boot + "\n", "FRONTERA-INPUT-3 0 " + one + " " + Boot + "\n", "FRONTERA-INPUT-1 0 " + one + " " + Boot, "FRONTERA-INPUT-1 0 " + one + " " + Boot + "\n\n", "FRONTERA-INPUT-1 0 " + one.Substring(1) + " " + Boot + "\n", "FRONTERA-INPUT-1 0  " + one + " " + Boot + "\n",
            Noted(3, one, 7), Noted(0, one, 0), Noted(0, one, 7).TrimEnd('\n'), Noted(0, one, 7) + "\n", Noted(0, one.Substring(1), 7), Noted(0, one, 7, "x"), Noted(0, one, 7).Replace(" 2 ", " -2 "), Noted(0, one, 7).Replace(" 2 ", " 02 "), Noted(0, one, 7).Replace("000b", "000B"), Noted(0, one, 7).Replace(" 7", " 07"), Noted(0, one, 7).Replace(" 7", " 99999999999999999999"), Noted(0, one, 7) + new string(' ', 300), Noted(1, one, 7, session: 0), Noted(2, one, 7, session: 0, logon: 0) })
        {
            foreach (var boot in new[] { Boot, OtherBoot })
            {
                var damaged = Holding(text);
                var reads = new FronteraInputRecovery(damaged, () => boot);
                Hold(reads.Open != 0 && reads.Damaged && !May(reads, two) && damaged.Writes == 0, "a damaged file is open, also after a restart of Windows: " + text);
                foreach (var number in new[] { reads.Open, 0, 1, 2, 7 }) Hold(!reads.Recover(number, 2, 11, Listed(2)), "no number is the right one for it");
                foreach (var sessions in new[] { null, new FronteraSessionEntry[0], Listed(), Listed(3), Listed(2, 3), Listed(2).Concat(new[] { new FronteraSessionEntry(5, FronteraSessionEntry.Connected, false) }).ToArray() })
                    Hold(!reads.Replace(two, 2, 11, sessions), "and it may be about every session that there is");
                Hold(!reads.Replace(two, 0, 11, Listed(2)) && !reads.Replace("x", 2, 11, Listed(2)) && reads.Damaged && damaged.Writes == 0 && Written(damaged) == text, "so it stays as it is");
                Hold(reads.Replace(two, 2, 11, listening) && !reads.Damaged && reads.Open == 0, "until this one is the only one");
                Hold(Written(damaged) == Noted(0, two, 1, boot), "what is written then is all known: " + Written(damaged));
                Hold(!reads.Replace(two, 2, 11, Listed(2)) && May(reads, two) && new FronteraInputRecovery(damaged, () => boot).Open != 0, "and everything goes on as always");
            }
        }

        // A disk that does not answer, or does not keep what it is given.
        var store = Holding("nobody can read this");
        var it2 = new FronteraInputRecovery(store, () => Boot);
        store.Full = true;
        Hold(!it2.Replace(one, 2, 11, Listed(2)) && it2.Damaged && !May(it2, one), "a full disk takes no new one");
        store.Full = false;
        store.Forgets = true;
        Hold(!it2.Replace(one, 2, 11, Listed(2)) && it2.Damaged && !May(it2, one), "what cannot be read back was not written down");
        store.Forgets = false;
        Hold(it2.Replace(one, 2, 11, Listed(2)) && May(it2, one), "until the disk is well again");
        string later = null;
        var unsure = new FronteraInputRecovery(Holding("nobody can read this"), () => later);
        Hold(!unsure.Replace(one, 2, 11, Listed(2)) && unsure.Damaged, "nobody knows which start of Windows this is");
        later = Boot;
        Hold(unsure.Replace(one, 2, 11, Listed(2)), "and then somebody does");

        // It could not be read only once. Then it was never damaged, and what it says counts.
        foreach (var (noted, free) in new[] { (Noted(2, one, 7, session: 3), false), (Noted(1, one, 7), false), (Noted(0, one, 7), true), (Noted(2, one, 7, OtherBoot), true), (null, true) })
        {
            var slow = new Memory { Content = noted == null ? null : Encoding.ASCII.GetBytes(noted), Broken = true };
            var reads = new FronteraInputRecovery(slow, () => Boot);
            Hold(reads.Damaged && !reads.Replace(two, 2, 11, Listed(2, 3)) && slow.Writes == 0, "it does not answer");
            slow.Broken = false;
            Hold(reads.Replace(two, 2, 11, Listed(2)) == free && !reads.Damaged && (reads.Open == 0) == free && slow.Writes == 0 && Written(slow) == noted, "it answers, and nothing that it has kept is lost: " + noted);
        }

        // Or nobody may read it any more. Whatever it says is over as well, so a new one takes its place.
        var locked = new Memory { Content = Encoding.ASCII.GetBytes(Noted(2, one, 7, session: 3)), Locked = true };
        var again = new FronteraInputRecovery(locked, () => Boot);
        Hold(again.Damaged && !again.Replace(two, 2, 11, Listed(2, 3)) && locked.Writes == 0, "as long as another session is there, nothing is");
        Hold(again.Replace(two, 2, 11, Listed(2)) && Written(locked) == Noted(0, two, 1) && May(again, two), "then it is");
    }

    // The words are fixed, and nothing else that the other side says ever gets into the log.
    private static void ReasonRules()
    {
        foreach (var word in new[] { "local_stop", "viewer_stop", "remote_stop", "revoked", "shutdown", "lease_expired", "grant_expired", "progress_timeout", "hard_expiry", "authority_expired", "registration_lost",
            "join_timeout", "lane_dropped", "control_send_failed", "media_send_failed", "media_write_timeout", "progress_request_timeout", "first_frame_timeout", "frame_timeout", "picture_stale", "capture_failed", "codec_error", "decode_failed",
            "invalid_picture", "resync_timeout", "panel_stop", "panel_closed", "panel_covered_timeout", "panel_broken", "panel_hung", "panel_destroyed", "helper_lost", "agent_lost", "remote_session", "session_replaced", "identity_changed",
            "signed_out", "input_unsettled", "helper_unsettled", "peer_unsettled", "viewer_unsettled", "invalid_lease", "invalid_signature", "invalid_manifest", "invalid_console_message", "invalid_frame_ack", "invalid_input", "protocol_error",
            "clock_error", "sequence_exhausted", "internal_error", "unknown" })
            Hold(FronteraEndReport.Trigger(word) == word && word.Length <= 32, "a word that everybody knows: " + word);
        foreach (var word in new[] { null, "", "Lease_expired", "somebody", "lease_expired ", "panel_covered" }) Hold(FronteraEndReport.Trigger(word) == "unknown", "and no other one");
        foreach (var word in new[] { "viewer", "relay", "peer", "agent", "helper" }) Hold(FronteraEndReport.Origin("a=1 origin=" + word + " b=2") == word, "whoever it was: " + word);
        foreach (var said in new[] { null, "", "origin=", "origin=anna", "origins=viewer" }) Hold(FronteraEndReport.Origin(said) == "peer", "and otherwise the one who says it");
        foreach (var word in new[] { "join_timeout", "progress_timeout", "lease_expired", "hard_expiry", "lane_dropped", "stop_confirmed", "stop_unconfirmed" }) Hold(FronteraEndReport.Terminal(word) == word, "what the relay can sign: " + word);
        foreach (var word in new[] { null, "", "frame_timeout", "unavailable", "x" }) Hold(FronteraEndReport.Terminal(word) == "unavailable", "and everything else is no signed end");

        Hold(FronteraEndReport.Line("lease_expired", "peer", "stop_confirmed", true, "trigger=frame_timeout origin=viewer terminal=x confirmed=false input_recovery_pending=true last_capture_age_ms=120 lease_remaining_ms=-3 budget_bytes=245760", false)
            == "ended, trigger=lease_expired origin=peer terminal=stop_confirmed confirmed=true last_capture_age_ms=120 lease_remaining_ms=-3 budget_bytes=245760 input_recovery_pending=false", "one line, with what this computer knows itself in front");
        Hold(FronteraEndReport.Line("x", "y", "z", false, null, true) == "ended, trigger=unknown origin=agent terminal=unavailable confirmed=false input_recovery_pending=true", "also when nobody has said anything");
        foreach (var said in new[] { "name=anna", "title=My_mail", "password=1234a", "a=1=2", "=5", "5=5", "A=5", "a=", "a", "a=0x10", "a=1.", "a=1.5.2", "a=123456789012345678901", new string('a', 41) + "=1", "a=b c=d", "a=\u00e9" })
            Hold(FronteraEndReport.Line("revoked", "agent", null, false, said, false) == "ended, trigger=revoked origin=agent terminal=unavailable confirmed=false input_recovery_pending=false", "nothing but numbers and known words: " + said);
        Hold(FronteraEndReport.Line("revoked", "agent", null, false, "a=1 name=anna b=2.5 c=true d=frame_timeout", false).EndsWith("confirmed=false a=1 b=2.5 c=true d=frame_timeout input_recovery_pending=false", StringComparison.Ordinal), "and one wrong word takes nothing else with it");
        foreach (FronteraObservationReason reason in Enum.GetValues(typeof(FronteraObservationReason)))
            foreach (FronteraTokenStatus token in Enum.GetValues(typeof(FronteraTokenStatus)))
            {
                var evidence = new FronteraSessionEvidence { Token = token, Logon = new FronteraLogonIdentity(2, "S-1-5-21-7", "S-1-5-5-0-777", 777), Before = new[] { new FronteraSessionEntry(2, 0, true), new FronteraSessionEntry(0, 4, false), new FronteraSessionEntry(9, 0, true) } };
                var said = FronteraEndReport.Windows(reason, evidence, true, false);
                Hold(System.Text.RegularExpressions.Regex.IsMatch(said, @"\Aobservation=[a-z]+(_[a-z]+)* token=(failed|none|present) active_sessions=2 authentication_changed=true logon_changed=false\z"), "what Windows said, without naming anybody: " + said);
            }
        Hold(FronteraEndReport.Line("revoked", "agent", null, false, null, false, "observation=none").EndsWith(" input_recovery_pending=false observation=none", StringComparison.Ordinal), "comes last in the line");

        // Where it first became open whether a key is down. A word fits only where it belongs.
        string Kept(string numbers)
        {
            const string before = "ended, trigger=revoked origin=agent terminal=unavailable confirmed=false", after = " input_recovery_pending=false";
            var line = FronteraEndReport.Line("revoked", "agent", null, false, numbers, false);
            Hold(line.StartsWith(before, StringComparison.Ordinal) && line.EndsWith(after, StringComparison.Ordinal), line);
            return line.Substring(before.Length, line.Length - before.Length - after.Length).TrimStart();
        }
        foreach (var first in new[] { "result_unknown", "released_incomplete", "release_timeout", "helper_exit_owed", "settlement_timeout", "suspend_timeout", "none" })
            foreach (var kind in new[] { "button", "key", "move", "wheel", "release", "none" })
            {
                var all = "input_first=" + first + " input_helper=4 input_generation=12 input_mapping=12 input_dispatch=37 input_kind=" + kind + " input_held=1 input_started=38 input_finished=37 input_released=0 input_unbroken=0";
                Hold(Kept(all) == all, "every word and number of it is kept: " + Kept(all));
                Hold(Kept("input_first=" + first + " a=" + (first == "none" ? "nothing" : first) + " input_kind=" + kind) == "input_first=" + first + " input_kind=" + kind, "and no other field may say the same");
            }
        foreach (var other in new[] { "input_first=a", "input_first=", "input_first=0x41", "input_first=65", "input_first=true", "input_first=key", "input_first=lease_expired", "input_first=Result_unknown", "input_kind=a", "input_kind=KeyA", "input_kind=65", "input_kind=release_timeout", "input_kind=peer", "input_kind=", "input_dispatch=a", "input_held=key", "input_helper=none", "input_record=damaged", "input_record=true", "input_recovery_pending=true" })
            Hold(Kept("a=1 " + other + " b=2") == "a=1 b=2", "nothing else gets in: " + other);
        Hold(FronteraEndReport.Line("revoked", "agent", null, false, null, true, "observation=none", "damaged").EndsWith(" input_recovery_pending=true input_record=damaged observation=none", StringComparison.Ordinal), "and a file that nobody could read is named");
        Hold(FronteraEndReport.Line("revoked", "agent", null, false, string.Join(" ", Enumerable.Range(0, 400).Select(it => "a" + it + "=1")), false).Length < 1200, "and never more than fits");
    }

    // Each end says its first reason, whatever comes after it.
    private static async Task AttemptReasons()
    {
        async Task Ends(string what, string expected, Action<AttemptWorld> end, Action<FakePeer> configure = null, bool running = true, string pending = "false")
        {
            using (var world = new AttemptWorld { Configure = configure })
            {
                if (running) await world.Active().ConfigureAwait(false); else world.Worker.Start();
                end(world);
                await world.Until(() => world.LastEnded != null, what + " is told", 20_000).ConfigureAwait(false);
                Hold(world.LastEnded.StartsWith("ended, " + expected, StringComparison.Ordinal) && world.LastEnded.EndsWith(" input_recovery_pending=" + pending + " " + world.Screens.Windows, StringComparison.Ordinal), what + " should say " + expected + ", not " + world.LastEnded);
                Hold(world.Ended.Count == 1, "once");
            }
        }
        void Withdraw(AttemptWorld world) { world.Withdrawn = true; world.Worker.Signal(); }
        await Task.WhenAll(
            // The peer has stopped first, and says why. Its Stop is confirmed all the same.
            Ends("a lease that ran out at the peer", "trigger=lease_expired origin=peer terminal=stop_confirmed confirmed=true last_capture_age_ms=41", it => _ = it.Peer.EndAsync(), peer => { peer.Trigger = "lease_expired"; peer.Summary = "origin=peer last_capture_age_ms=41"; }),
            Ends("the viewer's own Stop", "trigger=viewer_stop origin=viewer terminal=stop_confirmed confirmed=true", it => _ = it.Peer.EndAsync(), peer => { peer.Trigger = "viewer_stop"; peer.Summary = "origin=viewer"; }),
            Ends("a word that nobody knows", "trigger=unknown origin=peer terminal=stop_confirmed confirmed=true", it => _ = it.Peer.EndAsync(), peer => { peer.Trigger = "anna"; peer.Summary = "name=anna"; }),
            // This computer has stopped first. What the peer says about the same end changes nothing, only its numbers are kept.
            Ends("a withdrawn offer", "trigger=revoked origin=agent terminal=stop_confirmed confirmed=true lease_remaining_ms=1200", Withdraw),
            Ends("a service that stops", "trigger=shutdown origin=agent terminal=stop_confirmed confirmed=true", it => it.Worker.Stop()),
            Ends("a Stop on the panel", "trigger=panel_stop origin=helper terminal=stop_confirmed confirmed=true", it => { it.Screens.Why = "panel_stop"; it.Screens.LocalStop(); }),
            Ends("a tab that stays covered", "trigger=panel_covered_timeout origin=helper terminal=stop_confirmed confirmed=true", it => { it.Screens.Why = "panel_covered_timeout"; it.Screens.LocalStop(); }),
            Ends("a helper that is lost", "trigger=helper_lost origin=agent terminal=stop_confirmed confirmed=true", it => { it.Screens.Why = "helper_lost"; it.Screens.LocalStop(); }),
            Ends("a key that nobody let go of", "trigger=input_unsettled origin=agent terminal=stop_unconfirmed confirmed=false", it => { it.Screens.Settles = new FronteraTunnelRunDrain(true, false, true); it.Screens.Gone = Task.FromResult(false); it.Screens.Why = "input_unsettled"; it.Screens.LocalStop(); }, pending: "true"),
            Ends("a remote session", "trigger=remote_session origin=agent terminal=stop_confirmed confirmed=true", it => { it.Screens.Ends = FronteraObservationReason.RemoteSession; it.Screens.Disposition = Disposition.End; }),
            Ends("another person", "trigger=identity_changed origin=agent", it => { it.Screens.Ends = FronteraObservationReason.IdentityChanged; it.Screens.Disposition = Disposition.End; }),
            Ends("a sign-out", "trigger=signed_out origin=agent", it => { it.Screens.Ends = FronteraObservationReason.SignedOut; it.Screens.Disposition = Disposition.End; }),
            Ends("somebody else next to this person", "trigger=session_replaced origin=agent", it => { it.Screens.Ends = FronteraObservationReason.Competing; it.Screens.Disposition = Disposition.End; }),
            Ends("a panel that only the looks know about", "trigger=panel_broken origin=helper", it => { it.Screens.Ends = FronteraObservationReason.LocalStop; it.Screens.Disposition = Disposition.End; }),
            Ends("leases that stop coming", "trigger=lease_expired origin=agent", it => it.Peer.StopsGranting = true),
            Ends("a relay that does not confirm", "trigger=revoked origin=agent terminal=stop_unconfirmed confirmed=false", Withdraw, peer => peer.RelayConfirms = false),
            Ends("a relay that never answers", "trigger=revoked origin=agent terminal=unavailable confirmed=false", Withdraw, peer => peer.RelayAnswers = false),
            Ends("a peer that is gone", "trigger=internal_error origin=peer terminal=unavailable confirmed=false", it => { it.Peer.Crashed = true; it.Peer.Crash(); }),
            Ends("a grant without a real signature", "trigger=invalid_lease origin=agent", it => { }, peer => peer.Forge = true, running: false),
            Ends("a manifest for other keys", "trigger=invalid_manifest origin=agent", it => { }, peer => peer.WrongManifest = true, running: false),
            Ends("a screen for a permit that was never given", "trigger=protocol_error origin=agent", it => { }, peer => peer.UnknownPermit = true, running: false),
            Ends("a broken clock", "trigger=clock_error origin=agent terminal=stop_unconfirmed confirmed=false", it => it.Broken = true)).ConfigureAwait(false); // The relay has signed that end, whatever this clock says.
    }

    // Nothing new comes from the relay for eight seconds, as on a bad Wi-Fi. The leases of this kind outlive that, and nothing that this
    // computer does by itself slows down meanwhile. After twelve seconds they do not.
    private static async Task AttemptSilentRelayGoesOn()
    {
        using (var world = new AttemptWorld(console: true))
        {
            await ConsoleBegun(world).ConfigureAwait(false);
            var grants = world.Peer.Grants;
            world.Peer.Quiet = Task.Delay(8000);
            while (!world.Peer.Quiet.IsCompleted) { Hold(world.Screens.MayLook && !world.Peer.Has(Op.Stop), "somebody still looks"); await Task.Delay(20).ConfigureAwait(false); }
            await world.Until(() => world.Peer.Grants > grants + 2 && world.Screens.MayLook, "and it goes on").ConfigureAwait(false);
            var clock = Stopwatch.StartNew();
            world.Peer.Quiet = Task.Delay(12_000);
            await world.Until(() => world.Peer.Has(Op.Stop), "the leases run out").ConfigureAwait(false);
            Hold(clock.ElapsedMilliseconds > 8500 && clock.ElapsedMilliseconds < 11_500 && !world.Screens.MayLook, "after ten seconds, not " + clock.ElapsedMilliseconds);
            await world.Stopped(true, "a session whose leases ran out").ConfigureAwait(false);
            await world.Until(() => world.LastEnded != null, "its end is told").ConfigureAwait(false);
            Hold(world.LastEnded.StartsWith("ended, trigger=lease_expired origin=agent terminal=stop_confirmed confirmed=true", StringComparison.Ordinal), "with its first reason, although the Stop was confirmed: " + world.LastEnded);
        }
    }

    // The line to the broker is silent for longer than the older kind would have borne. The renewal waits for it, and the session goes on.
    private static async Task AttemptSilentLine()
    {
        using (var world = new AttemptWorld(console: true))
        {
            var slow = 0;
            world.OnAsked = operation =>
            {
                if (operation != FronteraTunnelOperation.ChallengeMedia && operation != FronteraTunnelOperation.RenewMedia) return;
                if (Interlocked.Increment(ref slow) <= 2) Thread.Sleep(operation == FronteraTunnelOperation.ChallengeMedia ? 5800 : 5300); // Each of them longer than any request could take before.
            };
            await ConsoleBegun(world).ConfigureAwait(false);
            await world.Until(() => { lock (world.Asked) return world.Asked.Count(it => it == "ChallengeMedia") == 2; }, "two renewals", 60_000).ConfigureAwait(false);
            Hold(slow >= 2 && world.Screens.MayLook && !world.Peer.Has(Op.Stop), "somebody still looks");
            world.Binding.Run.Stop();
            await world.Stopped(true, "a session with a silent line").ConfigureAwait(false);
        }
    }

    // Every field that a grant rests on, one at a time.
    private static void LeaseRules()
    {
        const long unix = 1_800_000_000_000, hard = unix + 1_900_000;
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
        var known = Check(false);
        Hold(known.ManifestDigest == null && known.ViewerSign == null && !known.TryManifest(FakePeer.Sign(Manifest(), forge: true)) && known.ViewerSign == null, "nobody is known before the manifest was checked");
        Hold(known.TryManifest(FakePeer.Sign(Manifest())) && Wire.Base64Url(known.ViewerSign) == Key(7) && Wire.Base64Url(known.ManifestDigest) == Wire.Base64Url(Proof.Hash(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(Manifest())))), "then it is the technician that the authority has signed");
        known.ViewerSign[0] ^= 1;
        Hold(Wire.Base64Url(known.ViewerSign) == Key(7), "and nobody can change that");
        Hold(!Check(false).TryManifest(FakePeer.Sign(Manifest(), forge: true)) && !Check(false).TryManifest("{}") && !Check(false).TryManifest(null) && !Check().TryManifest(FakePeer.Sign(Manifest())), "so is one that is not signed, and a second one");

        var digest = Wire.Base64Url(Proof.Hash(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(Manifest()))));
        var provider = new OwnerProofProvider { OnEnded = () => throw new InvalidOperationException("diagnostic unavailable") };
        var diagnostic = new FronteraLeaseCheck(begin, Key(6), Key(8), provider);
        var ended = FakePeer.Sign(Object("type", "frontera-ended-v2", "digest", digest, "reason", "stop_confirmed", "confirmed", true, "endedMs", unix));
        Hold(diagnostic.TryManifest(FakePeer.Sign(Manifest())) && diagnostic.Terminal(ended) == null,
            "an exception reading the diagnostic reason cannot interrupt Stop");
        provider.OnEnded = null;
        Hold(diagnostic.Terminal(ended) == "stop_confirmed", "the original signed envelope is still readable");
        Dictionary<string, object> Lease(string role, long number, byte nonce) => Object("type", "frontera-lease-v2", "digest", digest, "role", role, "seq", number, "nonce", Key(nonce), "ttlMs", 3000L, "expiresMs", unix + 2000);
        const ulong shared = 900_000_000;
        Control Grant(ulong number, string host, string viewer, long left = 2500, long wall = 2500) => new Control(Op.Granted) { Sequence = number, Until = (ulong)((long)shared + left * 1000), Wall = (ulong)(unix + wall), Envelope = host, Other = viewer };
        string Host(long number = 1, byte nonce = 21) => FakePeer.Sign(Lease("host", number, nonce));
        string Viewer(long number = 1, byte nonce = 41) => FakePeer.Sign(Lease("viewer", number, nonce));
        string Short(string role, byte nonce) { var lease = Lease(role, 1, nonce); lease["ttlMs"] = 900L; return FakePeer.Sign(lease); }
        var good = Check();
        Hold(good.TryGrant(Grant(1, Host(), Viewer()), unix, shared, out var lasts) && lasts == 2000, "a grant lasts no longer than its leases");
        Hold(good.TryGrant(Grant(2, Host(2, 22), Viewer(5, 42), 700), unix, shared, out lasts) && lasts == 700, "nor than the peer says");
        Hold(Check().TryGrant(Grant(1, Host(), Viewer(), wall: 600), unix, shared, out lasts) && lasts == 600, "on either clock");
        Hold(Check().TryGrant(Grant(1, Short("host", 21), Viewer()), unix, shared, out lasts) && lasts == 900 && Check().TryGrant(Grant(1, Host(), Short("viewer", 41)), unix, shared, out lasts) && lasts == 900, "nor than either lease was signed for");
        Hold(Check().TryGrant(Grant(1, Host(), Viewer(), 1500), unix, shared + 1_200_000, out lasts) && lasts == 300 && !Check().TryGrant(Grant(1, Host(), Viewer(), 1500), unix, shared + 1_500_000, out _), "and the time on its way is gone");
        Hold(!Check().TryGrant(Grant(1, Host(), Viewer(), wall: 0), unix, shared, out _), "nothing is left at its end");
        foreach (var bad in new[] { Grant(2, Host(3, 23), Viewer(6, 43)), Grant(4, Host(3, 24), Viewer(6, 44)), Grant(3, Host(2, 25), Viewer(6, 45)), Grant(3, Host(3, 26), Viewer(5, 46)), Grant(3, Host(3, 21), Viewer(6, 47)), Grant(3, Viewer(6, 48), Host(3, 27)) })
            Hold(!good.TryGrant(bad, unix, shared, out _), "an old number, lease, nonce or role is refused");
        Hold(!Check(false).TryGrant(Grant(1, Host(), Viewer()), unix, shared, out _), "nothing is granted before the manifest");
        Hold(!Check().TryGrant(Grant(1, Host(), Viewer(), wall: 5000), unix + 2000, shared, out _) && Check().TryGrant(Grant(1, Host(), Viewer(), wall: 5000), unix + 1999, shared, out lasts) && lasts == 1, "a lease ends on the millisecond");

        // Thirty minutes of renewals, as fast as both sides may renew.
        var whole = Check();
        var count = 0;
        for (long at = 0; at < 30 * 60 * 1000; at += 260)
        {
            count++;
            string Fast(string role, byte side)
            {
                var nonce = new byte[32];
                nonce[0] = side;
                BitConverter.GetBytes(count).CopyTo(nonce, 4);
                return FakePeer.Sign(Object("type", "frontera-lease-v2", "digest", digest, "role", role, "seq", (long)count, "nonce", Wire.Base64Url(nonce), "ttlMs", 3000L, "expiresMs", unix + at + 3000));
            }
            var grant = new Control(Op.Granted) { Sequence = (ulong)count, Until = shared + (ulong)(at + 2900) * 1000, Wall = (ulong)(unix + at + 2900), Envelope = Fast("host", 1), Other = Fast("viewer", 2) };
            var renewed = whole.TryGrant(grant, unix + at, shared + (ulong)at * 1000, out var left);
            if (!renewed || left != 2900) throw new InvalidOperationException("Frontera console attempt: renewal " + count + " after " + at + " ms is refused");
        }
        Hold(count > 6900, "a whole half hour is renewed without end");
        foreach (var change in new (string, object)[] { ("type", "x"), ("digest", Key(1)), ("role", "viewer"), ("seq", 0L), ("seq", "1"), ("nonce", "x"), ("ttlMs", 0L), ("ttlMs", 3001L), ("expiresMs", unix), ("expiresMs", hard + 1), ("extra", 1L) })
        {
            var wrong = Lease("host", 1, 21);
            wrong[change.Item1] = change.Item2;
            Hold(!Check().TryGrant(Grant(1, FakePeer.Sign(wrong), Viewer()), unix, shared, out _), "a lease with another " + change.Item1 + " is refused");
        }
        Hold(!Check().TryGrant(Grant(1, FakePeer.Sign(Lease("host", 1, 21), forge: true), Viewer()), unix, shared, out _) && !Check().TryGrant(Grant(1, Host(), FakePeer.Sign(Lease("viewer", 1, 41), forge: true)), unix, shared, out _), "both signatures count");
    }

    // A session that follows the Windows screen may have ten seconds in each lease. The older kind keeps its three, see above.
    private static void ConsoleLeaseRules()
    {
        const long unix = 1_800_000_000_000, hard = unix + 1_900_000;
        const ulong shared = 900_000_000;
        var begin = new FronteraTunnelForeground.BeginData(new string('1', 32), Text("session"), Key(1), Text("authority"), hard, Text("viewer"), Text("socket"), Key(3), Key(4));
        var manifest = Object("type", "frontera-manifest-v2", "sid", begin.Session, "binding", begin.Binding, "purpose", "staff", "viewerOrigin", begin.ViewerOrigin, "hostOrigin", Wire.HostOrigin,
            "viewerKx", Key(5), "hostKx", Key(6), "viewerSign", Key(7), "hostSign", Key(8), "hardExpiryMs", hard, "payload", Payload);
        var digest = Wire.Base64Url(Proof.Hash(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(manifest))));
        long Left(long host, long viewer, long reported, long wall)
        {
            var leases = new FronteraLeaseCheck(begin, Key(6), Key(8), new OwnerProofProvider(), console: true);
            Hold(leases.TryManifest(FakePeer.Sign(manifest)), "the right manifest is accepted");
            string Lease(string role, long life, byte nonce) => FakePeer.Sign(Object("type", "frontera-lease-v2", "digest", digest, "role", role, "seq", 1L, "nonce", Key(nonce), "ttlMs", life, "expiresMs", unix + 12_000));
            var grant = new Control(Op.Granted) { Sequence = 1, Until = (ulong)((long)shared + reported * 1000), Wall = (ulong)(unix + wall), Envelope = Lease("host", host, 21), Other = Lease("viewer", viewer, 41) };
            return leases.TryGrant(grant, unix, shared, out var left) ? left : 0;
        }
        Hold(Left(10_000, 10_000, 10_000, 10_000) == 10_000, "ten seconds in both leases");
        Hold(Left(10_001, 10_000, 9000, 9000) == 0 && Left(10_000, 10_001, 9000, 9000) == 0, "and not a millisecond more in either of them, whatever the peer says");
        Hold(Left(4000, 10_000, 10_000, 10_000) == 4000 && Left(10_000, 4000, 10_000, 10_000) == 4000, "the shorter of the two counts");
        Hold(Left(10_000, 10_000, 60_000, 60_000) == 10_000 && Left(10_000, 10_000, 700, 10_000) == 700 && Left(10_000, 10_000, 10_000, 700) == 700, "and what the peer says can only make it less");
    }
}
