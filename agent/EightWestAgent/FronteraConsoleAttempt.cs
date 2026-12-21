using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Op = EightWest.Agent.FronteraControlOp;
using Wire = EightWest.Agent.FronteraTunnelWire;

namespace EightWest.Agent
{
    // What Windows shows right now, as far as it is proven.
    internal sealed class FronteraScreenLook
    {
        internal readonly FronteraObservationDisposition Disposition;
        internal readonly FronteraConsoleObservation Seen;
        internal readonly long At; // When the oldest part of it was looked at. Saying it again makes nothing younger.
        internal readonly FronteraObservationReason Reason; // Why it allows nothing.
        internal readonly object Basis; // Exactly what it rests on. Only whoever made it knows that.
        internal readonly ulong Logon; // Windows' own number for the sign-in, or zero when nobody has signed in. Never a name.
        internal readonly IReadOnlyList<FronteraSessionEntry> Sessions; // All that Windows has, or null when that is not certain.
        internal readonly bool KeysClear; // This helper has seen twice, with nothing else in between, that no key or button is down.
        internal readonly bool KeysOpen; // An earlier helper of this attempt is gone and has not said whether it let go of everything.

        internal FronteraScreenLook(FronteraObservationDisposition disposition, FronteraConsoleObservation seen, long at, object basis = null, FronteraObservationReason reason = FronteraObservationReason.None,
            ulong logon = 0, bool keysClear = false, bool keysOpen = false, IReadOnlyList<FronteraSessionEntry> sessions = null)
        {
            Sessions = sessions;
            Logon = logon;
            KeysClear = keysClear;
            KeysOpen = keysOpen;
            Reason = reason;
            Basis = basis;
            Disposition = disposition;
            Seen = seen;
            At = at;
        }
    }

    // A verified helper. The two handles belong to the media peer, which nobody else can use.
    internal sealed class FronteraScreenHelper
    {
        internal readonly uint Number, Process, Size;
        internal readonly ulong Section, Channel;
        internal readonly byte[] Link; // Only this helper and this peer know it.

        internal FronteraScreenHelper(uint number, uint process, ulong section, uint size, ulong channel, byte[] link)
        {
            Link = link;
            Number = number;
            Process = process;
            Section = section;
            Size = size;
            Channel = channel;
        }
    }

    // Whether this technician may type and click now, and who that is: the digest of the manifest and the open key that the relay's
    // authority signed, as the Agent itself has checked them. The media peer can choose neither. Never a name.
    internal readonly struct FronteraInputAuthority
    {
        internal readonly bool Control;
        internal readonly byte[] ManifestDigest, ViewerSign;

        internal FronteraInputAuthority(bool control, byte[] manifestDigest, byte[] viewerSign)
        {
            Control = control && manifestDigest != null && viewerSign != null;
            ManifestDigest = manifestDigest;
            ViewerSign = viewerSign;
        }
    }

    // A helper that has ended for certain. Planned is true only when another one follows for the same person and this one gave
    // everything back. Then its end is no loss.
    internal readonly struct FronteraGoneHelper
    {
        internal readonly uint Number;
        internal readonly bool Planned;

        internal FronteraGoneHelper(uint number, bool planned) { Number = number; Planned = planned; }
    }

    // The Windows side of one attempt: the facts, and the helpers that take the pictures. A helper gets its permission from here
    // and never from the media peer. Every call returns at once, except the last one.
    internal interface IFronteraConsoleScreens : IDisposable
    {
        /// <param name="peer">The verified media peer that a helper shares its pictures with.</param>
        /// <param name="fresh">There is a new look, a new helper or one less. Nothing that was allowed is in doubt.</param>
        /// <param name="doubt">Windows reported a change, or a look failed. Whatever was allowed ends before this returns. Both may
        /// be called from any thread.</param>
        /// <param name="localStop">Somebody at the computer pressed Stop, or the panel with it is gone. It ends this attempt at once
        /// and does not wait for the next look. From any thread.</param>
        void Start(uint peer, Action fresh, Action doubt, Action localStop);
        // Null when nothing can be said. The caller checks the age.
        FronteraScreenLook Look();
        // Once for each helper.
        FronteraScreenHelper TakeHelper();
        // A helper that has ended for certain, or number zero. Once for each.
        FronteraGoneHelper TakeGoneHelper();
        // Lets the helper in this look see exactly this screen, as long as all that the look rests on still holds. Only for the last
        // look that Look gave. It ends with the age of that look or with the attempt's authority, whichever comes first. Typing and
        // clicking on it is allowed only with the input's own authority.
        void Permit(FronteraScreenStamp stamp, FronteraScreenLook look, long authority, FronteraInputAuthority input);
        // The attempt has its authority until then, but nobody may see anything. A helper may go on comparing the sign-in page with
        // itself, because a page that was not watched all the time cannot be shown. A display that is off is woken, once.
        void Compare(long authority);
        // Nobody may see anything. Works at once.
        void Revoke();
        // Windows reported a change. No look from before it counts any more.
        void Invalidate();
        // The attempt is over. Everything that was allowed or is on its way is taken back before this returns, the display too, and
        // nothing is allowed again. What came back is asked for afterwards, with SettleAsync.
        void End();
        // What the helpers themselves say after the last revocation: keys released and memory given back. Not what the peer says.
        Task<FronteraTunnelRunDrain> SettleAsync(long until);
        // Completes once every helper of this attempt has ended for certain, however long that takes. False when one of them may
        // have left a key down. Then everything else is gone all the same. It says nothing about whether the end was clean.
        Task<bool> Gone { get; }
        // When the last word arrived that everything a technician had pressed was let go, on the shared clock. Zero when nobody ever
        // owed one. Whoever hears only later when the Stop really was can still tell whether that word came in time.
        ulong KeysAccountedAt { get; }
        // Why they have ended the attempt, in one fixed word, or null when they have not. The first reason stays.
        string Why { get; }
        // What Windows said last before the end, whoever has ended it, see FronteraEndReport.Windows.
        string Windows { get; }
    }

    // The Agent's half of one attempt that follows the Windows screen. The run keeps its own steps and limits, and this answers
    // them: it starts the media peer, hands over the bootstrap, says what is allowed for a quarter of a second at a time, checks
    // every grant, and after a Stop collects who gave back what. No picture and nothing typed ever comes here.
    internal sealed class FronteraConsoleAttempt : IFronteraTunnelRunMediaObserver
    {
        internal const int SettleMs = FronteraConsoleTiming.LocalSettleMs, ObserveMs = 8000, PaceMs = 100, FinishMs = 1500;

        private readonly object _gate = new object();
        // Taken first. Deciding that a helper may look and telling it are one step, and so are taking it back and telling it. Without
        // that, leave that was decided just before a Stop would arrive just after it.
        private readonly object _leave = new object();
        private long _changes; // How often Windows reported something new.
        private readonly string _attempt, _connection = Guid.NewGuid().ToString("N");
        private readonly byte[] _launch = FronteraPeerRecord.Random(FronteraPeerRecord.LaunchBytes);
        private readonly FronteraForegroundEpochBinding _binding;
        private readonly IFronteraPeerPort _port;
        private readonly IFronteraConsoleScreens _screens;
        private readonly FronteraPeerOwner _owner;
        private readonly FronteraWake _watch = new FronteraWake(), _outgoing = new FronteraWake();
        private readonly CancellationTokenSource _abort = new CancellationTokenSource();
        private readonly LinkedList<FronteraControlMessage> _queue = new LinkedList<FronteraControlMessage>();
        private readonly Queue<FronteraControlMessage> _grants = new Queue<FronteraControlMessage>();
        private readonly TaskCompletionSource<bool> _ready = Signal(), _begun = Signal(), _peerAccount = Signal(), _peerEnded = Signal(), _revokedSignal = Signal(), _completed = Signal();
        private readonly TaskCompletionSource<FronteraTunnelRunDrain> _drained = new TaskCompletionSource<FronteraTunnelRunDrain>(TaskCreationOptions.RunContinuationsAsynchronously);

        private readonly FronteraInputRecovery _recovery; // Null when nothing can be written down. Then nobody may type.
        private readonly bool _damagedBefore; // Nobody could say what an earlier attempt has left open.
        private long _openBefore; // What an earlier attempt has left open, see FronteraInputRecovery.Open.
        private bool _mayType; // Written down before anybody may. Only the watch asks this.
        private FronteraLeaseCheck _leases;
        private Task<FronteraPeerResult> _link;
        private string _kx, _sign, _run, _begin;
        private long _dispatchedAt, _connectedAt, _authenticatedAt, _preparedAt, _grant;
        private FronteraTunnelRunTime _stoppedAt;
        private bool _alive, _approved, _committed, _revoked, _finishing, _faulted, _hadMedia;
        private bool _controlled; // The last permit was for typing as well.
        private ulong _version, _permitted; // The last one sent, and the one that holds now or zero.
        private ulong _since; // The first permit since when the same screen was allowed without any gap. Only what the peer says about these counts.
        private FronteraConsoleObservation _seen;
        private uint _generation, _mapping; // The last ones that the peer announced.
        private bool _mapped;
        private System.Diagnostics.Stopwatch _teardown; // Runs from the revocation. The run's clock may have stopped, and this one never does.
        private long _teardownOffset;
        private FronteraControlMessage _ended;
        private FronteraScreenStamp _stamp; // The screen that a helper may look at. No mapping while there is none.
        private bool _peerClean, _contradicted, _abandoned;
        private ulong _peerStoppedAt; // On the shared clock, or zero. The limits after a Stop begin with whoever stopped first.

        internal FronteraConsoleAttempt(string attempt, FronteraForegroundEpochBinding binding, Func<byte[], IFronteraPeerPort> port, IFronteraConsoleScreens screens, FronteraPeerGate gate, FronteraInputRecovery recovery = null)
        {
            _recovery = recovery;
            _openBefore = recovery?.Open ?? 0;
            _damagedBefore = recovery?.Damaged == true;
            _attempt = attempt;
            _binding = binding;
            _screens = screens;
            _port = port(_launch);
            _owner = new FronteraPeerOwner(_launch, gate);
        }

        internal string Attempt => _attempt;
        internal FronteraForegroundEpochBinding Binding => _binding;
        internal bool HadMedia { get { lock (_gate) return _hadMedia; } }
        internal FronteraOccupancy Occupancy { get { lock (_gate) return _revoked ? FronteraOccupancy.Cleanup : _committed ? FronteraOccupancy.Active : FronteraOccupancy.Starting; } }
        internal bool Confirmed { get; private set; } // Read after Completion.
        internal string End { get; private set; } = "not observed"; // For the tests: who agreed and who did not. Never anything about the session itself.
        internal string Report { get; private set; } // One line for the log, see FronteraEndReport. Read after Completion.
        private void MakeReport()
        {
            var windows = _screens.Windows;
            lock (_gate) Report = FronteraEndReport.Line(_trigger ?? (_relayEnded ? "remote_stop" : null), _trigger != null ? _origin : _relayEnded ? "relay" : null, _terminal, Confirmed, _numbers, _recovery != null && _recovery.Open != 0, windows,
                _recovery?.Damaged == true ? "damaged" : _damagedBefore ? "was_damaged" : null);
        }
        private string _trigger, _origin; // The first reason for the end, and who had it. Nothing that comes later changes it.
        private string _terminal, _numbers; // The end that the relay has signed, and what the peer has counted.
        private bool _relayEnded;
        // What came back, for whoever asks after Completion. An attempt that never started anything has nothing to give back.
        internal FronteraTunnelRunDrain Drain => _drained.Task.IsCompleted ? _drained.Task.Result : _abandoned ? new FronteraTunnelRunDrain(true, true, true) : default;
        private void Note(string what) { lock (_gate) _trouble += "; " + what; }
        private string _trouble = "";
        // Everything of this attempt has ended, its process too.
        internal Task Completion => _completed.Task;

        // Windows changed something. Nothing that was allowed or seen before counts from here on.
        internal void ScreenChanged()
        {
            Interlocked.Increment(ref _changes);
            Quietly(_screens.Invalidate);
            Doubted();
        }

        // The screens have found out something new by themselves.
        private void Doubted()
        {
            Interlocked.Increment(ref _changes); // A look that began before this is worthless, also one that has not been used yet.
            Withdraw();
            _watch.Signal();
        }

        private static TaskCompletionSource<bool> Signal() => new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private long Now => _binding.ReadTime().Elapsed;

        // ---- what the run asks for, in its own order

        internal async Task<Foreground.Launch> PresentAsync(long presentBy, long launchUntil, CancellationToken cancellation)
        {
            var dispatched = _dispatchedAt = Now;
            if (!_binding.Run.TryAttachMediaObserver(_attempt, this)) { Abandon(); return null; }
            lock (_gate) _link = _owner.RunLentAsync(_port, TalkAsync, _abort.Token);
            _ = Task.Run(FollowLinkAsync);
            using (cancellation.Register(() => _ready.TrySetResult(false)))
                if (!await _ready.Task.ConfigureAwait(false) || cancellation.IsCancellationRequested || Now >= presentBy) { if (Now >= presentBy) Because("join_timeout"); Stop(); return null; }
            return Foreground.Launch.ForConsole(_attempt, _port.ProcessId, dispatched, launchUntil);
        }

        internal Foreground.Peer ReadPeer()
        {
            lock (_gate)
                return Foreground.Peer.ForConsole(_connection, _port.ProcessId, _connectedAt, _authenticatedAt, trusted: _authenticatedAt != 0, alive: _alive && !_revoked);
        }

        internal async Task<byte[]> ExchangeAsync(byte[] request, CancellationToken cancellation)
        {
            if (!Foreground.TryDecode(request, out var frame)) return null;
            byte[] Reply(Foreground.Kind kind, string payload = null) => Foreground.TryEncode(kind, frame.Nonce, payload, out var wire) ? wire : null;
            switch (frame.Type)
            {
                case Foreground.Kind.Hello: return Reply(Foreground.Kind.HelloAck);
                case Foreground.Kind.Check:
                    lock (_gate)
                    {
                        if (!_alive || _revoked) return null;
                        if (_run == null || _begin != null) return Reply(Foreground.Kind.Visible);
                        return _kx == null ? Reply(Foreground.Kind.Pending) : Reply(Foreground.Kind.Prepared, _kx + " " + _sign);
                    }
                case Foreground.Kind.Prepare:
                    // Nobody at the computer can agree on a lock screen. So this needs the approval that was given in advance.
                    if (frame.Fields.Length == 0) return null;
                    lock (_gate)
                    {
                        if (!_alive || _revoked || _run != null) return null;
                        _run = frame.Nonce;
                        _preparedAt = Now;
                        _approved = true;
                    }
                    return Reply(Foreground.Kind.PrepareAck);
                case Foreground.Kind.Begin: return await BeginAsync(frame, cancellation).ConfigureAwait(false) ? Reply(Foreground.Kind.Begun) : null;
                default: return null;
            }
        }

        private async Task<bool> BeginAsync(Foreground.Frame frame, CancellationToken cancellation)
        {
            var f = frame.Fields;
            var data = new Foreground.BeginData(f[1], f[2], f[3], f[4], long.Parse(f[5], System.Globalization.CultureInfo.InvariantCulture), f[6], f[7], f[8], f[9]);
            lock (_gate)
            {
                if (!_alive || _revoked || !_approved || _kx == null || _begin != null || data.Attempt != _attempt || !_binding.HasVerifiedStopVerifier) return false;
                _leases = new FronteraLeaseCheck(data, _kx, _sign, _binding.StopVerifier, _binding.Console);
                _begin = frame.Nonce;
                _hadMedia = true;
            }
            // QPC first. A delay between the reads may only shorten the peer's time.
            var sampled = FronteraSharedClock.Now;
            var time = _binding.ReadTime();
            var relay = time.Unix;
            if ((_binding.Console && time.RelayStamp == 0) || relay <= 0 || relay >= data.HardExpiryUnixMilliseconds) return false;
            Post(new FronteraControlMessage(Op.Begin)
            {
                RelayMs = (ulong)relay, SampledUs = sampled,
                Run = Bytes(_run), BeginNonce = Bytes(_begin), Session = data.Session, Binding = data.Binding, Authority = data.Authority, HardExpiry = (ulong)data.HardExpiryUnixMilliseconds,
                ViewerOrigin = data.ViewerOrigin, SocketTarget = data.SocketTarget, ControlTicket = data.ControlTicket, MediaTicket = data.MediaTicket,
            });
            using (cancellation.Register(() => _begun.TrySetResult(false))) return await _begun.Task.ConfigureAwait(false);
        }

        private static byte[] Bytes(string hex) => FronteraTunnelProof.TryHex(hex, 16, out var bytes) ? bytes : null;

        public void OnAttemptCommitted(string attempt, string prepareNonce, string beginNonce)
        {
            if (attempt != _attempt) return;
            lock (_gate)
            {
                if (_revoked || prepareNonce != _run || beginNonce != _begin) return;
                _committed = true;
            }
            _ = Task.Run(WatchAsync);
        }

        public void OnDeadlinesChanged(string attempt, string prepareNonce) { if (attempt == _attempt) _watch.Signal(); }

        // Under whatever the run was doing. So this only closes the doors, and everything that takes time follows on its own.
        public void OnAttemptRevoked(FronteraTunnelRunRevocation revocation)
        {
            if (revocation.Attempt != _attempt || (revocation.Connection != null && revocation.Connection != _connection)) return;
            if (revocation.Why != null) Because(revocation.Why);
            lock (_leave)
            {
                lock (_gate)
                {
                    if (_revoked) return;
                    _revoked = true;
                    _stoppedAt = revocation.StoppedAt;
                    _teardown = System.Diagnostics.Stopwatch.StartNew();
                    if (revocation.ClockFaulted) _contradicted = true; // Without a clock nothing was in time.
                    else _teardownOffset = Math.Max(0, Now - _stoppedAt.Elapsed);
                    _permitted = 0;
                    _stamp = default;
                    _grants.Clear();
                }
                Quietly(_screens.End);
            }
            Post(new FronteraControlMessage(Op.Stop) { Reason = 1 });
            _ready.TrySetResult(false);
            _begun.TrySetResult(false);
            _revokedSignal.TrySetResult(true);
            _watch.Signal();
            _ = Task.Run(SettleAsync);
        }

        // ---- talking to the media peer

        private async Task TalkAsync(Stream pipe, CancellationToken cancellation)
        {
            var channel = new FronteraPeerChannel(pipe, _launch, Bytes(_attempt));
            // The run wants to see that this came after the launch, and its clock counts whole milliseconds.
            for (var turn = 0; turn < 20 && Now <= _dispatchedAt; turn++) await Task.Delay(1).ConfigureAwait(false);
            lock (_gate)
            {
                _connectedAt = _authenticatedAt = Now;
                _alive = !_revoked;
                if (_revoked) return;
            }
            Post(new FronteraControlMessage(Op.Open) { Enrollment = (ulong)_binding.Generation, Connection = Bytes(_connection) });
            var sending = Task.Run(() => SendAsync(channel));
            _ready.TrySetResult(true);
            try
            {
                while (await channel.ReceiveAsync().ConfigureAwait(false) is FronteraControlMessage message) Hear(message);
                await sending.ConfigureAwait(false);
            }
            catch (Exception error) { Note("listening: " + error.GetType().Name + " " + error.Message); throw; }
            finally
            {
                lock (_gate)
                {
                    if (!_revoked) Because("internal_error", "peer"); // It has gone while nobody had asked for an end.
                    _alive = false;
                }
                _outgoing.Signal();
                _peerEnded.TrySetResult(false);
                _peerAccount.TrySetResult(false);
            }
        }

        // One thing after another, in the order they were said. A withdrawal overtakes every permit that has not left yet.
        private void Post(FronteraControlMessage message)
        {
            lock (_gate)
            {
                if (_finishing) return;
                if (message.Op == Op.Revoke || message.Op == Op.Stop)
                    for (var node = _queue.First; node != null;)
                    {
                        var next = node.Next;
                        if (node.Value.Op == Op.Permit) _queue.Remove(node);
                        node = next;
                    }
                _queue.AddLast(message);
                _finishing = message.Op == Op.Finish;
            }
            _outgoing.Signal();
        }

        private async Task SendAsync(FronteraPeerChannel channel)
        {
            while (true)
            {
                FronteraControlMessage next = null;
                lock (_gate)
                {
                    if (_queue.First != null) { next = _queue.First.Value; _queue.RemoveFirst(); }
                    else if (!_alive) return;
                }
                if (next == null) { await _outgoing.WaitAsync(Timeout.Infinite).ConfigureAwait(false); continue; }
                try { await channel.SendAsync(next).ConfigureAwait(false); } // What may not be said any more, because the peer has moved on, is not needed either.
                catch (Exception error)
                {
                    Note("sending " + next.Op + ": " + error.GetType().Name);
                    Because("internal_error", "peer");
                    Stop();
                    FronteraTunnelRun.CancelQuietly(_abort); // Also when only this side is wrong. Then the reader would wait for ever.
                    return;
                }
                if (next.Op == Op.Finish) return;
            }
        }

        private void Hear(FronteraControlMessage message)
        {
            switch (message.Op)
            {
                case Op.Keys:
                    lock (_gate) { _kx = Wire.Base64Url(message.ExchangeKey); _sign = Wire.Base64Url(message.SigningKey); }
                    return;
                case Op.Begun:
                    _begun.TrySetResult(FronteraTunnelProof.Hex(message.BeginNonce) == _begin);
                    return;
                case Op.Evidence: HearEvidence(message); return;
                case Op.Granted: HearGrant(message); return;
                case Op.Screen: HearScreen(message); return;
                case Op.Settled: return; // One earlier screen's. The peer keeps that order by itself.
                case Op.Closing:
                    Because(FronteraEndReport.Trigger(message.Trigger), FronteraEndReport.Origin(message.Summary));
                    lock (_gate)
                    {
                        _numbers = message.Summary;
                        _peerStoppedAt = message.Until;
                        if (message.Until > FronteraSharedClock.Now) _contradicted = true;
                    }
                    Stop();
                    return; // It has stopped, whoever wanted that. The helpers are shut out before this returns.
                case Op.Account:
                    lock (_gate)
                    {
                        if (message.Generation != _generation) _contradicted = true; // About another screen than the last one that it announced.
                        _peerClean = message.Complete && !_contradicted;
                    }
                    _peerAccount.TrySetResult(_peerClean);
                    return;
                case Op.Ended:
                    Stop();
                    lock (_gate) _ended = message;
                    _peerEnded.TrySetResult(true);
                    return;
            }
        }

        private void HearEvidence(FronteraControlMessage message)
        {
            var kind = (FronteraStopEvidenceKind)(message.Kind - 1);
            if (kind == FronteraStopEvidenceKind.Manifest) { if (!_leases.TryManifest(message.Envelope)) { Because("invalid_manifest"); Stop(); return; } }
            else
            {
                // The relay has ended it, and the peer's own word about why is on its way.
                var terminal = kind == FronteraStopEvidenceKind.Ended ? _leases.Terminal(message.Envelope) : null;
                lock (_gate) { _relayEnded = true; _terminal = terminal ?? _terminal; }
                Stop(); // The run has to know that before it can weigh the proof.
            }
            var frame = FronteraStopEvidenceFrame.FromPeer(_attempt, _run, _begin, kind, message.Envelope);
            var taken = frame != null && _binding.Run.ReceiveStopProofEvidence(Identity, frame);
            if (!taken && kind == FronteraStopEvidenceKind.Manifest) { Because("invalid_manifest"); Stop(); } // Without it no later Stop could be confirmed.
        }

        private FronteraStopProofIdentity Identity => new FronteraStopProofIdentity(_binding.Generation, _attempt, _run, _connection);

        private void HearGrant(FronteraControlMessage message)
        {
            lock (_gate)
            {
                if (_revoked) return;
                if (_grants.Count < 8) _grants.Enqueue(message);
                else _faulted = true;
            }
            // The watch takes them in order. The peer can be faster than the run's own answer to BEGIN, and that one comes first.
            if (_faulted) { Because("protocol_error"); Stop(); } else _watch.Signal();
        }

        private bool Grant(FronteraControlMessage message)
        {
            var time = _binding.ReadTime();
            if (!_leases.TryGrant(message, time.Unix, FronteraSharedClock.Now, out var left)) return false;
            if (!_binding.Run.ReceiveTransportGrant(_run, (long)message.Sequence, time.Elapsed - _preparedAt, time.Unix + left, left)) return false;
            lock (_gate) _grant = (long)message.Sequence;
            return true;
        }

        // The peer names the screen that counts now. Only then does the helper get leave to look at it. A name that was on its way
        // while Windows changed, or while there was any doubt, belongs to nothing any more, also when everything looks the same again.
        private void HearScreen(FronteraControlMessage message)
        {
            bool faulted;
            lock (_leave)
            {
                lock (_gate)
                {
                    // Switches count up. Each one is followed by at most one screen, and those count up as well.
                    faulted = message.Mapping == 0 ? message.Generation <= _generation
                        : message.Generation != _generation || _mapped || message.Mapping <= _mapping || message.Version == 0 || message.Version > _version;
                    _stamp = default;
                    _generation = message.Generation;
                    _mapped = message.Mapping != 0;
                    if (_mapped)
                    {
                        _mapping = message.Mapping;
                        if (!faulted && _permitted != 0 && message.Version >= _since) _stamp = new FronteraScreenStamp(message.Generation, message.Mapping);
                    }
                }
                Quietly(_screens.Revoke);
            }
            if (faulted) { Because("protocol_error"); Stop(); return; }
            _watch.Signal(); // Lets the helper look, if the screen is still the one that Windows shows.
        }

        // ---- what Windows shows, again and again

        private async Task WatchAsync()
        {
            while (true)
            {
                while (true)
                {
                    FronteraControlMessage grant;
                    lock (_gate)
                    {
                        if (_revoked) return;
                        if (_grants.Count == 0) break;
                        grant = _grants.Dequeue();
                    }
                    if (!Grant(grant)) { Because("invalid_lease"); Stop(); return; }
                }
                try { if (!Watch()) { Stop(); return; } }
                catch (Exception) { Because("internal_error"); Stop(); return; }
                await _watch.WaitAsync(PaceMs).ConfigureAwait(false);
            }
        }

        // False ends the attempt.
        private bool Watch()
        {
            var gone = _screens.TakeGoneHelper();
            if (gone.Number != 0) Post(new FronteraControlMessage(Op.HelperGone) { Helper = gone.Number, Planned = gone.Planned });
            var helper = _screens.TakeHelper();
            if (helper != null) Post(new FronteraControlMessage(Op.Helper) { Helper = helper.Number, Process = helper.Process, Section = helper.Section, Size = helper.Size, Channel = helper.Channel, Link = helper.Link });

            var changes = Interlocked.Read(ref _changes);
            var look = _screens.Look();
            if (look?.Disposition == FronteraObservationDisposition.End)
            {
                BecauseOfTheScreens(FronteraEndReport.Trigger(look.Reason));
                return false;
            }
            var shared = FronteraSharedClock.Now; // Before the other clock, see At.
            var now = Now;
            long grant;
            lock (_gate) grant = _grant;
            var limits = grant == 0 ? null : _binding.Run.ReadTransportDeadlines(_run, grant);
            var current = look?.Disposition == FronteraObservationDisposition.Current && look.At <= now && now - look.At < FronteraConsoleObserver.StaleMs && limits.HasValue && limits.Value.Until > now;
            if (!current)
            {
                Withdraw();
                if (!limits.HasValue || limits.Value.Until <= now) return true;
                lock (_leave)
                {
                    FronteraControlMessage waiting;
                    lock (_gate)
                    {
                        if (_revoked) return true;
                        // Nothing may be seen, but the attempt itself goes on. The peer has to hear that, or it would end with its last permit.
                        waiting = new FronteraControlMessage(Op.Permit) { Version = ++_version, SeenAt = shared, Until = FronteraSharedClock.At(shared, now, limits.Value.Until), View = false, Control = false, Seen = default };
                        // Who is signed in is known apart from what may be seen. The peer follows the first person who signs in, and has to hear that.
                        if (look != null && look.At <= now && now - look.At < FronteraConsoleObserver.StaleMs && look.Seen.Session != 0 && look.Seen.Verified)
                        {
                            waiting.Seen = look.Seen;
                            waiting.SeenAt = FronteraSharedClock.At(shared, now, look.At);
                        }
                    }
                    _screens.Compare(limits.Value.Until);
                    Post(waiting);
                }
                return true;
            }

            // Typing comes with the same approval as looking, for as long as both signed leases last, on a screen where Stop works. The
            // helper hears from here who the technician is, and never from the media peer.
            var input = default(FronteraInputAuthority);
            if (look.Seen.Kind <= FronteraScreenKind.Ordinary && FronteraConsoleContract.CoverageAllows(look.Seen.Kind, look.Seen.Coverage) && MayType(look))
                input = new FronteraInputAuthority(true, _leases.ManifestDigest, _leases.ViewerSign);
            bool more;
            lock (_gate) more = _permitted != 0 && !_controlled && input.Control && look.Seen.Equals(_seen);
            if (more)
            {
                // Nobody types on a screen that was only for looking. It ends, and the same one begins anew with a picture that the
                // technician has to see first.
                Withdraw();
                _watch.Signal();
                return true;
            }

            FronteraControlMessage permit;
            FronteraScreenStamp stamp;
            lock (_leave)
            {
                lock (_gate)
                {
                    if (_revoked || Interlocked.Read(ref _changes) != changes) return true; // The next look is already on its way.
                    var unbroken = _permitted != 0 && look.Seen.Equals(_seen);
                    _permitted = ++_version;
                    _controlled = input.Control;
                    if (!unbroken) _since = _version;
                    if (!unbroken) _stamp = default; // Another screen, or the same one after a gap. The peer has to announce it first.
                    _seen = look.Seen;
                    stamp = _stamp;
                    permit = new FronteraControlMessage(Op.Permit)
                    {
                        Version = _version, SeenAt = FronteraSharedClock.At(shared, now, look.At), Until = FronteraSharedClock.At(shared, now, limits.Value.Until), View = true, Control = input.Control, Seen = look.Seen,
                    };
                }
                if (stamp.Mapping != 0) _screens.Permit(stamp, look, limits.Value.Until, input);
                else
                {
                    _screens.Revoke();
                    _screens.Compare(limits.Value.Until);
                }
                Post(permit);
            }
            return true;
        }

        // Whether anybody may type now. Something that is still open, from an earlier attempt or from an earlier helper of this one,
        // takes only that away. It is over once a helper has seen that nothing is down. That is written down before anybody types.
        private bool MayType(FronteraScreenLook look)
        {
            if (_recovery == null || look.KeysOpen) return false;
            if (_mayType) return true;
            if (_recovery.Open != 0 && (!look.KeysClear || !Settle(look))) return false;
            return _mayType = _recovery.Begin(_attempt, look.Seen.Session, look.Logon);
        }

        private bool Settle(FronteraScreenLook look)
        {
            if (!_recovery.Damaged) return _recovery.Recover(_openBefore, look.Seen.Session, look.Logon, look.Sessions);
            var replaced = _recovery.Replace(_attempt, look.Seen.Session, look.Logon, look.Sessions);
            _openBefore = _recovery.Open; // When the file could be read after all, the next look is about what it says.
            return replaced;
        }

        private void Withdraw()
        {
            lock (_leave)
            {
                ulong version;
                lock (_gate)
                {
                    _stamp = default;
                    version = _permitted;
                    _permitted = 0;
                }
                Quietly(_screens.Revoke);
                if (version != 0) Post(new FronteraControlMessage(Op.Revoke) { Version = version });
            }
        }

        // ---- the end

        // Right before whatever ends the attempt. Only the first one counts.
        private void Because(string trigger, string origin = "agent")
        {
            lock (_gate)
            {
                if (_trigger != null) return;
                _trigger = trigger;
                _origin = origin;
            }
        }

        // What the panel says comes from the helper. Everything else about Windows is what this Agent has seen itself.
        private void BecauseOfTheScreens(string otherwise)
        {
            var why = _screens.Why ?? otherwise;
            Because(why, why.StartsWith("panel_", StringComparison.Ordinal) ? "helper" : "agent");
        }

        private void LocalStop()
        {
            BecauseOfTheScreens(FronteraEndReport.Unknown);
            Stop();
        }

        // Ends the run's attempt, which answers with OnAttemptRevoked.
        private void Stop()
        {
            string run;
            lock (_gate) run = _run;
            if (run == null || !_binding.Run.StopScoped(_binding.Generation, _attempt, run, _connection)) _ready.TrySetResult(false);
        }

        private async Task FollowLinkAsync()
        {
            try
            {
                if (await _ready.Task.ConfigureAwait(false)) _screens.Start(_port.ProcessId, _watch.Signal, Doubted, LocalStop);
            }
            catch (Exception) { Because("internal_error"); Stop(); }
            FronteraPeerResult result = null;
            try { result = await _link.ConfigureAwait(false); }
            catch (Exception) { /* It is followed to its end below. */ }
            lock (_gate)
            {
                _alive = false;
                if (!_revoked) Because("internal_error", "peer"); // It never came as far as talking.
            }
            _ready.TrySetResult(false);
            _begun.TrySetResult(false);
            Stop(); // The run hears it here when the peer went first.
            await _owner.Gone.ConfigureAwait(false); // However long Windows takes. The next attempt waits for this too.
            await Task.WhenAny(_revokedSignal.Task, Task.Delay(FinishMs)).ConfigureAwait(false);
            if (_revokedSignal.Task.IsCompleted) await _drained.Task.ConfigureAwait(false);
            Quietly(_screens.Dispose);
            var nothingHeld = await _screens.Gone.ConfigureAwait(false); // However long that takes as well. Nothing of this attempt is left then.
            Release(result, nothingHeld && InTime(_screens.KeysAccountedAt));
        }

        // The helpers had to answer within our own limit. But the peer can have stopped before us and have said so only after they had
        // answered, and everything counts from the first Stop. By now its word is here, or it never comes.
        private bool InTime(ulong accounted) { lock (_gate) return _peerStoppedAt == 0 || accounted <= _peerStoppedAt + SettleMs * 1000UL; }

        // What is left of a limit that began with the Stop. Never asks the run's clock, which may be the thing that failed.
        private int Left(int budget)
        {
            ulong peer;
            lock (_gate) peer = _peerStoppedAt;
            var since = _teardownOffset + _teardown.ElapsedMilliseconds;
            var shared = FronteraSharedClock.Now;
            if (peer != 0 && shared > peer) since = Math.Max(since, (long)((shared - peer) / 1000));
            return (int)Math.Max(0, budget - since);
        }

        // After a Stop. What the helpers say and what the peer says are asked for separately. The peer may sign that the Stop was
        // clean only once both have let go, because the relay tells the technician what it hears from the peer.
        private async Task SettleAsync()
        {
            var helpers = default(FronteraTunnelRunDrain);
            var clean = false;
            var hadMedia = HadMedia;
            try
            {
                var asked = _screens.SettleAsync(FronteraTunnelRunClock.Add(_stoppedAt.Elapsed, _teardownOffset + _teardown.ElapsedMilliseconds + Left(SettleMs))); // Earlier when the peer stopped first.
                var peer = hadMedia ? _peerAccount.Task : Task.FromResult(true);
                await Task.WhenAny(Task.WhenAll(asked, peer), Task.Delay(Left(SettleMs))).ConfigureAwait(false);
                if (asked.Status == TaskStatus.RanToCompletion) helpers = asked.Result;
                clean = peer.Status == TaskStatus.RanToCompletion && peer.Result;
            }
            catch (Exception) { /* Whatever did not answer did not settle. */ }
            var drain = new FronteraTunnelRunDrain(helpers.WorkSettled && clean, helpers.HeldInputsReleased, helpers.BuffersReturned);
            uint generation;
            lock (_gate) generation = _generation;
            if (hadMedia)
            {
                var recorded = _binding.Run.RecordStopProofSettlement(Identity, _begin, _binding.ReadTime(), drain);
                // Written down is not enough. The one who judges the Stop has to call it in time as well.
                var judged = recorded ? _binding.Run.ReadStopProof(Identity, _begin) : null;
                var timely = judged.HasValue && judged.Value.TimelyDrain && !judged.Value.Uncertain;
                if (_peerAccount.Task.IsCompleted) Post(new FronteraControlMessage(Op.Release) { Generation = generation, Complete = drain.Confirmed && timely && Left(SettleMs) > 0 });
            }
            _drained.TrySetResult(drain);

            if (hadMedia) await ObserveAsync().ConfigureAwait(false);
            Post(new FronteraControlMessage(Op.Finish));
            // A peer that does not finish by itself is ended. That confirms nothing.
            if (_link != null && await Task.WhenAny(_link, Task.Delay(FinishMs + FronteraPeerOwner.SettleMs)).ConfigureAwait(false) != _link) FronteraTunnelRun.CancelQuietly(_abort);
        }

        // Keeps listening for the relay's signed end, also when the run has stopped waiting.
        private async Task ObserveAsync()
        {
            await Task.WhenAny(_peerEnded.Task, Task.Delay(Left(ObserveMs))).ConfigureAwait(false);
            while (Left(ObserveMs) > 0) // The signature is checked on another thread.
            {
                var proof = _binding.Run.ReadStopProof(Identity, _begin);
                if (!proof.HasValue || proof.Value.Confirmed || proof.Value.SignedTerminal.HasValue || (proof.Value.Uncertain && _peerEnded.Task.IsCompleted)) break;
                await Task.Delay(10).ConfigureAwait(false);
            }
            // Three have to agree, and none of them speaks for another: the relay's signature as we checked it, the peer's account and
            // the peer's own state at the end. A single contradiction is enough.
            var result = _binding.Run.ReadStopProof(Identity, _begin);
            var signed = result?.Confirmed == true;
            lock (_gate)
            {
                End = $"signed {signed}, terminal {result?.SignedTerminal}, uncertain {result?.Uncertain}, drained {result?.TimelyDrain}, recorded {result?.StopNoticeRecorded}, peer {_peerClean}, contradicted {_contradicted}, "
                    + (_ended == null ? "no end" : $"end {_ended.Why} signed {_ended.Signed} confirmed {_ended.Confirmed}") + $", {_teardownOffset + _teardown.ElapsedMilliseconds} ms";
                Confirmed = signed && !_contradicted && _peerClean && _ended != null && _ended.Signed && _ended.Confirmed && !_ended.Expired
                    && _ended.Why == "stop_confirmed" && _ended.Wall == (ulong)result.Value.SignedEndedUnix; // The same end, not only one like it.
            }
        }

        internal async Task<FronteraTunnelRunDrain> DrainAsync(long until, CancellationToken cancellation)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (!_drained.Task.IsCompleted && !cancellation.IsCancellationRequested && Now < until && clock.ElapsedMilliseconds < ObserveMs)
                await Task.WhenAny(_drained.Task, Task.Delay(20)).ConfigureAwait(false);
            return _drained.Task.IsCompleted ? _drained.Task.Result : default;
        }

        private void Release(FronteraPeerResult result, bool nothingHeld)
        {
            if (result?.Phase != FronteraPeerPhase.Closed) Confirmed = false;
            End += $", link {result?.Phase} {result?.Failure} after {result?.ElapsedMs} ms{_trouble}";
            bool hadMedia;
            lock (_gate) hadMedia = _hadMedia;
            if (nothingHeld) _recovery?.End(_attempt); // Every helper has accounted for what it typed. Nothing less counts.
            else _recovery?.Leave(_attempt); // The next attempt has to see for itself that nothing is down. It holds up nothing else.
            if (hadMedia && !Confirmed) _binding.Run.RetireUnconfirmed(_binding.Generation, _attempt); // While the run still waits for this attempt.
            if (hadMedia) _binding.Run.DisposeStopProof(Identity, _begin);
            _binding.Run.DetachMediaObserver(this);
            _binding.Run.RecordHostExit(_binding.Generation, _attempt, hadMedia, everythingGone: true); // See where this is called: every process has ended.
            MakeReport(); // Before another session can begin, because that writes down its own keys.
            _completed.TrySetResult(true);
            Quietly(_binding.WakeScheduler);
        }

        private void Abandon()
        {
            _abandoned = true;
            Quietly(_port.Dispose);
            Quietly(_screens.Dispose);
            MakeReport();
            _completed.TrySetResult(true);
        }

        private static void Quietly(Action action)
        {
            try { action(); }
            catch (Exception) { /* One part that fails to close never keeps the others open. */ }
        }
    }
}
