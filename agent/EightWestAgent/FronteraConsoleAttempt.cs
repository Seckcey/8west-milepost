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
        internal readonly long At; // When Windows was looked at. Saying it again makes nothing younger.

        internal FronteraScreenLook(FronteraObservationDisposition disposition, FronteraConsoleObservation seen, long at)
        {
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

        internal FronteraScreenHelper(uint number, uint process, ulong section, uint size, ulong channel)
        {
            Number = number;
            Process = process;
            Section = section;
            Size = size;
            Channel = channel;
        }
    }

    // The Windows side of one attempt: the facts, and the helpers that take the pictures. A helper gets its permission from here
    // and never from the media peer. Every call returns at once, except the last one.
    internal interface IFronteraConsoleScreens : IDisposable
    {
        /// <param name="peer">The verified media peer that a helper shares its pictures with.</param>
        /// <param name="changed">Called whenever something is new or in doubt, from any thread.</param>
        void Start(uint peer, Action changed);
        // Null when nothing can be said. The caller checks the age.
        FronteraScreenLook Look();
        // Once for each helper.
        FronteraScreenHelper TakeHelper();
        // A helper that has ended for certain, or zero. Once for each.
        uint TakeGone();
        // Lets the helper in this observation look at exactly this screen until then, and no other helper at anything.
        void Permit(FronteraScreenStamp stamp, FronteraConsoleObservation seen, long until);
        // Nobody may look at anything. Works at once.
        void Revoke();
        // What the helpers themselves say after the last revocation: keys released and memory given back. Not what the peer says.
        Task<FronteraTunnelRunDrain> SettleAsync(long until);
    }

    // The Agent's half of one attempt that follows the Windows screen. The run keeps its own steps and limits, and this answers
    // them: it starts the media peer, hands over the bootstrap, says what is allowed for a quarter of a second at a time, checks
    // every grant, and after a Stop collects who gave back what. No picture and nothing typed ever comes here.
    internal sealed class FronteraConsoleAttempt : IFronteraTunnelRunMediaObserver
    {
        internal const int SettleMs = 2500, ObserveMs = 8000, PaceMs = 100, FinishMs = 1500;
        private const int KeptPermits = 64;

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
        private readonly Queue<KeyValuePair<long, FronteraControlMessage>> _grants = new Queue<KeyValuePair<long, FronteraControlMessage>>(); // With the time they came.
        private readonly Dictionary<ulong, FronteraConsoleObservation> _permits = new Dictionary<ulong, FronteraConsoleObservation>();
        private readonly TaskCompletionSource<bool> _ready = Signal(), _begun = Signal(), _peerSettled = Signal(), _peerEnded = Signal(), _revokedSignal = Signal(), _completed = Signal();
        private readonly TaskCompletionSource<FronteraTunnelRunDrain> _drained = new TaskCompletionSource<FronteraTunnelRunDrain>(TaskCreationOptions.RunContinuationsAsynchronously);

        private FronteraLeaseCheck _leases;
        private Task<FronteraPeerResult> _link;
        private string _kx, _sign, _run, _begin;
        private long _connectedAt, _authenticatedAt, _preparedAt, _grant;
        private FronteraTunnelRunTime _stoppedAt;
        private bool _alive, _approved, _revoked, _finishing, _faulted, _hadMedia;
        private ulong _version, _permitted; // The last one sent, and the one that holds now or zero.
        private FronteraConsoleObservation _seen;
        private uint _generation;
        private FronteraScreenStamp _stamp; // The screen that a helper may look at. No mapping while there is none.
        private bool _peerClean;

        internal FronteraConsoleAttempt(string attempt, FronteraForegroundEpochBinding binding, Func<byte[], IFronteraPeerPort> port, IFronteraConsoleScreens screens, FronteraPeerGate gate)
        {
            _attempt = attempt;
            _binding = binding;
            _screens = screens;
            _port = port(_launch);
            _owner = new FronteraPeerOwner(_launch, gate);
        }

        internal string Attempt => _attempt;
        internal FronteraForegroundEpochBinding Binding => _binding;
        internal bool HadMedia { get { lock (_gate) return _hadMedia; } }
        internal bool Confirmed { get; private set; } // Read after Completion.
        // Everything of this attempt has ended, its process too.
        internal Task Completion => _completed.Task;

        // Windows changed something. Nothing that was allowed before counts from here on.
        internal void ScreenChanged()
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
            var dispatched = Now;
            if (!_binding.Run.TryAttachMediaObserver(_attempt, this)) { Abandon(); return null; }
            lock (_gate) _link = _owner.RunLentAsync(_port, TalkAsync, _abort.Token);
            _ = Task.Run(FollowLinkAsync);
            using (cancellation.Register(() => _ready.TrySetResult(false)))
                if (!await _ready.Task.ConfigureAwait(false) || cancellation.IsCancellationRequested || Now >= presentBy) { Stop(); return null; }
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
                _leases = new FronteraLeaseCheck(data, _kx, _sign, _binding.StopVerifier);
                _begin = frame.Nonce;
                _hadMedia = true;
            }
            Post(new FronteraControlMessage(Op.Begin)
            {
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
            }
            _ = Task.Run(WatchAsync);
        }

        public void OnDeadlinesChanged(string attempt, string prepareNonce) { if (attempt == _attempt) _watch.Signal(); }

        // Under whatever the run was doing. So this only closes the doors, and everything that takes time follows on its own.
        public void OnAttemptRevoked(FronteraTunnelRunRevocation revocation)
        {
            if (revocation.Attempt != _attempt || (revocation.Connection != null && revocation.Connection != _connection)) return;
            lock (_leave)
            {
                lock (_gate)
                {
                    if (_revoked) return;
                    _revoked = true;
                    _stoppedAt = revocation.StoppedAt;
                    _permitted = 0;
                    _stamp = default;
                    _grants.Clear();
                }
                Quietly(_screens.Revoke);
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
            lock (_gate)
            {
                _connectedAt = Now;
                _authenticatedAt = FronteraTunnelRunClock.Add(_connectedAt, 0);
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
            finally
            {
                lock (_gate) _alive = false;
                _outgoing.Signal();
                _peerEnded.TrySetResult(false);
                _peerSettled.TrySetResult(false);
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
                catch (Exception)
                {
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
                case Op.Settled:
                    // All kinds at once is the peer's own last account. Anything before that is one screen's.
                    if (message.Kinds == 15) { _peerClean = message.Complete; _peerSettled.TrySetResult(message.Complete); }
                    return;
                case Op.Ended:
                    Stop();
                    _peerEnded.TrySetResult(true);
                    return;
            }
        }

        private void HearEvidence(FronteraControlMessage message)
        {
            var kind = (FronteraStopEvidenceKind)(message.Kind - 1);
            if (kind == FronteraStopEvidenceKind.Manifest) { if (!_leases.TryManifest(message.Envelope)) { Stop(); return; } }
            else Stop(); // The relay has ended it. The run has to know that before it can weigh the proof.
            var frame = FronteraStopEvidenceFrame.FromPeer(_attempt, _run, _begin, kind, message.Envelope);
            if (frame != null) _binding.Run.ReceiveStopProofEvidence(Identity, frame);
        }

        private FronteraStopProofIdentity Identity => new FronteraStopProofIdentity(_binding.Generation, _attempt, _run, _connection);

        private void HearGrant(FronteraControlMessage message)
        {
            var now = Now;
            lock (_gate)
            {
                if (_revoked) return;
                if (_grants.Count < 8) _grants.Enqueue(new KeyValuePair<long, FronteraControlMessage>(now, message));
                else _faulted = true;
            }
            // The watch takes them in order. The peer can be faster than the run's own answer to BEGIN, and that one comes first.
            if (_faulted) Stop(); else _watch.Signal();
        }

        private bool Grant(FronteraControlMessage message, long receivedAt)
        {
            var time = _binding.ReadTime();
            if (!_leases.TryGrant(message, time.Unix - (time.Elapsed - receivedAt), out var left)) return false;
            if (!_binding.Run.ReceiveTransportGrant(_run, (long)message.Sequence, receivedAt - _preparedAt, time.Unix - (time.Elapsed - receivedAt) + left, left)) return false;
            lock (_gate) _grant = (long)message.Sequence;
            return true;
        }

        // The peer names the screen that counts now. Only then does the helper get leave to look at it.
        private void HearScreen(FronteraControlMessage message)
        {
            FronteraConsoleObservation seen;
            lock (_leave)
            {
                lock (_gate)
                {
                    if (message.Generation < _generation || (message.Mapping != 0 && message.Generation != _generation)) _faulted = true;
                    _generation = message.Generation;
                    _stamp = default;
                    if (message.Mapping != 0 && !_permits.ContainsKey(message.Version)) _faulted = true;
                    seen = message.Mapping != 0 && !_faulted ? _permits[message.Version] : default;
                    if (!_faulted && message.Mapping != 0 && _permitted != 0 && seen.Equals(_seen)) _stamp = new FronteraScreenStamp(message.Generation, message.Mapping);
                }
                Quietly(_screens.Revoke);
            }
            if (_faulted) { Stop(); return; }
            _watch.Signal(); // Lets the helper look, if the screen is still the one that Windows shows.
        }

        // ---- what Windows shows, again and again

        private async Task WatchAsync()
        {
            while (true)
            {
                while (true)
                {
                    KeyValuePair<long, FronteraControlMessage> grant;
                    lock (_gate)
                    {
                        if (_revoked) return;
                        if (_grants.Count == 0) break;
                        grant = _grants.Dequeue();
                    }
                    if (!Grant(grant.Value, grant.Key)) { Stop(); return; }
                }
                try { if (!Watch()) { Stop(); return; } }
                catch (Exception) { Stop(); return; }
                await _watch.WaitAsync(PaceMs).ConfigureAwait(false);
            }
        }

        // False ends the attempt.
        private bool Watch()
        {
            var gone = _screens.TakeGone();
            if (gone != 0) Post(new FronteraControlMessage(Op.HelperGone) { Helper = gone });
            var helper = _screens.TakeHelper();
            if (helper != null) Post(new FronteraControlMessage(Op.Helper) { Helper = helper.Number, Process = helper.Process, Section = helper.Section, Size = helper.Size, Channel = helper.Channel });

            var changes = Interlocked.Read(ref _changes);
            var look = _screens.Look();
            if (look?.Disposition == FronteraObservationDisposition.End) return false;
            var now = Now;
            long grant;
            lock (_gate) grant = _grant;
            var limits = grant == 0 ? null : _binding.Run.ReadTransportDeadlines(_run, grant);
            var current = look?.Disposition == FronteraObservationDisposition.Current && look.At <= now && now - look.At < FronteraConsoleObserver.StaleMs && limits.HasValue && limits.Value.Until > now;
            if (!current) { Withdraw(); return true; }

            var until = Math.Min(FronteraTunnelRunClock.Add(look.At, FronteraConsoleObserver.StaleMs), limits.Value.Until);
            FronteraControlMessage permit;
            FronteraScreenStamp stamp;
            lock (_leave)
            {
                lock (_gate)
                {
                    if (_revoked || Interlocked.Read(ref _changes) != changes) return true; // The next look is already on its way.
                    if (_permitted != 0 && !look.Seen.Equals(_seen)) _stamp = default; // Another screen. The peer has to announce it first.
                    _seen = look.Seen;
                    _permitted = ++_version;
                    _permits[_version] = look.Seen;
                    if (_version > KeptPermits) _permits.Remove(_version - KeptPermits);
                    stamp = _stamp;
                    permit = new FronteraControlMessage(Op.Permit)
                    {
                        Version = _version, AgeMs = (uint)(now - look.At), ValidMs = (uint)Math.Min(limits.Value.Until - now, uint.MaxValue), View = true, Control = false, Seen = look.Seen,
                    };
                }
                if (stamp.Mapping != 0) _screens.Permit(stamp, look.Seen, until);
                else _screens.Revoke();
                Post(permit);
            }
            return true;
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
                if (await _ready.Task.ConfigureAwait(false)) _screens.Start(_port.ProcessId, _watch.Signal);
            }
            catch (Exception) { Stop(); }
            FronteraPeerResult result = null;
            try { result = await _link.ConfigureAwait(false); }
            catch (Exception) { /* It is followed to its end below. */ }
            lock (_gate) _alive = false;
            _ready.TrySetResult(false);
            _begun.TrySetResult(false);
            Stop(); // The run hears it here when the peer went first.
            await _owner.Gone.ConfigureAwait(false); // However long Windows takes. The next attempt waits for this too.
            await Task.WhenAny(_revokedSignal.Task, Task.Delay(FinishMs)).ConfigureAwait(false);
            if (_revokedSignal.Task.IsCompleted) await _drained.Task.ConfigureAwait(false);
            Release(result);
        }

        // After a Stop. What the helpers say and what the peer says are asked for separately, and both count.
        private async Task SettleAsync()
        {
            var until = FronteraTunnelRunClock.Add(_stoppedAt.Elapsed, SettleMs);
            var helpers = default(FronteraTunnelRunDrain);
            var clean = false;
            try
            {
                var asked = _screens.SettleAsync(until);
                var peer = HadMedia ? _peerSettled.Task : Task.FromResult(true);
                await WithinAsync(Task.WhenAll(asked, peer), until).ConfigureAwait(false);
                if (asked.Status == TaskStatus.RanToCompletion) helpers = asked.Result;
                clean = peer.Status == TaskStatus.RanToCompletion && peer.Result;
            }
            catch (Exception) { /* Whatever did not answer did not settle. */ }
            var drain = new FronteraTunnelRunDrain(helpers.WorkSettled && clean, helpers.HeldInputsReleased, helpers.BuffersReturned);
            var hadMedia = HadMedia;
            if (hadMedia) _binding.Run.RecordStopProofSettlement(Identity, _begin, _binding.ReadTime(), drain);
            _drained.TrySetResult(drain);

            if (hadMedia) await ObserveAsync().ConfigureAwait(false);
            Post(new FronteraControlMessage(Op.Finish));
            // A peer that does not finish by itself is ended. That confirms nothing.
            if (_link != null && await Task.WhenAny(_link, Task.Delay(FinishMs + FronteraPeerOwner.SettleMs)).ConfigureAwait(false) != _link) FronteraTunnelRun.CancelQuietly(_abort);
        }

        // Keeps listening for the relay's signed end, also when the run has stopped waiting.
        private async Task ObserveAsync()
        {
            var until = FronteraTunnelRunClock.Add(_stoppedAt.Elapsed, ObserveMs);
            await WithinAsync(_peerEnded.Task, until).ConfigureAwait(false);
            while (Now < until) // The signature is checked on another thread.
            {
                var proof = _binding.Run.ReadStopProof(Identity, _begin);
                if (!proof.HasValue || proof.Value.Confirmed || proof.Value.SignedTerminal.HasValue || (proof.Value.Uncertain && _peerEnded.Task.IsCompleted)) break;
                await Task.Delay(10).ConfigureAwait(false);
            }
            Confirmed = _binding.Run.ReadStopProof(Identity, _begin)?.Confirmed == true && _peerClean;
        }

        private async Task WithinAsync(Task task, long until)
        {
            while (!task.IsCompleted && Now < until)
                await Task.WhenAny(task, Task.Delay((int)Math.Max(1, Math.Min(50, until - Now)))).ConfigureAwait(false);
        }

        internal async Task<FronteraTunnelRunDrain> DrainAsync(long until, CancellationToken cancellation)
        {
            using (cancellation.Register(_outgoing.Signal))
                while (!_drained.Task.IsCompleted && !cancellation.IsCancellationRequested && Now < until)
                    await Task.WhenAny(_drained.Task, Task.Delay((int)Math.Max(1, Math.Min(50, until - Now)))).ConfigureAwait(false);
            return _drained.Task.IsCompleted ? _drained.Task.Result : default;
        }

        private void Release(FronteraPeerResult result)
        {
            Quietly(_screens.Dispose);
            if (result?.Phase != FronteraPeerPhase.Closed) Confirmed = false;
            bool hadMedia;
            lock (_gate) hadMedia = _hadMedia;
            if (hadMedia) _binding.Run.DisposeStopProof(Identity, _begin);
            _binding.Run.DetachMediaObserver(this);
            _binding.Run.RecordHostExit(_binding.Generation, _attempt, hadMedia);
            _completed.TrySetResult(true);
            Quietly(_binding.WakeScheduler);
        }

        private void Abandon()
        {
            Quietly(_port.Dispose);
            Quietly(_screens.Dispose);
            _completed.TrySetResult(true);
        }

        private static void Quietly(Action action)
        {
            try { action(); }
            catch (Exception) { /* One part that fails to close never keeps the others open. */ }
        }
    }
}
