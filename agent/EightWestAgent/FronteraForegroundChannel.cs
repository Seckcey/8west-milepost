using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;
using Foreground = EightWest.Agent.FronteraTunnelForeground;

namespace EightWest.Agent
{
    internal enum FronteraMediaWriteStatus
    {
        Sent,
        Suppressed,
        Ambiguous,
    }

    internal readonly struct FronteraMediaStage
    {
        internal readonly FronteraMediaScope Scope;
        internal readonly byte[] Frame;
        internal readonly long? Until;

        internal FronteraMediaStage(FronteraMediaScope scope, byte[] frame, long? until = null)
        {
            Scope = scope;
            Frame = frame;
            Until = until;
        }

        internal static bool TryCreate(FronteraTunnelRunStagingDeadlines staging, long qpcMs, out FronteraMediaStage stage)
        {
            stage = default;
            if (!FronteraMediaProtocol.TryEncodeStage(staging, qpcMs, out var frame)) return false;
            stage = new FronteraMediaStage(new FronteraMediaScope(staging.Attempt, staging.Bounds.Run, staging.BeginNonce),
                frame, staging.Until);
            return true;
        }
    }

    internal sealed class FronteraMediaCallbacks
    {
        internal Func<string, string, FronteraMediaStage?> BuildStage { get; }
        internal Action<FronteraMediaHelperMessage> ReceiveMessage { get; }
        internal Action OnWriteAmbiguity { get; }

        internal FronteraMediaCallbacks(
            Func<string, string, FronteraMediaStage?> buildStage,
            Action<FronteraMediaHelperMessage> receiveMessage,
            Action onWriteAmbiguity = null)
        {
            BuildStage = buildStage ?? throw new ArgumentNullException(nameof(buildStage));
            ReceiveMessage = receiveMessage ?? throw new ArgumentNullException(nameof(receiveMessage));
            OnWriteAmbiguity = onWriteAmbiguity;
        }
    }

    internal sealed class FronteraForegroundChannel : IDisposable
    {
        private static readonly int MaxFrame = Math.Max(Foreground.MaximumFrame, FronteraMediaProtocol.MaxFrameBytes);
        private static readonly byte[] MediaPrefixBytes = Encoding.ASCII.GetBytes(FronteraMediaProtocol.Prefix);

        private sealed class WriteWaiter
        {
            internal readonly TaskCompletionSource<bool> Ready = Signal<bool>();
            internal LinkedListNode<WriteWaiter> Node;
        }

        private enum WriteDispatchKind
        {
            LiveExchange,
            LiveCheck,
            LiveBegin,
            LiveActive,
            Revoke,
            StopAck,
        }

        private readonly struct WriteDispatch
        {
            internal readonly WriteDispatchKind Kind;
            internal readonly TaskCompletionSource<byte[]> ExpectedReply;
            internal readonly FronteraMediaScope Scope;
            internal readonly string StopNonce;

            private WriteDispatch(WriteDispatchKind kind, TaskCompletionSource<byte[]> expectedReply = null,
                FronteraMediaScope scope = default, string stopNonce = null)
            {
                Kind = kind;
                ExpectedReply = expectedReply;
                Scope = scope;
                StopNonce = stopNonce;
            }

            internal static WriteDispatch ForLiveExchange(TaskCompletionSource<byte[]> expectedReply, bool check)
                => new WriteDispatch(check ? WriteDispatchKind.LiveCheck : WriteDispatchKind.LiveExchange,
                    expectedReply: expectedReply);

            internal static WriteDispatch ForLiveBegin(TaskCompletionSource<byte[]> expectedReply, FronteraMediaScope scope)
                => new WriteDispatch(WriteDispatchKind.LiveBegin, expectedReply: expectedReply, scope: scope);

            internal static WriteDispatch ForLiveActive(FronteraMediaScope scope)
                => new WriteDispatch(WriteDispatchKind.LiveActive, scope: scope);

            internal static WriteDispatch ForRevoke(FronteraMediaScope scope)
                => new WriteDispatch(WriteDispatchKind.Revoke, scope: scope);

            internal static WriteDispatch ForStopAck(string stopNonce)
                => new WriteDispatch(WriteDispatchKind.StopAck, stopNonce: stopNonce);
        }

        private readonly struct WriteOutcome
        {
            internal readonly FronteraMediaWriteStatus Status;
            internal readonly bool ReleaseNow;

            internal WriteOutcome(FronteraMediaWriteStatus status, bool releaseNow)
            {
                Status = status;
                ReleaseNow = releaseNow;
            }
        }

        private readonly object _gate = new object();
        private readonly Stream _pipe;
        private readonly FronteraPipeReader _parser;
        private readonly Func<bool> _current, _verifyMessage;
        private readonly Func<byte[], bool> _receiveStop;
        private readonly Func<long> _now;
        private readonly FronteraMediaCallbacks _media;
        private readonly LinkedList<WriteWaiter> _priorityWriters = new LinkedList<WriteWaiter>();
        private readonly LinkedList<WriteWaiter> _liveWriters = new LinkedList<WriteWaiter>();
        private readonly TaskCompletionSource<bool> _ackSettled = Signal<bool>();
        private List<TaskCompletionSource<bool>> _idleWaiters;
        private TaskCompletionSource<byte[]> _reply;
        private TaskCompletionSource<bool> _activeWriteAbort;
        private Task _reader = Task.CompletedTask;
        private string _stopNonce;
        private FronteraMediaScope _boundScope;
        private long _ackUntil;
        private bool _started, _closed, _ackStarted, _writeBusy, _writeUncertain, _ambiguityReported;
        private bool _revoked, _revokeWriteClaimed, _beginInFlight, _scopeBound, _beginCommitted, _activePublished;

        internal FronteraForegroundChannel(Stream pipe, FronteraPipeReader parser, Func<bool> current, Func<bool> verifyMessage,
            Func<byte[], bool> receiveStop, Func<long> now)
            : this(pipe, parser, current, verifyMessage, receiveStop, now, media: null)
        { }

        internal FronteraForegroundChannel(Stream pipe, FronteraPipeReader parser, Func<bool> current, Func<bool> verifyMessage,
            Func<byte[], bool> receiveStop, Func<long> now, FronteraMediaCallbacks media)
        {
            _pipe = pipe;
            _parser = parser;
            _current = current;
            _verifyMessage = verifyMessage;
            _receiveStop = receiveStop;
            _now = now;
            _media = media;
        }

        // Installed media only, after binding a specific helper. A lock can only
        // remove access. This state never authorizes live work, even after unlock.
        private Func<bool> _originalConsoleLocked, _verifyLockedReceipt;
        private Func<bool> _stopForLock;
        private readonly TaskCompletionSource<bool> _lockStopFinished = Signal<bool>();
        private long _lockedUntil;

        internal bool LockCleanupOnly { get { lock (_gate) return _lockedUntil != 0; } }

        internal void ConfigureLockCleanup(Func<bool> originalConsoleLocked, Func<bool> verifyReceipt, Func<bool> stop)
        {
            lock (_gate)
            {
                if (_started || _closed || _media == null || _stopForLock != null)
                    throw new InvalidOperationException();
                _originalConsoleLocked = originalConsoleLocked ?? throw new ArgumentNullException(nameof(originalConsoleLocked));
                _verifyLockedReceipt = verifyReceipt ?? throw new ArgumentNullException(nameof(verifyReceipt));
                _stopForLock = stop ?? throw new ArgumentNullException(nameof(stop));
            }
        }

        internal bool TryStopForConsoleLock()
        {
            if (_originalConsoleLocked == null) return false;
            // Only an observed lock starts the window. A quick unlock cannot
            // restart work or extend it. The original live identity must match.
            if (!_originalConsoleLocked() && !(LockCleanupOnly && _current())) return false;
            var now = _now();
            TaskCompletionSource<byte[]> reply;
            List<WriteWaiter> live;
            lock (_gate)
            {
                if (_closed || _writeUncertain || !_scopeBound || !_beginCommitted) return false;
                if (_lockedUntil != 0) return now < _lockedUntil;
                _lockedUntil = FronteraTunnelRunClock.Add(now, FronteraForegroundMedia.LocalDrainMilliseconds);
                _revoked = true;
                _revokeWriteClaimed = true;
                reply = _reply;
                _reply = null;
                live = DrainWaitersLocked(_liveWriters);
            }
            // Do not hold the channel lock while calling the run owner. Revoke
            // callbacks can enter this channel synchronously. A concurrent reader
            // must wait until the exact old attempt has lost live authorization.
            var stopped = false;
            try
            {
                _ = BoundLockedReaderAsync(_lockedUntil);
                CompleteWaiters(live, false);
                reply?.TrySetResult(null);
                stopped = _stopForLock();
                return stopped;
            }
            finally { _lockStopFinished.TrySetResult(stopped); }
        }

        private async Task BoundLockedReaderAsync(long until)
        {
            // A silent helper may leave ReadAsync blocked without another monitor
            // tick or pipe message. Dispose unblocks both the reader and Stop wait.
            try
            {
                using (var deadline = Deadline(until, _now, CancellationToken.None))
                using (deadline.Token.Register(Dispose))
                    await _reader.ConfigureAwait(false);
            }
            catch (Exception) { Dispose(); }
        }

        private bool VerifyFinalSender()
            => LockCleanupOnly && (_verifyLockedReceipt() || _verifyMessage());

        private async Task<bool> ReadLockedReceiptAsync(byte[] bytes)
        {
            if (!TryStopForConsoleLock() || !VerifyFinalSender()) return false;
            var stopped = _lockStopFinished.Task;
            var needsRecheck = !stopped.IsCompleted;
            if (!await stopped.ConfigureAwait(false)) return false;
            // Recheck the sender after any wait. This is still the sole pipe reader.
            if (needsRecheck && !VerifyFinalSender()) return false;
            FronteraMediaScope scope;
            var now = _now();
            lock (_gate)
            {
                if (_closed || _writeUncertain || now >= _lockedUntil) return false;
                scope = _boundScope;
            }
            // Discard an already in-flight reply, grant or helper STOP. No ACK,
            // grants, manifest, or live exchange can be produced by this reader.
            if (!HasMediaPrefix(bytes))
                return Foreground.TryDecode(bytes, out var frame)
                    && (frame.Type == Foreground.Kind.Stop || IsHelperReply(frame.Type));
            if (!FronteraMediaProtocol.TryDecodeHelperMessage(bytes, scope, out var msg)) return false;
            if (msg.Kind == FronteraMediaHelperKind.Grant || (msg.Kind == FronteraMediaHelperKind.Evidence
                && msg.Evidence?.Kind == FronteraStopEvidenceKind.Manifest)) return true;
            if (msg.Kind != FronteraMediaHelperKind.Settled && !(msg.Kind == FronteraMediaHelperKind.Evidence
                && (msg.Evidence?.Kind == FronteraStopEvidenceKind.Stop || msg.Evidence?.Kind == FronteraStopEvidenceKind.Ended)))
                return false;
            _media.ReceiveMessage(msg);
            return true;
        }

        internal void Start()
        {
            lock (_gate)
            {
                if (_closed || _started) return;
                _started = true;
                _reader = Task.Run(ReadAsync);
            }
        }

        internal bool Alive { get { lock (_gate) return !_closed; } }
        internal bool MediaEnabled => _media != null;
        internal bool WriteAmbiguous { get { lock (_gate) return _writeUncertain; } }
        internal bool ActivePublished { get { lock (_gate) return _activePublished && !_closed && !_writeUncertain && !LiveDisabledLocked; } }
        internal bool LiveDisabled { get { lock (_gate) return _closed || _writeUncertain || LiveDisabledLocked; } }

        internal bool TryGetBoundScope(out FronteraMediaScope scope)
        {
            lock (_gate)
            {
                if (_scopeBound)
                {
                    scope = _boundScope;
                    return true;
                }
                scope = default;
                return false;
            }
        }

        // ACTIVE remains disallowed until the committed owner explicitly publishes after BEGUN.
        internal bool PublishActive(FronteraMediaScope scope)
        {
            if (_media == null || !scope.IsValid) return false;
            lock (_gate)
            {
                if (_closed || _writeUncertain || LiveDisabledLocked || !_scopeBound || !_beginCommitted
                    || !_boundScope.Matches(scope))
                    return false;
            }
            if (!_current()) return false;
            lock (_gate)
            {
                if (_closed || _writeUncertain || LiveDisabledLocked || !_scopeBound || !_beginCommitted
                    || !_boundScope.Matches(scope))
                    return false;
                _activePublished = true;
                return true;
            }
        }

        private bool LiveDisabledLocked => _stopNonce != null || _revoked;

        private async Task ReadAsync()
        {
            try
            {
                while (Alive)
                {
                    var bytes = await _parser.ReadAsync(MaxFrame, CancellationToken.None).ConfigureAwait(false);
                    if (bytes == null) break;
                    // Identity verification runs outside the channel gate. Sample
                    // the irreversible Stop again before admitting this frame.
                    var verifiedLive = !LockCleanupOnly && _verifyMessage();
                    if (!verifiedLive || LockCleanupOnly)
                    {
                        if (!await ReadLockedReceiptAsync(bytes).ConfigureAwait(false)) break;
                        continue;
                    }

                    if (_media != null && HasMediaPrefix(bytes))
                    {
                        FronteraMediaScope scope;
                        bool scopeBound, stopReceived, revoked;
                        lock (_gate)
                        {
                            if (_closed) break;
                            scopeBound = _scopeBound;
                            scope = _boundScope;
                            stopReceived = _stopNonce != null;
                            revoked = _revoked;
                        }
                        if (!scopeBound || !FronteraMediaProtocol.TryDecodeHelperMessage(bytes, scope, out var mediaMessage))
                            break;

                        if (mediaMessage.Kind == FronteraMediaHelperKind.Grant)
                        {
                            if (stopReceived) break;
                            if (revoked) continue;
                            var current = _current();
                            bool closedOrStopped, nowRevoked;
                            lock (_gate)
                            {
                                closedOrStopped = _closed || _stopNonce != null;
                                nowRevoked = _revoked;
                            }
                            if (closedOrStopped) break;
                            if (nowRevoked) continue;
                            if (!current) break;
                            _media.ReceiveMessage(mediaMessage);
                            continue;
                        }

                        // Claim ordinary delivery under the same gate as lock
                        // shutdown. Terminal media admitted before this point
                        // independently calls StopScoped before queuing proof.
                        bool finalOnly;
                        lock (_gate)
                        {
                            if (_closed) break;
                            finalOnly = _lockedUntil != 0;
                        }
                        if (finalOnly)
                        {
                            if (!await ReadLockedReceiptAsync(bytes).ConfigureAwait(false)) break;
                            continue;
                        }
                        _media.ReceiveMessage(mediaMessage);
                        continue;
                    }

                    if (!Foreground.TryDecode(bytes, out var frame)) break;

                    TaskCompletionSource<byte[]> outstanding = null;
                    List<WriteWaiter> suppressedLive = null;
                    var isStop = frame.Type == Foreground.Kind.Stop;
                    var keepPostStopReads = false;
                    var ignoreStaleReplyAfterRevoke = false;

                    lock (_gate)
                    {
                        if (_closed || _stopNonce != null) break;
                        if (isStop)
                        {
                            _stopNonce = frame.Nonce;
                            outstanding = _reply;
                            _reply = null;
                            suppressedLive = DrainWaitersLocked(_liveWriters);
                            keepPostStopReads = _media != null && _scopeBound;
                        }
                        else if (_revoked)
                        {
                            if (_media == null || !_scopeBound || !IsHelperReply(frame.Type)) break;
                            ignoreStaleReplyAfterRevoke = true;
                        }
                        else
                        {
                            outstanding = _reply;
                            _reply = null;
                        }
                    }

                    if (ignoreStaleReplyAfterRevoke) continue;

                    if (isStop)
                    {
                        // Stop can arrive between requests, or overtake an outstanding reply or queued live writes.
                        // Suppress live writers and dispatch local Stop before any ack or proof processing.
                        CompleteWaiters(suppressedLive, false);
                        var accepted = false;
                        try { accepted = _receiveStop(bytes); }
                        finally { outstanding?.TrySetResult(null); }
                        if (!accepted) break;

                        if (keepPostStopReads)
                        {
                            // Keep authenticated read side alive for EVIDENCE and SETTLED across STOP_ACK
                            // until the owner closes the channel.
                            continue;
                        }

                        // Closing a Windows pipe immediately after WriteAsync can discard unread
                        // bytes. Give the helper its acknowledgment window to consume and close.
                        if (await _ackSettled.Task.ConfigureAwait(false))
                        using (var deadline = Deadline(Interlocked.Read(ref _ackUntil), _now, CancellationToken.None))
                        using (deadline.Token.Register(Dispose))
                            await _parser.ReadAsync(Foreground.MaximumFrame, deadline.Token).ConfigureAwait(false);
                        break;
                    }

                    if (outstanding == null) break;
                    outstanding.TrySetResult(bytes);
                }
            }
            catch (Exception) { /* Revoke the link on EOF, malformed data or a failed peer check. */ }
            finally { Dispose(); }
        }

        internal Task<byte[]> ExchangeAsync(byte[] request, CancellationToken cancellation)
            => ExchangeCoreAsync(request, until: null, cancellation);

        internal Task<byte[]> ExchangeAsync(byte[] request, long until, CancellationToken cancellation)
            => ExchangeCoreAsync(request, until: until, cancellation);

        private async Task<byte[]> ExchangeCoreAsync(byte[] request, long? until, CancellationToken cancellation)
        {
            var wire = request == null ? null : (byte[])request.Clone();
            if (!Foreground.TryDecode(wire, out var frame)
                || (frame.Type != Foreground.Kind.Hello && frame.Type != Foreground.Kind.Check
                    && frame.Type != Foreground.Kind.Prepare
                    && (_media == null || frame.Type != Foreground.Kind.Begin))) return null;

            var isBegin = frame.Type == Foreground.Kind.Begin;
            var expected = Signal<byte[]>();
            lock (_gate)
            {
                if (_closed || _writeUncertain || _reply != null || LiveDisabledLocked) return null;
                if (isBegin && (_beginInFlight || _scopeBound)) return null;
                _reply = expected;
                if (isBegin) _beginInFlight = true;
            }

            var accepted = false;
            var exchangeSettled = false;
            CancellationTokenSource deadlineCts = null;
            CancellationTokenSource effectiveDeadlineCts = null;
            CancellationTokenRegistration tokenReg = default;
            CancellationTokenRegistration effectiveDeadlineReg = default;

            void OnExchangeCanceled()
            {
                var shouldClose = false;
                lock (_gate)
                {
                    if (!exchangeSettled)
                    {
                        exchangeSettled = true;
                        if (_reply == expected) _reply = null;
                        shouldClose = true;
                    }
                }
                if (shouldClose)
                {
                    expected.TrySetResult(null);
                    Close(preserveStop: true, preserveRevokedProof: true);
                }
            }

            try
            {
                deadlineCts = until.HasValue ? Deadline(until.Value, _now, cancellation) : null;
                var token = deadlineCts?.Token ?? cancellation;
                var effectiveUntil = until;
                var effectiveToken = token;

                tokenReg = token.Register(OnExchangeCanceled);
                if (!await AcquireWriteAsync(priority: false, token).ConfigureAwait(false)) return null;
                var releaseWrite = true;
                try
                {
                    if (!CanWrite(stop: false) || token.IsCancellationRequested
                        || (until.HasValue && _now() >= until.Value) || !_current())
                        return null;

                    var payloadToWrite = wire;
                    var dispatch = WriteDispatch.ForLiveExchange(expected, frame.Type == Foreground.Kind.Check);
                    if (isBegin)
                    {
                        // Re-evaluate owner callback AFTER any write wait with no monitor held.
                        var attempt = frame.Fields[1];
                        var beginNonce = frame.Nonce;
                        var stage = _media.BuildStage(attempt, beginNonce);
                        if (!stage.HasValue) return null;

                        var scope = stage.Value.Scope;
                        if (!scope.IsValid || scope.Attempt != attempt || scope.BeginNonce != beginNonce)
                            return null;

                        var stageBytes = stage.Value.Frame == null ? null : (byte[])stage.Value.Frame.Clone();
                        if (!IsValidOutboundStage(stageBytes, scope)) return null;

                        if (stage.Value.Until.HasValue)
                        {
                            effectiveUntil = effectiveUntil.HasValue
                                ? Math.Min(effectiveUntil.Value, stage.Value.Until.Value)
                                : stage.Value.Until.Value;
                        }

                        lock (_gate)
                        {
                            if (_closed || _writeUncertain || LiveDisabledLocked || _reply != expected || _scopeBound)
                                return null;
                        }

                        if (token.IsCancellationRequested
                            || (effectiveUntil.HasValue && _now() >= effectiveUntil.Value)
                            || !_current())
                            return null;

                        payloadToWrite = new byte[stageBytes.Length + wire.Length];
                        Buffer.BlockCopy(stageBytes, 0, payloadToWrite, 0, stageBytes.Length);
                        Buffer.BlockCopy(wire, 0, payloadToWrite, stageBytes.Length, wire.Length);
                        dispatch = WriteDispatch.ForLiveBegin(expected, scope);
                    }

                    if (effectiveUntil.HasValue)
                    {
                        effectiveDeadlineCts = Deadline(effectiveUntil.Value, _now, token);
                        effectiveToken = effectiveDeadlineCts.Token;
                        if (effectiveToken.IsCancellationRequested) return null;
                        effectiveDeadlineReg = effectiveToken.Register(OnExchangeCanceled);
                    }

                    var outcome = await WriteBoundedAsync(payloadToWrite, effectiveToken, effectiveUntil, dispatch).ConfigureAwait(false);
                    releaseWrite = outcome.ReleaseNow;
                    if (outcome.Status != FronteraMediaWriteStatus.Sent) return null;
                }
                finally
                {
                    if (releaseWrite) ReleaseWrite();
                }

                if (effectiveToken.IsCancellationRequested || (effectiveUntil.HasValue && _now() >= effectiveUntil.Value))
                    return null;
                var reply = await expected.Task.ConfigureAwait(false);
                if (!Foreground.TryDecode(reply, out var response) || response.Nonce != frame.Nonce
                    || !AllowedReply(frame.Type, response.Type, _media != null) || !CanWrite(stop: false)
                    || !_current() || effectiveToken.IsCancellationRequested
                    || (effectiveUntil.HasValue && _now() >= effectiveUntil.Value))
                    return null;

                lock (_gate)
                {
                    if (exchangeSettled || _closed || _writeUncertain || LiveDisabledLocked
                        || effectiveToken.IsCancellationRequested)
                        return null;
                    exchangeSettled = true;
                    if (isBegin) _beginCommitted = true;
                }

                accepted = true;
                return reply;
            }
            catch (Exception) { return null; }
            finally
            {
                if (isBegin)
                {
                    lock (_gate) _beginInFlight = false;
                }
                effectiveDeadlineReg.Dispose();
                tokenReg.Dispose();
                if (!accepted) CancelExchange(expected);
                effectiveDeadlineCts?.Dispose();
                deadlineCts?.Dispose();
            }
        }

        internal async Task<FronteraMediaWriteStatus> SendActiveAsync(FronteraMediaScope scope,
            Func<FronteraMediaScope, byte[]> buildActive, long until, CancellationToken cancellation)
        {
            if (_media == null || !scope.IsValid || buildActive == null)
                return FronteraMediaWriteStatus.Suppressed;

            lock (_gate)
            {
                if (_closed || _writeUncertain || LiveDisabledLocked || !_activePublished || !_scopeBound
                    || !_boundScope.Matches(scope))
                    return FronteraMediaWriteStatus.Suppressed;
            }

            if (cancellation.IsCancellationRequested || _now() >= until || !_current())
                return FronteraMediaWriteStatus.Suppressed;

            using (var deadline = Deadline(until, _now, cancellation))
            {
                if (!await AcquireWriteAsync(priority: false, deadline.Token).ConfigureAwait(false))
                    return FronteraMediaWriteStatus.Suppressed;

                var releaseWrite = true;
                try
                {
                    lock (_gate)
                    {
                        if (_closed || _writeUncertain || LiveDisabledLocked || !_activePublished || !_scopeBound
                            || !_boundScope.Matches(scope))
                            return FronteraMediaWriteStatus.Suppressed;
                    }

                    if (deadline.IsCancellationRequested || _now() >= until || !_current())
                        return FronteraMediaWriteStatus.Suppressed;

                    byte[] candidate;
                    try { candidate = buildActive(scope); }
                    catch (Exception) { return FronteraMediaWriteStatus.Suppressed; }

                    var activeBytes = candidate == null ? null : (byte[])candidate.Clone();
                    if (!IsValidOutboundActive(activeBytes, scope))
                        return FronteraMediaWriteStatus.Suppressed;

                    lock (_gate)
                    {
                        if (_closed || _writeUncertain || LiveDisabledLocked || !_activePublished || !_scopeBound
                            || !_boundScope.Matches(scope))
                            return FronteraMediaWriteStatus.Suppressed;
                    }

                    if (deadline.IsCancellationRequested || _now() >= until || !_current())
                        return FronteraMediaWriteStatus.Suppressed;

                    using (var writeDeadline = Deadline(until, _now, deadline.Token))
                    {
                        var outcome = await WriteBoundedAsync(activeBytes, writeDeadline.Token, until,
                            WriteDispatch.ForLiveActive(scope)).ConfigureAwait(false);
                        releaseWrite = outcome.ReleaseNow;
                        return outcome.Status;
                    }
                }
                finally
                {
                    if (releaseWrite) ReleaseWrite();
                }
            }
        }

        internal Task<FronteraMediaWriteStatus> RevokeAsync(long until, CancellationToken cancellation)
            => RevokeCoreAsync(expectedScope: null, until, cancellation);

        internal Task<FronteraMediaWriteStatus> RevokeAsync(FronteraMediaScope scope, long until, CancellationToken cancellation)
            => RevokeCoreAsync(expectedScope: scope, until, cancellation);

        private async Task<FronteraMediaWriteStatus> RevokeCoreAsync(FronteraMediaScope? expectedScope, long until,
            CancellationToken cancellation)
        {
            if (_media == null) return FronteraMediaWriteStatus.Suppressed;
            if (expectedScope.HasValue && !expectedScope.Value.IsValid) return FronteraMediaWriteStatus.Suppressed;

            FronteraMediaScope scope = default;
            TaskCompletionSource<byte[]> outstanding = null;
            List<WriteWaiter> suppressedLive = null;
            var shouldWrite = false;

            lock (_gate)
            {
                if (expectedScope.HasValue && (!_scopeBound || !_boundScope.Matches(expectedScope.Value)))
                    return FronteraMediaWriteStatus.Suppressed;

                _revoked = true;
                outstanding = _reply;
                _reply = null;
                suppressedLive = DrainWaitersLocked(_liveWriters);

                if (!_closed && !_writeUncertain && _scopeBound && _stopNonce == null && !_revokeWriteClaimed)
                {
                    _revokeWriteClaimed = true;
                    scope = _boundScope;
                    shouldWrite = true;
                }
            }

            CompleteWaiters(suppressedLive, false);
            outstanding?.TrySetResult(null);

            if (!shouldWrite) return FronteraMediaWriteStatus.Suppressed;

            if (!FronteraMediaProtocol.TryEncodeRevoke(scope, out var revokeBytes))
            {
                Close(preserveStop: true, preserveRevokedProof: false);
                return FronteraMediaWriteStatus.Suppressed;
            }

            using (var deadline = Deadline(until, _now, cancellation))
            {
                if (!await AcquireWriteAsync(priority: true, deadline.Token).ConfigureAwait(false))
                {
                    bool stopped, busyOrUncertain;
                    lock (_gate)
                    {
                        stopped = _stopNonce != null;
                        busyOrUncertain = _writeBusy || _writeUncertain;
                    }
                    if (busyOrUncertain)
                    {
                        ReportWriteAmbiguityAndClose();
                        return FronteraMediaWriteStatus.Ambiguous;
                    }
                    if (!stopped) Close(preserveStop: true, preserveRevokedProof: false);
                    return FronteraMediaWriteStatus.Suppressed;
                }

                var releaseWrite = true;
                try
                {
                    bool canSend;
                    lock (_gate) canSend = !_closed && !_writeUncertain && _stopNonce == null;
                    if (!canSend || deadline.IsCancellationRequested || _now() >= until || !_current())
                    {
                        bool stopped;
                        lock (_gate) stopped = _stopNonce != null || _lockedUntil != 0;
                        if (!stopped && TryStopForConsoleLock()) return FronteraMediaWriteStatus.Suppressed;
                        if (!stopped) Close(preserveStop: true, preserveRevokedProof: false);
                        return FronteraMediaWriteStatus.Suppressed;
                    }

                    using (var writeDeadline = Deadline(until, _now, deadline.Token))
                    {
                        var outcome = await WriteBoundedAsync(revokeBytes, writeDeadline.Token, until,
                            WriteDispatch.ForRevoke(scope)).ConfigureAwait(false);
                        releaseWrite = outcome.ReleaseNow;
                        if (outcome.Status == FronteraMediaWriteStatus.Suppressed)
                        {
                            bool stopped;
                            lock (_gate) stopped = _stopNonce != null || _lockedUntil != 0;
                            if (!stopped) Close(preserveStop: true, preserveRevokedProof: false);
                        }
                        return outcome.Status;
                    }
                }
                catch (Exception)
                {
                    ReportWriteAmbiguityAndClose();
                    return FronteraMediaWriteStatus.Ambiguous;
                }
                finally
                {
                    if (releaseWrite) ReleaseWrite();
                }
            }
        }

        // The panel-only executable never receives material to open media or reports prepared keys.
        // V2 opt-in adds CHECK->PREPARED and BEGIN->BEGUN only.
        private static bool AllowedReply(Foreground.Kind sent, Foreground.Kind received, bool mediaEnabled)
            => (sent == Foreground.Kind.Hello && received == Foreground.Kind.HelloAck)
                || (sent == Foreground.Kind.Check && (received == Foreground.Kind.Visible || received == Foreground.Kind.Pending
                    || (mediaEnabled && received == Foreground.Kind.Prepared)))
                || (sent == Foreground.Kind.Prepare && received == Foreground.Kind.PrepareAck)
                || (mediaEnabled && sent == Foreground.Kind.Begin && received == Foreground.Kind.Begun);

        private static bool IsHelperReply(Foreground.Kind kind)
            => kind == Foreground.Kind.HelloAck || kind == Foreground.Kind.Visible
                || kind == Foreground.Kind.PrepareAck || kind == Foreground.Kind.Pending
                || kind == Foreground.Kind.Prepared || kind == Foreground.Kind.Begun;

        private void CancelExchange(TaskCompletionSource<byte[]> expected)
        {
            lock (_gate)
            {
                if (_reply == expected) _reply = null;
            }
            expected.TrySetResult(null);
            Close(preserveStop: true, preserveRevokedProof: true);
        }

        private bool CanWrite(bool stop)
        {
            lock (_gate)
                return !_closed && !_writeUncertain && (stop ? _stopNonce != null : !LiveDisabledLocked);
        }

        internal async Task AckAsync(byte[] response, long until, CancellationToken cancellation)
        {
            var wire = response == null ? null : (byte[])response.Clone();
            if (!Foreground.TryDecode(wire, out var frame) || frame.Type != Foreground.Kind.StopAck) return;
            bool keepPostStopReads;
            lock (_gate)
            {
                if (_closed || _writeUncertain || frame.Nonce != _stopNonce || _ackStarted) return;
                _ackStarted = true;
                keepPostStopReads = _media != null && _scopeBound;
                Interlocked.Exchange(ref _ackUntil, until);
            }
            var committed = false;
            try
            {
                using (var deadline = Deadline(until, _now, cancellation))
                {
                    if (!await AcquireWriteAsync(priority: true, deadline.Token).ConfigureAwait(false))
                    {
                        // An ACK suppressed in the queue never reached the pipe. The
                        // uncertain live writer already owns teardown in that case.
                        bool stalled;
                        lock (_gate) stalled = _writeBusy && !_writeUncertain;
                        if (stalled) ReportWriteAmbiguityAndClose();
                        return;
                    }
                    var releaseWrite = true;
                    try
                    {
                        if (!CanWrite(stop: true) || deadline.IsCancellationRequested || _now() >= until || !_current())
                            return;
                        using (var writeDeadline = Deadline(until, _now, deadline.Token))
                        {
                            var outcome = await WriteBoundedAsync(wire, writeDeadline.Token, until,
                                WriteDispatch.ForStopAck(frame.Nonce)).ConfigureAwait(false);
                            releaseWrite = outcome.ReleaseNow;
                            committed = outcome.Status == FronteraMediaWriteStatus.Sent;
                        }
                    }
                    finally
                    {
                        if (releaseWrite) ReleaseWrite();
                    }
                }
            }
            catch (Exception) { /* A local ACK needs a completed write within its deadline. */ }
            finally
            {
                if (!committed && !keepPostStopReads) Dispose();
                _ackSettled.TrySetResult(committed);
            }
        }

        internal async Task<bool> CloseAndSettleAsync(long until, CancellationToken cancellation)
        {
            bool postStopProofMode;
            lock (_gate) postStopProofMode = _media != null && _scopeBound;

            var pending = false;
            var waitAck = false;
            if (postStopProofMode)
            {
                lock (_gate)
                    waitAck = !_closed && !_writeUncertain && _stopNonce != null && _ackStarted && !_ackSettled.Task.IsCompleted;
            }
            else
            {
                // Claim closure atomically with the check for a newly received STOP.
                pending = !Close(preserveStop: true, preserveRevokedProof: false);
            }

            using (var deadline = Deadline(until, _now, cancellation))
            {
                var expired = Task.Delay(Timeout.Infinite, deadline.Token);
                Task reader;
                lock (_gate) reader = _reader;
                try
                {
                    if (postStopProofMode)
                    {
                        if (waitAck)
                            await Task.WhenAny(_ackSettled.Task, expired).ConfigureAwait(false);
                    }
                    else if (pending && await Task.WhenAny(_ackSettled.Task, expired).ConfigureAwait(false) == _ackSettled.Task
                        && await _ackSettled.Task.ConfigureAwait(false))
                    {
                        await Task.WhenAny(reader, expired).ConfigureAwait(false);
                    }

                    Dispose();
                    lock (_gate) reader = _reader;
                    if (await Task.WhenAny(reader, expired).ConfigureAwait(false) != reader) return false;
                    if (!await WaitWriteIdleAsync(deadline.Token).ConfigureAwait(false)) return false;
                    return !deadline.IsCancellationRequested && _now() < until;
                }
                catch (OperationCanceledException) { return false; }
                finally { deadline.Cancel(); }
            }
        }

        internal static CancellationTokenSource Deadline(long until, Func<long> now, CancellationToken cancellation)
        {
            var source = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            var current = now();
            if (until <= current) source.Cancel();
            else
            {
                var left = (ulong)until - (ulong)current;
                source.CancelAfter(left >= int.MaxValue ? int.MaxValue : (int)left);
            }
            return source;
        }

        public void Dispose() => Close(preserveStop: false, preserveRevokedProof: false);

        private bool Close(bool preserveStop, bool preserveRevokedProof)
        {
            TaskCompletionSource<byte[]> outstanding;
            TaskCompletionSource<bool> activeWriteAbort;
            List<WriteWaiter> liveWaiters, priorityWaiters;
            lock (_gate)
            {
                if (_closed) return true;
                if (preserveStop && _stopNonce != null) return false;
                if (preserveRevokedProof && _media != null && _revoked && _scopeBound) return false;
                _closed = true;
                outstanding = _reply;
                _reply = null;
                activeWriteAbort = _activeWriteAbort;
                _activeWriteAbort = null;
                liveWaiters = DrainWaitersLocked(_liveWriters);
                priorityWaiters = DrainWaitersLocked(_priorityWriters);
            }
            CompleteWaiters(liveWaiters, false);
            CompleteWaiters(priorityWaiters, false);
            outstanding?.TrySetResult(null);
            activeWriteAbort?.TrySetResult(true);
            _lockStopFinished.TrySetResult(false);
            _ackSettled.TrySetResult(false);
            try { _pipe.Dispose(); }
            catch (ObjectDisposedException) { }
            catch (IOException) { }
            return true;
        }

        private void ReportWriteAmbiguityAndClose() => ReportWriteAmbiguity(false);

        private void ReportWriteAmbiguity(bool canceledLiveWrite)
        {
            bool notify, proofOnly;
            List<WriteWaiter> suppressed = null;
            lock (_gate)
            {
                _writeUncertain = true;
                // STOP was decoded on the verified pipe before it canceled this write.
                // Poison the entire outbound stream, including queued ACKs. The single
                // reader still checks the peer, scope and STOP acceptance before it can
                // deliver EVIDENCE/SETTLED within the existing observation deadlines.
                proofOnly = canceledLiveWrite && !_closed && _stopNonce != null
                    && _media != null && _scopeBound && _beginCommitted;
                if (proofOnly) suppressed = DrainWaitersLocked(_priorityWriters);
                notify = !_ambiguityReported;
                _ambiguityReported = true;
            }
            if (proofOnly) CompleteWaiters(suppressed, false);
            else Close(preserveStop: false, preserveRevokedProof: false);
            if (notify)
            {
                try { _media?.OnWriteAmbiguity?.Invoke(); }
                catch (Exception) { /* Ambiguity notification cannot undo fail-closed teardown. */ }
            }
        }

        private bool TryClaimDispatchLocked(WriteDispatch dispatch)
        {
            if (_closed || _writeUncertain || _lockedUntil != 0) return false;
            switch (dispatch.Kind)
            {
                case WriteDispatchKind.LiveExchange:
                case WriteDispatchKind.LiveCheck:
                    return !LiveDisabledLocked && dispatch.ExpectedReply != null && _reply == dispatch.ExpectedReply;

                case WriteDispatchKind.LiveBegin:
                    if (LiveDisabledLocked || !_beginInFlight || dispatch.ExpectedReply == null
                        || _reply != dispatch.ExpectedReply || _scopeBound || !dispatch.Scope.IsValid)
                        return false;
                    _boundScope = dispatch.Scope;
                    _scopeBound = true;
                    return true;

                case WriteDispatchKind.LiveActive:
                    return !LiveDisabledLocked && _activePublished && _scopeBound && _boundScope.Matches(dispatch.Scope);

                case WriteDispatchKind.Revoke:
                    return _stopNonce == null && _revoked && _revokeWriteClaimed && _scopeBound
                        && _boundScope.Matches(dispatch.Scope);

                case WriteDispatchKind.StopAck:
                    return _ackStarted && _stopNonce != null && _stopNonce == dispatch.StopNonce;

                default:
                    return false;
            }
        }

        private async Task<WriteOutcome> WriteBoundedAsync(byte[] bytes, CancellationToken writeToken, long? until,
            WriteDispatch dispatch)
        {
            if (writeToken.IsCancellationRequested || (until.HasValue && _now() >= until.Value))
                return new WriteOutcome(FronteraMediaWriteStatus.Suppressed, releaseNow: true);

            var aborted = Signal<bool>();
            lock (_gate)
            {
                if (writeToken.IsCancellationRequested || !TryClaimDispatchLocked(dispatch))
                    return new WriteOutcome(FronteraMediaWriteStatus.Suppressed, releaseNow: true);
                _activeWriteAbort = aborted;
            }

            var settled = 0;
            try
            {
                if (aborted.Task.IsCompleted || writeToken.IsCancellationRequested)
                    return new WriteOutcome(FronteraMediaWriteStatus.Suppressed, releaseNow: true);

                Task writeTask;
                try
                {
                    writeTask = _pipe.WriteAsync(bytes, 0, bytes.Length, writeToken);
                }
                catch (Exception)
                {
                    ClearActiveWriteAbort(aborted);
                    ReportWriteAmbiguityAndClose();
                    return new WriteOutcome(FronteraMediaWriteStatus.Ambiguous, releaseNow: true);
                }

                if (writeTask == null)
                {
                    ClearActiveWriteAbort(aborted);
                    ReportWriteAmbiguityAndClose();
                    return new WriteOutcome(FronteraMediaWriteStatus.Ambiguous, releaseNow: true);
                }

                void ReportInterruptedWrite()
                {
                    var live = dispatch.Kind == WriteDispatchKind.LiveCheck || dispatch.Kind == WriteDispatchKind.LiveActive;
                    var canceledLiveWrite = live && writeToken.IsCancellationRequested && !writeTask.IsFaulted;
                    if (canceledLiveWrite && until.HasValue)
                    {
                        try { canceledLiveWrite = _now() < until.Value; }
                        catch (Exception) { canceledLiveWrite = false; }
                    }
                    ReportWriteAmbiguity(canceledLiveWrite);
                }

                using (writeToken.Register(() =>
                {
                    if (Interlocked.Exchange(ref settled, 1) == 0)
                    {
                        ReportInterruptedWrite();
                        aborted.TrySetResult(true);
                    }
                }))
                {
                    var winner = await Task.WhenAny(writeTask, aborted.Task).ConfigureAwait(false);
                    ClearActiveWriteAbort(aborted);

                    if (winner == writeTask && Interlocked.Exchange(ref settled, 1) == 0)
                    {
                        if (writeTask.Status == TaskStatus.RanToCompletion
                            && !writeToken.IsCancellationRequested
                            && (!until.HasValue || _now() < until.Value))
                        {
                            return new WriteOutcome(FronteraMediaWriteStatus.Sent, releaseNow: true);
                        }

                        ObserveTaskFault(writeTask);
                        ReportInterruptedWrite();
                        return new WriteOutcome(FronteraMediaWriteStatus.Ambiguous, releaseNow: true);
                    }

                    // Cancellation already reported the ambiguity. A real I/O fault
                    // (including a later one) must still close the proof reader.
                    if (Interlocked.Exchange(ref settled, 1) == 0) ReportWriteAmbiguityAndClose();
                    if (writeTask.IsCompleted)
                    {
                        ObserveTaskFault(writeTask);
                        if (writeTask.IsFaulted) Dispose();
                        return new WriteOutcome(FronteraMediaWriteStatus.Ambiguous, releaseNow: true);
                    }

                    _ = writeTask.ContinueWith(t =>
                    {
                        ObserveTaskFault(t);
                        if (t.IsFaulted) Dispose();
                        ReleaseWrite();
                    }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

                    return new WriteOutcome(FronteraMediaWriteStatus.Ambiguous, releaseNow: false);
                }
            }
            finally
            {
                ClearActiveWriteAbort(aborted);
            }
        }

        private void ClearActiveWriteAbort(TaskCompletionSource<bool> aborted)
        {
            lock (_gate)
            {
                if (_activeWriteAbort == aborted) _activeWriteAbort = null;
            }
        }

        private Task<bool> AcquireWriteAsync(bool priority, CancellationToken token)
        {
            WriteWaiter waiter;
            lock (_gate)
            {
                if (_closed || _writeUncertain || token.IsCancellationRequested)
                    return Task.FromResult(false);
                if (!priority && LiveDisabledLocked)
                    return Task.FromResult(false);
                if (!_writeBusy)
                {
                    _writeBusy = true;
                    return Task.FromResult(true);
                }
                waiter = new WriteWaiter();
                var queue = priority ? _priorityWriters : _liveWriters;
                waiter.Node = queue.AddLast(waiter);
            }
            return WaitWriteTurnAsync(waiter, token);
        }

        private async Task<bool> WaitWriteTurnAsync(WriteWaiter waiter, CancellationToken token)
        {
            using (token.Register(() => CancelWriteWaiter(waiter)))
                return await waiter.Ready.Task.ConfigureAwait(false);
        }

        private void CancelWriteWaiter(WriteWaiter waiter)
        {
            var removed = false;
            lock (_gate)
            {
                if (waiter.Node != null)
                {
                    waiter.Node.List.Remove(waiter.Node);
                    waiter.Node = null;
                    removed = true;
                }
            }
            if (removed) waiter.Ready.TrySetResult(false);
        }

        private void ReleaseWrite()
        {
            WriteWaiter next = null;
            List<TaskCompletionSource<bool>> idle = null;
            lock (_gate)
            {
                if (!_closed && !_writeUncertain)
                {
                    next = PopWaiterLocked(_priorityWriters);
                    if (next == null && !LiveDisabledLocked)
                        next = PopWaiterLocked(_liveWriters);
                }
                if (next == null)
                {
                    _writeBusy = false;
                    idle = _idleWaiters;
                    _idleWaiters = null;
                }
            }
            if (next != null) next.Ready.TrySetResult(true);
            if (idle != null)
            {
                foreach (var waiter in idle) waiter.TrySetResult(true);
            }
        }

        private Task<bool> WaitWriteIdleAsync(CancellationToken token)
        {
            TaskCompletionSource<bool> waiter;
            lock (_gate)
            {
                if (!_writeBusy) return Task.FromResult(!token.IsCancellationRequested);
                if (token.IsCancellationRequested) return Task.FromResult(false);
                waiter = Signal<bool>();
                if (_idleWaiters == null) _idleWaiters = new List<TaskCompletionSource<bool>>();
                _idleWaiters.Add(waiter);
            }
            return WaitIdleWithCancellationAsync(waiter, token);
        }

        private async Task<bool> WaitIdleWithCancellationAsync(TaskCompletionSource<bool> waiter, CancellationToken token)
        {
            using (token.Register(() =>
            {
                var removed = false;
                lock (_gate)
                {
                    if (_idleWaiters != null) removed = _idleWaiters.Remove(waiter);
                }
                if (removed) waiter.TrySetResult(false);
            }))
            {
                return await waiter.Task.ConfigureAwait(false);
            }
        }

        private static WriteWaiter PopWaiterLocked(LinkedList<WriteWaiter> queue)
        {
            var first = queue.First;
            if (first == null) return null;
            queue.RemoveFirst();
            var waiter = first.Value;
            waiter.Node = null;
            return waiter;
        }

        private static List<WriteWaiter> DrainWaitersLocked(LinkedList<WriteWaiter> queue)
        {
            if (queue.Count == 0) return null;
            var drained = new List<WriteWaiter>(queue.Count);
            while (queue.First != null)
                drained.Add(PopWaiterLocked(queue));
            return drained;
        }

        private static void CompleteWaiters(List<WriteWaiter> waiters, bool result)
        {
            if (waiters == null) return;
            for (var i = 0; i < waiters.Count; i++)
                waiters[i].Ready.TrySetResult(result);
        }

        private static void ObserveTaskFault(Task task)
        {
            if (task != null && task.IsFaulted)
                _ = task.Exception;
        }

        private static bool HasMediaPrefix(byte[] frame)
        {
            if (frame == null || frame.Length < MediaPrefixBytes.Length) return false;
            for (var i = 0; i < MediaPrefixBytes.Length; i++)
                if (frame[i] != MediaPrefixBytes[i]) return false;
            return frame.Length == MediaPrefixBytes.Length
                || frame[MediaPrefixBytes.Length] == (byte)' '
                || frame[MediaPrefixBytes.Length] == (byte)'\n';
        }

        private static bool IsValidOutboundStage(byte[] frame, FronteraMediaScope expectedScope)
        {
            if (!expectedScope.IsValid || !IsCanonicalMediaLine(frame)) return false;
            var tokens = Encoding.ASCII.GetString(frame, 0, frame.Length - 1).Split(' ');
            return tokens.Length == 15
                && tokens[0] == FronteraMediaProtocol.Prefix
                && tokens[1] == "STAGE"
                && expectedScope.Matches(tokens[2], tokens[3], tokens[4])
                && TryParsePositive(tokens[5], FronteraMediaProtocol.MaxInteger, out _)
                && TryParsePositive(tokens[6], FronteraMediaProtocol.MaxInteger, out _)
                && TryParsePositive(tokens[7], FronteraMediaProtocol.MaxInteger, out _)
                && TryParsePositive(tokens[8], FronteraMediaProtocol.MaxNativeMs, out _)
                && TryParsePositive(tokens[9], FronteraMediaProtocol.MaxPollMs, out _)
                && TryParsePositive(tokens[10], FronteraMediaProtocol.MaxOfferMs, out _)
                && TryParsePositive(tokens[11], FronteraMediaProtocol.MaxHardMs, out _)
                && TryParsePositive(tokens[12], FronteraMediaProtocol.MaxVisibleMs, out _)
                && TryParsePositive(tokens[13], FronteraMediaProtocol.MaxJoinMs, out _)
                && TryParsePositive(tokens[14], FronteraMediaProtocol.MaxBeginMs, out _);
        }

        private static bool IsValidOutboundActive(byte[] frame, FronteraMediaScope expectedScope)
        {
            if (!expectedScope.IsValid || !IsCanonicalMediaLine(frame)) return false;
            var tokens = Encoding.ASCII.GetString(frame, 0, frame.Length - 1).Split(' ');
            if (tokens.Length != 17
                || tokens[0] != FronteraMediaProtocol.Prefix
                || tokens[1] != "ACTIVE"
                || !expectedScope.Matches(tokens[2], tokens[3], tokens[4])
                || !TryParsePositive(tokens[5], FronteraMediaProtocol.MaxInteger, out _)
                || !TryParsePositive(tokens[6], FronteraMediaProtocol.MaxInteger, out _)
                || !TryParsePositive(tokens[7], FronteraMediaProtocol.MaxInteger, out var observedUnix)
                || !TryParsePositive(tokens[8], FronteraMediaProtocol.MaxNativeMs, out _)
                || !TryParsePositive(tokens[9], FronteraMediaProtocol.MaxPollMs, out _)
                || !TryParsePositive(tokens[10], FronteraMediaProtocol.MaxOfferMs, out _)
                || !TryParsePositive(tokens[11], FronteraMediaProtocol.MaxHardMs, out _)
                || !TryParsePositive(tokens[12], FronteraMediaProtocol.MaxVisibleMs, out _))
                return false;

            if (tokens[13] == "0")
            {
                return TryParsePositive(tokens[14], FronteraMediaProtocol.MaxInteger, out _)
                    && TryParsePositive(tokens[15], FronteraMediaProtocol.MaxTransportMs, out _)
                    && TryParsePositive(tokens[16], FronteraMediaProtocol.MaxInteger, out var transportUntilUnix)
                    && transportUntilUnix > observedUnix;
            }

            return TryParsePositive(tokens[13], FronteraMediaProtocol.MaxJoinMs, out _)
                && tokens[14] == "0" && tokens[15] == "0" && tokens[16] == "0";
        }

        private static bool IsCanonicalMediaLine(byte[] frame)
        {
            if (frame == null || frame.Length < 2 || frame.Length > FronteraMediaProtocol.MaxFrameBytes
                || frame[frame.Length - 1] != (byte)'\n')
                return false;
            if (frame[0] == 0x20 || frame[frame.Length - 2] == 0x20) return false;

            var previousSpace = false;
            for (var i = 0; i < frame.Length - 1; i++)
            {
                var value = frame[i];
                if (value < 0x20 || value > 0x7e) return false;
                var isSpace = value == 0x20;
                if (isSpace && previousSpace) return false;
                previousSpace = isSpace;
            }
            return true;
        }

        private static bool TryParsePositive(string token, long max, out long value)
        {
            value = 0;
            if (string.IsNullOrEmpty(token) || token.Length > 16) return false;
            if (token[0] < '1' || token[0] > '9') return false;
            for (var i = 1; i < token.Length; i++)
                if (token[i] < '0' || token[i] > '9') return false;
            if (!long.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
                || parsed < 1 || parsed > max)
                return false;
            value = parsed;
            return true;
        }

        private static TaskCompletionSource<T> Signal<T>() => new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
