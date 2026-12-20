using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;
using Foreground = EightWest.Agent.FronteraTunnelForeground;

namespace EightWest.Agent
{
    // Immutable per-epoch binding shared between WorkerFronteraRun and the foreground host.
    internal sealed class FronteraForegroundEpochBinding
    {
        internal FronteraTunnelRun Run { get; }
        internal long Generation { get; }
        internal Func<FronteraTunnelRunTime> ReadTime { get; }
        internal IFronteraStopSignatureVerifier StopVerifier { get; }
        internal Action WakeScheduler { get; }
        internal bool HasVerifiedStopVerifier => StopVerifier != null;
        internal string Candidate { get; } // The installation that was approved for sessions that follow the Windows screen. Null for the older kind.
        internal bool Console => Candidate != null;

        internal FronteraForegroundEpochBinding(
            FronteraTunnelRun run,
            long generation,
            Func<FronteraTunnelRunTime> readTime,
            IFronteraStopSignatureVerifier stopVerifier,
            Action wakeScheduler,
            string candidate = null)
        {
            Candidate = candidate;
            Run = run ?? throw new ArgumentNullException(nameof(run));
            if (generation < 1 || generation > FronteraTunnelOffer.MaxGeneration)
                throw new ArgumentOutOfRangeException(nameof(generation));
            Generation = generation;
            ReadTime = readTime ?? throw new ArgumentNullException(nameof(readTime));
            StopVerifier = stopVerifier;
            WakeScheduler = wakeScheduler ?? throw new ArgumentNullException(nameof(wakeScheduler));
        }
    }

    // Per-launch bridge between one authenticated FronteraForegroundChannel and the frozen epoch owner.
    // Never invokes owner methods under channel/host/bridge locks and never performs async I/O or crypto
    // on the sole pipe reader thread.
    internal sealed class FronteraForegroundMedia : IFronteraTunnelRunMediaObserver, IDisposable
    {
        internal const long LocalDrainMilliseconds = 2500;
        internal const long ConfirmMilliseconds = 3000;
        internal const long ObservationMilliseconds = 8000;
        private const int MaxPendingGrants = 256;
        private const int PollStepMilliseconds = 25;
        private const int CloseSettleMilliseconds = 500;

        private readonly struct DeadlinesKey : IEquatable<DeadlinesKey>
        {
            internal readonly long NativeUntil;
            internal readonly long PollUntil;
            internal readonly long OfferUntil;
            internal readonly long HardUntil;
            internal readonly long VisibleUntil;
            internal readonly long? JoinUntil;
            internal readonly long GrantSequence;
            internal readonly long TransportUntil;
            internal readonly long TransportUntilUnix;

            private DeadlinesKey(FronteraTunnelRunDeadlines bounds, long grantSequence, long transportUntil, long transportUntilUnix)
            {
                NativeUntil = bounds.NativeUntil;
                PollUntil = bounds.PollUntil;
                OfferUntil = bounds.OfferUntil;
                HardUntil = bounds.HardUntil;
                VisibleUntil = bounds.VisibleUntil;
                JoinUntil = bounds.JoinUntil;
                GrantSequence = grantSequence;
                TransportUntil = transportUntil;
                TransportUntilUnix = transportUntilUnix;
            }

            internal static DeadlinesKey FromNative(FronteraTunnelRunDeadlines bounds)
                => new DeadlinesKey(bounds, 0, 0, 0);

            internal static DeadlinesKey FromTransport(FronteraTunnelRunTransportDeadlines transport)
                => new DeadlinesKey(transport.Bounds, transport.GrantSequence, transport.TransportUntil, transport.TransportUntilUnix);

            public bool Equals(DeadlinesKey other)
                => NativeUntil == other.NativeUntil
                    && PollUntil == other.PollUntil
                    && OfferUntil == other.OfferUntil
                    && HardUntil == other.HardUntil
                    && VisibleUntil == other.VisibleUntil
                    && JoinUntil == other.JoinUntil
                    && GrantSequence == other.GrantSequence
                    && TransportUntil == other.TransportUntil
                    && TransportUntilUnix == other.TransportUntilUnix;

            public override bool Equals(object obj) => obj is DeadlinesKey other && Equals(other);

            public override int GetHashCode()
            {
                unchecked
                {
                    var hash = NativeUntil.GetHashCode();
                    hash = (hash * 397) ^ PollUntil.GetHashCode();
                    hash = (hash * 397) ^ OfferUntil.GetHashCode();
                    hash = (hash * 397) ^ HardUntil.GetHashCode();
                    hash = (hash * 397) ^ VisibleUntil.GetHashCode();
                    hash = (hash * 397) ^ JoinUntil.GetHashCode();
                    hash = (hash * 397) ^ GrantSequence.GetHashCode();
                    hash = (hash * 397) ^ TransportUntil.GetHashCode();
                    hash = (hash * 397) ^ TransportUntilUnix.GetHashCode();
                    return hash;
                }
            }
        }

        private readonly struct LocalSettlement
        {
            internal readonly FronteraTunnelRunTime ObservedAt;
            internal readonly FronteraTunnelRunDrain Flags;
            internal readonly bool RejectedByProof;

            internal LocalSettlement(FronteraTunnelRunTime observedAt, FronteraTunnelRunDrain flags, bool rejectedByProof)
            {
                ObservedAt = observedAt;
                Flags = flags;
                RejectedByProof = rejectedByProof;
            }
        }

        private enum InboundProofKind { Evidence, Settled }

        private readonly struct InboundProofItem
        {
            internal readonly InboundProofKind Kind;
            internal readonly FronteraStopEvidenceFrame Evidence;
            internal readonly FronteraTunnelRunTime ObservedAt;
            internal readonly FronteraTunnelRunDrain Settled;

            private InboundProofItem(InboundProofKind kind, FronteraStopEvidenceFrame evidence,
                FronteraTunnelRunTime observedAt, FronteraTunnelRunDrain settled)
            {
                Kind = kind;
                Evidence = evidence;
                ObservedAt = observedAt;
                Settled = settled;
            }

            internal static InboundProofItem ForEvidence(FronteraStopEvidenceFrame evidence)
                => new InboundProofItem(InboundProofKind.Evidence, evidence, default, default);

            internal static InboundProofItem ForSettled(FronteraTunnelRunTime observedAt, FronteraTunnelRunDrain settled)
                => new InboundProofItem(InboundProofKind.Settled, null, observedAt, settled);
        }

        private readonly object _gate = new object();
        private readonly FronteraForegroundEpochBinding _binding;
        private readonly string _attempt;
        private readonly string _connection;
        private readonly Func<bool> _isCurrent;
        private readonly Func<long> _now;
        private readonly Func<long> _qpcTicks;
        private readonly long _qpcFrequency;
        private readonly Action _onObservationCompleted;
        private readonly bool _preserveProofHoldForFinalizer;
        private readonly CancellationTokenSource _liveCts = new CancellationTokenSource();
        private readonly Queue<FronteraMediaGrant> _pendingGrants = new Queue<FronteraMediaGrant>();
        private readonly Queue<InboundProofItem> _proofQueue = new Queue<InboundProofItem>();
        private readonly TaskCompletionSource<LocalSettlement> _localSettlementTcs = Signal<LocalSettlement>();
        private readonly TaskCompletionSource<bool> _observationDoneTcs = Signal<bool>();
        private readonly TaskCompletionSource<bool> _helperStopHandledTcs = Signal<bool>();
        private readonly SemaphoreSlim _observeWake = new SemaphoreSlim(0, 1);
        private readonly SemaphoreSlim _drainWake = new SemaphoreSlim(0, 1);

        private string _prepareNonce;
        private FronteraMediaScope _boundScope;
        private long? _stageUntil;
        private bool _stageBound;
        private bool _begunWireReceived;
        private bool _ownerCommitted;
        private bool _activePublished;
        private bool _pregrantActiveSent;
        private long _lastAcceptedGrantSeq;
        private long _lastSentSnapshotSeq;
        private long _lastQpcMs;
        private DeadlinesKey _lastSentDeadlines;
        private bool _hasSentDeadlines;
        private long _updateVersion;
        private long _consumedUpdateVersion;
        private bool _pumpRunning;
        private Task _pumpTask = Task.CompletedTask;
        private bool _proofWorkerRunning;
        private Task _proofWorkerTask = Task.CompletedTask;
        private int _pendingTerminalIntake;
        private bool _manifestSlotClaimed;
        private bool _stopSlotClaimed;
        private bool _endedSlotClaimed;
        private bool _proofFenced;
        private bool _stopEvidencePassed;
        private bool _endedEvidencePassed;
        private bool _settledReceived;
        private bool _localSettlementUncertain;
        private bool _revoked;
        private bool _helperStopReceived;
        private bool _hasRevocation;
        private FronteraTunnelRunRevocation _revocation;
        private bool _revokeStarted;
        private Task<FronteraMediaWriteStatus> _revokeTask = Task.FromResult(FronteraMediaWriteStatus.Suppressed);
        private bool _observationStarted;
        private bool _observationFinished;
        private Task _observationTask = Task.CompletedTask;
        private FronteraStopResultSnapshot? _signedStopProof;
        private FronteraStopResultSnapshot? _finalStopProof;
        private bool _pipeSettled;
        private bool _proofReleased;
        private bool _localDrainEntered;
        private bool _localDrainCompleted;
        private long _lastObservedElapsed = -1;
        private long _lastDrainObservedElapsed = -1;
        private bool _disposed;
        private bool _detached;

        private FronteraForegroundMedia(
            FronteraForegroundEpochBinding binding,
            string attempt,
            string connection,
            Stream pipe,
            FronteraPipeReader parser,
            Func<bool> isCurrent,
            Func<bool> verifyMessage,
            Func<long> now,
            Func<long> qpcTicks,
            long qpcFrequency,
            Action onObservationCompleted,
            bool preserveProofHoldForFinalizer)
        {
            _binding = binding;
            _attempt = attempt;
            _connection = connection;
            _isCurrent = isCurrent;
            _now = now;
            _qpcTicks = qpcTicks;
            _qpcFrequency = qpcFrequency;
            _onObservationCompleted = onObservationCompleted;
            _preserveProofHoldForFinalizer = preserveProofHoldForFinalizer;
            var callbacks = new FronteraMediaCallbacks(BuildStage, ReceiveMediaMessage, OnWriteAmbiguity);
            Channel = new FronteraForegroundChannel(pipe, parser, isCurrent, verifyMessage, ReceiveHelperStop, now, callbacks);
        }

        internal event Action StateChanged;
        internal Action OnBeforeCommitCheckExit;
        internal Action OnBeforeProofItemProcess;
        internal Action OnBeforeTerminalRevoke;
        internal Action OnBeforeConsoleStop;

        internal FronteraForegroundChannel Channel { get; }
        internal FronteraForegroundEpochBinding Binding => _binding;
        internal Task ObservationCompletion => _observationDoneTcs.Task;
        internal Task HelperStopHandled => _helperStopHandledTcs.Task;

        internal string PrepareNonce { get { lock (_gate) return _prepareNonce; } }
        internal long? RetainedStageUntil { get { lock (_gate) return _stageUntil; } }
        internal bool LiveDisabled { get { lock (_gate) return _revoked || _disposed; } }
        internal bool ObservationFinished { get { lock (_gate) return _observationFinished; } }
        internal bool IsObserving { get { lock (_gate) return _observationStarted && !_observationFinished; } }
        internal bool PipeSettled { get { lock (_gate) return _pipeSettled; } }
        internal FronteraStopResultSnapshot? SignedStopProof { get { lock (_gate) return _signedStopProof; } }
        internal bool SignedStopConfirmed { get { lock (_gate) return _signedStopProof?.Confirmed == true; } }
        internal FronteraStopResultSnapshot? FinalStopProof { get { lock (_gate) return _finalStopProof; } }
        internal bool StopProofConfirmed { get { lock (_gate) return _finalStopProof?.Confirmed == true; } }
        internal bool IsPumpRunning { get { lock (_gate) return _pumpRunning; } }
        internal int PendingGrantCount { get { lock (_gate) return _pendingGrants.Count; } }
        internal bool LocalDrainEntered { get { lock (_gate) return _localDrainEntered; } }
        internal long LastObservedElapsed { get { lock (_gate) return _lastObservedElapsed; } }
        internal long LastDrainObservedElapsed { get { lock (_gate) return _lastDrainObservedElapsed; } }

        internal bool HasMediaScopeBound
        {
            get
            {
                if (!Channel.TryGetBoundScope(out var scope)) return false;
                lock (_gate) return _stageBound && _boundScope.Matches(scope);
            }
        }

        internal static bool TryCreate(
            FronteraForegroundEpochBinding binding,
            string attempt,
            string connection,
            Stream pipe,
            FronteraPipeReader parser,
            Func<bool> isCurrent,
            Func<bool> verifyMessage,
            Func<long> now,
            out FronteraForegroundMedia media,
            Func<long> qpcTicks = null,
            long? qpcFrequency = null,
            Action onObservationCompleted = null,
            bool preserveProofHoldForFinalizer = false)
        {
            media = null;
            if (binding == null || !binding.HasVerifiedStopVerifier
                || !FronteraStopEvidenceFrame.IsIdentity(attempt)
                || !FronteraStopEvidenceFrame.IsIdentity(connection)
                || attempt == connection
                || pipe == null || parser == null || isCurrent == null || verifyMessage == null || now == null)
                return false;

            var frequency = qpcFrequency ?? Stopwatch.Frequency;
            if (frequency <= 0) return false;

            var candidate = new FronteraForegroundMedia(binding, attempt, connection, pipe, parser, isCurrent,
                verifyMessage, now, qpcTicks ?? Stopwatch.GetTimestamp, frequency, onObservationCompleted,
                preserveProofHoldForFinalizer);
            if (!binding.Run.TryAttachMediaObserver(attempt, candidate))
            {
                candidate._liveCts.Dispose();
                candidate._observeWake.Dispose();
                candidate._drainWake.Dispose();
                return false;
            }
            media = candidate;
            return true;
        }

        // Aborts a newly constructed bridge whose host publication was rejected before Channel.Start().
        internal void AbortBeforeStart()
        {
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                _revoked = true;
                _proofFenced = true;
                _observationFinished = true;
            }
            DetachFromRun();
            _observationDoneTcs.TrySetResult(true);
            CancelQuietly(_liveCts);
            _liveCts.Dispose();
            _observeWake.Dispose();
            _drainWake.Dispose();
            NotifyStateChanged();
        }

        internal void NotifyChannelClosed()
        {
            WakeObserver();
            WakeDrain();
            NotifyStateChanged();
        }

        internal void NotifyClockChanged()
        {
            WakeObserver();
            WakeDrain();
            NotifyStateChanged();
        }

        internal async Task<bool> TrySettlePipeAsync(long until, CancellationToken cancellation)
        {
            if (PipeSettled) return true;
            var settled = await Channel.CloseAndSettleAsync(until, cancellation).ConfigureAwait(false);
            if (settled)
            {
                lock (_gate) _pipeSettled = true;
                NotifyStateChanged();
            }
            return settled;
        }

        internal void ReleaseProofHoldAndDetach()
        {
            bool releaseProof;
            FronteraMediaScope scope;
            string prepareNonce;
            lock (_gate)
            {
                releaseProof = !_proofReleased && _stageBound && !string.IsNullOrEmpty(_prepareNonce) && _boundScope.IsValid;
                if (releaseProof) _proofReleased = true;
                scope = _boundScope;
                prepareNonce = _prepareNonce;
            }
            if (releaseProof)
            {
                var identity = new FronteraStopProofIdentity(_binding.Generation, _attempt, prepareNonce, _connection);
                // Direct host disposal may precede the scheduler's Stop. Only revoke this
                // exact launch, and establish its stop window before detaching the proof.
                try
                {
                    _binding.Run.StopScoped(_binding.Generation, _attempt, prepareNonce, _connection);
                    _binding.Run.DisposeStopProof(identity, scope.BeginNonce);
                }
                catch (Exception) { }
            }
            DetachFromRun();
            NotifyStateChanged();
        }

        internal bool TryGetProofIdentity(out FronteraStopProofIdentity identity, out string beginNonce)
        {
            lock (_gate)
            {
                if (_stageBound && !string.IsNullOrEmpty(_prepareNonce) && _boundScope.IsValid)
                {
                    identity = new FronteraStopProofIdentity(_binding.Generation, _attempt, _prepareNonce, _connection);
                    beginNonce = _boundScope.BeginNonce;
                    return true;
                }
            }
            identity = default;
            beginNonce = null;
            return false;
        }

        internal async Task<byte[]> ExchangeAsync(byte[] request, CancellationToken cancellation)
        {
            if (!Foreground.TryDecode(request, out var frame)) return null;

            lock (_gate)
            {
                if (_revoked || _disposed) return null;
                if (frame.Type == Foreground.Kind.Prepare)
                {
                    if (_prepareNonce != null
                        || !FronteraStopEvidenceFrame.IsIdentity(frame.Nonce)
                        || frame.Nonce == _attempt || frame.Nonce == _connection)
                        return null;
                    _prepareNonce = frame.Nonce;
                }
                else if (frame.Type == Foreground.Kind.Begin)
                {
                    if (_prepareNonce == null || _stageBound || frame.Fields[1] != _attempt
                        || !FronteraMediaProtocol.IsValidScope(_attempt, _prepareNonce, frame.Nonce))
                        return null;
                }
            }

            var reply = await Channel.ExchangeAsync(request, cancellation).ConfigureAwait(false);
            if (reply != null && frame.Type == Foreground.Kind.Begin)
            {
                if (!Foreground.TryDecode(reply, out var response)
                    || response.Type != Foreground.Kind.Begun
                    || response.Nonce != frame.Nonce)
                    return null;

                // Record BEGUN wire receipt only. Never call PublishActive on BEGUN wire alone;
                // active publication waits until owner commit / ReadNativeDeadlines confirms commit.
                lock (_gate)
                {
                    if (!_revoked && !_disposed && _stageBound && _boundScope.BeginNonce == frame.Nonce)
                    {
                        _begunWireReceived = true;
                        if (_ownerCommitted) EnsurePumpLocked();
                    }
                }
                NotifyStateChanged();
            }
            return reply;
        }

        private FronteraMediaStage? BuildStage(string attempt, string beginNonce)
        {
            string prepareNonce;
            lock (_gate)
            {
                if (_revoked || _disposed || _stageBound || attempt != _attempt || string.IsNullOrEmpty(_prepareNonce))
                    return null;
                prepareNonce = _prepareNonce;
            }
            if (!FronteraMediaProtocol.IsValidScope(attempt, prepareNonce, beginNonce) || !_isCurrent())
                return null;

            // Sample QPC immediately before ReadStagingDeadlines with no locks held.
            if (!TrySampleQpc(out var qpcMs))
            {
                ScheduleScopedRunStop();
                return null;
            }

            var staging = _binding.Run.ReadStagingDeadlines(attempt, prepareNonce, beginNonce);
            if (!staging.HasValue
                || staging.Value.Attempt != attempt
                || staging.Value.BeginNonce != beginNonce
                || staging.Value.Bounds.Run != prepareNonce)
                return null;

            if (!FronteraMediaStage.TryCreate(staging.Value, qpcMs, out var stage)
                || !stage.Scope.IsValid
                || stage.Scope.Attempt != attempt
                || stage.Scope.Run != prepareNonce
                || stage.Scope.BeginNonce != beginNonce
                || !stage.Until.HasValue)
                return null;

            lock (_gate)
            {
                if (_revoked || _disposed || _stageBound) return null;
                _boundScope = stage.Scope;
                _stageUntil = stage.Until;
                _stageBound = true;
                _lastQpcMs = qpcMs;
                _lastSentSnapshotSeq = staging.Value.Bounds.Sequence;
            }
            return stage;
        }

        public void OnAttemptRevoked(FronteraTunnelRunRevocation revocation)
        {
            if (revocation.Attempt != _attempt) return;
            if (revocation.Connection != null && revocation.Connection != _connection) return;

            bool hasScope, startRevoke, startObserve;
            FronteraMediaScope boundScope;
            lock (_gate)
            {
                if (_prepareNonce != null && revocation.PrepareNonce != null && revocation.PrepareNonce != _prepareNonce)
                    return;
                _revoked = true;
                _pendingGrants.Clear();
                if (!_hasRevocation)
                {
                    _hasRevocation = true;
                    _revocation = revocation;
                }
                hasScope = _stageBound;
                boundScope = _boundScope;
                startRevoke = !_revokeStarted;
                if (startRevoke) _revokeStarted = true;
                startObserve = !_observationStarted && !_disposed;
                if (startObserve) _observationStarted = true;
            }

            var channelBound = Channel.TryGetBoundScope(out var channelScope) && hasScope && channelScope.Matches(boundScope);

            // Flush bounded revoke synchronously BEFORE Run.Change invokes cancellation callbacks.
            // FronteraForegroundChannel.RevokeAsync latches _revoked synchronously before any async I/O.
            if (startRevoke)
            {
                var revokeUntil = ComputeRevokeUntil(revocation);
                var task = channelBound
                    ? Channel.RevokeAsync(channelScope, revokeUntil, CancellationToken.None)
                    : Channel.RevokeAsync(revokeUntil, CancellationToken.None);
                TrackRevokeTask(task);
            }

            _ = Task.Run(() => CancelQuietly(_liveCts));

            if (startObserve)
            {
                if (channelBound)
                {
                    var observeTask = Task.Run(ObserveAfterRevokeAsync);
                    lock (_gate) _observationTask = observeTask;
                }
                else
                {
                    lock (_gate) _observationFinished = true;
                    _observationDoneTcs.TrySetResult(true);
                }
            }
            WakeObserver();
            WakeDrain();
            NotifyStateChanged();
        }

        public void OnAttemptCommitted(string attempt, string prepareNonce, string beginNonce)
        {
            if (attempt != _attempt) return;
            lock (_gate)
            {
                if (_revoked || _disposed || !_stageBound || _prepareNonce != prepareNonce
                    || _boundScope.BeginNonce != beginNonce)
                    return;
                _ownerCommitted = true;
                _updateVersion++;
                EnsurePumpLocked();
            }
            NotifyStateChanged();
        }

        public void OnDeadlinesChanged(string attempt, string prepareNonce)
        {
            if (attempt != _attempt) return;
            lock (_gate)
            {
                if (_revoked || _disposed || !_stageBound || _prepareNonce != prepareNonce || !_begunWireReceived)
                    return;
                _updateVersion++;
                EnsurePumpLocked();
            }
            NotifyStateChanged();
        }

        private bool ReceiveHelperStop(byte[] bytes)
        {
            try
            {
                bool hasScope, wasRevokedBefore;
                FronteraMediaScope boundScope;
                string prepareNonce;
                lock (_gate)
                {
                    wasRevokedBefore = _revoked || _hasRevocation || _revokeStarted;
                    _revoked = true;
                    _helperStopReceived = true;
                    _pendingGrants.Clear();
                    hasScope = _stageBound;
                    boundScope = _boundScope;
                    prepareNonce = _prepareNonce;
                }

                // Order helper STOP before any subsequent terminal media on the sole reader.
                var accepted = _binding.Run.ReceiveStop(_attempt, _connection, bytes);
                _binding.WakeScheduler();
                _ = Task.Run(() => CancelQuietly(_liveCts));
                WakeObserver();
                WakeDrain();

                if (accepted) return true;

                // Retain the authenticated proof reader when service REVOKE and helper STOP cross in flight.
                var channelBound = Channel.TryGetBoundScope(out var channelScope) && hasScope && channelScope.Matches(boundScope);
                if (!channelBound) return false;

                if (wasRevokedBefore || Channel.LiveDisabled) return true;

                if (!string.IsNullOrEmpty(prepareNonce))
                {
                    var identity = new FronteraStopProofIdentity(_binding.Generation, _attempt, prepareNonce, _connection);
                    if (_binding.Run.ReadStopProof(identity, boundScope.BeginNonce).HasValue)
                    {
                        _binding.Run.StopScoped(_binding.Generation, _attempt, prepareNonce, _connection);
                        _binding.WakeScheduler();
                        return true;
                    }
                }
                return false;
            }
            finally
            {
                _helperStopHandledTcs.TrySetResult(true);
                NotifyStateChanged();
            }
        }

        // Runs on the sole pipe reader thread. No async I/O, no crypto, no owner calls under locks.
        private void ReceiveMediaMessage(FronteraMediaHelperMessage message)
        {
            if (message == null) return;

            switch (message.Kind)
            {
                case FronteraMediaHelperKind.Grant:
                    var overflowed = false;
                    var enqueuedGrant = false;
                    lock (_gate)
                    {
                        if (_revoked || _disposed || _helperStopReceived || !_stageBound || !message.Scope.Matches(_boundScope))
                            return;
                        if (_pendingGrants.Count >= MaxPendingGrants)
                        {
                            _revoked = true;
                            _pendingGrants.Clear();
                            overflowed = true;
                        }
                        else
                        {
                            _pendingGrants.Enqueue(message.Grant);
                            enqueuedGrant = true;
                            EnsurePumpLocked();
                        }
                    }
                    if (enqueuedGrant) NotifyStateChanged();
                    if (overflowed) ScheduleScopedRunStop();
                    return;

                case FronteraMediaHelperKind.Evidence:
                    if (message.Evidence == null) return;
                    if (message.Evidence.Kind == FronteraStopEvidenceKind.Manifest)
                    {
                        var queuedManifest = false;
                        lock (_gate)
                        {
                            if (_disposed || _proofFenced || !_stageBound || !message.Scope.Matches(_boundScope)
                                || message.Evidence.Attempt != _attempt
                                || message.Evidence.Run != _prepareNonce
                                || message.Evidence.BeginNonce != _boundScope.BeginNonce
                                || _manifestSlotClaimed)
                                return;
                            _manifestSlotClaimed = true;
                            _proofQueue.Enqueue(InboundProofItem.ForEvidence(message.Evidence));
                            queuedManifest = true;
                            EnsureProofWorkerLocked();
                        }
                        if (queuedManifest) NotifyStateChanged();
                        return;
                    }
                    else
                    {
                        // Authenticated terminal evidence (STOP / ENDED): sample actual receipt off locks.
                        var receivedAt = ReadBindingTime();
                        bool validTerminal = false;
                        bool claimedSlot = false;
                        FronteraMediaScope scope = default;
                        string prepareNonce = null;
                        lock (_gate)
                        {
                            if (!_disposed && _stageBound && message.Scope.Matches(_boundScope)
                                && message.Evidence.Attempt == _attempt
                                && message.Evidence.Run == _prepareNonce
                                && message.Evidence.BeginNonce == _boundScope.BeginNonce)
                            {
                                validTerminal = true;
                                _revoked = true;
                                _pendingGrants.Clear();
                                scope = _boundScope;
                                prepareNonce = _prepareNonce;
                                if (!_proofFenced)
                                {
                                    if (message.Evidence.Kind == FronteraStopEvidenceKind.Stop && !_stopSlotClaimed)
                                    {
                                        _stopSlotClaimed = true;
                                        claimedSlot = true;
                                    }
                                    else if (message.Evidence.Kind == FronteraStopEvidenceKind.Ended && !_endedSlotClaimed)
                                    {
                                        _endedSlotClaimed = true;
                                        claimedSlot = true;
                                    }
                                }
                                if (claimedSlot) _pendingTerminalIntake++;
                            }
                        }
                        if (!validTerminal) return;

                        try
                        {
                            OnBeforeTerminalRevoke?.Invoke();
                            // Latch exact scoped owner & channel revoke immediately outside locks before queue work.
                            LatchScopedTerminalRevoke(scope, prepareNonce, receivedAt);
                        }
                        finally
                        {
                            if (claimedSlot)
                            {
                                lock (_gate)
                                {
                                    _pendingTerminalIntake--;
                                    if (!_disposed && !_proofFenced)
                                    {
                                        _proofQueue.Enqueue(InboundProofItem.ForEvidence(message.Evidence));
                                        EnsureProofWorkerLocked();
                                    }
                                }
                                WakeObserver();
                            }
                        }
                        NotifyStateChanged();
                        return;
                    }

                case FronteraMediaHelperKind.Settled:
                    {
                        var receivedAt = ReadBindingTime();
                        bool validTerminal = false;
                        bool claimedSlot = false;
                        FronteraMediaScope scope = default;
                        string prepareNonce = null;
                        lock (_gate)
                        {
                            if (!_disposed && _stageBound && message.Scope.Matches(_boundScope))
                            {
                                validTerminal = true;
                                _revoked = true;
                                _pendingGrants.Clear();
                                scope = _boundScope;
                                prepareNonce = _prepareNonce;
                                if (!_proofFenced && !_settledReceived)
                                {
                                    _settledReceived = true;
                                    claimedSlot = true;
                                    _pendingTerminalIntake++;
                                }
                            }
                        }
                        if (!validTerminal) return;

                        try
                        {
                            OnBeforeTerminalRevoke?.Invoke();
                            // Latch exact scoped owner & channel revoke immediately outside locks before queue work.
                            LatchScopedTerminalRevoke(scope, prepareNonce, receivedAt);
                        }
                        finally
                        {
                            if (claimedSlot)
                            {
                                lock (_gate)
                                {
                                    _pendingTerminalIntake--;
                                    if (!_disposed && !_proofFenced)
                                    {
                                        _proofQueue.Enqueue(InboundProofItem.ForSettled(receivedAt, message.Settled));
                                        EnsureProofWorkerLocked();
                                    }
                                }
                                WakeObserver();
                                WakeDrain();
                            }
                        }
                        NotifyStateChanged();
                        return;
                    }
            }
        }

        private void LatchScopedTerminalRevoke(FronteraMediaScope scope, string prepareNonce, FronteraTunnelRunTime receivedAt)
        {
            if (!string.IsNullOrEmpty(prepareNonce))
            {
                _binding.Run.StopScoped(_binding.Generation, _attempt, prepareNonce, _connection, receivedAt);
            }

            bool startRevoke, startObserve, hasRevocation;
            FronteraTunnelRunRevocation revocation;
            lock (_gate)
            {
                hasRevocation = _hasRevocation;
                revocation = _revocation;
                startRevoke = !_revokeStarted && !_disposed;
                if (startRevoke) _revokeStarted = true;
                startObserve = !_observationStarted && !_disposed;
                if (startObserve) _observationStarted = true;
            }

            var channelBound = Channel.TryGetBoundScope(out var channelScope) && channelScope.Matches(scope);
            if (startRevoke)
            {
                var revokeUntil = hasRevocation
                    ? ComputeRevokeUntil(revocation)
                    : FronteraTunnelRunClock.Add(_now(), ConfirmMilliseconds);
                var task = channelBound
                    ? Channel.RevokeAsync(channelScope, revokeUntil, CancellationToken.None)
                    : Channel.RevokeAsync(revokeUntil, CancellationToken.None);
                TrackRevokeTask(task);
            }

            _ = Task.Run(() => CancelQuietly(_liveCts));

            if (startObserve)
            {
                if (channelBound)
                {
                    var observeTask = Task.Run(ObserveAfterRevokeAsync);
                    lock (_gate) _observationTask = observeTask;
                }
                else
                {
                    lock (_gate) _observationFinished = true;
                    _observationDoneTcs.TrySetResult(true);
                }
            }

            _binding.WakeScheduler();
            WakeObserver();
            WakeDrain();
        }

        private void OnWriteAmbiguity()
        {
            string prepareNonce;
            lock (_gate)
            {
                _revoked = true;
                _pendingGrants.Clear();
                prepareNonce = _prepareNonce;
            }
            _ = Task.Run(() =>
            {
                CancelQuietly(_liveCts);
                if (!string.IsNullOrEmpty(prepareNonce))
                {
                    _binding.Run.StopScoped(_binding.Generation, _attempt, prepareNonce, _connection);
                    _binding.WakeScheduler();
                }
                WakeObserver();
            });
        }

        private void ScheduleScopedRunStop()
        {
            string prepareNonce;
            lock (_gate)
            {
                _revoked = true;
                _pendingGrants.Clear();
                prepareNonce = _prepareNonce;
            }
            _ = Task.Run(() =>
            {
                CancelQuietly(_liveCts);
                if (!string.IsNullOrEmpty(prepareNonce))
                {
                    _binding.Run.StopScoped(_binding.Generation, _attempt, prepareNonce, _connection);
                    _binding.WakeScheduler();
                }
                WakeObserver();
            });
        }

        internal bool StopForConsoleLock()
        {
            OnBeforeConsoleStop?.Invoke();
            // Called after the channel has irrevocably disabled dispatch.
            // The normal Stop path also owns the deadlines and proof observer.
            EnsureScopedRunStopped();
            return _binding.Run.IsAttemptLiveDisabled(_attempt);
        }

        private bool EnsureScopedRunStopped(FronteraTunnelRunTime? terminalReceivedAt = null)
        {
            string prepareNonce;
            lock (_gate) prepareNonce = _prepareNonce;
            if (string.IsNullOrEmpty(prepareNonce)) return false;
            var stopped = _binding.Run.StopScoped(_binding.Generation, _attempt, prepareNonce, _connection, terminalReceivedAt);
            _binding.WakeScheduler();
            return stopped;
        }

        private void EnsurePumpLocked()
        {
            if (_pumpRunning || _revoked || _disposed || !_stageBound) return;
            _pumpRunning = true;
            _pumpTask = Task.Run(PumpAsync);
        }

        private async Task PumpAsync()
        {
            try
            {
                while (true)
                {
                    FronteraMediaScope scope;
                    bool begunWire, ownerCommitted, activePublished, pregrantSent;
                    bool hasGrant = false;
                    bool hasUpdate = false;
                    FronteraMediaGrant grant = default;
                    long acceptedGrantSeq;
                    long observedVersion;

                    lock (_gate)
                    {
                        if (_revoked || _disposed || !_stageBound || !_begunWireReceived)
                        {
                            _pumpRunning = false;
                            break;
                        }
                        scope = _boundScope;
                        begunWire = _begunWireReceived;
                        ownerCommitted = _ownerCommitted;
                        activePublished = _activePublished;
                        pregrantSent = _pregrantActiveSent;
                        acceptedGrantSeq = _lastAcceptedGrantSeq;
                        observedVersion = _updateVersion;

                        if (activePublished && pregrantSent)
                        {
                            if (_pendingGrants.Count > 0)
                            {
                                grant = _pendingGrants.Dequeue();
                                hasGrant = true;
                            }
                            else if (_updateVersion != _consumedUpdateVersion)
                            {
                                // Consume update version BEFORE reading/sending so concurrent updates
                                // arriving during a delayed ACTIVE write are never lost.
                                _consumedUpdateVersion = observedVersion;
                                hasUpdate = true;
                            }
                            else
                            {
                                _pumpRunning = false;
                                break;
                            }
                        }
                    }

                    if (!begunWire || !Channel.Alive || Channel.LiveDisabled || Channel.WriteAmbiguous || !_isCurrent())
                    {
                        if (Channel.WriteAmbiguous) ScheduleScopedRunStop();
                        lock (_gate) { _pumpRunning = false; break; }
                    }

                    if (!activePublished)
                    {
                        // Confirm owner commit via ReadNativeDeadlines before calling PublishActive.
                        var committed = _binding.Run.ReadNativeDeadlines();
                        if (!committed.HasValue)
                        {
                            OnBeforeCommitCheckExit?.Invoke();
                            // Atomic recheck on exit: never lose an explicit owner commit or update.
                            lock (_gate)
                            {
                                if (!_revoked && !_disposed && _stageBound && _begunWireReceived
                                    && ((_ownerCommitted && !ownerCommitted) || _updateVersion != observedVersion))
                                    continue;
                                _pumpRunning = false;
                                break;
                            }
                        }
                        if (committed.Value.Run != scope.Run)
                        {
                            ScheduleScopedRunStop();
                            lock (_gate) { _pumpRunning = false; break; }
                        }
                        if (LiveDisabled || !_isCurrent() || !Channel.PublishActive(scope))
                        {
                            lock (_gate) { _pumpRunning = false; break; }
                        }
                        lock (_gate)
                        {
                            _ownerCommitted = true;
                            _activePublished = true;
                        }
                        activePublished = true;
                    }

                    if (!pregrantSent)
                    {
                        long pregrantVersion;
                        lock (_gate) pregrantVersion = _updateVersion;

                        var sentPregrant = await SendPregrantActiveAsync(scope, requireChanged: false).ConfigureAwait(false);
                        if (sentPregrant == FronteraMediaWriteStatus.Ambiguous)
                        {
                            ScheduleScopedRunStop();
                            lock (_gate) { _pumpRunning = false; break; }
                        }
                        if (sentPregrant == FronteraMediaWriteStatus.Sent)
                        {
                            lock (_gate)
                            {
                                _pregrantActiveSent = true;
                                if (_consumedUpdateVersion < pregrantVersion)
                                    _consumedUpdateVersion = pregrantVersion;
                            }
                            NotifyStateChanged();
                            continue;
                        }
                        var channelLive = Channel.Alive && !Channel.LiveDisabled && !Channel.WriteAmbiguous;
                        lock (_gate)
                        {
                            if (channelLive && !_revoked && !_disposed && _stageBound && _begunWireReceived
                                && _updateVersion != pregrantVersion)
                                continue;
                            _pumpRunning = false;
                            break;
                        }
                    }

                    if (hasGrant)
                    {
                        // Submit one exact pending grant to the owner before reading transport deadlines.
                        if (!CanSubmitGrant(grant, acceptedGrantSeq)) continue;

                        if (!_binding.Run.ReceiveTransportGrant(scope.Run, grant.GrantSequence,
                            grant.ElapsedSincePrepareMs, grant.UntilUnix, grant.TtlMs))
                        {
                            // Rejected grant (stale/duplicate seq, or invalid/expired causing owner StopAttempt).
                            if (LiveDisabled || Channel.LiveDisabled)
                            {
                                lock (_gate) { _pumpRunning = false; break; }
                            }
                            continue;
                        }

                        long grantVersion;
                        lock (_gate)
                        {
                            _lastAcceptedGrantSeq = grant.GrantSequence;
                            grantVersion = _updateVersion;
                        }

                        var grantStatus = await SendTransportActiveAsync(scope, grant.GrantSequence, requireChanged: false)
                            .ConfigureAwait(false);
                        if (grantStatus == FronteraMediaWriteStatus.Ambiguous)
                        {
                            ScheduleScopedRunStop();
                            lock (_gate) { _pumpRunning = false; break; }
                        }
                        if (grantStatus == FronteraMediaWriteStatus.Sent)
                        {
                            lock (_gate)
                            {
                                if (_consumedUpdateVersion < grantVersion)
                                    _consumedUpdateVersion = grantVersion;
                            }
                            NotifyStateChanged();
                        }
                        else if (LiveDisabled || Channel.LiveDisabled || !Channel.Alive)
                        {
                            lock (_gate) { _pumpRunning = false; break; }
                        }
                        continue;
                    }

                    if (hasUpdate)
                    {
                        FronteraMediaWriteStatus updateStatus;
                        if (acceptedGrantSeq == 0)
                            updateStatus = await SendPregrantActiveAsync(scope, requireChanged: true).ConfigureAwait(false);
                        else
                            updateStatus = await SendTransportActiveAsync(scope, acceptedGrantSeq, requireChanged: true).ConfigureAwait(false);

                        if (updateStatus == FronteraMediaWriteStatus.Ambiguous)
                        {
                            ScheduleScopedRunStop();
                            lock (_gate) { _pumpRunning = false; break; }
                        }
                        if (updateStatus == FronteraMediaWriteStatus.Sent)
                            NotifyStateChanged();
                        if (LiveDisabled || Channel.LiveDisabled || !Channel.Alive)
                        {
                            lock (_gate) { _pumpRunning = false; break; }
                        }
                    }
                }
            }
            catch (Exception)
            {
                lock (_gate) _pumpRunning = false;
            }
            finally
            {
                NotifyStateChanged();
            }
        }

        private bool CanSubmitGrant(FronteraMediaGrant grant, long lastAcceptedGrantSeq)
            => !LiveDisabled && Channel.Alive && !Channel.LiveDisabled && !Channel.WriteAmbiguous
                && _isCurrent() && grant.GrantSequence > lastAcceptedGrantSeq;

        private async Task<FronteraMediaWriteStatus> SendPregrantActiveAsync(FronteraMediaScope scope, bool requireChanged)
        {
            var preview = _binding.Run.ReadNativeDeadlines();
            if (!preview.HasValue || preview.Value.Run != scope.Run || !preview.Value.JoinUntil.HasValue)
                return FronteraMediaWriteStatus.Suppressed;

            if (requireChanged)
            {
                var previewKey = DeadlinesKey.FromNative(preview.Value);
                lock (_gate)
                {
                    if (_hasSentDeadlines && _lastSentDeadlines.Equals(previewKey))
                        return FronteraMediaWriteStatus.Suppressed;
                }
            }

            var hasCandidate = false;
            DeadlinesKey candidateKey = default;
            long candidateSnapshotSeq = 0;
            long candidateQpcMs = 0;
            var clockFault = false;

            var status = await Channel.SendActiveAsync(scope, boundScope =>
            {
                if (LiveDisabled || !boundScope.Matches(scope) || !_isCurrent()) return null;
                if (!TrySampleQpc(out var qpcMs))
                {
                    clockFault = true;
                    return null;
                }
                var fresh = _binding.Run.ReadNativeDeadlines();
                if (!fresh.HasValue || fresh.Value.Run != boundScope.Run || !fresh.Value.JoinUntil.HasValue)
                    return null;
                if (_now() >= fresh.Value.Until) return null;

                var key = DeadlinesKey.FromNative(fresh.Value);
                lock (_gate)
                {
                    if (_revoked || _disposed || fresh.Value.Sequence <= _lastSentSnapshotSeq)
                        return null;
                    if (requireChanged && _hasSentDeadlines && _lastSentDeadlines.Equals(key))
                        return null;
                }

                if (!FronteraMediaProtocol.TryEncodeActive(boundScope, fresh.Value, qpcMs, out var frame))
                    return null;

                hasCandidate = true;
                candidateKey = key;
                candidateSnapshotSeq = fresh.Value.Sequence;
                candidateQpcMs = qpcMs;
                return frame;
            }, preview.Value.Until, _liveCts.Token).ConfigureAwait(false);

            if (clockFault) ScheduleScopedRunStop();
            if (status == FronteraMediaWriteStatus.Sent && hasCandidate)
            {
                lock (_gate)
                {
                    _lastSentDeadlines = candidateKey;
                    _hasSentDeadlines = true;
                    _lastSentSnapshotSeq = candidateSnapshotSeq;
                    _lastQpcMs = candidateQpcMs;
                }
            }
            return status;
        }

        private async Task<FronteraMediaWriteStatus> SendTransportActiveAsync(FronteraMediaScope scope, long grantSequence,
            bool requireChanged)
        {
            var preview = _binding.Run.ReadTransportDeadlines(scope.Run, grantSequence);
            if (!preview.HasValue || preview.Value.Bounds.Run != scope.Run || preview.Value.GrantSequence != grantSequence)
                return FronteraMediaWriteStatus.Suppressed;

            if (requireChanged)
            {
                var previewKey = DeadlinesKey.FromTransport(preview.Value);
                lock (_gate)
                {
                    if (_hasSentDeadlines && _lastSentDeadlines.Equals(previewKey))
                        return FronteraMediaWriteStatus.Suppressed;
                }
            }

            var hasCandidate = false;
            DeadlinesKey candidateKey = default;
            long candidateSnapshotSeq = 0;
            long candidateQpcMs = 0;
            var clockFault = false;

            var status = await Channel.SendActiveAsync(scope, boundScope =>
            {
                if (LiveDisabled || !boundScope.Matches(scope) || !_isCurrent()) return null;
                // Resample QPC immediately before ReadTransportDeadlines.
                if (!TrySampleQpc(out var qpcMs))
                {
                    clockFault = true;
                    return null;
                }
                var fresh = _binding.Run.ReadTransportDeadlines(boundScope.Run, grantSequence);
                if (!fresh.HasValue || fresh.Value.Bounds.Run != boundScope.Run || fresh.Value.GrantSequence != grantSequence)
                    return null;
                if (_now() >= fresh.Value.Until) return null;

                var key = DeadlinesKey.FromTransport(fresh.Value);
                lock (_gate)
                {
                    if (_revoked || _disposed || fresh.Value.Bounds.Sequence <= _lastSentSnapshotSeq)
                        return null;
                    if (requireChanged && _hasSentDeadlines && _lastSentDeadlines.Equals(key))
                        return null;
                }

                if (!FronteraMediaProtocol.TryEncodeActive(boundScope, fresh.Value, qpcMs, out var frame))
                    return null;

                hasCandidate = true;
                candidateKey = key;
                candidateSnapshotSeq = fresh.Value.Bounds.Sequence;
                candidateQpcMs = qpcMs;
                return frame;
            }, preview.Value.Until, _liveCts.Token).ConfigureAwait(false);

            if (clockFault) ScheduleScopedRunStop();
            if (status == FronteraMediaWriteStatus.Sent && hasCandidate)
            {
                lock (_gate)
                {
                    _lastSentDeadlines = candidateKey;
                    _hasSentDeadlines = true;
                    _lastSentSnapshotSeq = candidateSnapshotSeq;
                    _lastQpcMs = candidateQpcMs;
                }
            }
            return status;
        }

        private void EnsureProofWorkerLocked()
        {
            if (_proofWorkerRunning || _disposed || _proofFenced) return;
            _proofWorkerRunning = true;
            _proofWorkerTask = Task.Run(ProcessProofQueueAsync);
        }

        private bool IsProofFencedOrDisposed()
        {
            lock (_gate) return _proofFenced || _disposed;
        }

        private void FenceProofQueue()
        {
            lock (_gate)
            {
                _proofFenced = true;
                _proofQueue.Clear();
            }
        }

        private bool IsPastObservationCutoff(bool hasRevocation, FronteraTunnelRunRevocation revocation)
        {
            if (!hasRevocation) return false;
            if (revocation.ClockFaulted || !ValidTime(revocation.StoppedAt)) return true;
            var now = ReadBindingTime();
            if (!ValidTime(now)) return true;
            var observeMonoUntil = FronteraTunnelRunClock.Add(revocation.StoppedAt.Elapsed, ObservationMilliseconds);
            var observeUnixUntil = FronteraTunnelRunClock.Add(revocation.StoppedAt.Unix, ObservationMilliseconds);
            if (revocation.HardUntil > 0) observeMonoUntil = Math.Min(observeMonoUntil, revocation.HardUntil);
            if (revocation.HardUnix > 0) observeUnixUntil = Math.Min(observeUnixUntil, revocation.HardUnix);
            return now.Elapsed >= observeMonoUntil || now.Unix >= observeUnixUntil;
        }

        private void ProcessProofQueueAsync()
        {
            try
            {
                while (true)
                {
                    InboundProofItem item;
                    FronteraMediaScope scope;
                    string prepareNonce;
                    bool hasRevocation;
                    FronteraTunnelRunRevocation revocation;
                    lock (_gate)
                    {
                        if (_disposed || _proofFenced || _proofQueue.Count == 0)
                        {
                            if (_disposed || _proofFenced) _proofQueue.Clear();
                            _proofWorkerRunning = false;
                            break;
                        }
                        item = _proofQueue.Dequeue();
                        scope = _boundScope;
                        prepareNonce = _prepareNonce;
                        hasRevocation = _hasRevocation;
                        revocation = _revocation;
                    }

                    OnBeforeProofItemProcess?.Invoke();
                    if (IsProofFencedOrDisposed())
                    {
                        FenceProofQueue();
                        continue;
                    }
                    if (!scope.IsValid || string.IsNullOrEmpty(prepareNonce)) continue;
                    if (IsPastObservationCutoff(hasRevocation, revocation))
                    {
                        FenceProofQueue();
                        continue;
                    }

                    var identity = new FronteraStopProofIdentity(_binding.Generation, _attempt, prepareNonce, _connection);

                    if (item.Kind == InboundProofKind.Evidence)
                    {
                        var evidence = item.Evidence;
                        if (evidence.Kind == FronteraStopEvidenceKind.Stop || evidence.Kind == FronteraStopEvidenceKind.Ended)
                        {
                            EnsureScopedRunStopped();
                        }
                        if (IsProofFencedOrDisposed()) continue;
                        var accepted = _binding.Run.ReceiveStopProofEvidence(identity, evidence);
                        if (accepted)
                        {
                            lock (_gate)
                            {
                                if (evidence.Kind == FronteraStopEvidenceKind.Stop) _stopEvidencePassed = true;
                                else if (evidence.Kind == FronteraStopEvidenceKind.Ended) _endedEvidencePassed = true;
                            }
                        }
                        _binding.WakeScheduler();
                        WakeObserver();
                        NotifyStateChanged();
                    }
                    else
                    {
                        // Never rewrite SETTLED actual receipt time to a later revocation.
                        // First terminal already anchored revocation to receipt; any earlier sample fails honestly as uncertain.
                        var observedAt = item.ObservedAt;
                        EnsureScopedRunStopped(observedAt);
                        if (IsProofFencedOrDisposed()) continue;

                        var recorded = _binding.Run.RecordStopProofSettlement(identity, scope.BeginNonce, observedAt, item.Settled);
                        var rejectedWithProof = !recorded && _binding.Run.ReadStopProof(identity, scope.BeginNonce).HasValue;
                        if (rejectedWithProof)
                        {
                            lock (_gate) _localSettlementUncertain = true;
                        }
                        _localSettlementTcs.TrySetResult(new LocalSettlement(observedAt, item.Settled, rejectedWithProof));
                        _binding.WakeScheduler();
                        WakeObserver();
                        WakeDrain();
                        NotifyStateChanged();
                    }
                }
            }
            catch (Exception)
            {
                lock (_gate) _proofWorkerRunning = false;
            }
            finally
            {
                WakeObserver();
                WakeDrain();
                NotifyStateChanged();
            }
        }

        // Local drain runs independently of signed terminal confirmation and never infers success
        // from STOP_ACK, pipe close, or helper exit.
        internal async Task<FronteraTunnelRunDrain> DrainAsync(long until, CancellationToken cancellation)
        {
            if (!HasMediaScopeBound)
            {
                lock (_gate)
                {
                    _revoked = true;
                    _localDrainEntered = true;
                }
                NotifyStateChanged();
                CancelQuietly(_liveCts);
                var closed = await Channel.CloseAndSettleAsync(until, cancellation).ConfigureAwait(false);
                lock (_gate)
                {
                    _pipeSettled = closed;
                    _localDrainCompleted = true;
                    _observationFinished = true;
                }
                if (closed && !_preserveProofHoldForFinalizer)
                    DetachFromRun();
                _observationDoneTcs.TrySetResult(true);
                NotifyStateChanged();
                return closed ? new FronteraTunnelRunDrain(true, true, true) : default;
            }

            bool startRevoke, startObserve, hasRevocation;
            FronteraTunnelRunRevocation revocation;
            FronteraMediaScope scope;
            lock (_gate)
            {
                _revoked = true;
                _localDrainEntered = true;
                _pendingGrants.Clear();
                hasRevocation = _hasRevocation;
                revocation = _revocation;
                scope = _boundScope;
                startRevoke = !_revokeStarted;
                if (startRevoke) _revokeStarted = true;
                startObserve = !_observationStarted && !_disposed;
                if (startObserve) _observationStarted = true;
            }
            NotifyStateChanged();

            if (startRevoke)
            {
                var revokeUntil = hasRevocation ? ComputeRevokeUntil(revocation) : until;
                TrackRevokeTask(Channel.RevokeAsync(scope, revokeUntil, CancellationToken.None));
            }
            if (startObserve)
            {
                var observeTask = Task.Run(ObserveAfterRevokeAsync);
                lock (_gate) _observationTask = observeTask;
            }

            try
            {
                if (hasRevocation && revocation.ClockFaulted) return default;

                var stoppedAt = hasRevocation ? revocation.StoppedAt : ReadBindingTime();
                if (!ValidTime(stoppedAt)) return default;

                var localMonoUntil = Math.Min(until, FronteraTunnelRunClock.Add(stoppedAt.Elapsed, LocalDrainMilliseconds));
                var localUnixUntil = FronteraTunnelRunClock.Add(stoppedAt.Unix, LocalDrainMilliseconds);
                if (hasRevocation && revocation.HardUntil > 0)
                    localMonoUntil = Math.Min(localMonoUntil, revocation.HardUntil);
                if (hasRevocation && revocation.HardUnix > 0)
                    localUnixUntil = Math.Min(localUnixUntil, revocation.HardUnix);

                var lastSeen = stoppedAt;
                while (true)
                {
                    if (_localSettlementTcs.Task.IsCompleted)
                    {
                        var settlement = _localSettlementTcs.Task.GetAwaiter().GetResult();
                        var timely = !settlement.RejectedByProof
                            && ValidTime(settlement.ObservedAt)
                            && settlement.ObservedAt.Elapsed >= stoppedAt.Elapsed
                            && settlement.ObservedAt.Elapsed < localMonoUntil
                            && settlement.ObservedAt.Unix >= stoppedAt.Unix
                            && settlement.ObservedAt.Unix < localUnixUntil;
                        return timely ? settlement.Flags : default;
                    }

                    if (cancellation.IsCancellationRequested) return default;

                    var now = ReadBindingTime();
                    if (!ValidTime(now) || now.Elapsed < lastSeen.Elapsed || now.Unix < lastSeen.Unix
                        || now.Elapsed >= localMonoUntil || now.Unix >= localUnixUntil)
                        return default;
                    lastSeen = now;

                    if (!Channel.Alive && IsProofQueueIdle() && !_localSettlementTcs.Task.IsCompleted)
                        return default;

                    var remaining = Math.Min(localMonoUntil - now.Elapsed, localUnixUntil - now.Unix);
                    if (remaining <= 0) return default;
                    var delayMs = (int)Math.Min(PollStepMilliseconds, remaining);
                    lock (_gate) _lastDrainObservedElapsed = now.Elapsed;
                    NotifyStateChanged();
                    var wait = WaitDrainStepAsync(delayMs, cancellation);
                    await Task.WhenAny(_localSettlementTcs.Task, wait).ConfigureAwait(false);
                }
            }
            finally
            {
                lock (_gate) _localDrainCompleted = true;
                WakeObserver();
                NotifyStateChanged();
            }
        }

        // Keeps the authenticated pipe and owner stop-proof observer alive until signed terminal
        // confirmation/unconfirmation or the original 8s observation cutoff clipped by hard expiry.
        private async Task ObserveAfterRevokeAsync()
        {
            FronteraMediaScope scope;
            string prepareNonce;
            bool hasRevocation;
            FronteraTunnelRunRevocation revocation;
            lock (_gate)
            {
                scope = _boundScope;
                prepareNonce = _prepareNonce;
                hasRevocation = _hasRevocation;
                revocation = _revocation;
            }

            var hasIdentity = scope.IsValid && !string.IsNullOrEmpty(prepareNonce);
            var identity = hasIdentity
                ? new FronteraStopProofIdentity(_binding.Generation, _attempt, prepareNonce, _connection)
                : default;

            var exitedByTimeout = false;
            var exitedByClockFault = false;
            var exitedByDisposed = false;

            try
            {
                var stoppedAt = hasRevocation ? revocation.StoppedAt : ReadBindingTime();
                var clockFaulted = (hasRevocation && revocation.ClockFaulted) || !ValidTime(stoppedAt);

                var observeMonoUntil = clockFaulted ? 0 : FronteraTunnelRunClock.Add(stoppedAt.Elapsed, ObservationMilliseconds);
                var observeUnixUntil = clockFaulted ? 0 : FronteraTunnelRunClock.Add(stoppedAt.Unix, ObservationMilliseconds);
                var localMonoUntil = clockFaulted ? 0 : FronteraTunnelRunClock.Add(stoppedAt.Elapsed, LocalDrainMilliseconds);
                var localUnixUntil = clockFaulted ? 0 : FronteraTunnelRunClock.Add(stoppedAt.Unix, LocalDrainMilliseconds);

                if (!clockFaulted && hasRevocation && revocation.HardUntil > 0)
                {
                    observeMonoUntil = Math.Min(observeMonoUntil, revocation.HardUntil);
                    localMonoUntil = Math.Min(localMonoUntil, revocation.HardUntil);
                }
                if (!clockFaulted && hasRevocation && revocation.HardUnix > 0)
                {
                    observeUnixUntil = Math.Min(observeUnixUntil, revocation.HardUnix);
                    localUnixUntil = Math.Min(localUnixUntil, revocation.HardUnix);
                }

                if (!clockFaulted && hasIdentity)
                {
                    var lastSeen = stoppedAt;
                    while (true)
                    {
                        bool disposed, localDrainCompleted, stopPassed, endedPassed, settlementUncertain;
                        lock (_gate)
                        {
                            disposed = _disposed;
                            localDrainCompleted = _localDrainCompleted;
                            stopPassed = _stopEvidencePassed;
                            endedPassed = _endedEvidencePassed;
                            settlementUncertain = _localSettlementUncertain;
                        }
                        if (disposed) { exitedByDisposed = true; break; }

                        var now = ReadBindingTime();
                        if (!ValidTime(now) || now.Elapsed < lastSeen.Elapsed || now.Unix < lastSeen.Unix)
                        {
                            exitedByClockFault = true;
                            break;
                        }
                        lastSeen = now;

                        // Original hard / 8s observation cutoff MUST win even when the proof queue is not idle.
                        if (now.Elapsed >= observeMonoUntil || now.Unix >= observeUnixUntil)
                        {
                            exitedByTimeout = true;
                            break;
                        }

                        if (!IsProofQueueIdle())
                        {
                            var remainingPending = Math.Min(observeMonoUntil - now.Elapsed, observeUnixUntil - now.Unix);
                            if (remainingPending <= 0) { exitedByTimeout = true; break; }
                            lock (_gate) _lastObservedElapsed = now.Elapsed;
                            NotifyStateChanged();
                            await WaitObserveStepAsync((int)Math.Min(PollStepMilliseconds, remainingPending)).ConfigureAwait(false);
                            continue;
                        }

                        var snapshotOpt = _binding.Run.ReadStopProof(identity, scope.BeginNonce);
                        if (!snapshotOpt.HasValue)
                        {
                            // BEGIN never committed a stop proof collector; wait only for local drain or pipe close.
                            if (localDrainCompleted || !Channel.Alive
                                || now.Elapsed >= localMonoUntil || now.Unix >= localUnixUntil)
                                break;
                        }
                        else
                        {
                            var snapshot = snapshotOpt.Value;
                            var localWindowOpen = !snapshot.LocalSettlementObserved
                                && !settlementUncertain
                                && !snapshot.Uncertain
                                && Channel.Alive
                                && now.Elapsed < localMonoUntil
                                && now.Unix < localUnixUntil;

                            var observationSettled = (snapshot.Confirmed && !settlementUncertain)
                                || (snapshot.SignedTerminal.HasValue && !localWindowOpen)
                                || (endedPassed && (snapshot.Uncertain || settlementUncertain) && !localWindowOpen);

                            var pipeClosedSettled = false;
                            if (!Channel.Alive)
                            {
                                if (endedPassed)
                                    pipeClosedSettled = snapshot.SignedTerminal.HasValue || snapshot.Uncertain || settlementUncertain;
                                else if (stopPassed)
                                    pipeClosedSettled = snapshot.StopNoticeRecorded || snapshot.Uncertain || settlementUncertain;
                                else
                                    pipeClosedSettled = true;
                            }

                            if (observationSettled || pipeClosedSettled)
                            {
                                // Allow pending AckStop / DrainAsync on the scheduler to complete before closing pipe.
                                if (localDrainCompleted || disposed || !Channel.Alive)
                                    break;
                            }
                        }

                        var remaining = Math.Min(observeMonoUntil - now.Elapsed, observeUnixUntil - now.Unix);
                        if (remaining <= 0) { exitedByTimeout = true; break; }
                        lock (_gate) _lastObservedElapsed = now.Elapsed;
                        NotifyStateChanged();
                        await WaitObserveStepAsync((int)Math.Min(PollStepMilliseconds, remaining)).ConfigureAwait(false);
                    }
                }

                var failedCutoff = clockFaulted || exitedByClockFault || exitedByTimeout;

                // Fence all late proof work immediately before reading final snapshot or closing pipe.
                Task pumpTask, proofTask;
                Task<FronteraMediaWriteStatus> revokeTask;
                bool settlementUncertainFinal;
                lock (_gate)
                {
                    _proofFenced = true;
                    _proofQueue.Clear();
                    pumpTask = _pumpTask;
                    proofTask = _proofWorkerTask;
                    revokeTask = _revokeTask;
                    settlementUncertainFinal = _localSettlementUncertain;
                }

                if (!failedCutoff && !exitedByDisposed)
                {
                    await WaitTasksBoundedTogetherAsync(250, proofTask, pumpTask, revokeTask).ConfigureAwait(false);
                }

                FronteraStopResultSnapshot? signedSnapshot = null;
                if (hasIdentity)
                {
                    signedSnapshot = _binding.Run.ReadStopProof(identity, scope.BeginNonce);
                    if (signedSnapshot.HasValue && (failedCutoff || settlementUncertainFinal))
                        signedSnapshot = MarkUnconfirmedSnapshot(signedSnapshot.Value, settlementUncertainFinal);
                }

                var closeUntil = FronteraTunnelRunClock.Add(_now(), CloseSettleMilliseconds);
                var pipeSettled = await Channel.CloseAndSettleAsync(closeUntil, CancellationToken.None).ConfigureAwait(false);

                var finalSnapshot = signedSnapshot;
                if (finalSnapshot.HasValue && !pipeSettled)
                    finalSnapshot = MarkUnconfirmedSnapshot(finalSnapshot.Value, settlementUncertainFinal);

                lock (_gate)
                {
                    _pipeSettled = pipeSettled;
                    _signedStopProof = signedSnapshot;
                    _finalStopProof = finalSnapshot;
                }

                // Honor CloseAndSettleAsync result; preserve proof hold until settled or released by host finalizer.
                if (pipeSettled && !_preserveProofHoldForFinalizer)
                    ReleaseProofHoldAndDetach();
            }
            catch (Exception)
            {
                lock (_gate)
                {
                    _proofFenced = true;
                    _proofQueue.Clear();
                    _pipeSettled = false;
                    if (_finalStopProof.HasValue)
                        _finalStopProof = MarkUnconfirmedSnapshot(_finalStopProof.Value, _localSettlementUncertain);
                }
                try { Channel.Dispose(); } catch (Exception) { }
            }
            finally
            {
                lock (_gate) _observationFinished = true;
                _observationDoneTcs.TrySetResult(true);
                NotifyStateChanged();
                try { _onObservationCompleted?.Invoke(); }
                catch (Exception) { }
                try { _binding.WakeScheduler(); }
                catch (Exception) { }
            }
        }

        private static FronteraStopResultSnapshot MarkUnconfirmedSnapshot(FronteraStopResultSnapshot snapshot, bool settlementUncertain)
            => new FronteraStopResultSnapshot(
                snapshot.LocalSettlementObserved,
                snapshot.WorkSettled,
                snapshot.HeldInputsReleased,
                snapshot.BuffersReturned,
                snapshot.StopNoticeRecorded,
                !settlementUncertain && snapshot.TimelyDrain,
                snapshot.SignedTerminal,
                confirmed: false,
                uncertain: true);

        private async Task WaitObserveStepAsync(int milliseconds)
        {
            if (milliseconds <= 0) return;
            try { await _observeWake.WaitAsync(milliseconds).ConfigureAwait(false); }
            catch (ObjectDisposedException) { }
        }

        private async Task WaitDrainStepAsync(int milliseconds, CancellationToken cancellation)
        {
            if (milliseconds <= 0) return;
            try { await _drainWake.WaitAsync(milliseconds, cancellation).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        }

        private static async Task WaitTasksBoundedTogetherAsync(int milliseconds, params Task[] tasks)
        {
            var pending = new List<Task>(tasks.Length);
            for (var i = 0; i < tasks.Length; i++)
            {
                if (tasks[i] != null && !tasks[i].IsCompleted) pending.Add(tasks[i]);
            }
            if (pending.Count == 0) return;
            try { await Task.WhenAny(Task.WhenAll(pending), Task.Delay(milliseconds)).ConfigureAwait(false); }
            catch (Exception) { }
        }

        private void TrackRevokeTask(Task<FronteraMediaWriteStatus> task)
        {
            lock (_gate) _revokeTask = task;
            _ = task.ContinueWith(completed =>
            {
                if (completed.IsFaulted) _ = completed.Exception;
                WakeObserver();
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        private long ComputeRevokeUntil(FronteraTunnelRunRevocation revocation)
        {
            if (revocation.ClockFaulted) return _now();
            var until = revocation.DrainUntil > 0
                ? revocation.DrainUntil
                : FronteraTunnelRunClock.Add(_now(), ConfirmMilliseconds);
            if (revocation.HardUntil > 0) until = Math.Min(until, revocation.HardUntil);
            return until;
        }

        private bool TrySampleQpc(out long qpcMs)
        {
            qpcMs = 0;
            long ticks;
            try { ticks = _qpcTicks(); }
            catch (Exception) { return false; }

            if (!FronteraMediaProtocol.TryStopwatchTicksToMilliseconds(ticks, _qpcFrequency, out var sampled))
                return false;

            lock (_gate)
            {
                if (_lastQpcMs > 0 && sampled < _lastQpcMs) return false;
            }
            qpcMs = sampled;
            return true;
        }

        private FronteraTunnelRunTime ReadBindingTime()
        {
            try { return _binding.ReadTime(); }
            catch (Exception) { return default; }
        }

        private static bool ValidTime(FronteraTunnelRunTime time)
            => time.Elapsed >= 0 && time.Unix > 0 && time.Unix <= FronteraStopProofScope.MaxUnix;

        private bool IsProofQueueIdle()
        {
            lock (_gate) return !_proofWorkerRunning && _proofQueue.Count == 0 && _pendingTerminalIntake == 0;
        }

        private void WakeObserver()
        {
            try { _observeWake.Release(); }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private void WakeDrain()
        {
            try { _drainWake.Release(); }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private void NotifyStateChanged()
        {
            var handler = StateChanged;
            if (handler == null) return;
            try { handler(); }
            catch (Exception) { }
        }

        private void DetachFromRun()
        {
            lock (_gate)
            {
                if (_detached) return;
                _detached = true;
            }
            try { _binding.Run.DetachMediaObserver(this); }
            catch (Exception) { }
        }

        public void Dispose()
        {
            bool shouldSignalDone;
            bool releaseNow;
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                _revoked = true;
                _proofFenced = true;
                _pendingGrants.Clear();
                _proofQueue.Clear();
                shouldSignalDone = !_observationStarted;
                if (shouldSignalDone) _observationFinished = true;
                releaseNow = !_preserveProofHoldForFinalizer;
            }
            CancelQuietly(_liveCts);
            WakeObserver();
            WakeDrain();
            Channel.Dispose();
            if (releaseNow)
                ReleaseProofHoldAndDetach();
            if (shouldSignalDone)
                _observationDoneTcs.TrySetResult(true);
            NotifyStateChanged();
        }

        private static void CancelQuietly(CancellationTokenSource source)
        {
            try { source.Cancel(); }
            catch (AggregateException) { }
            catch (ObjectDisposedException) { }
        }

        private static TaskCompletionSource<T> Signal<T>()
            => new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
