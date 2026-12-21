using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using static EightWest.Agent.FronteraTunnelRunClock;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Proof = EightWest.Agent.FronteraTunnelProof;

namespace EightWest.Agent
{
    internal readonly struct FronteraTunnelRunRevocation
    {
        internal readonly string Attempt;
        internal readonly string PrepareNonce;
        internal readonly string Connection;
        internal readonly FronteraTunnelRunTime StoppedAt;
        internal readonly long DrainUntil;
        internal readonly long HardUntil;
        internal readonly long HardUnix;
        internal readonly bool ClockFaulted;
        internal readonly bool FromHelperStop;
        internal readonly string Why; // One of the words in FronteraEndReport, or null when somebody else knows better.

        internal FronteraTunnelRunRevocation(string attempt, string prepareNonce, string connection,
            FronteraTunnelRunTime stoppedAt, long drainUntil, long hardUntil, long hardUnix,
            bool clockFaulted, bool fromHelperStop, string why = null)
        {
            Why = why;
            Attempt = attempt;
            PrepareNonce = prepareNonce;
            Connection = connection;
            StoppedAt = stoppedAt;
            DrainUntil = drainUntil;
            HardUntil = hardUntil;
            HardUnix = hardUnix;
            ClockFaulted = clockFaulted;
            FromHelperStop = fromHelperStop;
        }
    }

    internal interface IFronteraTunnelRunMediaObserver
    {
        void OnAttemptRevoked(FronteraTunnelRunRevocation revocation);
        void OnAttemptCommitted(string attempt, string prepareNonce, string beginNonce);
        void OnDeadlinesChanged(string attempt, string prepareNonce);
    }

    // Owns one authenticated offer epoch. The scheduler can start another step while an earlier
    // step is awaiting I/O. All state changes and result acceptance are serialized.
    internal sealed class FronteraTunnelRun
    {
        private const long PollInterval = 10_000, ConsolePollInterval = 1_000, PollLifetime = 45_000;
        private const long OpenRetry = 1_000, PendingLeaseLifetime = 15_000;
        private const long NativeLifetime = 30_000, JoinLifetime = 12_000, StopLifetime = 3_000;
        private const int AttemptLimit = 4096;

        private enum Stage { Present, Prepare, Repoll, SignLaunch, Prove, SignRegistration, Register, Begin, Active, Stopped }
        private enum Kind { Present, Foreground, Broker, SignLaunch, SignRegistration, SignRenewal, AckStop, Drain }

        private sealed class Attempt
        {
            internal readonly Proof.Launch Launch;
            internal readonly CancellationTokenSource Cancellation = new CancellationTokenSource();
            internal Stage Stage;
            internal Foreground Link;
            internal string PrepareNonce, PeerConnection, Signature;
            internal Proof.Registration Registration;
            internal Proof.HostBootstrap Bootstrap;
            internal FronteraTunnelOffer BootstrapOffer;
            internal Dictionary<string, object> Renewal;
            internal bool? LocalResourcesReleased;
            internal long? Admission; // The setting that this attempt began under.
            internal bool Signed, Finished, BrokerUncertain, BrokerExpired, DrainStarted, Drained, HostExited;
            internal int LiveDisabled;
            internal byte[] StopAck;
            internal long PresentUntil, LaunchUntil, ProveUntil, CheckAt, VisibleUntil, PrepareAt, RepollAt, JoinUntil, RegisterUntil;
            internal long NativeUntil, RenewAt, HardUntil, HardUnix, BootstrapAt, BootstrapUnix;
            internal long TransportUntil, TransportUnix, TransportSequence, TransportElapsed, DrainUntil, SnapshotSequence;

            internal Attempt(Proof.Launch launch) { Launch = launch; }
        }

        private sealed class Work
        {
            internal readonly Kind Kind;
            internal readonly Attempt Attempt;
            internal readonly CancellationTokenSource OwnedCancellation;
            internal readonly CancellationToken Cancellation;
            internal readonly long Started;
            internal FronteraTunnelOperation Operation;
            internal FronteraTunnelWire.Request BrokerRequest;
            internal Foreground.Kind Command;
            internal byte[] Bytes;
            internal long Until, PollBound;
            internal bool Repoll, Invalidated, Dispatched, CancellationRequested;
            internal bool ReportOnly; // Says how the PC is doing while an attempt is being cleared away. Nothing can begin with it.
            internal string Kx, Sign, Nonce;
            internal Dictionary<string, object> Renewal;
            internal FronteraStopProofScope StopProofScope;
            internal FronteraStopEvidenceFrame StagedManifest;

            internal Work(Kind kind, Attempt attempt, long started)
            {
                Kind = kind;
                Attempt = attempt;
                if (kind == Kind.AckStop || kind == Kind.Drain || attempt == null)
                    OwnedCancellation = new CancellationTokenSource();
                Cancellation = (OwnedCancellation ?? attempt.Cancellation).Token;
                Started = started;
            }
        }

        private sealed class StopProofObservation
        {
            internal readonly FronteraStopProofScope Scope;
            internal readonly string BeginNonce;
            internal readonly FronteraStopResultCollector Collector;
            internal long StopUntil;
            internal bool NoticeReserved;
            internal bool HoldObservation;

            internal StopProofObservation(FronteraTunnelRun owner, FronteraStopProofScope scope, string beginNonce)
            {
                Scope = scope;
                BeginNonce = beginNonce;
                Collector = new FronteraStopResultCollector(scope, beginNonce, owner._stopVerifier, owner._readTime,
                    (source, until, signedUnix, token) => owner.ReserveStopNotice(this, source, until, signedUnix, token));
            }
        }

        private sealed class MediaObserverRegistration
        {
            internal readonly string Attempt;
            internal readonly IFronteraTunnelRunMediaObserver Observer;
            internal bool HoldingStopProof;

            internal MediaObserverRegistration(string attempt, IFronteraTunnelRunMediaObserver observer)
            {
                Attempt = attempt;
                Observer = observer;
            }
        }

        private readonly object _gate = new object();
        private readonly FronteraTunnelRunClock _clock = new FronteraTunnelRunClock();
        private readonly Func<FronteraTunnelRunTime> _readTime;
        private readonly Func<Foreground.Peer> _readPeer;
        private readonly Func<string> _nonce;
        private readonly IFronteraTunnelRunForeground _foregroundIo;
        private readonly Func<FronteraTunnelWire, FronteraTunnelWire.Request, CancellationToken, Task<byte[]>> _broker;
        private readonly Action<CancellationTokenSource> _cancel;
        private readonly IFronteraTunnelRunSigner _signer;
        private readonly IFronteraStopSignatureVerifier _stopVerifier;
        private readonly FronteraTunnelWire _wire;
        private readonly HashSet<string> _attempts = new HashSet<string>(StringComparer.Ordinal);
        private MediaObserverRegistration _mediaObserver;
        private List<Action> _revokePending;
        private List<Action> _commitNotifyPending;
        private List<Action> _deadlineNotifyPending;
        private List<CancellationTokenSource> _cancelPending;
        private StopProofObservation _stopProof;
        private FronteraStopResultCollector _disposeStopProofPending;
        private FronteraTunnelOffer _offer;
        private Attempt _attempt;
        private Work _poll, _control, _foreground, _drain, _ack;
        private long _pollAt, _onlineUntil, _stopUntil, _drainedAt, _signedStopUntil, _openNonceUntil, _registrationUntil;
        private string _stoppedNonce, _openNonce;
        private bool _retired, _clockFaulted, _stopReceipt, _stopDrained, _signedStopObserved, _discoveryNeedsIdle;

        internal FronteraTunnelRun(FronteraTunnelOffer offer, Func<FronteraTunnelRunTime> readTime,
            Func<Foreground.Peer> readPeer, Func<string> nonce, IFronteraTunnelRunIo io,
            Func<FronteraTunnelWire, Func<long>, IFronteraTunnelRunSigner> createSigner,
            IFronteraStopSignatureVerifier stopVerifier = null)
            : this(offer, readTime, readPeer, nonce, io, createSigner,
                (_, request, token) => io.BrokerAsync(request.Operation, request.CopyBody(), token), null, stopVerifier: stopVerifier)
        { }

        internal FronteraTunnelRun(FronteraTunnelOffer offer, Func<FronteraTunnelRunTime> readTime,
            Func<Foreground.Peer> readPeer, Func<string> nonce, IFronteraTunnelRunForeground foreground,
            Func<FronteraTunnelWire, Func<long>, IFronteraTunnelRunSigner> createSigner,
            Func<FronteraTunnelWire, FronteraTunnelWire.Request, CancellationToken, Task<byte[]>> broker,
            Func<FronteraTunnelOffer> readOffer, Action<CancellationTokenSource> cancel = null,
            IFronteraStopSignatureVerifier stopVerifier = null)
        {
            _offer = offer ?? throw new ArgumentNullException(nameof(offer));
            _readTime = readTime ?? throw new ArgumentNullException(nameof(readTime));
            _readPeer = readPeer ?? throw new ArgumentNullException(nameof(readPeer));
            _nonce = nonce ?? throw new ArgumentNullException(nameof(nonce));
            _foregroundIo = foreground ?? throw new ArgumentNullException(nameof(foreground));
            _broker = broker ?? throw new ArgumentNullException(nameof(broker));
            _cancel = cancel ?? CancelQuietly;
            _stopVerifier = stopVerifier;
            if (createSigner == null) throw new ArgumentNullException(nameof(createSigner));
            _wire = new FronteraTunnelWire(offer, readOffer ?? (() => Volatile.Read(ref _offer)), () => _readTime().Elapsed);
            _signer = createSigner(_wire, () => _readTime().Unix) ?? throw new ArgumentException(nameof(createSigner));
        }

        /// <param name="admitting">False while new sessions are paused. A session that has begun goes on. Anything before that,
        /// and everything once it has stopped, ends here together with this registration.</param>
        // Whether new sessions are wanted, as a number that changes with every change of that, or null while they are paused. It is
        // asked again in the very step that makes a session active, so a pause that was acknowledged before is never too late.
        internal Func<bool> Maintenance;
        internal bool HasOpenAttempt { get { lock (_gate) return _attempt != null; } }
        internal Func<long?> Admission;
        // Begins under that setting in one step with it, or refuses. Without it, the setting is only read once more.
        internal Func<long, Func<bool>, bool> Commit;
        private long? ReadAdmission()
        {
            if (Admission == null) return 0;
            try { return Admission(); }
            catch (Exception) { return null; }
        }
        private bool Admitted(Attempt run) => run.Admission.HasValue && ReadAdmission() == run.Admission;

        // Only for sessions that follow the Windows screen: how this PC is doing, and the number under which a new session may begin.
        // It goes along with every poll. The broker has to say it back, and nothing begins under any other number.
        internal Func<FronteraConsoleReport> Report;
        // Why the offer has gone, when whoever reads it knows that. Null for the usual reason, that it was taken back.
        internal Func<string> Withdrawal;
        private FronteraConsoleReport _reported;
        private long _reports;
        private bool Console => _wire.Offer.Console;
        private long RenewInterval => Proof.RenewalInterval(Console);
        private FronteraConsoleReport ReadReport()
        {
            FronteraConsoleReport now = default;
            try { if (Report != null) now = Report(); }
            catch (Exception) { /* Nobody can tell. */ }
            // Only the run knows which session is meant, from the moment it takes the launch until everything of it is cleared away.
            // The broker counts a session as begun only from the first report that says so.
            var run = _attempt;
            var state = run == null ? now.State : run.Stage == Stage.Stopped ? FronteraConsoleReport.Cleanup
                : run.Stage == Stage.Active ? FronteraConsoleReport.Active : FronteraConsoleReport.Starting;
            if (run == null && (state == FronteraConsoleReport.Starting || state == FronteraConsoleReport.Active)) state = FronteraConsoleReport.Cleanup; // The host still has an earlier one.
            if (!FronteraConsoleReport.IsState(state)) state = FronteraConsoleReport.Unverified;
            // The number never goes back. The broker would take that for an old report.
            return new FronteraConsoleReport(state, Math.Max(1, Math.Max(now.Revision, _reported.Revision)), 0,
                run != null && run.Stage != Stage.Stopped ? run.Launch.Attempt : null);
        }

        internal bool ObserveOffer(FronteraTunnelOffer latest, bool admitting = true) => Change(() =>
        {
            if (!Refresh() || latest == null || !_offer.IsCurrent(latest, _clock.Now) || (!admitting && _attempt?.Stage != Stage.Active))
            {
                Retire();
                return false;
            }
            var previousReceivedAt = _offer.ReceivedAt;
            Volatile.Write(ref _offer, latest);
            if (latest.ReceivedAt != previousReceivedAt && _attempt?.Stage == Stage.Active)
                QueueDeadlineNotify(_attempt);
            return true;
        });

        internal void Stop() => Change(() =>
        {
            Refresh();
            if (_attempt == null && _poll != null) InvalidateDiscovery();
            StopAttempt();
            return true;
        });

        // Scoped revocation for delayed bridge callbacks. Never affects a different epoch,
        // attempt, preparation nonce, or peer connection.
        internal bool StopScoped(long generation, string attempt, string prepareNonce, string connection,
            FronteraTunnelRunTime? terminalReceivedAt = null) => Change(() =>
        {
            if (generation != _offer.Generation || _attempt == null || _attempt.Stage == Stage.Stopped
                || string.IsNullOrEmpty(attempt) || string.IsNullOrEmpty(prepareNonce) || string.IsNullOrEmpty(connection)
                || _attempt.Launch.Attempt != attempt || _attempt.PrepareNonce != prepareNonce
                || _attempt.PeerConnection != connection)
                return false;
            Refresh(checkVisibility: false);
            if (_attempt != null && _attempt.Stage != Stage.Stopped
                && _attempt.Launch.Attempt == attempt && _attempt.PrepareNonce == prepareNonce
                && _attempt.PeerConnection == connection)
                StopAttempt(terminalAt: terminalReceivedAt);
            return true;
        });

        internal bool TryAttachMediaObserver(string attempt, IFronteraTunnelRunMediaObserver observer) => Change(() =>
        {
            if (string.IsNullOrEmpty(attempt) || observer == null || _retired
                || _attempt == null || _attempt.Stage == Stage.Stopped || _attempt.Launch.Attempt != attempt
                || Volatile.Read(ref _attempt.LiveDisabled) != 0
                || _mediaObserver != null
                || IsHoldingStopProofLocked)
                return false;
            _mediaObserver = new MediaObserverRegistration(attempt, observer);
            return true;
        });

        internal void DetachMediaObserver(IFronteraTunnelRunMediaObserver observer) => Change(() =>
        {
            if (observer != null && _mediaObserver != null && ReferenceEquals(_mediaObserver.Observer, observer))
            {
                _mediaObserver = null;
                FinishStoppedAttempt();
            }
            return true;
        });

        internal bool IsHoldingStopProof => Change(() => IsHoldingStopProofLocked);

        internal bool IsHoldingHostCompletion => Change(() => IsHoldingHostCompletionLocked);

        private bool IsHoldingStopProofLocked
            => _stopProof != null && (_stopProof.HoldObservation || _mediaObserver?.HoldingStopProof == true);

        private bool IsHoldingHostCompletionLocked
            => IsHoldingStopProofLocked || _mediaObserver != null;

        internal bool IsAttemptLiveDisabled(string attempt) => Change(() =>
            _attempt != null && _attempt.Launch.Attempt == attempt && Volatile.Read(ref _attempt.LiveDisabled) != 0);

        // The receipt and the positive cleanup result answer separate questions.
        internal bool StopReceipt => Change(() => _stopVerifier == null ? _stopReceipt : StopProofSnapshot().StopNoticeRecorded);
        internal bool StopDrained => Change(() =>
        {
            if (_stopVerifier == null) return _stopDrained;
            var snapshot = StopProofSnapshot();
            return snapshot.StopNoticeRecorded && snapshot.TimelyDrain;
        });
        internal bool Retired => Change(() => _retired);
        private string _stopStage;
        internal string StopStage => Change(() => _stopStage);
        internal FronteraTunnelRetirement Retirement => _wire.Retirement;
        internal FronteraTunnelWire RegistrationWire => _wire;

        internal bool ReceiveStop(byte[] frame) => ReceiveStop(null, null, frame);

        internal bool ReceiveStop(string attempt, string connection, byte[] frame) => Change(() =>
        {
            Refresh(checkVisibility: false);
            if (_attempt?.Link == null
                || (attempt != null && (attempt != _attempt.Launch.Attempt || connection != _attempt.PeerConnection))
                || !Foreground.TryDecode(frame, out var info) || info.Type != Foreground.Kind.Stop) return false;
            var accepted = _attempt.Link.TryReceive(frame, _readPeer(), _clock.Now, out var response);
            StopAttempt(fromHelperStop: true);
            if (response != null) _attempt.StopAck = response;
            return accepted;
        });

        // The caller supplies an independently verified signed Stop window for this prepared run.
        // until is already projected onto this owner's monotonic clock with transport delay deducted.
        internal bool RecordSignedStop(string nonce, long until) => Change(() =>
        {
            if (_stopVerifier != null) return false;
            Refresh(checkVisibility: false);
            if (nonce == null || nonce != (_attempt?.PrepareNonce ?? _stoppedNonce)) return false;
            StopAttempt();
            if (_signedStopObserved) return false;
            _signedStopObserved = true;
            if (_clockFaulted || _clock.Now >= _stopUntil || until <= _clock.Now || until - _clock.Now > StopLifetime)
                return false;
            _stopReceipt = true;
            _signedStopUntil = Math.Min(until, _stopUntil);
            _stopDrained = _drainedAt != 0 && _drainedAt < _signedStopUntil;
            return true;
        });

        // The caller supplies the authenticated pipe identity, independently of the decoded frame.
        internal bool ReceiveStopProofEvidence(FronteraStopProofIdentity source, FronteraStopEvidenceFrame frame)
        {
            if (_stopVerifier == null || frame == null || frame.Attempt != source.Attempt || frame.Run != source.Run) return false;
            return Change(() =>
            {
                var sample = frame.Kind == FronteraStopEvidenceKind.Manifest ? ReadProofTime() : default; // In here, as for ReserveStopNotice.
                var proof = FindStopProof(source, frame.BeginNonce);
                if (proof != null) return proof.Collector.TryAccept(source, frame);

                // Only one manifest can cross the pending BEGIN. It has no authority until BEGUN succeeds.
                var pending = _foreground;
                if (frame.Kind != FronteraStopEvidenceKind.Manifest || pending?.StopProofScope == null
                    || pending.Attempt != _attempt || _attempt.Stage != Stage.Begin || !pending.Dispatched
                    || pending.Nonce != frame.BeginNonce || !pending.StopProofScope.Identity.Matches(source)
                    || pending.StagedManifest != null || sample.Elapsed < _clock.Now || sample.Unix <= 0
                    || sample.Elapsed >= BeginUntil(_attempt) || sample.Unix >= pending.StopProofScope.HardUnix) return false;
                pending.StagedManifest = frame;
                return true;
            });
        }

        // The authenticated caller reports actual media settlement independently of a panel exit or Stop ACK.
        internal bool RecordStopProofSettlement(FronteraStopProofIdentity source, string beginNonce,
            FronteraTunnelRunTime observedAt, FronteraTunnelRunDrain settlement) => Change(() =>
            FindStopProof(source, beginNonce)?.Collector.RecordLocalSettlement(source, observedAt,
                settlement.WorkSettled, settlement.HeldInputsReleased, settlement.BuffersReturned) == true);

        internal FronteraStopResultSnapshot? ReadStopProof(FronteraStopProofIdentity source, string beginNonce)
            => Change(() => FindStopProof(source, beginNonce)?.Collector.ReadSnapshot(source));

        internal bool DisposeStopProof(FronteraStopProofIdentity source, string beginNonce) => Change(() =>
        {
            var proof = FindStopProof(source, beginNonce);
            if (proof == null || proof.StopUntil == 0) return false;
            if (_mediaObserver != null && _mediaObserver.Attempt == source.Attempt)
                _mediaObserver.HoldingStopProof = false;
            if (_attempt?.Stage == Stage.Stopped && _attempt.Launch.Attempt == source.Attempt)
            {
                var snapshot = StopProofSnapshot();
                _attempt.LocalResourcesReleased = snapshot.LocalSettlementObserved
                    && snapshot.HeldInputsReleased && snapshot.BuffersReturned;
            }
            DetachStopProof();
            FinishStoppedAttempt();
            return true;
        });

        private StopProofObservation FindStopProof(FronteraStopProofIdentity source, string beginNonce)
            => _stopProof != null && _stopProof.BeginNonce == beginNonce && _stopProof.Scope.Identity.Matches(source)
                ? _stopProof : null;

        private FronteraStopResultSnapshot StopProofSnapshot()
            => _stopProof?.Collector.ReadSnapshot(_stopProof.Scope.Identity) ?? default;

        private void DetachStopProof()
        {
            if (_stopProof == null) return;
            _disposeStopProofPending = _stopProof.Collector;
            _stopProof = null;
        }

        private FronteraTunnelRunTime ReadProofTime()
        {
            try { return _readTime(); }
            catch (Exception) { return default; }
        }

        private FronteraStopNoticeReservation ReserveStopNotice(StopProofObservation proof, FronteraStopProofIdentity source,
            long until, long signedUnix, CancellationToken token)
        {
            return Change(() =>
            {
                // Read in here. One that was read before could be a moment older than what another thread has read meanwhile, and that
                // would look like a clock that goes back.
                var sample = ReadProofTime();
                if (!ReferenceEquals(_stopProof, proof) || !proof.Scope.Identity.Matches(source) || proof.StopUntil == 0
                    || proof.NoticeReserved || token.IsCancellationRequested) return default;
                if (_clockFaulted) return new FronteraStopNoticeReservation(false, default(FronteraTunnelRunTime));
                if (sample.Unix > FronteraStopProofScope.MaxUnix || !_clock.Read(sample)
                    || _clock.Now >= Math.Min(proof.StopUntil, Math.Min(until, proof.Scope.HardUntil))
                    || _clock.Unix >= Math.Min(signedUnix, proof.Scope.HardUnix) || token.IsCancellationRequested)
                    return new FronteraStopNoticeReservation(false, sample);
                // This reservation has no legacy receipt side effects. The collector publishes the result.
                proof.NoticeReserved = true;
                return new FronteraStopNoticeReservation(true, sample);
            });
        }

        // Called only with independent positive expiry evidence, after old broker requests have settled.
        internal bool ConfirmBrokerExpiry(string attempt) => Change(() =>
        {
            if (_attempt?.Stage != Stage.Stopped || _attempt.Launch.Attempt != attempt || _control != null || _poll != null)
                return false;
            Retire(FronteraTunnelRetirement.RegistrationLost);
            _attempt.BrokerExpired = true;
            FinishStoppedAttempt();
            return true;
        });

        // Installed foreground reports this only after the exact helper has exited,
        // its pipe and monitor have settled, and its transport has been disposed.
        /// <param name="everythingGone">Every process that held anything has ended for certain. That says nothing about whether the Stop
        /// was clean, nor about keys. It only lets somebody connect again.</param>
        internal void RecordHostExit(long generation, string attempt, bool hadMedia, bool everythingGone = false) => Change(() =>
        {
            var run = _attempt;
            // That everything has ended is certain, whether or not the scheduler has asked for the drain by now.
            if (generation != _offer.Generation || run?.Stage != Stage.Stopped
                || run.Launch.Attempt != attempt || IsHoldingHostCompletionLocked) return false;
            if (everythingGone) run.LocalResourcesReleased = true;
            if (run.LocalResourcesReleased == false || (hadMedia && run.LocalResourcesReleased != true)) return false;
            run.HostExited = true;
            return true;
        });

        // A session that carried pictures has ended without the relay's signed word that the Stop was clean. Everything here may be
        // settled, but nobody starts another one on the same registration. The broker has to let that one expire first.
        internal void RetireUnconfirmed(long generation, string attempt) => Change(() =>
        {
            if (generation != _offer.Generation || _attempt?.Stage != Stage.Stopped || _attempt.Launch.Attempt != attempt) return false;
            Retire(FronteraTunnelRetirement.RegistrationLost);
            return true;
        });

        internal bool CanReleaseEpoch(bool brokerRegistrationExpired) => Change(() =>
        {
            if (!_retired || !brokerRegistrationExpired || _poll != null || IsHoldingHostCompletionLocked) return false;
            // Permit replacement of a dead registration only. Never resume the old
            // attempt or change the drain result or signed Stop evidence.
            if (_attempt?.HostExited == true) FinishStoppedAttempt(expiredRegistration: true);
            return _attempt == null;
        });

        internal string BrokerExpiryAttempt() => Change(() =>
            _attempt?.Stage == Stage.Stopped && _attempt.BrokerUncertain && !_attempt.BrokerExpired
                && _control == null && _poll == null ? _attempt.Launch.Attempt : null);

        internal bool StartBrokerExpiry(string attempt) => Change(() =>
        {
            if (_control != null || _poll != null || _wire.RegistrationLease == null) return false;
            if (attempt == null) return _retired;
            if (_attempt?.Stage != Stage.Stopped || !_attempt.BrokerUncertain || _attempt.BrokerExpired
                || _attempt.Launch.Attempt != attempt) return false;
            Retire(FronteraTunnelRetirement.RegistrationLost);
            return true;
        });

        internal FronteraTunnelRunDeadlines? ReadNativeDeadlines() => Change<FronteraTunnelRunDeadlines?>(() =>
        {
            if (!Refresh() || _attempt?.Stage != Stage.Active) return null;
            return ReadBounds(_attempt);
        });

        // The synthetic BEGIN adapter calls immediately before handing the bound attempt to the host.
        internal FronteraTunnelRunStagingDeadlines? ReadStagingDeadlines(string attempt, string prepareNonce, string beginNonce)
            => Change<FronteraTunnelRunStagingDeadlines?>(() =>
            {
                if (!Refresh() || _attempt?.Stage != Stage.Begin || _foreground?.Command != Foreground.Kind.Begin
                    || !_foreground.Dispatched || _foreground.Attempt != _attempt || attempt != _attempt.Launch.Attempt
                    || prepareNonce != _attempt.PrepareNonce || beginNonce != _foreground.Nonce) return null;
                var until = BeginUntil(_attempt);
                if (_clock.Now >= until) return null;
                return new FronteraTunnelRunStagingDeadlines(attempt, beginNonce, until, ReadBounds(_attempt));
            });

        private FronteraTunnelRunDeadlines ReadBounds(Attempt run) =>
            new FronteraTunnelRunDeadlines(run.PrepareNonce, ++run.SnapshotSequence, _clock.Now, _clock.Unix,
                run.NativeUntil, Math.Min(_onlineUntil, ApprovalUntil(run)), Add(_offer.ReceivedAt, FronteraTunnelOffer.LifetimeMilliseconds),
                Math.Min(run.HardUntil, _clock.Project(run.HardUnix)), run.VisibleUntil, PendingJoinUntil(run));

        private static long? PendingJoinUntil(Attempt run) =>
            run.JoinUntil != 0 && run.TransportSequence == 0 ? run.JoinUntil : (long?)null;

        internal bool ReceiveTransportGrant(string nonce, long sequence, long elapsed, long untilUnix, long ttl) => Change(() =>
        {
            if (!Refresh() || _attempt?.Stage != Stage.Active) return false;
            var run = _attempt;
            if (nonce != run.PrepareNonce || run.TransportSequence == long.MaxValue || sequence != run.TransportSequence + 1)
                return false;
            if (elapsed < run.TransportElapsed || elapsed > _clock.Now - run.PrepareAt || ttl <= 0
                || ttl > FronteraLeaseCheck.Maximum(Console) || untilUnix <= _clock.Unix)
            {
                StopAttempt(why: "invalid_lease");
                return false;
            }
            var until = Math.Min(Add(Add(run.PrepareAt, elapsed), ttl),
                Math.Min(_clock.Project(untilUnix), Add(_clock.Now, ttl)));
            if (until <= _clock.Now)
            {
                StopAttempt(why: "lease_expired");
                return false;
            }
            run.TransportElapsed = elapsed;
            run.TransportSequence = sequence;
            run.TransportUntil = until;
            run.TransportUnix = untilUnix;
            return true;
        });

        internal bool CanUseMedia(string nonce, long sequence) => Change(() => Refresh() && HasTransport(nonce, sequence));

        // Capture the approved sequence and its service cutoffs under the same owner lock.
        internal FronteraTunnelRunTransportDeadlines? ReadTransportDeadlines(string nonce, long sequence)
            => Change<FronteraTunnelRunTransportDeadlines?>(() =>
            {
                if (!Refresh() || !HasTransport(nonce, sequence)) return null;
                var run = _attempt;
                return new FronteraTunnelRunTransportDeadlines(ReadBounds(run), sequence,
                    Math.Min(run.TransportUntil, _clock.Project(run.TransportUnix)), run.TransportUnix);
            });

        private bool HasTransport(string nonce, long sequence) =>
            _attempt?.Stage == Stage.Active && Volatile.Read(ref _attempt.LiveDisabled) == 0
                && nonce == _attempt.PrepareNonce
                && sequence == _attempt.TransportSequence && _attempt.TransportUntil > _clock.Now;

        internal Task<bool> StepAsync()
        {
            var work = Change(Next);
            return work == null ? Task.FromResult(false) : ExecuteAsync(work);
        }

        private T Change<T>(Func<T> change)
        {
            List<Action> revoke = null;
            List<Action> commitNotify = null;
            List<Action> notify = null;
            List<CancellationTokenSource> cancel = null;
            FronteraStopResultCollector disposeProof = null;
            try
            {
                lock (_gate)
                {
                    try { return change(); }
                    finally
                    {
                        revoke = _revokePending;
                        _revokePending = null;
                        commitNotify = _commitNotifyPending;
                        _commitNotifyPending = null;
                        notify = _deadlineNotifyPending;
                        _deadlineNotifyPending = null;
                        cancel = _cancelPending;
                        _cancelPending = null;
                        disposeProof = _disposeStopProofPending;
                        _disposeStopProofPending = null;
                    }
                }
            }
            finally
            {
                if (revoke != null)
                {
                    foreach (var action in revoke)
                    {
                        try { action(); }
                        catch (Exception) { /* Revoke notification cannot block cancellation or teardown. */ }
                    }
                }
                disposeProof?.Dispose();
                if (cancel != null)
                {
                    foreach (var source in cancel) _cancel(source);
                }
                if (commitNotify != null)
                {
                    foreach (var action in commitNotify)
                    {
                        try { action(); }
                        catch (Exception) { /* Commit notifications cannot fault owner transitions. */ }
                    }
                }
                if (notify != null)
                {
                    foreach (var action in notify)
                    {
                        try { action(); }
                        catch (Exception) { /* Deadline notifications cannot fault owner transitions. */ }
                    }
                }
            }
        }

        internal static void CancelQuietly(CancellationTokenSource source)
        {
            try { source.Cancel(); }
            catch (AggregateException) { /* Revocation precedes cancellation callbacks. */ }
            catch (ObjectDisposedException) { /* The work has already settled. */ }
        }

        private bool Refresh(bool checkVisibility = true)
        {
            var sample = _readTime();
            ExpireCleanup(Math.Max(_clock.Now, sample.Elapsed));
            if (!_clock.Read(sample))
            {
                _clockFaulted = true;
                Retire();
                return false;
            }
            if (_retired) return false;
            if (!_wire.IsCurrent())
            {
                Retire();
                return false;
            }
            if (_registrationUntil != 0 && _clock.Now >= _registrationUntil)
            {
                Retire(FronteraTunnelRetirement.RegistrationLost);
                return false;
            }
            var run = _attempt;
            if (run == null || run.Stage == Stage.Stopped) return true;
            if (!run.Launch.Current(_clock.Unix, _clock.Now) || _clock.Now >= _onlineUntil
                || (run.Stage != Stage.Active && !Admitted(run))
                || (checkVisibility && run.Link != null && !run.Link.Observe(_readPeer(), _clock.Now))
                || (run.Stage == Stage.Present && _clock.Now >= run.PresentUntil)
                || (run.JoinUntil == 0 && _clock.Now >= run.ProveUntil)
                || (PendingJoinUntil(run) is long joinUntil && _clock.Now >= joinUntil)
                || (run.RegisterUntil != 0 && run.Stage != Stage.Active
                    && (_clock.Now >= run.RegisterUntil || _clock.Unix >= run.Registration.RegisterBy))
                || (run.NativeUntil != 0 && _clock.Now >= run.NativeUntil)
                || (run.HardUnix != 0 && (_clock.Now >= run.HardUntil || _clock.Unix >= run.HardUnix))
                || (run.TransportUntil != 0 && (_clock.Now >= run.TransportUntil || _clock.Unix >= run.TransportUnix)))
                StopAttempt(stage: _clock.Now >= _onlineUntil ? "PollExpired"
                    : run.NativeUntil != 0 && _clock.Now >= run.NativeUntil ? "NativeExpired"
                    : run.TransportUntil != 0 && (_clock.Now >= run.TransportUntil || _clock.Unix >= run.TransportUnix)
                        ? "TransportExpired" : "VisibilityOrDeadline", why: WhyOver(run));
            return true;
        }

        // Which of its limits has ended it. Null when none has: then its media is gone, and whoever follows that says why.
        private string WhyOver(Attempt run)
        {
            if (run.TransportUntil != 0 && (_clock.Now >= run.TransportUntil || _clock.Unix >= run.TransportUnix)) return "lease_expired";
            if (run.HardUnix != 0 && (_clock.Now >= run.HardUntil || _clock.Unix >= run.HardUnix)) return "hard_expiry";
            if (run.NativeUntil != 0 && _clock.Now >= run.NativeUntil) return "grant_expired";
            if (_clock.Now >= _onlineUntil) return "registration_lost";
            if (!run.Launch.Current(_clock.Unix, _clock.Now)) return "authority_expired";
            if (PendingJoinUntil(run) is long joinUntil && _clock.Now >= joinUntil) return "join_timeout";
            return run.Stage == Stage.Active ? null : Admitted(run) ? "join_timeout" : "revoked";
        }

        private string WhyRetired()
        {
            if (_clockFaulted) return "clock_error";
            switch (_wire.Retirement)
            {
                case FronteraTunnelRetirement.RegistrationLost: return "registration_lost";
                case FronteraTunnelRetirement.SigningFailed: return "internal_error";
                case FronteraTunnelRetirement.ProofCapacityExhausted: return "sequence_exhausted";
                case FronteraTunnelRetirement.Disposed: return "shutdown";
                case FronteraTunnelRetirement.OfferLost:
                    try { return Withdrawal?.Invoke() ?? "revoked"; }
                    catch (Exception) { return "revoked"; }
                default: return "revoked";
            }
        }

        private void Retire(FronteraTunnelRetirement reason = FronteraTunnelRetirement.OfferLost, string why = null)
        {
            if (_retired) return;
            _retired = true;
            _wire.Retire(reason);
            if (_poll != null && (_attempt == null || _poll.ReportOnly)) InvalidateDiscovery();
            StopAttempt(why: why ?? WhyRetired());
        }

        private void InvalidateDiscovery()
        {
            if (_poll.Invalidated) return;
            _poll.Invalidated = true;
            _discoveryNeedsIdle |= _poll.Dispatched && _poll.Operation == FronteraTunnelOperation.Poll;
            QueueCancellation(_poll.OwnedCancellation);
        }

        private void QueueCancellation(CancellationTokenSource source)
        {
            if (_cancelPending == null) _cancelPending = new List<CancellationTokenSource>();
            _cancelPending.Add(source);
        }

        private void QueueRevokeNotification(IFronteraTunnelRunMediaObserver observer, FronteraTunnelRunRevocation revocation)
        {
            if (_revokePending == null) _revokePending = new List<Action>();
            _revokePending.Add(() => observer.OnAttemptRevoked(revocation));
        }

        private void QueueCommitNotify(Attempt run, string beginNonce)
        {
            if (run == null || run.Stage != Stage.Active || Volatile.Read(ref run.LiveDisabled) != 0
                || _mediaObserver == null || _mediaObserver.Attempt != run.Launch.Attempt
                || string.IsNullOrEmpty(run.PrepareNonce) || string.IsNullOrEmpty(beginNonce))
                return;
            var observer = _mediaObserver.Observer;
            var attempt = run.Launch.Attempt;
            var prepareNonce = run.PrepareNonce;
            if (_commitNotifyPending == null) _commitNotifyPending = new List<Action>();
            _commitNotifyPending.Add(() => observer.OnAttemptCommitted(attempt, prepareNonce, beginNonce));
        }

        private void QueueDeadlineNotify(Attempt run)
        {
            if (run == null || run.Stage != Stage.Active || Volatile.Read(ref run.LiveDisabled) != 0
                || _mediaObserver == null || _mediaObserver.Attempt != run.Launch.Attempt
                || string.IsNullOrEmpty(run.PrepareNonce))
                return;
            var observer = _mediaObserver.Observer;
            var attempt = run.Launch.Attempt;
            var prepareNonce = run.PrepareNonce;
            if (_deadlineNotifyPending == null) _deadlineNotifyPending = new List<Action>();
            _deadlineNotifyPending.Add(() => observer.OnDeadlinesChanged(attempt, prepareNonce));
        }

        private void ExpireCleanup(long now)
        {
            if (_ack != null && now >= _ack.Until)
            {
                QueueCancellation(_ack.OwnedCancellation);
                _ack = null;
            }
            if (_drain != null && !_drain.CancellationRequested && now >= _drain.Until)
            {
                _drain.CancellationRequested = true;
                QueueCancellation(_drain.OwnedCancellation);
            }
        }

        private bool CanAnchorTerminalTime(Attempt run, FronteraTunnelRunTime terminal)
        {
            if (terminal.Elapsed < 0 || terminal.Unix <= 0 || terminal.Unix > FronteraStopProofScope.MaxUnix)
                return false;
            if (terminal.Elapsed > _clock.Now || terminal.Unix > _clock.Unix)
                return false;
            if (run.PrepareAt > 0 && terminal.Elapsed < run.PrepareAt)
                return false;
            if (_stopProof != null)
            {
                var scope = _stopProof.Scope;
                if (terminal.Elapsed < scope.BeginElapsed || terminal.Unix < scope.BeginUnix
                    || terminal.Elapsed >= scope.HardUntil || terminal.Unix >= scope.HardUnix)
                    return false;
            }
            return true;
        }

        private void StopAttempt(byte[] ack = null, bool fromHelperStop = false, FronteraTunnelRunTime? terminalAt = null,
            [System.Runtime.CompilerServices.CallerMemberName] string stage = null, string why = null)
        {
            var run = _attempt;
            if (run == null || run.Stage == Stage.Stopped) return;
            _stopStage = run.Stage + "/" + (fromHelperStop ? "HelperStop" : stage);
            var stoppedAt = _clockFaulted ? default : new FronteraTunnelRunTime(_clock.Now, _clock.Unix);
            if (!_clockFaulted && terminalAt.HasValue && CanAnchorTerminalTime(run, terminalAt.Value))
                stoppedAt = terminalAt.Value;
            Volatile.Write(ref run.LiveDisabled, 1);
            run.Stage = Stage.Stopped;
            _commitNotifyPending = null;
            _deadlineNotifyPending = null;
            run.Link?.Close();
            run.BootstrapOffer = null;
            run.Signature = null;
            run.Renewal = null;
            run.StopAck = ack;
            run.DrainUntil = Add(_clockFaulted ? _clock.Now : stoppedAt.Elapsed, StopLifetime);
            _stoppedNonce = run.PrepareNonce;
            _stopUntil = run.DrainUntil;
            var hardUntil = _stopProof != null ? _stopProof.Scope.HardUntil
                : run.HardUnix != 0 ? Math.Min(run.HardUntil, _clock.Project(run.HardUnix)) : 0;
            var hardUnix = _stopProof != null ? _stopProof.Scope.HardUnix : run.HardUnix;
            if (_foreground?.Attempt == run) _foreground.StagedManifest = null;
            if (_stopProof != null)
            {
                _stopProof.StopUntil = run.DrainUntil;
                _stopProof.Collector.Revoke(stoppedAt);
            }
            if (_mediaObserver != null && _mediaObserver.Attempt == run.Launch.Attempt)
            {
                QueueRevokeNotification(_mediaObserver.Observer, new FronteraTunnelRunRevocation(
                    run.Launch.Attempt, run.PrepareNonce, run.PeerConnection, stoppedAt, run.DrainUntil,
                    hardUntil, hardUnix, _clockFaulted, fromHelperStop, why));
            }
            QueueCancellation(run.Cancellation);
        }

        private void FinishStoppedAttempt(bool expiredRegistration = false)
        {
            var run = _attempt;
            if (run?.Stage != Stage.Stopped) return;
            if (run.Signed && !run.Finished && (_control == null || _control.Kind == Kind.SignLaunch))
            {
                run.Finished = true;
                try { if (!_signer.FinishRun(run.Launch)) Retire(); }
                catch (Exception) { Retire(); }
            }
            if (_foreground != null || _control != null || _poll != null
                || (!run.Drained && !(expiredRegistration && run.HostExited))
                || _drain != null || _ack != null || (run.StopAck != null && _clock.Now < run.DrainUntil)
                || (run.BrokerUncertain && !run.BrokerExpired)
                || IsHoldingHostCompletionLocked) return;
            _attempt = null;
            if (Console) _pollAt = _clock.Now; // The broker offers nothing until it hears that everything is cleared away.
        }

        private Work Next()
        {
            Refresh();
            if (_attempt?.Stage == Stage.Stopped)
            {
                FinishStoppedAttempt();
                if (_attempt != null) return NextCleanup(_attempt) ?? NextReport();
            }
            if (_retired) return null;
            if (_wire.RegistrationLease == null)
            {
                if (_poll != null || _clock.Now < _pollAt) return null;
                if (_openNonce == null || _clock.Now >= _openNonceUntil)
                {
                    _openNonce = FronteraTunnelWire.NewRegistrationNonce();
                    _openNonceUntil = Add(_clock.Now, PendingLeaseLifetime);
                }
                var open = NewWork(Kind.Broker, null);
                open.Operation = FronteraTunnelOperation.RegistrationOpen;
                open.BrokerRequest = _wire.Prepare(open.Operation, nonce: _openNonce);
                _pollAt = Add(_clock.Now, _offer.Fleet ? IdleDelay() : OpenRetry);
                return _poll = open;
            }
            var run = _attempt;
            if (_foreground == null && run?.Link != null)
            {
                var send = NextForeground(run);
                if (send != null) return send;
                if (run.Stage == Stage.Stopped) return NextCleanup(run);
            }
            if (_poll == null && (PollDue() || run?.Stage == Stage.Repoll))
            {
                var poll = Broker(run, FronteraTunnelOperation.Poll);
                poll.Repoll = run?.Stage == Stage.Repoll;
                SchedulePoll(run == null);
                return _poll = poll;
            }
            if (_control != null || run == null) return null;
            switch (run.Stage)
            {
                case Stage.Present:
                    _control = NewWork(Kind.Present, run);
                    _control.Until = run.PresentUntil;
                    return _control;
                case Stage.SignLaunch: return _control = NewWork(Kind.SignLaunch, run);
                case Stage.Prove: return _control = Broker(run, FronteraTunnelOperation.Prove);
                case Stage.SignRegistration:
                    _control = NewWork(Kind.SignRegistration, run);
                    _control.Kx = run.Link.Kx;
                    _control.Sign = run.Link.Sign;
                    return _control;
                case Stage.Register: return _control = Broker(run, FronteraTunnelOperation.RegisterHost);
                case Stage.Active:
                    if (run.Signature != null) return _control = Broker(run, FronteraTunnelOperation.RenewMedia);
                    if (run.Renewal != null)
                    {
                        _control = NewWork(Kind.SignRenewal, run);
                        _control.Renewal = run.Renewal;
                        return _control;
                    }
                    if (_clock.Now >= run.RenewAt) return _control = Broker(run, FronteraTunnelOperation.ChallengeMedia);
                    break;
            }
            return null;
        }

        // Idle registration and authority for an active session have different lifetimes.
        // A wake can only advance this poll. Never extend a grant or an offer from a socket.
        private long _wakeReport;
        private bool _wakeFailed;
        internal long WakeReport => Change(() => !_retired && _attempt == null && _poll == null ? _wakeReport : 0L);
        internal bool OnWake(long report, bool? demand) => Change(() =>
        {
            if (!Refresh() || !_offer.Fleet || report <= 0 || report != _wakeReport || _attempt != null || _poll != null)
                return false;
            if (demand == true)
            {
                _pollAt = _clock.Now;
                _demandUntil = Add(_clock.Now, 3000);
            }
            else
            {
                _wakeFailed = !demand.HasValue;
                _pollAt = Add(_idleStart, _wakeFailed ? IdleDelay() : 60_000);
            }
            _wakeReport = 0;
            return true;
        });

        private long _idleStart, _demandUntil;
        private int _discoveryRetries;
        internal static long IdleDelay() => 45_000L + (uint)Guid.NewGuid().GetHashCode() % 10001;
        private void SchedulePoll(bool idle)
        {
            // A subscription may still be silent when the independent poll falls due.
            // Only OnWake(null) is evidence of failure.
            _wakeReport = 0;
            _idleStart = _clock.Now;
            _pollAt = Add(_clock.Now, idle && _offer.Fleet && _clock.Now >= _demandUntil ? IdleDelay() : Console ? ConsolePollInterval : PollInterval);
        }

        private void RetryDiscovery()
        {
            // The first poll has only 45 seconds to confirm the lease. Spread two retries
            // across the fleet, then leave the normal fallback schedule in place.
            if (!_offer.Fleet || _discoveryRetries >= 2) return;
            var jitter = (uint)Guid.NewGuid().GetHashCode();
            var retryAt = Add(_clock.Now, _discoveryRetries++ == 0
                ? 2_000L + jitter % 3001 : 6_000L + jitter % 4001);
            _pollAt = Math.Min(_pollAt, retryAt);
        }

        private void ConfirmPoll(Work work)
        {
            _discoveryRetries = 0;
            _registrationUntil = Add(work.Started, _offer.Fleet ? 150_000 : PollLifetime);
            _onlineUntil = Add(work.Started, PollLifetime);
        }

        private bool PollDue() => _clock.Now >= _pollAt || (Console && !ReadReport().Same(_reported));

        // The broker goes on hearing how the PC is doing, also while nothing can begin yet.
        private Work NextReport()
        {
            if (!Console || _retired || _poll != null || _wire.RegistrationLease == null || !PollDue()) return null;
            var poll = Broker(null, FronteraTunnelOperation.Poll);
            poll.ReportOnly = true;
            SchedulePoll(true);
            return _poll = poll;
        }

        private Work NextCleanup(Attempt run)
        {
            if (_clock.Now < run.DrainUntil && _ack == null && run.StopAck != null)
            {
                _ack = NewWork(Kind.AckStop, run);
                _ack.Bytes = run.StopAck;
                _ack.Until = run.DrainUntil;
                run.StopAck = null;
                return _ack;
            }
            if (!run.DrainStarted)
            {
                run.DrainStarted = true;
                _drain = NewWork(Kind.Drain, run);
                _drain.Until = _clock.Now < run.DrainUntil ? run.DrainUntil : Add(_clock.Now, StopLifetime);
                return _drain;
            }
            return null;
        }

        private Work NewWork(Kind kind, Attempt run) => new Work(kind, run, _clock.Now);

        private long ApprovalUntil(Attempt run) => run.Launch.Support == null ? long.MaxValue
            : Math.Min(run.Launch.Support.Until, _clock.Project(run.Launch.Support.ExpiresUnix));

        private Work Broker(Attempt run, FronteraTunnelOperation op)
        {
            var work = NewWork(Kind.Broker, run);
            work.Operation = op;
            work.PollBound = _onlineUntil;
            var polling = op == FronteraTunnelOperation.Poll;
            var proving = op == FronteraTunnelOperation.Prove;
            var registering = op == FronteraTunnelOperation.RegisterHost;
            if (proving) run.JoinUntil = Add(work.Started, JoinLifetime);
            FronteraConsoleReport? report = null;
            if (polling && Console)
            {
                var now = ReadReport(); // Before anything is sent, so that whatever happens meanwhile has another number.
                report = _reported = new FronteraConsoleReport(now.State, now.Revision, ++_reports, now.Attempt);
            }
            work.BrokerRequest = _wire.Prepare(op,
                polling ? null : run.Launch.Attempt, polling || proving ? null : run.Registration.Session,
                proving || registering || op == FronteraTunnelOperation.RenewMedia ? run.Signature : null,
                registering ? run.Link.Kx : null, registering ? run.Link.Sign : null, report: report);
            return work;
        }

        private Work NextForeground(Attempt run)
        {
            Foreground.Kind kind;
            Foreground.BeginAuthorization authorization = null;
            if (run.Link.State == Foreground.Phase.New) kind = Foreground.Kind.Hello;
            else if (_clock.Now >= run.CheckAt) kind = Foreground.Kind.Check;
            else if (run.Link.State == Foreground.Phase.Ready && run.Stage == Stage.Prepare) kind = Foreground.Kind.Prepare;
            else if (run.Stage == Stage.Begin)
            {
                kind = Foreground.Kind.Begin;
                var b = run.Bootstrap;
                var r = run.Registration;
                var data = new Foreground.BeginData(run.Launch.Attempt, r.Session, r.Binding, r.AuthorityPublicKey, r.HardExpiry,
                    _offer.Origin, r.SocketTarget, b.ControlTicket, b.MediaTicket);
                authorization = new Foreground.BeginAuthorization(data, run.PeerConnection, run.Link.Kx, run.Link.Sign,
                    run.BootstrapAt, run.BootstrapUnix, BeginUntil(run));
            }
            else return null;

            var nonce = _nonce();
            var work = NewWork(Kind.Foreground, run);
            work.Command = kind;
            work.Nonce = nonce;
            var approved = kind == Foreground.Kind.Prepare && run.Launch.Support != null ? run.Launch : null;
            if (!run.Link.TryRequest(kind, nonce, _readPeer(), _clock.Now, out work.Bytes, authorization, approved))
            {
                StopAttempt();
                return null;
            }
            if (kind == Foreground.Kind.Begin && _stopVerifier != null && (!FronteraStopEvidenceFrame.IsIdentity(nonce)
                || !FronteraStopProofScope.TryCreate(run.BootstrapOffer, run.Bootstrap, authorization, run.PrepareNonce,
                    Math.Min(run.HardUntil, _clock.Project(run.HardUnix)), out work.StopProofScope)))
            {
                StopAttempt();
                return null;
            }
            if (kind == Foreground.Kind.Check) run.CheckAt = Add(_clock.Now, Foreground.PulseMilliseconds);
            if (kind == Foreground.Kind.Prepare) { run.PrepareNonce = nonce; run.PrepareAt = _clock.Now; }
            return _foreground = work;
        }

        private long RegistrationUntil(Attempt run) => Math.Min(Math.Min(run.RegisterUntil, _clock.Project(run.Registration.RegisterBy)),
            Math.Min(Math.Min(run.NativeUntil, run.HardUntil), Math.Min(run.LaunchUntil, _onlineUntil)));

        private long BeginUntil(Attempt run)
            => Math.Min(RegistrationUntil(run), Add(run.BootstrapAt, Foreground.VisibilityMilliseconds));

        private void OnLaunchSigned(Work work) => Change(() =>
        {
            if (_control == work && work.Attempt == _attempt)
            {
                work.Attempt.Signed = true;
                FinishStoppedAttempt();
            }
            return true;
        });

        private async Task<bool> ExecuteAsync(Work work)
        {
            object result = null;
            try
            {
                if (!Change(() => CanStart(work))) return true;
                var run = work.Attempt;
                var token = work.Cancellation;
                switch (work.Kind)
                {
                    case Kind.Present:
                        result = await _foregroundIo.PresentAsync(run.Launch.Attempt, work.Until, run.LaunchUntil, token).ConfigureAwait(false);
                        break;
                    case Kind.Foreground: result = await _foregroundIo.ForegroundAsync(work.Bytes, token).ConfigureAwait(false); break;
                    case Kind.Broker:
                        if (work.BrokerRequest != null) result = await _broker(_wire, work.BrokerRequest, token).ConfigureAwait(false);
                        break;
                    case Kind.SignLaunch:
                        result = await _signer.SignLaunchAsync(run.Launch, () => OnLaunchSigned(work), token).ConfigureAwait(false);
                        break;
                    case Kind.SignRegistration:
                        result = await _signer.SignRegistrationAsync(run.Registration, work.Kx, work.Sign, token).ConfigureAwait(false);
                        break;
                    case Kind.SignRenewal:
                        result = await _signer.SignRenewalAsync(work.Renewal, run.Bootstrap, token).ConfigureAwait(false);
                        break;
                    case Kind.AckStop: await _foregroundIo.WriteStopAckAsync(work.Bytes, work.Until, token).ConfigureAwait(false); break;
                    case Kind.Drain: result = await _foregroundIo.DrainAsync(run.Launch.Attempt, work.Until, token).ConfigureAwait(false); break;
                }
                return true;
            }
            catch (Exception)
            {
                return true; // A failed or uncertain send is completed exactly once below.
            }
            finally { Change(() => { Complete(work, result); return true; }); }
        }

        private bool CanStart(Work work)
        {
            Refresh();
            if (work.Kind == Kind.Drain) return work == _drain && !work.CancellationRequested;
            if (work.Kind == Kind.AckStop) return work == _ack;
            if (work.ReportOnly) return work.Dispatched = work == _poll && !_retired && !work.Invalidated;
            if (_retired || work.Cancellation.IsCancellationRequested || work.Attempt != _attempt || _attempt?.Stage == Stage.Stopped
                || (_attempt != null && Volatile.Read(ref _attempt.LiveDisabled) != 0))
                return false;
            if (work.Invalidated) return false;
            work.Dispatched = true;
            if (work.Kind == Kind.Broker && work.Operation == FronteraTunnelOperation.Poll && _registrationUntil == 0)
                _registrationUntil = Add(work.Started, PollLifetime);
            if (work.Kind == Kind.Broker && work.BrokerRequest != null
                && (work.Operation == FronteraTunnelOperation.Prove || work.Operation == FronteraTunnelOperation.RegisterHost
                    || work.Operation == FronteraTunnelOperation.RenewMedia))
                work.Attempt.BrokerUncertain = true;
            return true;
        }

        private void Complete(Work work, object result)
        {
            Refresh();
            var run = work.Attempt;
            if (work == _ack)
            {
                _ack = null;
            }
            else if (work == _drain)
            {
                _drain = null;
                run.Drained = result is FronteraTunnelRunDrain drain && drain.Confirmed;
                if (!run.Drained) Retire(FronteraTunnelRetirement.RegistrationLost);
                if (!_clockFaulted && run.Drained)
                {
                    _drainedAt = _clock.Now;
                    _stopDrained = _drainedAt < _signedStopUntil;
                }
            }
            else if (work == _poll)
            {
                _poll = null;
                if (work.ReportOnly)
                {
                    if (!_retired && !work.Invalidated) OnReport(work, result as byte[]);
                }
                else if (!_retired && run == _attempt && run?.Stage != Stage.Stopped)
                {
                    try
                    {
                        if (work.Operation == FronteraTunnelOperation.RegistrationOpen)
                        {
                            if (!work.Invalidated && _clock.Now < _openNonceUntil
                                && _wire.TryAcceptRegistrationOpen(work.BrokerRequest, result as byte[]))
                            {
                                _openNonce = null;
                                _pollAt = _clock.Now;
                            }
                        }
                        else if (!work.Invalidated) OnPoll(work, result as byte[]);
                        else
                        {
                            RecordAbandonedDiscovery(work, result as byte[]);
                            RetryDiscovery();
                        }
                    }
                    catch (Exception) { Retire(why: "internal_error"); }
                }
            }
            else
            {
                if (work == _foreground) _foreground = null;
                else if (work == _control) _control = null;
                else return;
                if (!_retired && run == _attempt && run.Stage != Stage.Stopped)
                {
                    try
                    {
                        if (!Accept(work, result)) StopAttempt(stage: work.Kind == Kind.Broker
                            ? work.Operation.ToString() : work.Kind.ToString(), why: WhyRefused(work));
                    }
                    catch (Exception) { Retire(why: "internal_error"); }
                }
            }
            FinishStoppedAttempt();
        }

        // No answer that counts, to a question that the session needs one for.
        private static string WhyRefused(Work work)
        {
            switch (work.Kind)
            {
                case Kind.Present:
                case Kind.Foreground: return null; // The media's side knows that better.
                case Kind.Broker: return work.Operation == FronteraTunnelOperation.ChallengeMedia || work.Operation == FronteraTunnelOperation.RenewMedia ? "progress_request_timeout" : "registration_lost";
                default: return "internal_error";
            }
        }

        // An answer to exactly this poll. Both kinds of it say the number and the place in the order back.
        private bool TryReadPoll(Work work, byte[] bytes, out Dictionary<string, object> reply)
        {
            if (!FronteraTunnelWire.TryReadResponse(FronteraTunnelOperation.Poll, bytes, out reply, Console, _offer.Fleet)) return false;
            return !Console || Equals(reply["state"], "unavailable")
                || (work.BrokerRequest?.Report is FronteraConsoleReport said && Equals(reply["admission_revision"], said.Revision) && Equals(reply["report_seq"], said.Sequence));
        }

        private void OnReport(Work work, byte[] bytes)
        {
            if (_clock.Now >= Add(work.Started, PollLifetime) || !TryReadPoll(work, bytes, out var reply)) return;
            if (Equals(reply["state"], "unavailable")) Retire(FronteraTunnelRetirement.RegistrationLost);
            else ConfirmPoll(work);
        }

        private void OnPoll(Work work, byte[] bytes)
        {
            var run = work.Attempt;
            if (_clock.Now >= Add(work.Started, PollLifetime)
                || !TryReadPoll(work, bytes, out var reply))
            {
                // The relay is still offering a launch. Do not park for a fleet idle interval.
                if (run == null && work.BrokerRequest?.TimeRefused == true) _pollAt = Add(work.Started, ConsolePollInterval);
                else if (run == null) RetryDiscovery();
                if (run != null && work.Repoll) StopAttempt(why: "registration_lost");
                return;
            }
            if (Equals(reply["state"], "unavailable"))
            {
                Retire(FronteraTunnelRetirement.RegistrationLost);
                return;
            }
            ConfirmPoll(work);
            if (Equals(reply["state"], "registered"))
            {
                _discoveryNeedsIdle = false;
                if (run == null && _offer.Fleet)
                {
                    // The original bridge forwards only the exact registered echo.
                    // After a lost socket, give that bridge one bounded launch window too.
                    bool demand = reply.TryGetValue("wake_pending", out var pending) ? (bool)pending : _wakeFailed;
                    _wakeFailed = false;
                    if (demand) _demandUntil = Add(_clock.Now, 3000);
                    if (_clock.Now < _demandUntil)
                        _pollAt = Add(work.Started, ConsolePollInterval);
                    else
                    {
                        _pollAt = Add(work.Started, 60_000);
                        _wakeReport = _reports;
                    }
                }
                if (run != null && run.JoinUntil == 0) StopAttempt(why: "revoked");
                else if (run?.Stage == Stage.Active) QueueDeadlineNotify(run);
                return;
            }
            if (run == null)
            {
                if (_discoveryNeedsIdle || Maintenance?.Invoke() == true || IsHoldingHostCompletionLocked || !_signer.TryReadLaunch(reply, out var launch) || !RememberAttempt(launch.Attempt)) return;
                DetachStopProof();
                _stopReceipt = _stopDrained = _signedStopObserved = false;
                _stopUntil = _drainedAt = _signedStopUntil = 0;
                _stoppedNonce = null;
                var launchUntil = Math.Min(_onlineUntil, Add(_offer.ReceivedAt, FronteraTunnelOffer.LifetimeMilliseconds));
                if (!launch.Current(_clock.Unix, _clock.Now)) return;
                if (launch.Support != null) launchUntil = Math.Min(launchUntil,
                    Math.Min(launch.Support.Until, _clock.Project(launch.Support.ExpiresUnix)));
                var admission = ReadAdmission();
                if (!admission.HasValue) return;
                // It was asked for under the number that was sent with this poll. Whatever has happened since then has another one.
                if (Console && (!(work.BrokerRequest.Report is FronteraConsoleReport said) || !said.Admits || admission != said.Revision
                    || launch.AdmissionRevision != said.Revision)) return;
                if (_offer.Fleet) _pollAt = Add(_clock.Now, ConsolePollInterval);
                _attempt = new Attempt(launch)
                {
                    Admission = admission,
                    PresentUntil = Math.Min(launchUntil, Add(_clock.Now, Foreground.StartupMilliseconds)),
                    LaunchUntil = launchUntil,
                    ProveUntil = launchUntil,
                };
                return;
            }
            var original = run.Launch;
            if (!Equals(reply["attempt"], original.Attempt) || !Equals(reply["role"], original.Role)
                || !Equals(reply["user_id"], original.Staff)
                || !Equals(reply["challenge"], Proof.Hex(original.Challenge)) || !original.SameSupport(reply)
                || (Console && run.Stage != Stage.Active && !Equals(reply["admission_revision"], original.AdmissionRevision)))
            {
                StopAttempt(why: "revoked");
                return;
            }
            if (work.Repoll && run.Stage == Stage.Repoll && work.Started >= run.RepollAt) run.Stage = Stage.SignLaunch;
            else if (run.Stage == Stage.Active) QueueDeadlineNotify(run);
        }

        private bool RememberAttempt(string id)
        {
            if (_attempts.Contains(id)) return false;
            if (_attempts.Count < AttemptLimit) return _attempts.Add(id);
            Retire();
            return false;
        }

        private void RecordAbandonedDiscovery(Work work, byte[] bytes)
        {
            if (!TryReadPoll(work, bytes, out var reply)) return;
            if (Equals(reply["state"], "registered")) _discoveryNeedsIdle = false;
            else if (_signer.TryReadLaunch(reply, out var abandoned))
            {
                RememberAttempt(abandoned.Attempt);
                _discoveryNeedsIdle = false;
            }
        }

        private bool Accept(Work work, object result)
        {
            var run = work.Attempt;
            switch (work.Kind)
            {
                case Kind.Present:
                    if (!(result is Foreground.Launch launch) || launch.Attempt != run.Launch.Attempt
                        || launch.DispatchedAt < work.Started || launch.ExpiresAt > run.LaunchUntil) return false;
                    var peer = _readPeer();
                    if (!Foreground.TryBind(launch, peer, _clock.Now, out run.Link)) return false;
                    run.LaunchUntil = launch.ExpiresAt;
                    run.PeerConnection = peer.Connection;
                    run.Stage = Stage.Prepare;
                    return true;
                case Kind.Foreground: return AcceptForeground(work, result as byte[]);
                case Kind.SignLaunch:
                case Kind.SignRegistration:
                case Kind.SignRenewal:
                    run.Signature = result as string;
                    if (string.IsNullOrEmpty(run.Signature)) return false;
                    if (work.Kind == Kind.SignLaunch)
                    {
                        if (!run.Signed) return false;
                        run.Stage = Stage.Prove;
                    }
                    if (work.Kind == Kind.SignRegistration) run.Stage = Stage.Register;
                    if (work.Kind == Kind.SignRenewal) run.Renewal = null;
                    return true;
                case Kind.Broker: return AcceptBroker(work, result as byte[]);
                default: return false;
            }
        }

        private bool AcceptForeground(Work work, byte[] bytes)
        {
            var run = work.Attempt;
            if (!run.Link.TryReceive(bytes, _readPeer(), _clock.Now, out var stopAck)) return false;
            if (stopAck != null) { StopAttempt(stopAck, fromHelperStop: true); return true; }
            if (work.Command == Foreground.Kind.Check)
            {
                run.VisibleUntil = Add(work.Started, Foreground.VisibilityMilliseconds);
                if (run.Stage == Stage.Prepare && run.Link.State == Foreground.Phase.Prepared)
                {
                    run.Stage = Stage.Repoll;
                    run.RepollAt = _clock.Now;
                }
                else if (run.Stage == Stage.Active)
                {
                    QueueDeadlineNotify(run);
                }
            }
            if (work.Command == Foreground.Kind.Begin)
            {
                if (_clock.Now >= BeginUntil(run) || !run.Admission.HasValue) return false;
                return Commit == null ? Admitted(run) && Begun(work) : Commit(run.Admission.Value, () => Begun(work));
            }
            return true;
        }

        private bool Begun(Work work)
        {
            var run = work.Attempt;
            if (work.StopProofScope != null)
            {
                var proof = new StopProofObservation(this, work.StopProofScope, work.Nonce);
                var manifest = work.StagedManifest;
                work.StagedManifest = null;
                if (manifest != null) proof.Collector.TryAccept(proof.Scope.Identity, manifest);
                _stopProof = proof;
                if (_mediaObserver != null && _mediaObserver.Attempt == run.Launch.Attempt)
                {
                    proof.HoldObservation = true;
                    _mediaObserver.HoldingStopProof = true;
                }
            }
            run.BootstrapOffer = null;
            run.Stage = Stage.Active;
            QueueCommitNotify(run, work.Nonce);
            QueueDeadlineNotify(run);
            return true;
        }

        private bool AcceptBroker(Work work, byte[] bytes)
        {
            var run = work.Attempt;
            if (!FronteraTunnelWire.TryReadResponse(work.Operation, bytes, out var reply)) return false;
            switch (work.Operation)
            {
                case FronteraTunnelOperation.Prove:
                    if (_clock.Now >= run.JoinUntil || !_signer.TryReadRegistration(reply, run.Launch, out run.Registration))
                        return false;
                    run.RegisterUntil = Math.Min(run.JoinUntil, _clock.Project(run.Registration.RegisterBy));
                    run.HardUnix = run.Registration.HardExpiry;
                    run.HardUntil = _clock.Project(run.HardUnix);
                    run.NativeUntil = Math.Min(Add(work.Started, NativeLifetime), work.PollBound);
                    run.RenewAt = Add(work.Started, RenewInterval);
                    run.BrokerUncertain = false;
                    run.Signature = null;
                    run.Stage = Stage.SignRegistration;
                    return _clock.Now < RegistrationUntil(run);
                case FronteraTunnelOperation.RegisterHost:
                    if (!_signer.TryReadHostBootstrap(reply, run.Registration, out run.Bootstrap)) return false;
                    run.BootstrapAt = _clock.Now;
                    run.BootstrapUnix = _clock.Unix;
                    if (_stopVerifier != null) run.BootstrapOffer = _offer;
                    run.Signature = null;
                    run.BrokerUncertain = false;
                    run.Stage = Stage.Begin;
                    return _clock.Now < BeginUntil(run);
                case FronteraTunnelOperation.ChallengeMedia:
                    run.Renewal = reply;
                    return true;
                case FronteraTunnelOperation.RenewMedia:
                    run.Signature = null;
                    run.BrokerUncertain = false;
                    run.NativeUntil = Math.Min(Add(work.Started, NativeLifetime), work.PollBound);
                    run.RenewAt = Add(work.Started, RenewInterval);
                    if (_clock.Now >= run.NativeUntil) return false;
                    if (run.Stage == Stage.Active) QueueDeadlineNotify(run);
                    return true;
                default: return false;
            }
        }
    }
}
