using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Wire = EightWest.Agent.FronteraTunnelWire;
using Foreground = EightWest.Agent.FronteraTunnelForeground;

namespace EightWest.Agent
{
    // The installed adapter supplies these fast readiness snapshots from verified local state.
    internal interface IFronteraTunnelForegroundHost : IFronteraTunnelRunForeground
    {
        void SignalConsoleChange();
        bool TrustedHelperInstalled { get; }
        bool StopVisible { get; }
        bool SignedCleanupSupported { get; }
        Foreground.Peer ReadPeer();
    }

    // A host whose sessions have signed evidence of their own. It may still be collecting that when the run itself is done.
    internal interface IFronteraEpochHost
    {
        bool AttachEpoch(FronteraForegroundEpochBinding binding);
        // False while something of this epoch has not settled. It is detached by itself afterwards.
        bool DetachEpoch(FronteraForegroundEpochBinding binding);
        bool HasPendingObservation(FronteraForegroundEpochBinding binding);
        bool TryGetLastStopOutcome(FronteraForegroundEpochBinding binding, out bool hadMedia, out bool confirmed);
    }

    internal sealed class FronteraBrokerExpiryQuery
    {
        internal FronteraBrokerExpiryQuery(FronteraTunnelOffer offer, string publicKey, string attempt, string lease = null)
        {
            Origin = offer.Origin;
            AgentId = offer.AgentId;
            Generation = offer.Generation;
            PublicKey = publicKey;
            Attempt = attempt;
            Lease = lease;
        }

        internal string Origin { get; }
        internal long AgentId { get; }
        internal long Generation { get; }
        internal string PublicKey { get; }
        internal string Attempt { get; }
        internal string Lease { get; }
    }

    internal sealed class FronteraBrokerExpiryProof
    {
        // Only a source with independent broker evidence may construct a positive proof.
        internal FronteraBrokerExpiryProof(FronteraBrokerExpiryQuery query) { Query = query; }
        internal FronteraBrokerExpiryQuery Query { get; }
    }

    internal interface IFronteraBrokerExpirySource
    {
        Task<FronteraBrokerExpiryProof> VerifyAsync(FronteraBrokerExpiryQuery query, CancellationToken cancellation);
    }

    // Everything that a session which follows the Windows screen needs from this PC. It exists only while the installed parts for
    // that were verified at least once.
    internal sealed class FronteraConsoleService : IDisposable
    {
        private readonly FronteraConsoleReadiness _readiness;
        private readonly Func<string> _candidate;
        private readonly IDisposable[] _owned;

        /// <param name="candidate">The digest of the installed parts as long as all of them are verified, or null.</param>
        internal FronteraConsoleService(FronteraConsoleHost host, FronteraConsoleReadiness readiness, Func<string> candidate, params IDisposable[] owned)
        {
            Host = host;
            _readiness = readiness;
            _candidate = candidate;
            _owned = owned;
        }

        internal FronteraConsoleHost Host { get; }
        internal string Candidate => _candidate();
        internal long? Admission() => _readiness.Rule.Admission();
        internal bool Commit(long revision, Func<bool> begin) => _readiness.Rule.Commit(revision, begin);
        internal FronteraConsoleReport Report()
        {
            var now = _readiness.Rule.Read();
            return new FronteraConsoleReport(now.Word, now.AdmissionRevision);
        }

        // Windows reported a change. Safe on its own callback.
        internal void WindowsChanged()
        {
            _readiness.Invalidate();
            Host.SignalConsoleChange();
        }

        public void Dispose()
        {
            _readiness.Dispose();
            Host.Dispose();
            foreach (var part in _owned) part.Dispose();
        }
    }

    internal sealed class WorkerFronteraRun
    {
        private const int TickMilliseconds = 50;
        private const int ConcurrentSteps = 5;
        private readonly FronteraWake _wake = new FronteraWake();
        private readonly FronteraConsoleMonitor _console;
        private readonly IFronteraTunnelForegroundHost _host;
        private readonly Func<FronteraTunnelOffer> _readOffer;
        private readonly Func<FronteraTunnelRunTime> _readTime;
        private readonly Func<Wire.Request, CancellationToken, Wire.ExchangeReply> _exchange;
        private readonly IFronteraBrokerExpirySource _expirySource;
        private readonly IFronteraStopSignatureVerifier _stopVerifierOverride;
        private readonly Func<FronteraTunnelWindows.ConsoleState> _readConsole;
        private readonly Action<FronteraTunnelOffer, CancellationToken, Func<bool>> _reportLocked;
        private readonly Func<long?> _admission;
        private readonly Func<FronteraConsoleService> _follow;
        private readonly CancellationTokenSource _observerStop = new CancellationTokenSource();
        internal Func<long, string, CancellationToken, Task<bool?>> ReadWake { get; set; }
        internal Func<bool> Maintenance { get; set; }
        internal bool HasOpenAttempt => Volatile.Read(ref _activeEpoch)?.Run.HasOpenAttempt == true;
        private Epoch _activeEpoch;
        private int _stopping;
        private int _lastStopHadMedia;
        private int _lastStopConfirmed;

        internal WorkerFronteraRun(IFronteraTunnelForegroundHost host, Func<FronteraTunnelOffer> readOffer,
            Func<FronteraTunnelRunTime> readTime, Func<Wire.Request, CancellationToken, Wire.ExchangeReply> exchange,
            IFronteraBrokerExpirySource expirySource, IFronteraStopSignatureVerifier stopVerifier = null,
            Func<FronteraTunnelWindows.ConsoleState> readConsole = null,
            Action<FronteraTunnelOffer, CancellationToken, Func<bool>> reportLocked = null, Func<long?> admission = null,
            Func<FronteraConsoleService> follow = null)
        {
            _follow = follow ?? (() => null);
            _admission = admission;
            _host = host;
            _readOffer = readOffer;
            _readTime = readTime;
            _exchange = exchange;
            _expirySource = expirySource;
            _stopVerifierOverride = stopVerifier;
            if (readConsole != null) _console = new FronteraConsoleMonitor();
            _readConsole = readConsole;
            _reportLocked = reportLocked ?? Wire.ReportLocked;
        }

        internal Task Completion { get; private set; }
        internal bool HadUnconfirmedStopCleanup
            => Volatile.Read(ref _lastStopHadMedia) != 0 && Volatile.Read(ref _lastStopConfirmed) == 0;

        internal void Start() => Completion = Task.Run(RunWithObserverAsync);

        private async Task RunWithObserverAsync()
        {
            if (_console != null)
                _ = Task.Run(() => _console.ObserveAsync(ReadDesktopAuthority, _readTime, _readConsole,
                    _reportLocked, _observerStop.Token));
            try { await RunAsync().ConfigureAwait(false); }
            finally { StopReporting(); }
        }

        private void StopReporting()
        {
            // Invalidate the dispatch check synchronously. Cancellation callbacks
            // can block inside HTTP Abort, so neither Stop nor the media scheduler
            // waits for the diagnostic. Its request also has its own timeout.
            if (Interlocked.Exchange(ref _stopping, 1) == 0 && _readConsole != null)
                _ = Task.Run(() => FronteraTunnelRun.CancelQuietly(_observerStop));
        }

        // Only authority or Windows changes fan out. A normal poll or media
        // completion wakes the scheduler alone, never the console observer.
        /// <param name="windows">Windows itself reported a change. Only that can put in doubt what a session which follows the Windows
        /// screen may show. A heartbeat or a pause never interrupts one.</param>
        internal void Signal(bool windows = false)
        {
            if (windows) _follow()?.WindowsChanged(); // First, so that whoever wakes up already finds nothing that counts.
            if (Stopping) return;
            _wake.Signal();
            _console?.Signal();
            _host.SignalConsoleChange();
        }

        internal void Wake() => _wake.Signal();

        internal void Stop()
        {
            StopReporting();
            var active = Volatile.Read(ref _activeEpoch);
            if (active != null)
            {
                try { active.Run.ObserveOffer(null); }
                catch (Exception) { /* Scheduler teardown still runs below. */ }
            }
            _wake.Signal();
        }

        private bool Stopping => Volatile.Read(ref _stopping) != 0;

        // A failed read denies use of the offer but cannot establish that it
        // disappeared. The monitor and scheduler retry instead of parking.
        private FronteraTunnelOffer ReadAuthority() => Stopping ? null : _readOffer();

        // A PC whose sessions follow the Windows screen says for itself what may begin. The report that it is locked is not for those.
        private FronteraTunnelOffer ReadDesktopAuthority()
        {
            var offer = ReadAuthority();
            return offer?.Console == true ? null : offer;
        }

        private bool NoOffer()
        {
            try { return ReadAuthority() == null; }
            catch (Exception) { return false; }
        }

        private FronteraTunnelOffer BrokerAuthority()
        {
            try { return ReadAuthority(); }
            catch (Exception) { return null; }
        }

        private FronteraTunnelOffer LiveOffer()
        {
            try
            {
                var follow = _follow();
                if (follow != null && !Stopping && _readOffer() is FronteraTunnelOffer offer && offer.Console)
                    return offer.Candidate == follow.Candidate && follow.Host.TrustedHelperInstalled ? offer : null;
                var desktop = !Stopping && _host.TrustedHelperInstalled && _host.StopVisible && _host.SignedCleanupSupported
                    ? _readOffer() : null;
                return desktop?.Console == true ? null : desktop;
            }
            catch (Exception)
            {
                return null;
            }
        }

        // New sessions only. One that cannot be read counts as a pause. A PC whose sessions follow the Windows screen stays
        // registered during a pause and says so, see FronteraTunnelRun.Report. Nothing begins all the same.
        private bool Admitting(FronteraTunnelOffer offer)
        {
            if (offer?.Console == true) return true;
            try { return _admission == null || _admission().HasValue; }
            catch (Exception) { return false; }
        }

        private async Task RunAsync()
        {
            Epoch epoch = null;
            FronteraTunnelOffer rejected = null;
            int idleTicks = 0;
            while (true)
            {
                var latest = LiveOffer();
                var admitting = Admitting(latest);
                if (epoch == null && admitting && latest != null && (!latest.Console || _follow() != null) && (rejected == null || !rejected.IsCurrent(latest, _readTime().Elapsed)))
                {
                    IFronteraStopSignatureVerifier stopVerifier = _stopVerifierOverride;
                    var follow = latest.Console ? _follow() : null;
                    var host = follow?.Host ?? _host;
                    if (stopVerifier == null && host is IFronteraEpochHost)
                        FronteraStopSignatureVerifier.TryCreateInstalled(out stopVerifier);
                    try
                    {
                        if (follow != null && stopVerifier == null) throw new InvalidOperationException(); // Nothing that the relay signs could be checked.
                        epoch = new Epoch(latest, host, LiveOffer, BrokerAuthority, _readTime, _exchange,
                            _expirySource, stopVerifier, _wake.Signal);
                        epoch.Run.Maintenance = Maintenance;
                        epoch.Run.Admission = follow == null ? _admission : follow.Admission;
                        if (follow != null) { epoch.Run.Report = follow.Report; epoch.Run.Commit = follow.Commit; }
                        epoch.Run.Withdrawal = () => Stopping ? "shutdown" : null;
                        Volatile.Write(ref _activeEpoch, epoch);
                    }
                    catch (Exception ex)
                    {
                        rejected = latest;
                        Log.Warn("Frontera key initialization failed. " + ex.GetType().Name);
                    }
                }
                if (epoch != null)
                {
                    epoch.Run.ObserveOffer(latest, admitting);
                    if (epoch.Offer.Fleet && ReadWake != null) epoch.RefreshWake(ReadWake);
                    var idle = epoch.ReapCompletedSteps();
                    epoch.CheckBrokerExpiry(_readTime().Elapsed, Stopping);
                    if (epoch.Pending == 0 && !epoch.ObservingStopProof && epoch.Run.CanReleaseEpoch(epoch.BrokerReleased))
                    {
                        RecordEpochStopOutcome(epoch);
                        // An explicit wire rejection stays fenced for this offer. A transient
                        // local readiness loss may run again after settlement and broker expiry.
                        if (epoch.Run.Retirement != FronteraTunnelRetirement.OfferLost
                            && epoch.Run.Retirement != FronteraTunnelRetirement.RegistrationLost
                            && !(epoch.Offer.Fleet && epoch.Run.Retirement == FronteraTunnelRetirement.ProofCapacityExhausted))
                            rejected = epoch.Offer;
                        Volatile.Write(ref _activeEpoch, null);
                        epoch.Dispose();
                        epoch = null;
                    }
                    else if (Stopping && idle && epoch.Pending == 0 && !epoch.ObservingStopProof)
                    {
                        RecordEpochStopOutcome(epoch);
                        // Local work and bounded stop-proof observation settled. Broker expiry still requires independent evidence.
                        Volatile.Write(ref _activeEpoch, null);
                        epoch.Dispose();
                        return;
                    }
                    else if (epoch.StepCount < ConcurrentSteps)
                    {
                        epoch.ScheduleStep();
                    }
                }
                if (epoch == null && Stopping) return;
                // Only a heartbeat can publish another offer. Keep the normal
                // tick through every live epoch, including signed Stop cleanup.
                // While waiting for a local helper, check for offer expiry once
                // per second. A signal or epoch retirement forces a fresh check.
                var park = epoch == null && idleTicks == 0 && (NoOffer() || !Admitting(latest)); // Resume gives a signal.
                var signaled = await _wake.WaitAsync(park ? Timeout.Infinite : TickMilliseconds).ConfigureAwait(false);
                idleTicks = signaled || epoch != null ? 0 : (idleTicks + 1) % (1000 / TickMilliseconds);
            }
        }

        private void RecordEpochStopOutcome(Epoch epoch)
        {
            if (epoch.TryReadStopOutcome(out var hadMedia, out var confirmed) && hadMedia)
            {
                Volatile.Write(ref _lastStopHadMedia, 1);
                Volatile.Write(ref _lastStopConfirmed, confirmed ? 1 : 0);
            }
        }

        // The observer, proof signer, leases and signed Stop must all see the
        // same time. Before a console launch only elapsed intervals are used.
        internal sealed class EpochClock
        {
            private readonly Func<FronteraTunnelRunTime> _read;
            private readonly FronteraTunnelRunClock _clock = new FronteraTunnelRunClock();
            private readonly bool _console;
            private long _origin = 1, _stamp;
            private static readonly Dictionary<string, long> LastWarning = new Dictionary<string, long>();
            private static readonly System.Diagnostics.Stopwatch LogClock = System.Diagnostics.Stopwatch.StartNew();

            private static bool Refuse(string reason)
            {
                lock (LastWarning)
                {
                    var now = LogClock.ElapsedMilliseconds;
                    if (LastWarning.TryGetValue(reason, out var last) && now - last < 60_000) return false;
                    LastWarning[reason] = now;
                    Log.Warn("Frontera: " + reason);
                }
                return false;
            }
            private bool _faulted;

            internal EpochClock(Func<FronteraTunnelRunTime> read, bool console = false) { _read = read; _console = console; }

            // The relay stamped this reply between send and receipt. The stamp
            // itself must cover valid_from. For expiry charge the full trip,
            // plus one tick for flooring. Only idle, admitting polls reach here.
            internal bool AcceptTime(long sent, string value, long validFrom)
            {
                if (value == null) return Refuse("time_missing");
                if (value.Contains(",")) return Refuse("time_duplicate");
                if (value.Length != 13 || value[0] == '0' || value.IndexOf('\0') >= 0
                    || !long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var stamp))
                    return Refuse("time_malformed");
                if (validFrom <= 0 || validFrom > stamp / 1000) return Refuse("time_approval_not_started");
                lock (_clock)
                {
                    var received = Read();
                    if (!_console || _faulted || sent < 0 || sent > received.Elapsed || stamp <= sent)
                        return Refuse("time_clock_error");
                    // Allow slow lines, but leave about a second of the 3 s Stop window.
                    if (received.Elapsed - sent > 2000) return Refuse("time_late");
                    if (stamp < _stamp) return Refuse("time_regressed");
                    if (stamp > _stamp) _origin = stamp - sent + 1;
                    _stamp = stamp;
                    return true;
                }
            }

            internal FronteraTunnelRunTime Read()
            {
                lock (_clock)
                {
                    if (_faulted) return default;
                    var sample = _read();
                    if (_console && sample.Elapsed >= 0)
                        sample = new FronteraTunnelRunTime(sample.Elapsed, FronteraTunnelRunClock.Add(_origin, sample.Elapsed), _stamp);
                    if (!_clock.Read(sample) || _clock.Unix > FronteraStopProofScope.MaxUnix)
                    {
                        _faulted = true;
                        return default;
                    }
                    return new FronteraTunnelRunTime(_clock.Now, _clock.Unix, _stamp);
                }
            }
        }

        private sealed class Epoch : IDisposable
        {
            private readonly List<Task<bool>> _steps = new List<Task<bool>>(ConcurrentSteps);
            private readonly IFronteraBrokerExpirySource _expirySource;
            private readonly IFronteraEpochHost _installed;
            private readonly FronteraForegroundEpochBinding _binding;
            private readonly Action _wakeScheduler;
            private readonly Func<FronteraTunnelOffer> _readAuthority;
            private readonly Func<Wire.Request, CancellationToken, Wire.ExchangeReply> _exchange;
            private FronteraTunnelProof _proof;
            private Task<FronteraBrokerExpiryProof> _expiry;
            private CancellationTokenSource _expiryCancellation;
            private FronteraBrokerExpiryQuery _query;
            private FronteraTunnelOffer _expiryAuthority;
            private long _dispatches, _queriedDispatches, _expiredThrough, _nextExpiryCheck;
            private bool _expiryCancelScheduled;

            internal Epoch(FronteraTunnelOffer offer, IFronteraTunnelForegroundHost host,
                Func<FronteraTunnelOffer> readOffer, Func<FronteraTunnelOffer> readAuthority, Func<FronteraTunnelRunTime> readTime,
                Func<Wire.Request, CancellationToken, Wire.ExchangeReply> exchange, IFronteraBrokerExpirySource expirySource,
                IFronteraStopSignatureVerifier stopVerifier, Action wakeScheduler)
            {
                Offer = offer;
                _expirySource = expirySource;
                _wakeScheduler = wakeScheduler;
                _readAuthority = readAuthority;
                _exchange = exchange;
                var clock = new EpochClock(readTime, offer.Console);
                Run = new FronteraTunnelRun(offer, clock.Read, () => ReadPeer(host), () => Guid.NewGuid().ToString("N"), host,
                    (wire, unix) => new FronteraTunnelRunProofSigner(_proof = new FronteraTunnelProof(wire, unix)
                    {
                        RegistrationRefused = reason => Log.Warn("Frontera registration refused: " + reason)
                    }),
                    (wire, request, token) => Task.FromResult(wire.TryPost(request, token, out var body, out _,
                        CountsAsMutation(request.Operation) ? (Action)(() => Interlocked.Increment(ref _dispatches)) : null,
                        exchange, clock.AcceptTime) ? body : null),
                    readOffer, CancelOutsideScheduler, stopVerifier);
                _installed = host as IFronteraEpochHost;
                if (_installed != null)
                {
                    _binding = new FronteraForegroundEpochBinding(Run, offer.Generation, clock.Read, stopVerifier, wakeScheduler, offer.Console ? offer.Candidate : null);
                    if (!_installed.AttachEpoch(_binding)) Run.ObserveOffer(null);
                }
            }

            internal FronteraTunnelOffer Offer { get; }
            internal FronteraTunnelRun Run { get; }
            private long _wakeReport;
            private CancellationTokenSource _subscription;

            internal void RefreshWake(Func<long, string, CancellationToken, Task<bool?>> readWake)
            {
                var report = Run.WakeReport;
                if (_wakeReport == report) return;
                _wakeReport = report;
                CancelWake();
                if (report == 0) return;
                var lease = Run.RegistrationWire.RegistrationLease;
                _subscription = new CancellationTokenSource(TimeSpan.FromSeconds(66));
                var token = _subscription.Token;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        var hint = await readWake(Offer.AgentId, lease, token).ConfigureAwait(false);
                        if (!token.IsCancellationRequested && Run.OnWake(report, hint)) _wakeScheduler();
                    }
                    catch (Exception)
                    {
                        if (!token.IsCancellationRequested && Run.OnWake(report, null)) _wakeScheduler();
                    }
                });
            }

            private void CancelWake()
            {
                var previous = _subscription;
                _subscription = null;
                if (previous != null) _ = Task.Run(() =>
                {
                    FronteraTunnelRun.CancelQuietly(previous);
                    previous.Dispose();
                });
            }

            internal int StepCount => _steps.Count;
            internal int Pending => _steps.Count + (_expiry != null ? 1 : 0);
            internal bool BrokerReleased => Interlocked.Read(ref _dispatches) == _expiredThrough;
            internal bool ObservingStopProof
                => Run.IsHoldingHostCompletion || (_installed != null && _binding != null && _installed.HasPendingObservation(_binding));
            internal void ScheduleStep()
            {
                var step = Task.Run(Run.StepAsync);
                _steps.Add(step);
                _ = step.ContinueWith(completed =>
                {
                    if (completed.IsFaulted || completed.IsCanceled || completed.Result)
                        _wakeScheduler();
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }

            internal bool TryReadStopOutcome(out bool hadMedia, out bool confirmed)
            {
                if (_installed != null && _binding != null)
                    return _installed.TryGetLastStopOutcome(_binding, out hadMedia, out confirmed);
                hadMedia = false;
                confirmed = false;
                return false;
            }

            private static bool CountsAsMutation(FronteraTunnelOperation operation)
                => operation == FronteraTunnelOperation.Poll || operation == FronteraTunnelOperation.Prove
                    || operation == FronteraTunnelOperation.RegisterHost || operation == FronteraTunnelOperation.RenewMedia;

            private static void CancelOutsideScheduler(CancellationTokenSource source)
                => Task.Run(() => FronteraTunnelRun.CancelQuietly(source));

            private static Foreground.Peer ReadPeer(IFronteraTunnelForegroundHost host)
            {
                try { return host.ReadPeer(); }
                catch (Exception) { return default; }
            }

            internal void CheckBrokerExpiry(long now, bool stopping)
            {
                if (_expiry != null)
                {
                    if (!_expiry.IsCompleted)
                    {
                        if (!_expiryCancelScheduled && (stopping || !_expiryAuthority.IsCurrent(_readAuthority(), now)))
                        {
                            _expiryCancelScheduled = true;
                            CancelOutsideScheduler(_expiryCancellation);
                        }
                        return;
                    }
                    var result = _expiry.Status == TaskStatus.RanToCompletion ? _expiry.Result : null;
                    _ = _expiry.Exception;
                    var expired = !stopping && !_expiryCancellation.IsCancellationRequested
                        && _expiryAuthority.IsCurrent(_readAuthority(), now) && ReferenceEquals(result?.Query, _query)
                        && Interlocked.Read(ref _dispatches) == _queriedDispatches
                        && (_query.Attempt == null ? Run.Retired : Run.ConfirmBrokerExpiry(_query.Attempt));
                    if (expired) _expiredThrough = _queriedDispatches;
                    _expiryCancellation.Dispose();
                    _expiry = null;
                    _query = null;
                    _expiryAuthority = null;
                }
                if (stopping || _steps.Count != 0 || BrokerReleased || now < _nextExpiryCheck) return;
                var attempt = Run.BrokerExpiryAttempt();
                if (!Run.Retired && attempt == null) return;
                var authority = _readAuthority();
                if (authority == null || authority.Origin != Offer.Origin || authority.AgentId != Offer.AgentId
                    || !authority.IsFreshAt(now) || !Run.StartBrokerExpiry(attempt)) return;
                _queriedDispatches = Interlocked.Read(ref _dispatches);
                _expiryAuthority = authority;
                var wire = Run.RegistrationWire;
                _query = new FronteraBrokerExpiryQuery(Offer, _proof.PublicKey, attempt, wire.RegistrationLease);
                _expiryCancellation = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                _expiryCancelScheduled = false;
                var cancellation = _expiryCancellation.Token;
                var query = _query;
                _expiry = _expirySource != null
                    ? Task.Run(() => _expirySource.VerifyAsync(query, cancellation))
                    : Task.Run(() => wire.VerifyRegistrationExpiry(authority, _readAuthority, cancellation, _exchange)
                        ? new FronteraBrokerExpiryProof(query) : null);
                _nextExpiryCheck = FronteraTunnelRunClock.Add(now, 1000);
            }

            internal bool ReapCompletedSteps()
            {
                var allIdle = _steps.Count > 0;
                for (var index = _steps.Count - 1; index >= 0; index--)
                {
                    var step = _steps[index];
                    if (!step.IsCompleted) { allIdle = false; continue; }
                    _steps.RemoveAt(index);
                    if (step.IsFaulted || step.IsCanceled || step.GetAwaiter().GetResult())
                    {
                        if (step.IsFaulted)
                        {
                            Log.Warn("Frontera scheduler step failed. " + step.Exception.GetBaseException().GetType().Name);
                            Run.ObserveOffer(null);
                        }
                        allIdle = false;
                    }
                }
                return allIdle && _steps.Count == 0;
            }

            public void Dispose()
            {
                CancelWake();
                if (_binding != null) _installed?.DetachEpoch(_binding);
                _proof?.Dispose();
            }
        }
    }
}
