using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Protocol = EightWest.FronteraLocal.FronteraCompanionProtocol;
using Windows = EightWest.Agent.FronteraTunnelWindows;

namespace EightWest.Agent
{
    internal readonly struct FronteraInstalledStopOutcome
    {
        internal readonly bool HadMedia;
        internal readonly bool SignedEvidenceConfirmed;
        internal readonly bool LocalDrainConfirmed;
        internal readonly bool PipeSettled;
        internal readonly bool MonitorSettled;
        internal readonly bool ProcessExited;
        internal readonly bool TimedOutOrFaulted;
        internal readonly bool Finalized;

        internal bool CleanupConfirmed
            => HadMedia && Finalized && SignedEvidenceConfirmed && LocalDrainConfirmed
                && PipeSettled && MonitorSettled && ProcessExited && !TimedOutOrFaulted;

        internal FronteraInstalledStopOutcome(bool hadMedia, bool signedEvidenceConfirmed, bool localDrainConfirmed,
            bool pipeSettled, bool monitorSettled, bool processExited, bool timedOutOrFaulted, bool finalized)
        {
            HadMedia = hadMedia;
            SignedEvidenceConfirmed = signedEvidenceConfirmed;
            LocalDrainConfirmed = localDrainConfirmed;
            PipeSettled = pipeSettled;
            MonitorSettled = monitorSettled;
            ProcessExited = processExited;
            TimedOutOrFaulted = timedOutOrFaulted;
            Finalized = finalized;
        }
    }

    internal sealed class FronteraInstalledForeground : IFronteraTunnelForegroundHost, IDisposable, IFronteraEpochHost
    {
        internal const int DefaultFinalizeBudgetMilliseconds = 2000;
        internal const int DefaultDisposeBudgetMilliseconds = 1500;
        private const int DefaultMonitorPollMilliseconds = 125;
        private const int DefaultExitPollMilliseconds = 25;

        internal interface IHelperPeer : IDisposable
        {
            uint ProcessId { get; }
            uint Session { get; }
            bool HasExited { get; }
            bool IsCurrent { get; }
            bool VerifyMessage();
            bool OriginalConsoleLocked { get; }
            bool VerifyLockedReceipt();
        }

        internal sealed class SyntheticLaunchContext
        {
            internal readonly Stream Stream;
            internal readonly FronteraPipeReader Reader;
            internal readonly IHelperPeer Peer;
            internal readonly IDisposable Listener;
            internal readonly Func<long> QpcTicks;
            internal readonly long? QpcFrequency;
            internal readonly bool Dispatched;
            internal readonly long DispatchedAt;
            internal readonly long ConnectedAt;
            internal readonly long AuthenticatedAt;

            internal SyntheticLaunchContext(Stream stream, FronteraPipeReader reader, IHelperPeer peer,
                IDisposable listener, long dispatchedAt, long connectedAt, long authenticatedAt,
                bool dispatched = true, Func<long> qpcTicks = null, long? qpcFrequency = null)
            {
                Stream = stream;
                Reader = reader;
                Peer = peer;
                Listener = listener;
                DispatchedAt = dispatchedAt;
                ConnectedAt = connectedAt;
                AuthenticatedAt = authenticatedAt;
                Dispatched = dispatched;
                QpcTicks = qpcTicks;
                QpcFrequency = qpcFrequency;
            }
        }

        private sealed class WindowsHelperPeer : IHelperPeer
        {
            private readonly Windows.Peer _peer;

            internal WindowsHelperPeer(Windows.Peer peer) { _peer = peer; }

            public uint ProcessId => _peer.ProcessId;
            public uint Session => _peer.Session;
            public bool HasExited => _peer.HasExited;
            public bool IsCurrent => _peer.IsCurrent;
            public bool VerifyMessage() => _peer.VerifyMessage();
            public bool OriginalConsoleLocked => _peer.OriginalConsoleLocked;
            public bool VerifyLockedReceipt() => _peer.VerifyLockedReceipt();
            public void Dispose() => _peer.Dispose();
        }

        private readonly object _gate = new object();
        private readonly CancellationTokenSource _shutdown = new CancellationTokenSource();
        private readonly SemaphoreSlim _clockWake = new SemaphoreSlim(0, 1);
        private readonly FronteraWake _availabilityWake = new FronteraWake();
        private readonly FronteraWake _monitorWake = new FronteraWake();
        private readonly Func<long> _now;
        private readonly Func<bool> _offer;
        private readonly bool _mediaOptIn;
        private readonly bool _stopVisible;
        private readonly bool _signedCleanupSupported;
        private readonly Func<bool> _syntheticReady;
        private readonly Func<string, string, long, long, CancellationToken, Task<SyntheticLaunchContext>> _syntheticPresent;
        private readonly int _finalizeBudgetMs;
        private readonly int _monitorPollMs;
        private readonly int _exitPollMs;
        private int _disposeBudgetMs;
        private readonly Task _listen;
        private readonly HashSet<string> _retired = new HashSet<string>(StringComparer.Ordinal);
        private FronteraCompanionStation _station;
        private OwnedLaunch _launch;
        private FronteraForegroundEpochBinding _epoch;
        private FronteraForegroundEpochBinding _deferredDetach;
        private FronteraForegroundEpochBinding _lastStopBinding;
        private FronteraInstalledStopOutcome _lastStopOutcome;
        private bool _closed;

        internal FronteraInstalledForeground(Func<long> now, Func<bool> offer)
            : this(now, offer, enableMediaChannel: false)
        { }

        // Both local peers must independently pin the signed staff image for this channel.
        internal FronteraInstalledForeground(Func<long> now, Func<bool> offer, bool enableMediaChannel)
        {
            _now = now;
            _offer = offer;
            _mediaOptIn = enableMediaChannel;
            _stopVisible = enableMediaChannel;
            _signedCleanupSupported = enableMediaChannel && FronteraStopSignatureVerifier.TryCreateInstalled(out _);
            _finalizeBudgetMs = DefaultFinalizeBudgetMilliseconds;
            _disposeBudgetMs = DefaultDisposeBudgetMilliseconds;
            _monitorPollMs = DefaultMonitorPollMilliseconds;
            _exitPollMs = DefaultExitPollMilliseconds;
            _listen = Task.Run(ListenAsync);
        }

        private FronteraInstalledForeground(
            Func<long> now,
            Func<bool> offer,
            bool enableMediaChannel,
            Func<bool> syntheticReady,
            Func<string, string, long, long, CancellationToken, Task<SyntheticLaunchContext>> syntheticPresent,
            bool stopVisible,
            bool signedCleanupSupported,
            int finalizeBudgetMs,
            int disposeBudgetMs,
            int monitorPollMs,
            int exitPollMs)
        {
            _now = now;
            _offer = offer;
            _mediaOptIn = enableMediaChannel;
            _stopVisible = stopVisible;
            _signedCleanupSupported = signedCleanupSupported;
            _syntheticReady = syntheticReady;
            _syntheticPresent = syntheticPresent;
            _finalizeBudgetMs = Math.Max(1, finalizeBudgetMs);
            _disposeBudgetMs = Math.Max(0, disposeBudgetMs);
            _monitorPollMs = Math.Max(1, monitorPollMs);
            _exitPollMs = Math.Max(1, exitPollMs);
            _listen = Task.CompletedTask;
        }

        internal static FronteraInstalledForeground CreateSyntheticForTests(
            Func<long> now,
            Func<bool> offer,
            bool enableMediaChannel,
            Func<bool> trustedHelperReady,
            Func<string, string, long, long, CancellationToken, Task<SyntheticLaunchContext>> syntheticPresent,
            bool stopVisible = false,
            bool signedCleanupSupported = false,
            int finalizeBudgetMs = DefaultFinalizeBudgetMilliseconds,
            int disposeBudgetMs = DefaultDisposeBudgetMilliseconds,
            int monitorPollMs = 20,
            int exitPollMs = 10)
        {
            if (now == null) throw new ArgumentNullException(nameof(now));
            if (offer == null) throw new ArgumentNullException(nameof(offer));
            if (trustedHelperReady == null) throw new ArgumentNullException(nameof(trustedHelperReady));
            if (syntheticPresent == null) throw new ArgumentNullException(nameof(syntheticPresent));
            return new FronteraInstalledForeground(now, offer, enableMediaChannel, trustedHelperReady,
                syntheticPresent, stopVisible, signedCleanupSupported, finalizeBudgetMs, disposeBudgetMs,
                monitorPollMs, exitPollMs);
        }

        internal event Action StateChanged;
        internal Action OnBeforeFinalizeWait;

        internal bool MediaChannelOptIn => _mediaOptIn;
        internal bool HasActiveLaunch { get { lock (_gate) return _launch != null; } }
        internal FronteraForegroundMedia CurrentMedia { get { lock (_gate) return _launch?.Media; } }

        internal bool HasUnconfirmedStopOutcome
        {
            get
            {
                OwnedLaunch active = null;
                bool lastUnconfirmed;
                lock (_gate)
                {
                    if (_launch != null && _launch.Media != null && !_launch.Finalized)
                        active = _launch;
                    lastUnconfirmed = _lastStopOutcome.HadMedia && !_lastStopOutcome.CleanupConfirmed;
                }
                if (active != null && active.Media.HasMediaScopeBound) return true;
                return lastUnconfirmed;
            }
        }

        internal void NotifyClockChanged()
        {
            try { _clockWake.Release(); }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
            FronteraForegroundMedia media;
            lock (_gate) media = _launch?.Media;
            media?.NotifyClockChanged();
            NotifyStateChanged();
        }

        internal void BoundShutdownBudget(int milliseconds)
        {
            var clamped = Math.Max(0, milliseconds);
            lock (_gate)
            {
                if (clamped < _disposeBudgetMs) _disposeBudgetMs = clamped;
            }
        }

        internal void MarkShutdownTimeoutUnconfirmed()
        {
            OwnedLaunch launch;
            lock (_gate) launch = _launch;
            if (launch == null || launch.Media == null || !launch.Media.HasMediaScopeBound) return;
            var signedConfirmed = launch.Media.SignedStopConfirmed;
            var pipeSettled = launch.Media.PipeSettled;
            var monitorSettled = launch.Monitor.IsCompleted;
            var exited = HasPeerExited(launch);
            lock (_gate)
            {
                if (ReferenceEquals(_launch, launch) && !launch.Finalized)
                {
                    launch.TimedOutOrFaulted = true;
                    _lastStopBinding = launch.Binding;
                    _lastStopOutcome = new FronteraInstalledStopOutcome(
                        hadMedia: true,
                        signedEvidenceConfirmed: signedConfirmed,
                        localDrainConfirmed: launch.DrainConfirmed,
                        pipeSettled: pipeSettled,
                        monitorSettled: monitorSettled,
                        processExited: exited,
                        timedOutOrFaulted: true,
                        finalized: false);
                }
            }
            NotifyStateChanged();
        }

        public bool TrustedHelperInstalled
        {
            get
            {
                lock (_gate)
                {
                    if (_closed) return false;
                    if (_launch?.Channel != null) return HasFreshHelper(_launch);
                    return _syntheticReady != null ? _syntheticReady() : StationReady(_station);
                }
            }
        }

        // These are product capabilities read by the broker scheduler before it can poll.
        // This release only exercises the local visible panel and never offers remote sharing.
        private bool StationReady(FronteraCompanionStation station) =>
            _mediaOptIn ? _signedCleanupSupported && station?.StaffMediaReady == true : station?.IsReady == true;

        public bool StopVisible => _stopVisible;
        public bool SignedCleanupSupported => _signedCleanupSupported;

        public bool AttachEpoch(FronteraForegroundEpochBinding binding)
        {
            if (binding == null) throw new ArgumentNullException(nameof(binding));
            lock (_gate)
            {
                if (_closed) return false;
                if (_launch != null && ReferenceEquals(_launch.Binding, _epoch) && !_launch.Settled) return false;
                _epoch = binding;
                _deferredDetach = null;
                return true;
            }
        }

        public bool DetachEpoch(FronteraForegroundEpochBinding binding)
        {
            if (binding == null) return false;
            lock (_gate)
            {
                if (!ReferenceEquals(_epoch, binding)) return false;
                if (_launch != null && ReferenceEquals(_launch.Binding, binding) && !_launch.Settled)
                {
                    _deferredDetach = binding;
                    return false;
                }
                _epoch = null;
                _deferredDetach = null;
                return true;
            }
        }

        public bool HasPendingObservation(FronteraForegroundEpochBinding binding)
        {
            if (binding == null) return false;
            OwnedLaunch launch;
            bool settled;
            lock (_gate)
            {
                if (_launch == null || !ReferenceEquals(_launch.Binding, binding)
                    || _launch.Media == null || _launch.Finalized)
                    return false;
                launch = _launch;
                settled = _launch.Settled;
            }
            return launch.Media.IsObserving || launch.Media.HasMediaScopeBound || !settled;
        }

        public bool TryGetLastStopOutcome(FronteraForegroundEpochBinding binding, out bool hadMedia, out bool confirmed)
        {
            if (TryGetLastStopOutcomeDetails(binding, out var details))
            {
                hadMedia = details.HadMedia;
                confirmed = details.CleanupConfirmed;
                return true;
            }
            hadMedia = false;
            confirmed = false;
            return false;
        }

        internal bool TryGetLastStopOutcomeDetails(FronteraForegroundEpochBinding binding, out FronteraInstalledStopOutcome outcome)
        {
            outcome = default;
            if (binding == null) return false;
            OwnedLaunch active = null;
            bool drainConfirmed = false, timedOutOrFaulted = false, finalized = false;
            lock (_gate)
            {
                if (_launch != null && ReferenceEquals(_launch.Binding, binding) && _launch.Media != null)
                {
                    active = _launch;
                    drainConfirmed = _launch.DrainConfirmed;
                    timedOutOrFaulted = _launch.TimedOutOrFaulted;
                    finalized = _launch.Finalized;
                }
                else if (ReferenceEquals(_lastStopBinding, binding))
                {
                    outcome = _lastStopOutcome;
                    return true;
                }
                else
                {
                    return false;
                }
            }
            if (active.Media.HasMediaScopeBound)
            {
                outcome = new FronteraInstalledStopOutcome(
                    hadMedia: true,
                    signedEvidenceConfirmed: active.Media.SignedStopConfirmed,
                    localDrainConfirmed: drainConfirmed,
                    pipeSettled: active.Media.PipeSettled,
                    monitorSettled: active.Monitor.IsCompleted,
                    processExited: HasPeerExited(active),
                    timedOutOrFaulted: timedOutOrFaulted,
                    finalized: finalized);
                return true;
            }
            lock (_gate)
            {
                if (ReferenceEquals(_lastStopBinding, binding))
                {
                    outcome = _lastStopOutcome;
                    return true;
                }
            }
            return false;
        }

        public void SignalConsoleChange()
        {
            _availabilityWake.Signal();
            _monitorWake.Signal();
        }

        private async Task ListenAsync()
        {
            var stopped = _shutdown.Token;
            try
            {
                while (!stopped.IsCancellationRequested)
                {
                    try
                    {
                        bool idle;
                        lock (_gate) idle = !_closed && _launch == null;
                        if (idle && !_offer())
                        {
                            await _availabilityWake.WaitAsync(Timeout.Infinite, stopped).ConfigureAwait(false);
                            continue;
                        }
                        if (idle)
                        using (var listener = Windows.Listen(Protocol.AvailabilityPipe))
                        if (listener != null)
                        using (var station = new FronteraCompanionStation(listener, _now, _offer))
                        {
                            lock (_gate) if (!_closed && _launch == null) _station = station;
                            try { await station.RunAsync(stopped).ConfigureAwait(false); }
                            finally { lock (_gate) if (ReferenceEquals(_station, station)) _station = null; }
                        }
                    }
                    catch (Exception) { /* The service stays available for its other work. */ }
                    await _availabilityWake.WaitAsync(500, stopped).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
        }

        public async Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation)
        {
            if (!Protocol.IsNonce(attempt) || cancellation.IsCancellationRequested || !_offer()) return null;
            var until = Math.Min(presentBy, Math.Min(launchUntil, _now() + Foreground.StartupMilliseconds));
            var rendezvous = Protocol.NewNonce();
            var nonce = Protocol.NewNonce();
            if (attempt == rendezvous || attempt == nonce || rendezvous == nonce) return null;
            OwnedLaunch owned;
            FronteraCompanionStation station;
            CancellationToken stopped;
            lock (_gate)
            {
                station = _station;
                var epoch = _epoch;
                var ready = _syntheticReady != null ? _syntheticReady() : StationReady(station);
                if (_closed || _launch != null || epoch == null || ReferenceEquals(_deferredDetach, epoch)
                    || (_mediaOptIn && !epoch.HasVerifiedStopVerifier)
                    || !ready
                    || _retired.Count >= Foreground.MaximumNonces || _retired.Contains(attempt)) return null;
                _launch = owned = new OwnedLaunch(attempt, rendezvous, epoch);
                stopped = _shutdown.Token;
            }

            try
            {
                using (var combined = CancellationTokenSource.CreateLinkedTokenSource(cancellation, stopped))
                using (var cutoff = FronteraForegroundChannel.Deadline(until, _now, combined.Token))
                {
                    if (cutoff.IsCancellationRequested) return null;
                    if (_syntheticPresent != null)
                    {
                        var ctx = await _syntheticPresent(attempt, rendezvous, until, launchUntil, cutoff.Token).ConfigureAwait(false);
                        if (ctx == null || ctx.Stream == null || ctx.Reader == null || ctx.Peer == null) return null;
                        lock (_gate)
                        {
                            if (_closed || cutoff.IsCancellationRequested || _now() >= until || _retired.Contains(attempt)
                                || !ReferenceEquals(_launch, owned)) return null;
                            owned.Dispatched = ctx.Dispatched;
                            owned.DispatchedAt = ctx.DispatchedAt;
                            owned.ConnectedAt = ctx.ConnectedAt;
                            owned.Listener = ctx.Listener;
                            owned.Stream = ctx.Stream;
                            owned.Peer = ctx.Peer;
                        }
                        return PublishHelperCore(owned, station: null, new VerifiedPanel(ctx.Reader, ctx.AuthenticatedAt),
                            () => !cutoff.IsCancellationRequested && _syntheticReady(), until, launchUntil,
                            ctx.QpcTicks, ctx.QpcFrequency);
                    }

                    var listener = Windows.Listen(Protocol.ForegroundPipe + rendezvous, station.Console);
                    if (listener == null) return null;
                    owned.Listener = listener;
                    owned.Stream = listener.Stream;
                    using (cutoff.Token.Register(listener.Dispose))
                    {
                        return await station.PresentAsync(nonce, attempt, rendezvous, () =>
                        {
                            if (!_offer()) return false;
                            lock (_gate)
                            {
                                var now = _now();
                                if (_closed || cutoff.IsCancellationRequested || now >= until || _retired.Contains(attempt)
                                    || !ReferenceEquals(_launch, owned) || !ReferenceEquals(_station, station)) return false;
                                owned.DispatchedAt = now;
                                owned.Dispatched = true;
                                return true;
                            }
                        }, (pid, token) => AuthenticateHelperAsync(owned, listener, pid, until, token),
                            (verified, connected) => PublishHelperCore(owned, station, verified, connected, until, launchUntil, null, null),
                            cutoff.Token)
                            .ConfigureAwait(false);
                    }
                }
            }
            catch (Exception) { return null; }
            finally
            {
                if (owned.Channel == null) owned.Listener?.Dispose();
                // A canceled PRESENT still owns the attempted launch until its outcome is established.
                owned.PresentSettled.TrySetResult(true);
                NotifyStateChanged();
            }
        }

        private async Task<VerifiedPanel> AuthenticateHelperAsync(OwnedLaunch owned, Windows.Listener listener, uint pid,
            long until, CancellationToken cancellation)
        {
            using (cancellation.Register(listener.Dispose))
            {
                await listener.AcceptAsync(cancellation).ConfigureAwait(false);
                owned.ConnectedAt = _now();
                var helper = listener.Authenticate(FronteraInstalledImages.Helper, cancellation, pid);
                if (helper == null) return null;
                owned.Peer = new WindowsHelperPeer(helper);
                if (helper.StaffMedia != _mediaOptIn) return null;
                var parser = new FronteraPipeReader(listener.Stream);
                var visible = await parser.ReadLineAsync(cancellation).ConfigureAwait(false);
                if (visible != Protocol.Visible(owned.Attempt, owned.Connection) || !helper.VerifyMessage()) return null;
                var authenticatedAt = _now();
                return authenticatedAt > owned.DispatchedAt && authenticatedAt < until && !cancellation.IsCancellationRequested
                    ? new VerifiedPanel(parser, authenticatedAt) : null;
            }
        }

        private Foreground.Launch PublishHelperCore(OwnedLaunch owned, FronteraCompanionStation station, VerifiedPanel verified,
            Func<bool> companionConnected, long until, long launchUntil, Func<long> qpcTicks, long? qpcFrequency)
        {
            var helper = owned.Peer;
            if (!companionConnected() || !_offer() || !helper.IsCurrent) return null;

            FronteraForegroundEpochBinding binding;
            bool mediaOptIn;
            lock (_gate)
            {
                var stationReady = _syntheticReady != null
                    ? _syntheticReady()
                    : station != null && station.IsReady && ReferenceEquals(_station, station);
                if (_closed || !companionConnected() || _now() >= until || !stationReady || _retired.Contains(owned.Attempt)
                    || !ReferenceEquals(_launch, owned)
                    || !ReferenceEquals(_epoch, owned.Binding) || ReferenceEquals(_deferredDetach, owned.Binding))
                    return null;
                binding = owned.Binding;
                mediaOptIn = _mediaOptIn;
            }

            // Initialize any per-launch media bridge (including owner observer attachment) off the host lock.
            FronteraForegroundMedia media = null;
            FronteraForegroundChannel channel;
            if (mediaOptIn)
            {
                if (!FronteraForegroundMedia.TryCreate(binding, owned.Attempt, owned.Connection, owned.Stream,
                    verified.Reader, () => helper.IsCurrent, helper.VerifyMessage, _now, out media,
                    qpcTicks: qpcTicks, qpcFrequency: qpcFrequency,
                    onObservationCompleted: () => OnMediaObservationCompleted(owned),
                    preserveProofHoldForFinalizer: true))
                    return null;
                channel = media.Channel;
                channel.ConfigureLockCleanup(() => helper.OriginalConsoleLocked,
                    helper.VerifyLockedReceipt, media.StopForConsoleLock);
            }
            else
            {
                channel = new FronteraForegroundChannel(owned.Stream, verified.Reader, () => helper.IsCurrent,
                    helper.VerifyMessage, bytes => ReceivePanelOnlyStop(owned, binding, bytes), _now);
            }

            Foreground.Launch result;
            lock (_gate)
            {
                var stationReady = _syntheticReady != null
                    ? _syntheticReady()
                    : station != null && station.IsReady && ReferenceEquals(_station, station);
                if (_closed || !companionConnected() || _now() >= until || !stationReady || _retired.Contains(owned.Attempt)
                    || !ReferenceEquals(_launch, owned)
                    || !ReferenceEquals(_epoch, binding) || ReferenceEquals(_deferredDetach, binding))
                {
                    result = null;
                }
                else
                {
                    owned.AuthenticatedAt = verified.AuthenticatedAt;
                    Interlocked.Exchange(ref owned.CheckedThrough, _now() + 500);
                    owned.Media = media;
                    owned.Channel = channel;
                    result = new Foreground.Launch(owned.Attempt, helper.ProcessId, helper.Session, owned.DispatchedAt, launchUntil);
                }
            }

            if (result == null)
            {
                media?.AbortBeforeStart();
                return null;
            }

            channel.Start();
            owned.Monitor = Task.Run(() => MonitorAsync(owned));
            NotifyStateChanged();
            return result;
        }

        private bool ReceivePanelOnlyStop(OwnedLaunch launch, FronteraForegroundEpochBinding binding, byte[] bytes)
        {
            bool active;
            lock (_gate) active = !_closed && ReferenceEquals(_launch, launch) && ReferenceEquals(_epoch, binding);
            if (!active) return false;
            var accepted = binding.Run.ReceiveStop(launch.Attempt, launch.Connection, bytes);
            binding.WakeScheduler();
            return accepted;
        }

        public Foreground.Peer ReadPeer()
        {
            lock (_gate)
            {
                var launch = _closed ? null : _launch;
                if (!HasFreshHelper(launch)) return default;
                return new Foreground.Peer(launch.Connection, launch.Peer.ProcessId, launch.Peer.Session, launch.Peer.Session,
                    launch.ConnectedAt, launch.AuthenticatedAt, true, true, true, true);
            }
        }

        private bool HasFreshHelper(OwnedLaunch launch)
            => launch?.Channel?.Alive == true && !launch.Channel.LockCleanupOnly
                && _now() < Interlocked.Read(ref launch.CheckedThrough);

        private async Task MonitorAsync(OwnedLaunch launch)
        {
            try
            {
                while (launch.Channel.Alive && !launch.MonitorStop.IsCancellationRequested)
                {
                    var checkedAt = _now();
                    if (launch.Channel.LockCleanupOnly || !launch.Peer.IsCurrent)
                    {
                        Interlocked.Exchange(ref launch.CheckedThrough, 0);
                        if (!launch.Channel.TryStopForConsoleLock()) break;
                    }
                    else Interlocked.Exchange(ref launch.CheckedThrough, checkedAt + 500);
                    try { await _monitorWake.WaitAsync(_monitorPollMs, launch.MonitorStop.Token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
                }
            }
            catch (Exception) { /* A console or process query failure revokes the link. */ }
            finally
            {
                launch.Channel.Dispose();
                launch.Media?.NotifyChannelClosed();
                NotifyClockChanged();
                NotifyStateChanged();
            }
        }

        public Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation)
        {
            OwnedLaunch owned;
            lock (_gate) owned = _closed ? null : _launch;
            if (owned == null) return Task.FromResult<byte[]>(null);
            if (owned.Media != null) return owned.Media.ExchangeAsync(request, cancellation);
            return owned.Channel?.ExchangeAsync(request, cancellation) ?? Task.FromResult<byte[]>(null);
        }

        public Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation)
        {
            FronteraForegroundChannel channel;
            lock (_gate) channel = _closed ? null : _launch?.Channel;
            return channel?.AckAsync(response, until, cancellation) ?? Task.CompletedTask;
        }

        public async Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation)
        {
            OwnedLaunch owned;
            lock (_gate)
            {
                if (_closed || !Protocol.IsNonce(attempt)) return default;
                if (_retired.Count < Foreground.MaximumNonces) _retired.Add(attempt);
                owned = _launch;
                if (owned == null) return new FronteraTunnelRunDrain(true, true, true);
                if (owned.Attempt != attempt) return default;
            }
            using (var deadline = FronteraForegroundChannel.Deadline(until, _now, cancellation))
            {
                var expired = Task.Delay(Timeout.Infinite, deadline.Token);
                try
                {
                    if (await Task.WhenAny(owned.PresentSettled.Task, expired).ConfigureAwait(false) != owned.PresentSettled.Task)
                    {
                        DeferTeardown(owned);
                        return default;
                    }

                    if (owned.Media != null && owned.Media.HasMediaScopeBound)
                    {
                        // Media-bound launches drain locally via exact SETTLED without closing the pipe
                        // or inferring confirmation from STOP_ACK / process exit. Bounded proof observation
                        // keeps the launch and authenticated pipe alive until signed terminal or 8s cutoff.
                        var mediaDrain = await owned.Media.DrainAsync(until, deadline.Token).ConfigureAwait(false);
                        lock (_gate) owned.DrainConfirmed = mediaDrain.Confirmed;
                        owned.DrainCompleted.TrySetResult(true);
                        NotifyClockChanged();
                        NotifyStateChanged();
                        if (owned.Media.ObservationFinished) OnMediaObservationCompleted(owned);
                        return mediaDrain;
                    }

                    // Non-media-bound path: settle pipe, monitor, and process exit BEFORE releasing observer/peer.
                    var pipeSettled = owned.Channel == null
                        || (owned.Media != null
                            ? await owned.Media.TrySettlePipeAsync(until, deadline.Token).ConfigureAwait(false)
                            : await owned.Channel.CloseAndSettleAsync(until, deadline.Token).ConfigureAwait(false));
                    if (pipeSettled) owned.WakeMonitor();
                    var monitorSettled = pipeSettled
                        && await Task.WhenAny(owned.Monitor, expired).ConfigureAwait(false) == owned.Monitor;
                    var exited = false;
                    if (monitorSettled)
                    {
                        if (!owned.Dispatched) exited = true;
                        else if (owned.Peer != null)
                        {
                            while (!owned.Peer.HasExited && !deadline.IsCancellationRequested && _now() < until)
                                await Task.Delay(_exitPollMs, deadline.Token).ConfigureAwait(false);
                            exited = owned.Peer.HasExited;
                        }
                    }

                    if (!pipeSettled || !monitorSettled || !exited || deadline.IsCancellationRequested || _now() >= until)
                    {
                        DeferTeardown(owned);
                        return default;
                    }

                    owned.Media?.ReleaseProofHoldAndDetach();
                    var settledLaunch = false;
                    lock (_gate)
                    {
                        if (_closed || !ReferenceEquals(_launch, owned)) return default;
                        owned.DrainConfirmed = true;
                        owned.Settled = true;
                        owned.Finalized = true;
                        _launch = null;
                        settledLaunch = true;
                        if (ReferenceEquals(_deferredDetach, owned.Binding) && ReferenceEquals(_epoch, owned.Binding))
                        {
                            _epoch = null;
                            _deferredDetach = null;
                        }
                    }
                    if (settledLaunch)
                    {
                        owned.DrainCompleted.TrySetResult(true);
                        owned.DisposeTransport(releaseProofHold: false);
                        owned.TryDisposePeerIfMonitorCompleted();
                        NotifyStateChanged();
                    }
                    // This panel-only binary cannot open media or hold remote input.
                    return new FronteraTunnelRunDrain(true, true, true);
                }
                catch (Exception)
                {
                    DeferTeardown(owned);
                    return default;
                }
                finally { deadline.Cancel(); }
            }
        }

        private void DeferTeardown(OwnedLaunch owned)
        {
            lock (_gate) owned.TimedOutOrFaulted = true;
            owned.DrainCompleted.TrySetResult(true);
            StartLateExitCleanupIfNeeded(owned);
            NotifyStateChanged();
        }

        private static void FinishTeardown(OwnedLaunch owned, bool hadMedia)
        {
            owned.DisposeTransport(releaseProofHold: false);
            if (owned.TryDisposePeerIfMonitorCompleted())
                owned.Binding.Run.RecordHostExit(owned.Binding.Generation, owned.Attempt, hadMedia);
            if (owned.TimedOutOrFaulted || !owned.DrainConfirmed || (hadMedia && !owned.Media.SignedStopConfirmed))
            {
                // Only fixed stage names and booleans. No user, session, device or input data.
                Log.Warn($"Frontera unconfirmed cleanup stage={owned.Binding.Run.StopStage} media={hadMedia} "
                    + $"drained={owned.DrainConfirmed} late={owned.TimedOutOrFaulted}");
            }
        }

        private void OnMediaObservationCompleted(OwnedLaunch owned)
        {
            if (owned == null || Interlocked.Exchange(ref owned.Finalizing, 1) != 0) return;
            owned.FinalizeTask = Task.Run(() => FinalizeMediaLaunchAsync(owned));
        }

        private async Task FinalizeMediaLaunchAsync(OwnedLaunch owned)
        {
            var stopped = _shutdown.Token;
            var finalizeUntil = FronteraTunnelRunClock.Add(_now(), _finalizeBudgetMs);
            var faulted = false;
            var presentSettled = false;
            var drainCompleted = false;
            var pipeSettled = false;
            var monitorSettled = false;
            var exited = false;

            try
            {
                OnBeforeFinalizeWait?.Invoke();

                // All finalization waits share ONE common bounded budget.
                using (var budget = FronteraForegroundChannel.Deadline(finalizeUntil, _now, stopped))
                {
                    presentSettled = await WaitWithinBudgetAsync(owned.PresentSettled.Task, finalizeUntil, budget.Token)
                        .ConfigureAwait(false);

                    if (presentSettled)
                    {
                        drainCompleted = await WaitWithinBudgetAsync(owned.DrainCompleted.Task, finalizeUntil, budget.Token)
                            .ConfigureAwait(false);
                    }

                    if (presentSettled)
                    {
                        pipeSettled = owned.Media == null || owned.Media.PipeSettled;
                        if (!pipeSettled && !budget.IsCancellationRequested && _now() < finalizeUntil)
                        {
                            pipeSettled = await owned.Media.TrySettlePipeAsync(finalizeUntil, budget.Token)
                                .ConfigureAwait(false);
                        }
                    }

                    if (pipeSettled) owned.WakeMonitor();

                    monitorSettled = await WaitWithinBudgetAsync(owned.Monitor, finalizeUntil, budget.Token)
                        .ConfigureAwait(false);

                    exited = HasPeerExited(owned);
                    while (!exited && !budget.IsCancellationRequested && _now() < finalizeUntil)
                    {
                        var remaining = finalizeUntil - _now();
                        if (remaining <= 0) break;
                        await WaitClockOrCancelAsync((int)Math.Min(_exitPollMs, remaining), budget.Token)
                            .ConfigureAwait(false);
                        exited = HasPeerExited(owned);
                    }
                }
            }
            catch (Exception)
            {
                faulted = true;
            }

            var allSettled = !faulted && !stopped.IsCancellationRequested && _now() < finalizeUntil
                && presentSettled && drainCompleted && pipeSettled && monitorSettled && exited;
            var signedConfirmed = owned.Media?.SignedStopConfirmed == true;
            if (allSettled)
            {
                // Release stop proof hold and observer attachment only AFTER pipe, monitor, local drain, and process exit all settled.
                owned.Media?.ReleaseProofHoldAndDetach();
                bool cleared = false;
                lock (_gate)
                {
                    var outcome = new FronteraInstalledStopOutcome(
                        hadMedia: true,
                        signedEvidenceConfirmed: signedConfirmed,
                        localDrainConfirmed: owned.DrainConfirmed,
                        pipeSettled: true,
                        monitorSettled: true,
                        processExited: true,
                        timedOutOrFaulted: owned.TimedOutOrFaulted,
                        finalized: true);
                    _lastStopBinding = owned.Binding;
                    _lastStopOutcome = outcome;
                    owned.Finalized = true;
                    if (ReferenceEquals(_launch, owned))
                    {
                        owned.Settled = true;
                        _launch = null;
                        cleared = true;
                        if (ReferenceEquals(_deferredDetach, owned.Binding) && ReferenceEquals(_epoch, owned.Binding))
                        {
                            _epoch = null;
                            _deferredDetach = null;
                        }
                    }
                }
                if (cleared)
                {
                    FinishTeardown(owned, true);
                }
            }
            else
            {
                // Never mark Finalized on error, timeout, unsettled pipe, live monitor, incomplete drain, or live peer.
                // Never dispose Peer under a live monitor; hand off to scoped late-exit cleanup path.
                var curPipeSettled = owned.Media?.PipeSettled == true;
                var curMonitorSettled = owned.Monitor.IsCompleted;
                var curExited = HasPeerExited(owned);
                lock (_gate)
                {
                    owned.TimedOutOrFaulted = true;
                    _lastStopBinding = owned.Binding;
                    _lastStopOutcome = new FronteraInstalledStopOutcome(
                        hadMedia: true,
                        signedEvidenceConfirmed: signedConfirmed,
                        localDrainConfirmed: owned.DrainConfirmed,
                        pipeSettled: curPipeSettled,
                        monitorSettled: curMonitorSettled,
                        processExited: curExited,
                        timedOutOrFaulted: true,
                        finalized: false);
                }
                StartLateExitCleanupIfNeeded(owned);
            }

            NotifyStateChanged();
            try { owned.Binding.WakeScheduler(); }
            catch (Exception) { }
        }

        private void StartLateExitCleanupIfNeeded(OwnedLaunch owned)
        {
            lock (_gate)
            {
                if (_closed || !ReferenceEquals(_launch, owned) || owned.Finalized || owned.LateCleanupActive)
                    return;
                owned.LateCleanupActive = true;
                owned.LateCleanupTask = Task.Run(() => RunScopedLateExitCleanupAsync(owned));
            }
        }

        private async Task RunScopedLateExitCleanupAsync(OwnedLaunch owned)
        {
            var stopped = _shutdown.Token;
            try
            {
                while (!stopped.IsCancellationRequested)
                {
                    bool stillOwned;
                    lock (_gate) stillOwned = !_closed && ReferenceEquals(_launch, owned) && !owned.Finalized;
                    if (!stillOwned) return;

                    var presentSettled = owned.PresentSettled.Task.IsCompleted;
                    var drainCompleted = owned.DrainCompleted.Task.IsCompleted;
                    var pipeSettled = presentSettled && (owned.Channel == null || owned.Media?.PipeSettled == true);
                    if (!pipeSettled && presentSettled)
                    {
                        var retryUntil = FronteraTunnelRunClock.Add(_now(), 250);
                        pipeSettled = owned.Media != null
                            ? await owned.Media.TrySettlePipeAsync(retryUntil, stopped).ConfigureAwait(false)
                            : await owned.Channel.CloseAndSettleAsync(retryUntil, stopped).ConfigureAwait(false);
                    }
                    if (pipeSettled) owned.WakeMonitor();
                    var monitorSettled = owned.Monitor.IsCompleted;
                    var exited = HasPeerExited(owned);

                    if (presentSettled && drainCompleted && pipeSettled && monitorSettled && exited
                        && (owned.Media == null || !owned.Media.HasMediaScopeBound || owned.Media.ObservationFinished))
                    {
                        var hadMedia = owned.Media != null && owned.Media.HasMediaScopeBound;
                        var signedConfirmed = owned.Media?.SignedStopConfirmed == true;
                        owned.Media?.ReleaseProofHoldAndDetach();
                        var cleared = false;
                        lock (_gate)
                        {
                            if (ReferenceEquals(_launch, owned) && !owned.Finalized)
                            {
                                _lastStopBinding = owned.Binding;
                                _lastStopOutcome = new FronteraInstalledStopOutcome(
                                    hadMedia: hadMedia,
                                    signedEvidenceConfirmed: signedConfirmed,
                                    localDrainConfirmed: owned.DrainConfirmed,
                                    pipeSettled: true,
                                    monitorSettled: true,
                                    processExited: true,
                                    timedOutOrFaulted: true, // Late exit clears sticky launch but remains unconfirmed.
                                    finalized: true);
                                owned.Finalized = true;
                                owned.Settled = true;
                                _launch = null;
                                cleared = true;
                                if (ReferenceEquals(_deferredDetach, owned.Binding) && ReferenceEquals(_epoch, owned.Binding))
                                {
                                    _epoch = null;
                                    _deferredDetach = null;
                                }
                            }
                        }
                        if (cleared)
                        {
                            FinishTeardown(owned, hadMedia);
                            NotifyStateChanged();
                            try { owned.Binding.WakeScheduler(); }
                            catch (Exception) { }
                        }
                        return;
                    }

                    await WaitClockOrCancelAsync(_exitPollMs, stopped).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception)
            {
                // Fault in late cleanup never marks Finalized or disposes live peer.
            }
            finally
            {
                lock (_gate) owned.LateCleanupActive = false;
                NotifyStateChanged();
            }
        }

        private static bool HasPeerExited(OwnedLaunch owned)
        {
            if (!owned.Dispatched) return true;
            if (owned.Peer == null) return false;
            try { return owned.Peer.HasExited; }
            catch (Exception) { return false; }
        }

        private async Task<bool> WaitWithinBudgetAsync(Task task, long until, CancellationToken budgetToken)
        {
            if (task == null || task.IsCompleted) return true;
            while (!task.IsCompleted && !budgetToken.IsCancellationRequested && _now() < until)
            {
                var remaining = until - _now();
                if (remaining <= 0) break;
                var wait = WaitClockOrCancelAsync((int)Math.Min(_exitPollMs, remaining), budgetToken);
                await Task.WhenAny(task, wait).ConfigureAwait(false);
            }
            return task.IsCompleted;
        }

        private async Task WaitClockOrCancelAsync(int milliseconds, CancellationToken cancellation)
        {
            if (milliseconds <= 0) return;
            try { await _clockWake.WaitAsync(milliseconds, cancellation).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        }

        private void NotifyStateChanged()
        {
            var handler = StateChanged;
            if (handler == null) return;
            try { handler(); }
            catch (Exception) { }
        }

        public void Dispose()
        {
            OwnedLaunch launch;
            FronteraCompanionStation station;
            int disposeBudgetMs;
            lock (_gate)
            {
                if (_closed) return;
                _closed = true;
                launch = _launch;
                disposeBudgetMs = _disposeBudgetMs;
                station = _station;
                _station = null;
                _epoch = null;
                _deferredDetach = null;
            }
            // On .NET Framework a pending pipe accept registers CancelIoEx against
            // the live handle. Cancel before closing it, outside the state lock.
            try { _shutdown.Cancel(); }
            catch (AggregateException error) when (OnlyDisposedHandles(error))
            {
                // A concurrent timeout may already have closed the pipe. Never
                // turn a cancellation fault into confirmed media cleanup.
                MarkShutdownTimeoutUnconfirmed();
            }
            finally { station?.Dispose(); }
            // Dispose transport only; NEVER dispose Peer while Monitor may still be live.
            launch?.DisposeTransport(releaseProofHold: false);
            launch?.WakeMonitor();
            NotifyClockChanged();
            _ = DisposeWhenSettledAsync(launch, disposeBudgetMs);
        }

        private static bool OnlyDisposedHandles(AggregateException error)
        {
            var failures = error.Flatten().InnerExceptions;
            foreach (var failure in failures)
                if (!(failure is ObjectDisposedException)) return false;
            return failures.Count != 0;
        }

        private async Task DisposeWhenSettledAsync(OwnedLaunch launch, int disposeBudgetMs)
        {
            var shutdownUntil = FronteraTunnelRunClock.Add(_now(), disposeBudgetMs);
            using (var budget = FronteraForegroundChannel.Deadline(shutdownUntil, _now, CancellationToken.None))
            {
                try
                {
                    if (launch != null)
                    {
                        await WaitWithinBudgetAsync(launch.PresentSettled.Task, shutdownUntil, budget.Token).ConfigureAwait(false);
                        if (launch.Media != null)
                            await WaitWithinBudgetAsync(launch.Media.ObservationCompletion, shutdownUntil, budget.Token).ConfigureAwait(false);
                        await WaitWithinBudgetAsync(launch.FinalizeTask, shutdownUntil, budget.Token).ConfigureAwait(false);
                        await WaitWithinBudgetAsync(launch.LateCleanupTask, shutdownUntil, budget.Token).ConfigureAwait(false);
                        await WaitWithinBudgetAsync(launch.Monitor, shutdownUntil, budget.Token).ConfigureAwait(false);

                        launch.DisposeTransport(releaseProofHold: true);
                        launch.DisposePeerAfterMonitor();
                    }
                    await WaitWithinBudgetAsync(_listen, shutdownUntil, budget.Token).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    launch?.DisposeTransport(releaseProofHold: true);
                    launch?.DisposePeerAfterMonitor();
                }
                finally
                {
                    if (_listen.IsCompleted)
                    {
                        try { _shutdown.Dispose(); } catch (Exception) { }
                    }
                    else
                    {
                        _ = _listen.ContinueWith(_ => { try { _shutdown.Dispose(); } catch (Exception) { } },
                            CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                    }
                }
            }
        }

        private sealed class OwnedLaunch
        {
            internal readonly string Attempt, Connection;
            internal readonly FronteraForegroundEpochBinding Binding;
            internal readonly TaskCompletionSource<bool> PresentSettled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            internal readonly TaskCompletionSource<bool> DrainCompleted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            internal readonly CancellationTokenSource MonitorStop = new CancellationTokenSource();
            internal IDisposable Listener;
            internal Stream Stream;
            internal IHelperPeer Peer;
            internal FronteraForegroundChannel Channel;
            internal FronteraForegroundMedia Media;
            internal Task Monitor = Task.CompletedTask;
            internal Task FinalizeTask = Task.CompletedTask;
            internal Task LateCleanupTask = Task.CompletedTask;
            internal long DispatchedAt, ConnectedAt, AuthenticatedAt, CheckedThrough;
            internal int Finalizing;
            internal bool Dispatched, Settled, Finalized, DrainConfirmed, TimedOutOrFaulted, LateCleanupActive;
            private int _transportDisposed;
            private int _peerDisposed;

            internal OwnedLaunch(string attempt, string connection, FronteraForegroundEpochBinding binding)
            {
                Attempt = attempt;
                Connection = connection;
                Binding = binding;
            }

            internal void WakeMonitor()
            {
                try { MonitorStop.Cancel(); }
                catch (ObjectDisposedException) { }
            }

            internal void DisposeTransport(bool releaseProofHold)
            {
                if (Interlocked.Exchange(ref _transportDisposed, 1) == 0)
                {
                    if (releaseProofHold) Media?.ReleaseProofHoldAndDetach();
                    Media?.Dispose();
                    Channel?.Dispose();
                    Listener?.Dispose();
                }
                else if (releaseProofHold)
                {
                    Media?.ReleaseProofHoldAndDetach();
                }
            }

            internal bool TryDisposePeerIfMonitorCompleted()
            {
                if (Monitor != null && !Monitor.IsCompleted) return false;
                if (Interlocked.Exchange(ref _peerDisposed, 1) == 0)
                {
                    Peer?.Dispose();
                    try { MonitorStop.Dispose(); }
                    catch (ObjectDisposedException) { }
                }
                return true;
            }

            internal void DisposePeerAfterMonitor()
            {
                if (TryDisposePeerIfMonitorCompleted()) return;
                var monitor = Monitor;
                if (monitor == null) return;
                _ = monitor.ContinueWith(_ => TryDisposePeerIfMonitorCompleted(),
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }

        private sealed class VerifiedPanel
        {
            internal readonly FronteraPipeReader Reader;
            internal readonly long AuthenticatedAt;
            internal VerifiedPanel(FronteraPipeReader reader, long authenticatedAt)
            { Reader = reader; AuthenticatedAt = authenticatedAt; }
        }
    }
}
