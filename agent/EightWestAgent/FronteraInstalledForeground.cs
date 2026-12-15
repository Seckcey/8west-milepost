using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Protocol = EightWest.FronteraLocal.FronteraCompanionProtocol;
using Windows = EightWest.Agent.FronteraTunnelWindows;

namespace EightWest.Agent
{
    internal sealed class FronteraInstalledForeground : IFronteraTunnelForegroundHost, IDisposable
    {
        private readonly object _gate = new object();
        private readonly CancellationTokenSource _shutdown = new CancellationTokenSource();
        private readonly Func<long> _now;
        private readonly Func<bool> _offer;
        private readonly Task _listen;
        private readonly HashSet<string> _retired = new HashSet<string>(StringComparer.Ordinal);
        private FronteraCompanionStation _station;
        private OwnedLaunch _launch;
        private Func<string, string, byte[], bool> _receiveStop;
        private bool _closed;

        internal FronteraInstalledForeground(Func<long> now, Func<bool> offer)
        {
            _now = now;
            _offer = offer;
            _listen = Task.Run(ListenAsync);
        }

        public bool TrustedHelperInstalled
        {
            get
            {
                lock (_gate)
                    return !_closed && (_launch?.Channel != null ? HasFreshHelper(_launch) : _station?.IsReady == true);
            }
        }

        // These are product capabilities read by the broker scheduler before it can poll.
        // This release only exercises the local visible panel and never offers remote sharing.
        public bool StopVisible => false;
        public bool SignedCleanupSupported => false;

        internal void AttachStopReceiver(Func<string, string, byte[], bool> receiver)
        { lock (_gate) _receiveStop = receiver; }

        internal void DetachStopReceiver(Func<string, string, byte[], bool> receiver)
        { lock (_gate) if (_receiveStop == receiver) _receiveStop = null; }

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
                        if (idle && _offer())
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
                    await Task.Delay(500, stopped).ConfigureAwait(false);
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
                if (_closed || _launch != null || _receiveStop == null || station?.IsReady != true
                    || _retired.Count >= Foreground.MaximumNonces || _retired.Contains(attempt)) return null;
                _launch = owned = new OwnedLaunch(attempt, rendezvous);
                stopped = _shutdown.Token;
            }

            try
            {
                using (var combined = CancellationTokenSource.CreateLinkedTokenSource(cancellation, stopped))
                using (var cutoff = FronteraForegroundChannel.Deadline(until, _now, combined.Token))
                {
                    if (cutoff.IsCancellationRequested) return null;
                    var listener = Windows.Listen(Protocol.ForegroundPipe + rendezvous, station.Console);
                    if (listener == null) return null;
                    owned.Listener = listener;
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
                            (verified, connected) => PublishHelper(owned, station, verified, connected, until, launchUntil), cutoff.Token)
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
                owned.Peer = helper;
                var parser = new FronteraPipeReader(listener.Stream);
                var visible = await parser.ReadLineAsync(cancellation).ConfigureAwait(false);
                if (visible != Protocol.Visible(owned.Attempt, owned.Connection) || !helper.VerifyMessage()) return null;
                var authenticatedAt = _now();
                return authenticatedAt > owned.DispatchedAt && authenticatedAt < until && !cancellation.IsCancellationRequested
                    ? new VerifiedPanel(parser, authenticatedAt) : null;
            }
        }

        private Foreground.Launch PublishHelper(OwnedLaunch owned, FronteraCompanionStation station, VerifiedPanel verified,
            Func<bool> companionConnected, long until, long launchUntil)
        {
            var helper = owned.Peer;
            if (!companionConnected() || !_offer() || !helper.IsCurrent) return null;
            lock (_gate)
            {
                if (_closed || !companionConnected() || _now() >= until || !station.IsReady || _retired.Contains(owned.Attempt)
                    || !ReferenceEquals(_launch, owned) || !ReferenceEquals(_station, station)) return null;
                var channel = new FronteraForegroundChannel(owned.Listener.Stream, verified.Reader, () => helper.IsCurrent,
                    helper.VerifyMessage, bytes => ReceiveStop(owned, bytes), _now);
                owned.AuthenticatedAt = verified.AuthenticatedAt;
                Interlocked.Exchange(ref owned.CheckedThrough, _now() + 500);
                owned.Channel = channel;
                channel.Start();
                owned.Monitor = Task.Run(() => MonitorAsync(owned));
                return new Foreground.Launch(owned.Attempt, helper.ProcessId, helper.Session, owned.DispatchedAt, launchUntil);
            }
        }

        private bool ReceiveStop(OwnedLaunch launch, byte[] bytes)
        {
            Func<string, string, byte[], bool> receiver;
            lock (_gate) receiver = !_closed && ReferenceEquals(_launch, launch) ? _receiveStop : null;
            return receiver != null && receiver(launch.Attempt, launch.Connection, bytes);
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
            => launch?.Channel?.Alive == true && _now() < Interlocked.Read(ref launch.CheckedThrough);

        private async Task MonitorAsync(OwnedLaunch launch)
        {
            try
            {
                while (launch.Channel.Alive)
                {
                    var checkedAt = _now();
                    if (!launch.Peer.IsCurrent) break;
                    Interlocked.Exchange(ref launch.CheckedThrough, checkedAt + 500);
                    await Task.Delay(125).ConfigureAwait(false);
                }
            }
            catch (Exception) { /* A console or process query failure revokes the link. */ }
            finally { launch.Channel.Dispose(); }
        }

        public Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation)
        {
            FronteraForegroundChannel channel;
            lock (_gate) channel = _closed ? null : _launch?.Channel;
            return channel?.ExchangeAsync(request, cancellation) ?? Task.FromResult<byte[]>(null);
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
                        return default;
                    if (owned.Channel != null && !await owned.Channel.CloseAndSettleAsync(until, deadline.Token).ConfigureAwait(false))
                        return default;
                    if (await Task.WhenAny(owned.Monitor, expired).ConfigureAwait(false) != owned.Monitor) return default;
                    if (owned.Dispatched)
                    {
                        if (owned.Peer == null) return default;
                        while (!owned.Peer.HasExited) await Task.Delay(25, deadline.Token).ConfigureAwait(false);
                    }
                    if (deadline.IsCancellationRequested || _now() >= until) return default;
                    lock (_gate)
                    {
                        if (_closed || !ReferenceEquals(_launch, owned)) return default;
                        _launch = null;
                        owned.Dispose();
                    }
                    // This panel-only binary cannot open media or hold remote input.
                    return new FronteraTunnelRunDrain(true, true, true);
                }
                catch (Exception) { return default; }
                finally { deadline.Cancel(); }
            }
        }

        public void Dispose()
        {
            OwnedLaunch launch;
            lock (_gate)
            {
                if (_closed) return;
                _closed = true;
                launch = _launch;
                _station?.Dispose();
                _receiveStop = null;
            }
            _shutdown.Cancel();
            launch?.Channel?.Dispose();
            launch?.Listener?.Dispose();
            _ = DisposeWhenSettledAsync(launch);
        }

        private async Task DisposeWhenSettledAsync(OwnedLaunch launch)
        {
            try
            {
                if (launch != null) await launch.PresentSettled.Task.ConfigureAwait(false);
                if (launch != null) await launch.Monitor.ConfigureAwait(false);
                launch?.Dispose();
                await _listen.ConfigureAwait(false);
            }
            finally { _shutdown.Dispose(); }
        }

        private sealed class OwnedLaunch : IDisposable
        {
            internal readonly string Attempt, Connection;
            internal readonly TaskCompletionSource<bool> PresentSettled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            internal Windows.Listener Listener;
            internal Windows.Peer Peer;
            internal FronteraForegroundChannel Channel;
            internal Task Monitor = Task.CompletedTask;
            internal long DispatchedAt, ConnectedAt, AuthenticatedAt, CheckedThrough;
            internal bool Dispatched;

            internal OwnedLaunch(string attempt, string connection) { Attempt = attempt; Connection = connection; }
            public void Dispose() { Channel?.Dispose(); Listener?.Dispose(); Peer?.Dispose(); }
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
