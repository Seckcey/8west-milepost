using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;

namespace EightWest.Agent
{
    public partial class Worker
    {
        private readonly object _fronteraGate = new object();
        private AgentState _fronteraIdentityState;
        private long _fronteraAgentId;
        private long _fronteraSent;
        private long _fronteraHandled;
        private int _fronteraEnrollmentInFlight;
        private bool _fronteraStopped;
        private FronteraTunnelOffer _fronteraOffer;
        private WorkerFronteraRun _fronteraRun;
        private FronteraInstalledForeground _fronteraForeground;
        private FronteraPauseSetting _fronteraPause;
        private FronteraPauseStation _fronteraPauseStation;

        private readonly struct FronteraHeartbeat
        {
            internal readonly long Order;
            internal readonly string Origin;
            internal readonly string Bearer;
            internal readonly bool CanPublish;

            internal FronteraHeartbeat(long order, string origin, string bearer, bool canPublish)
            {
                Order = order;
                Origin = origin;
                Bearer = bearer;
                CanPublish = canPublish;
            }
        }

        private long FronteraElapsedMilliseconds => EnrollmentElapsed.Ticks / TimeSpan.TicksPerMillisecond;

        private Dictionary<string, object> PostHeartbeat(object body, ApiClient client)
        {
            var testSend = _runtimeTestHooks?.HeartbeatSend;
            var testPost = _runtimeTestHooks?.PortalPost;
            if (testSend == null && testPost != null) return testPost(ApiClient.HeartbeatPath, body, true);

            // The shared client may pick up a new bearer while this prepared request is in flight.
            var request = client.PrepareHeartbeat();
            var heartbeat = BeginFronteraHeartbeat(request);
            try
            {
                bool successful = true;
                var response = testSend != null ? testSend(request, body) : client.SendHeartbeat(request, body, out successful);
                if (successful) ApplyFronteraHeartbeat(heartbeat, response);
                return response;
            }
            catch (ApiException ex) when (ex.StatusCode == 401 || ex.StatusCode == 403)
            {
                ApplyFronteraHeartbeat(heartbeat, null);
                throw;
            }
        }

        private FronteraHeartbeat BeginFronteraHeartbeat(HttpWebRequest request)
        {
            lock (_fronteraGate)
            {
                CheckFronteraIdentityState();
                if (!HasFronteraEnrollment) return default;
                var origin = FronteraOrigin(_cfg);
                var bearer = _state.AuthToken;
                if (origin == null || !string.Equals(request.RequestUri.AbsoluteUri, origin + ApiClient.HeartbeatPath, StringComparison.Ordinal)
                    || !string.Equals(request.Headers[HttpRequestHeader.Authorization], "Bearer " + bearer, StringComparison.Ordinal))
                    return default;
                return new FronteraHeartbeat(++_fronteraSent, origin, bearer, !FronteraIsolated);
            }
        }

        private void ApplyFronteraHeartbeat(FronteraHeartbeat heartbeat, Dictionary<string, object> response)
        {
            if (heartbeat.Order == 0) return;
            lock (_fronteraGate)
            {
                CheckFronteraIdentityState();
                if (heartbeat.Order <= _fronteraHandled || !HasFronteraEnrollment
                    || !string.Equals(heartbeat.Origin, FronteraOrigin(_cfg), StringComparison.Ordinal)
                    || !string.Equals(heartbeat.Bearer, _state.AuthToken, StringComparison.Ordinal)) return;
                _fronteraHandled = heartbeat.Order;

                // Learn the current enrollment's identity even while isolation suppresses an
                // offer. The ordering checks keep a stale terminal response out of this pin.
                if (_fronteraAgentId == 0) _fronteraAgentId = FronteraTunnelOffer.ReadAgentId(response);
                _fronteraOffer = heartbeat.CanPublish && !FronteraIsolated
                    && FronteraTunnelOffer.TryRead(response, heartbeat.Origin, heartbeat.Bearer,
                    _fronteraAgentId, FronteraElapsedMilliseconds, out var next) ? next.BindEpoch(_fronteraOffer) : null;
            }
            NotifyFronteraRun();
        }

        internal FronteraTunnelOffer CurrentFronteraOffer()
        {
            lock (_fronteraGate)
            {
                CheckFronteraIdentityState();
                if (_fronteraOffer != null && (!HasFronteraEnrollment || FronteraIsolated
                    || !_fronteraOffer.IsFreshAt(FronteraElapsedMilliseconds)
                    || !_fronteraOffer.MatchesCredential(FronteraOrigin(_cfg), _state.AuthToken, _fronteraAgentId)))
                    _fronteraOffer = null;
                return _fronteraOffer;
            }
        }

        private bool HasFronteraEnrollment => !_fronteraStopped && _fronteraEnrollmentInFlight == 0
            && _state?.IsEnrolled == true;

        private bool FronteraIsolated => _isolationApplyInFlight || _state.Isolated;

        private static string FronteraOrigin(Config config)
        {
            if (!Uri.TryCreate(config?.PortalUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                return null;
            var origin = uri.GetLeftPart(UriPartial.Authority);
            return string.Equals(uri.AbsoluteUri, origin + "/", StringComparison.Ordinal) ? origin : null;
        }

        // Called only under the offer lock. No HTTP or persistence runs there.
        private void CheckFronteraIdentityState()
        {
            if (ReferenceEquals(_state, _fronteraIdentityState)) return;
            _fronteraIdentityState = _state;
            _fronteraAgentId = _state?.TerminalAgentId ?? 0;
            InvalidateFronteraOffer();
        }

        private void InvalidateFronteraOffer()
        {
            _fronteraOffer = null;
            _fronteraHandled = _fronteraSent;
        }

        private void SetWorkerConfig(Config config)
        {
            lock (_fronteraGate)
            {
                if (!string.Equals(FronteraOrigin(_cfg), FronteraOrigin(config), StringComparison.Ordinal))
                    InvalidateFronteraOffer();
                _cfg = config;
            }
            SignalFronteraRun();
        }

        private void BeginIsolationApply()
        {
            lock (_fronteraGate)
            {
                _isolationApplyInFlight = true;
                InvalidateFronteraOffer();
            }
            SignalFronteraRun();
        }

        internal void SignalFronteraRun()
        {
            Volatile.Read(ref _fronteraRun)?.Signal();
            Volatile.Read(ref _fronteraPauseStation)?.Signal();
        }

        // Null while new sessions are paused, and when the setting is missing.
        private long? ReadFronteraAdmission()
        {
            var now = _fronteraPause?.Read();
            return now == null || now.Paused ? (long?)null : now.Revision;
        }

        // Before anything can be offered, and without Companion or anybody signed in.
        private void StartFronteraPause()
        {
            try
            {
                if (_runtimeTestHooks != null || !FronteraTunnelWindows.IsInstalledService()) return;
                _fronteraPause = new FronteraPauseSetting(new FronteraPauseFile(AgentState.Dir, AgentState.TerminalStateFileSecurity), SignalFronteraRun);
                Volatile.Write(ref _fronteraPauseStation, new FronteraPauseStation(_fronteraPause));
            }
            catch (Exception ex) { Log.Warn("Frontera pause setting did not start. " + ex.GetType().Name); }
        }

        private void NotifyFronteraRun()
        {
            var existing = Volatile.Read(ref _fronteraRun);
            if (existing != null) { existing.Signal(); return; }
            var hooks = _runtimeTestHooks;
            var exchange = hooks?.FronteraBrokerExchange;
            var host = hooks?.FronteraForeground;
            if (host != null && exchange == null) return; // A synthetic foreground never uses real HTTP.
            if (CurrentFronteraOffer() == null) return;

            WorkerFronteraRun started = null;
            lock (_fronteraGate)
            {
                if (_fronteraStopped) return;
                existing = _fronteraRun;
                if (existing == null)
                {
                    if (host == null && hooks == null) host = InstalledFronteraForeground();
                    if (host == null) return;
                    existing = started = new WorkerFronteraRun(host, CurrentFronteraOffer, ReadFronteraRunTime,
                        exchange, hooks?.FronteraBrokerExpiry, readConsole: hooks == null && host is FronteraInstalledForeground
                            ? FronteraTunnelWindows.ReadConsoleState : null,
                        admission: hooks == null ? ReadFronteraAdmission : (Func<long?>)null);
                    Volatile.Write(ref _fronteraRun, existing);
                }
            }
            if (started != null) started.Start();
            else existing.Signal();
        }

        private FronteraTunnelRunTime ReadFronteraRunTime()
            => new FronteraTunnelRunTime(FronteraElapsedMilliseconds, new DateTimeOffset(RuntimeUtcNow()).ToUnixTimeMilliseconds());

        private IFronteraTunnelForegroundHost InstalledFronteraForeground()
        {
            try
            {
                return FronteraTunnelWindows.IsInstalledService()
                    ? _fronteraForeground = new FronteraInstalledForeground(() => FronteraElapsedMilliseconds,
                        () => CurrentFronteraOffer() != null, enableMediaChannel: true) : null;
            }
            catch (Exception) { return null; }
        }

        private void StopFronteraForeground()
        {
            Interlocked.Exchange(ref _fronteraPauseStation, null)?.Dispose();
            Interlocked.Exchange(ref _fronteraForeground, null)?.Dispose();
        }
    }
}
