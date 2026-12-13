using System;
using System.Collections.Generic;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    /// <summary>
    /// Milepost Phase 1 real-time client (PHASE1-SPEC §1 / §5).
    ///
    /// Owns one persistent <see cref="WebSocket"/> to the VPS backend through a connector whose
    /// actual opening request cannot redirect. It authenticates with the agent's EXISTING bearer
    /// token only after that handshake succeeds (no re-enrollment, constraint 4). It:
    ///   - sends <c>hello</c> and awaits <c>welcome</c> (10 s deadline);
    ///   - replies to backend <c>ping</c> with <c>pong</c>;
    ///   - streams <c>metrics</c> on the backend-dictated cadence (coalesced, lossy);
    ///   - receives <c>command</c>, dedupes by job_id, runs it via the EXISTING
    ///     <see cref="JobRunner"/>, and reports <c>cmd_result</c>;
    ///   - holds each result in an on-disk outbox until <c>cmd_result_ack</c> OR the
    ///     REST fallback (POST /api/jobs.php) writes it after a grace period.
    ///
    /// Everything degrades to the existing HTTP polling loop: this class NEVER stops
    /// polling and NEVER executes a job that the poller could also claim twice
    /// (idempotency by job_id end to end). Uses only the BCL — no new NuGet.
    ///
    /// Threading model: a single owner thread runs the connect/receive loop. A serializing
    /// <see cref="SemaphoreSlim"/> guards all socket sends (WebSocket permits one
    /// in-flight send + one receive). Command execution runs on the thread-pool with a
    /// concurrency gate of 1 (SYSTEM shells must not overlap).
    /// </summary>
    public sealed class RealtimeClient
    {
        // --- internal tunables (constants by design; not registry keys, PHASE1-SPEC §7.3) ---
        private const string SubProtocol = "milepost.v1";
        private const int HelloTimeoutSecs = 10;
        private const int SilenceDeadSecs = 45;          // no frame for this long => dead socket
        private const int BackoffBaseSecs = 5;
        private const int BackoffCapSecs = 60;
        private const int BackoffWideCapSecs = 5 * 60;   // widen after many failures
        private const int BackoffWidenAfter = 10;
        private const int ConnSurvivedResetSecs = 60;    // reset attempt counter after this
        private const int RtResultFallbackSecs = 30;     // ack grace before REST fallback
        private const int MaxFrameBytes = 256 * 1024;    // 256 KB cap (matches backend maxPayload)
        private const int WireOutputCap = 256 * 1024;    // on-wire output cap per cmd_result

        private readonly string _url;
        private readonly Func<string> _tokenProvider;
        private readonly Func<string, string, long?, JobResult> _executor;
        private readonly MetricsCollector _metrics;
        private readonly AgentState _state;
        private readonly Func<string> _rustDeskIdProvider;
        private readonly ApiClient _restFallback;        // existing POST /api/jobs.php path
        private readonly Func<int, Dictionary<string, object>> _jobFetcher;   // GET /api/jobs.php?job_id=N
        private readonly IRealtimeWebSocketConnector _connector;
        private readonly TerminalManager _terminal;      // Phase 6.4: ConPTY terminal sessions
        private readonly RealtimeTerminalSink _terminalSink;

        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 16_000_000 };
        private readonly Random _rng = new Random();

        private Thread _thread;
        private CancellationTokenSource _cts;
        private volatile bool _started;

        // Set true when the backend closes 4401 (token bad). Cleared by NotifyTokenRotated().
        private volatile bool _tokenRejected;

        // Per-connection state (reset on each connect).
        private WebSocket _ws;
        private RealtimeWebSocketConnection _wsConnection;
        private SemaphoreSlim _sendGate;
        private volatile int _metricsIntervalSecs = 60;
        private long _lastInboundTicks;                  // Environment.TickCount of last frame
        private long _lastMetricsTicks;
        private int _welcomed;                           // 0/1 via Interlocked

        public RealtimeClient(
            string url,
            Func<string> tokenProvider,
            Func<string, string, long?, JobResult> executor,
            MetricsCollector metrics,
            AgentState state,
            ApiClient restFallback,
            Func<string> rustDeskIdProvider = null,
            IRealtimeWebSocketConnector connector = null,
            Func<int, Dictionary<string, object>> jobFetcher = null)   // test seam: the portal's by-id claim
        {
            _url = (url ?? "").Trim();
            _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
            _executor = executor ?? throw new ArgumentNullException(nameof(executor));
            _metrics = metrics ?? throw new ArgumentNullException(nameof(metrics));
            _state = state ?? throw new ArgumentNullException(nameof(state));
            _restFallback = restFallback;
            // The by-id claim goes to the PORTAL over HTTPS with the bearer token (the same client
            // the poller uses). With no client there is nothing to ask, so nothing is ever run.
            _jobFetcher = jobFetcher ?? (jobId => _restFallback == null
                ? null
                : _restFallback.Get("/api/jobs.php?job_id=" + jobId.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            _rustDeskIdProvider = rustDeskIdProvider;
            _connector = connector ?? new NoRedirectRealtimeWebSocketConnector();
            _terminalSink = new RealtimeTerminalSink(this);
            // The used-grant memory is the process-wide one: this client is rebuilt after every
            // dropped socket, and a grant seen on the old socket must stay used on the new one.
            _terminal = new TerminalManager(tokenProvider, _terminalSink,
                terminalCredentialsProvider: () => _state.GetTerminalCredentials(),
                replayGuard: TerminalGrantReplayGuard.ProcessWide);
        }

        /// <summary>True while the socket is open AND past the welcome handshake.</summary>
        public bool IsConnected =>
            _ws != null && _ws.State == WebSocketState.Open && Volatile.Read(ref _welcomed) == 1;

        public void Start()
        {
            if (_started) return;
            _started = true;
            _cts = new CancellationTokenSource();
            var startedCts = _cts;
            _thread = BackgroundWork.Start("MilepostRealtime", () => RunLoop(startedCts.Token));
            Log.Info("Realtime client started. endpoint=" + RuntimeDiagnostics.DescribeUrl(_url));
        }

        public void Stop()
        {
            if (!_started) return;
            _started = false;
            try { _cts?.Cancel(); } catch { }
            // Service stop kills every terminal session too (no orphan SYSTEM shells, spec §2).
            try { _terminal.Shutdown(); } catch { }
            // Best-effort graceful bye + close.
            try
            {
                var ws = _ws;
                if (ws != null && ws.State == WebSocketState.Open)
                {
                    TrySendAsync(BuildEnvelope("bye", null, null,
                        new Dictionary<string, object> { ["reason"] = "service_stop" }),
                        CancellationToken.None).Wait(2000);
                    ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "bye", CancellationToken.None).Wait(2000);
                }
            }
            catch { }
            try { _thread?.Join(TimeSpan.FromSeconds(5)); } catch { }
            Log.Info("Realtime client stopped.");
        }

        /// <summary>
        /// Called by Worker after the existing 401 handler re-enrolls and rotates the
        /// token. Clears the 4401 "token bad" latch so the loop reconnects with the
        /// fresh token (PHASE1-SPEC §5.3).
        /// </summary>
        public void NotifyTokenRotated()
        {
            if (_tokenRejected)
            {
                _tokenRejected = false;
                Log.Info("Realtime: token rotated, will reconnect.");
            }
        }

        // ────────────────────────────────────────────────────────────────────
        //  Connect / reconnect loop with full-jitter exponential backoff.
        // ────────────────────────────────────────────────────────────────────
        private void RunLoop(CancellationToken ct)
        {
            int attempt = 0;
            while (!ct.IsCancellationRequested)
            {
                if (_tokenRejected)
                {
                    // Token is bad; do not hammer the backend. Poll carries the load.
                    // Wait for NotifyTokenRotated() (or cancellation).
                    SleepCancelable(TimeSpan.FromSeconds(10), ct);
                    continue;
                }

                var connectedAt = DateTime.UtcNow;
                bool connectedOk = false;
                try
                {
                    connectedOk = ConnectAndServe(ct).GetAwaiter().GetResult();
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    Log.Warn("Realtime connection error: " + RuntimeDiagnostics.DescribeException(ex));
                }

                if (ct.IsCancellationRequested) break;
                if (_tokenRejected) continue; // skip backoff sleep; the latch handler waits

                // Reset attempt counter if the connection survived long enough.
                if (connectedOk && (DateTime.UtcNow - connectedAt).TotalSeconds >= ConnSurvivedResetSecs)
                    attempt = 0;
                else
                    attempt++;

                var delay = ComputeBackoff(attempt);
                Log.Info($"Realtime: reconnecting in {delay.TotalSeconds:0}s (attempt {attempt}).");
                SleepCancelable(delay, ct);
            }
        }

        private TimeSpan ComputeBackoff(int attempt)
        {
            int cap = attempt >= BackoffWidenAfter ? BackoffWideCapSecs : BackoffCapSecs;
            // base * 2^attempt, clamped to cap; full jitter rand(0, that).
            double exp = BackoffBaseSecs * Math.Pow(2, Math.Min(attempt, 16));
            double ceiling = Math.Min(cap, exp);
            double secs;
            lock (_rng) { secs = _rng.NextDouble() * ceiling; }
            return TimeSpan.FromSeconds(Math.Max(1, secs));
        }

        private void SleepCancelable(TimeSpan d, CancellationToken ct)
        {
            try { ct.WaitHandle.WaitOne(d); } catch { }
        }

        // ────────────────────────────────────────────────────────────────────
        //  One connection: connect, hello/welcome, then serve until death.
        //  Returns true if the welcome handshake completed (used for backoff reset).
        // ────────────────────────────────────────────────────────────────────
        private async Task<bool> ConnectAndServe(CancellationToken outerCt)
        {
            using (var connCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt))
            {
                _sendGate = new SemaphoreSlim(1, 1);
                Volatile.Write(ref _welcomed, 0);
                _metricsIntervalSecs = 60;

                // Hard safety net: the bearer token rides in the hello frame, so refuse to
                // connect over anything but wss://. ResolveRtUrl() already validates scheme +
                // host before we get here; this guards against any future call path.
                if (!IsSecureWsUrl(_url))
                {
                    Log.Error("Realtime: refusing non-wss URL (token must never cross plaintext): endpoint="
                        + RuntimeDiagnostics.DescribeUrl(_url));
                    _tokenRejected = true; // park until reconfigured; polling carries the load
                    return false;
                }

                try
                {
                    // The connector's *actual* Upgrade request is WSS-only, credential-free,
                    // and AllowAutoRedirect=false. Fetch the bearer only after its exact 101,
                    // origin, accept-key, and subprotocol checks succeed, so a 3xx response can
                    // never receive the hello token (including differential WebSocket redirects).
                    _wsConnection = await _connector.ConnectAsync(
                        new Uri(_url), SubProtocol, connCts.Token).ConfigureAwait(false);
                    _ws = _wsConnection.Socket;

                    if (!string.Equals(_ws.SubProtocol, SubProtocol, StringComparison.Ordinal))
                    {
                        Log.Warn("Realtime: server did not negotiate milepost.v1; closing.");
                        await SafeClose(WebSocketCloseStatus.ProtocolError, "subprotocol").ConfigureAwait(false);
                        return false;
                    }

                    var token = _tokenProvider();
                    if (string.IsNullOrEmpty(token))
                    {
                        Log.Warn("Realtime: no auth token yet; deferring.");
                        await SafeClose(WebSocketCloseStatus.NormalClosure, "no auth").ConfigureAwait(false);
                        return false;
                    }

                    MarkInbound();
                    await SendHello(token, connCts.Token).ConfigureAwait(false);

                    bool welcomed = await AwaitWelcome(connCts.Token).ConfigureAwait(false);
                    if (!welcomed)
                    {
                        if (_tokenRejected) return false; // 4401 handled inside
                        Log.Warn("Realtime: no welcome within timeout.");
                        await SafeClose(WebSocketCloseStatus.NormalClosure, "no welcome").ConfigureAwait(false);
                        return false;
                    }

                    Log.Info("Realtime: connected and welcomed.");

                    // On (re)connect, immediately try to flush any pending results.
                    await FlushOutboxViaWs(connCts.Token).ConfigureAwait(false);

                    await ServeLoop(connCts.Token).ConfigureAwait(false);
                    return true;
                }
                catch (OperationCanceledException) { throw; }
                catch (RealtimeWebSocketHandshakeException hex)
                {
                    Log.Warn("Realtime handshake refused: outcome="
                        + RuntimeDiagnostics.SafeToken(hex.OutcomeCode, 80));
                    return false;
                }
                catch (WebSocketException wex)
                {
                    Log.Warn("Realtime websocket: " + RuntimeDiagnostics.DescribeException(wex));
                    return Volatile.Read(ref _welcomed) == 1;
                }
                finally
                {
                    // Socket teardown kills every terminal session (spec §2). The socket is
                    // already gone, so nothing is sent — the backend synthesizes socket_lost
                    // for the browser (spec §4/§6).
                    try { _terminal.CloseAll(TerminalManager.CloseSocketLost); } catch { }
                    try { _wsConnection?.Dispose(); } catch { }
                    _ws = null;
                    _wsConnection = null;
                    _sendGate?.Dispose();
                    _sendGate = null;
                }
            }
        }

        // Receive and "cadence" (metrics + silence watchdog + outbox sweep) run as two
        // INDEPENDENT loops. CRITICAL: never cancel the WebSocket ReceiveAsync to wake up for
        // cadence — cancelling a WebSocket receive ABORTS the socket (it transitions to
        // Aborted). The old single-loop design bounded each receive with a 5 s CancelAfter,
        // which aborted the connection ~5 s after every connect (close code 1006) and produced
        // an endless connect/abort/reconnect loop. So the receive now blocks on the connection
        // token only, and a separate ~1 s tick drives all sending.
        private async Task ServeLoop(CancellationToken ct)
        {
            using (var loopCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                var receive = ReceiveLoop(loopCts.Token);
                var cadence = CadenceLoop(loopCts.Token);
                await Task.WhenAny(receive, cadence).ConfigureAwait(false);
                loopCts.Cancel(); // whichever ended first, stop the other
                try { await Task.WhenAll(receive, cadence).ConfigureAwait(false); }
                catch { /* cancellation / already-handled close errors */ }
            }
        }

        // Blocks on ReceiveAsync (NO abort-on-timeout) until a frame arrives, the server closes,
        // or the connection is cancelled; dispatches each frame.
        private async Task ReceiveLoop(CancellationToken ct)
        {
            var buf = new byte[16 * 1024];
            var msg = new System.IO.MemoryStream();

            while (!ct.IsCancellationRequested && _ws.State == WebSocketState.Open)
            {
                WebSocketReceiveResult res;
                msg.SetLength(0);
                try
                {
                    do
                    {
                        res = await _ws.ReceiveAsync(new ArraySegment<byte>(buf), ct).ConfigureAwait(false);
                        if (res.MessageType == WebSocketMessageType.Close)
                        {
                            Log.Info($"Realtime: server close status={(int?)res.CloseStatus}");
                            await HandleServerClose(res).ConfigureAwait(false);
                            return;
                        }
                        if (res.MessageType == WebSocketMessageType.Binary)
                        {
                            await SafeClose((WebSocketCloseStatus)1003, "binary").ConfigureAwait(false);
                            return;
                        }
                        if (msg.Length + res.Count > MaxFrameBytes)
                        {
                            await SafeClose((WebSocketCloseStatus)1009, "too large").ConfigureAwait(false);
                            return;
                        }
                        msg.Write(buf, 0, res.Count);
                    }
                    while (!res.EndOfMessage);
                }
                catch (OperationCanceledException) { return; }
                catch (WebSocketException wex)
                {
                    Log.Warn("Realtime receive error: " + RuntimeDiagnostics.DescribeException(wex));
                    return;
                }

                MarkInbound();
                var text = Encoding.UTF8.GetString(msg.GetBuffer(), 0, (int)msg.Length);
                await HandleFrame(text, ct).ConfigureAwait(false);
            }
        }

        // Metrics cadence, 45 s silence watchdog, and REST-fallback sweep on a ~1 s tick —
        // entirely separate from the receive, so it never touches the socket's read.
        private async Task CadenceLoop(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested && _ws.State == WebSocketState.Open)
            {
                // Watchdog: 45 s of silence => dead socket.
                if (TickElapsedSecs(_lastInboundTicks) >= SilenceDeadSecs)
                {
                    Log.Warn("Realtime: 45s silence, treating socket as dead.");
                    await SafeClose(WebSocketCloseStatus.NormalClosure, "silence").ConfigureAwait(false);
                    return;
                }

                // Metrics cadence (coalesced: we only ever send the newest sample).
                if (TickElapsedSecs(_lastMetricsTicks) >= _metricsIntervalSecs)
                {
                    _lastMetricsTicks = Environment.TickCount;
                    await SendMetrics(ct).ConfigureAwait(false);
                }

                // REST fallback sweep for results that have waited past the grace.
                SweepOutboxFallback();

                try { await Task.Delay(1000, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }

        // ────────────────────────────────────────────────────────────────────
        //  Inbound frame dispatch.
        // ────────────────────────────────────────────────────────────────────
        private async Task HandleFrame(string text, CancellationToken ct)
        {
            Dictionary<string, object> env;
            try { env = _json.Deserialize<Dictionary<string, object>>(text); }
            catch { return; } // malformed JSON: ignore (forward-compat)
            if (env == null) return;

            var t = Str(env, "t");
            var id = StrOrNull(env, "id");
            var d = Dict(env, "d");

            switch (t)
            {
                case "ping":
                    await TrySendAsync(BuildEnvelope("pong", null, id, new Dictionary<string, object>()), ct)
                        .ConfigureAwait(false);
                    break;

                case "command":
                    await OnCommand(id, d, ct).ConfigureAwait(false);
                    break;

                case "set_metrics_interval":
                    var s = (int)Num(d, "seconds", _metricsIntervalSecs);
                    if (s >= 2 && s <= 3600) _metricsIntervalSecs = s;
                    break;

                case "cmd_result_ack":
                    OnResultAck(d);
                    break;

                // Phase 6.4 interactive terminal (docs/PHASE_6_4_REALTIME_TERMINAL.md §1).
                // All handled inline on the receive thread: opens are short (grant check +
                // ConPTY spawn), input/resize/close are fire-and-forget.
                case "term_open":
                    OnTermOpen(id, d);
                    break;

                case "term_in":
                    _terminal.WriteInput(Str(d, "sid"), Str(d, "data"));
                    break;

                case "term_resize":
                    _terminal.Resize(Str(d, "sid"), Num(d, "cols", 0), Num(d, "rows", 0));
                    break;

                case "term_close":
                    _terminal.Close(Str(d, "sid"), Str(d, "reason"));
                    break;

                case "error":
                    Log.Warn("Realtime: backend error code="
                        + RuntimeDiagnostics.SafeToken(Str(d, "code"), 40));
                    break;

                // welcome is consumed by AwaitWelcome; any other / unknown type: ignore.
                default:
                    break;
            }
        }

        private void OnResultAck(Dictionary<string, object> d)
        {
            if (!ToBool(d, "persisted")) return;
            int jobId = (int)Num(d, "job_id", 0);
            if (jobId == 0) return;
            _state.RemoveResult(jobId);
            Log.Info($"Realtime: result for job {jobId} acked & persisted.");
        }

        // term_open: decide (grant → cap → spawn) inside TerminalManager, then ack with
        // ref = the term_open id (spec §1). reason is present only on refusal.
        private void OnTermOpen(string id, Dictionary<string, object> d)
        {
            var sid = Str(d, "sid");
            // A malformed term_open (no usable sid) gets no ack: the backend's 10 s open
            // timeout reports the failure honestly (spec §4).
            if (string.IsNullOrEmpty(sid) || sid.Length > TerminalManager.MaxSidLength)
            {
                Log.Warn("Realtime: term_open with missing/oversized sid ignored.");
                return;
            }
            var r = _terminal.Open(sid, Num(d, "cols", 0), Num(d, "rows", 0), Str(d, "grant"));
            _terminalSink.Send("term_open_ack", r.ToAck(sid), id);
        }

        // Execute a pushed command exactly once, then report and outbox the result.
        /// <summary>A job the PORTAL handed out for a wake-up: the only thing a command frame can run.</summary>
        public sealed class ClaimedJob
        {
            public int JobId;
            public string JobType;
            public string Payload;
            public long NotAfter;
        }

        /// <summary>
        /// PURE: turn the portal's answer to the by-id claim (GET /api/jobs.php?job_id=N) into the job
        /// to run, or null with a refusal. The realtime backend is an untrusted relay, so NOTHING a
        /// frame carries is an input here except the job id it names and its deadline, and the
        /// deadline can only make the portal's own deadline earlier. The type and payload come from
        /// the portal alone; this method cannot even receive the frame's.
        /// </summary>
        public static ClaimedJob ClaimFromPortal(int frameJobId, Dictionary<string, object> portalAnswer,
            long frameNotAfter, out string refusal)
        {
            refusal = "not_claimable";
            if (frameJobId <= 0 || portalAnswer == null || !ToBool(portalAnswer, "ok")) return null;
            object raw;
            if (!portalAnswer.TryGetValue("job", out raw)) return null;
            var job = raw as Dictionary<string, object>;
            if (job == null) return null;                       // job:null — the portal has nothing for this id

            if ((int)Num(job, "id", 0) != frameJobId) { refusal = "job_mismatch"; return null; }
            var type = Str(job, "job_type");
            if (!IsAllowedJobType(type)) { refusal = "unsupported job_type"; return null; }
            object payload;
            if (!job.TryGetValue("payload", out payload) || !(payload is string)) { refusal = "not_claimable"; return null; }
            long notAfter = (long)Num(job, "not_after", 0);
            if (notAfter <= 0) { refusal = "not_claimable"; return null; }   // the portal always sets a deadline
            if (frameNotAfter > 0 && frameNotAfter < notAfter) notAfter = frameNotAfter;

            refusal = "";
            return new ClaimedJob { JobId = frameJobId, JobType = type, Payload = (string)payload, NotAfter = notAfter };
        }

        // A realtime `command` frame is a WAKE-UP, not an order. The backend that relays it is not
        // trusted with what runs as SYSTEM: the agent takes only the job id from the frame, claims
        // that job from the portal over HTTPS with its bearer token, and runs the type and payload
        // the portal returned. Whatever type and payload the frame itself carries are ignored.
        private async Task OnCommand(string commandId, Dictionary<string, object> d, CancellationToken ct)
        {
            var receivedAt = JobRunner.ReceiptTime();
            int jobId = (int)Num(d, "job_id", 0);
            long frameNotAfter = (long)Num(d, "not_after", 0);

            if (jobId <= 0)
            {
                await SendCmdAck(commandId, jobId, false, "missing job_id", ct).ConfigureAwait(false);
                return;
            }

            // Idempotency: if we already ran this job_id, re-send the result (cheap)
            // rather than re-executing (PHASE1-SPEC §1.6, §5.2).
            if (_state.HasSeenJob(jobId))
            {
                await SendCmdAck(commandId, jobId, true, "already_ran", ct).ConfigureAwait(false);
                var prior = _state.FindResult(jobId);
                if (prior != null) await SendCmdResult(prior, ct).ConfigureAwait(false);
                return;
            }

            // Ask the portal. Any failure (unreachable portal, an id it does not hand out) declines
            // the frame; the backend then returns the job to the polling queue.
            Dictionary<string, object> answer;
            try { answer = await Task.Run(() => _jobFetcher(jobId), ct).ConfigureAwait(false); }
            catch (Exception ex)
            {
                Log.Warn("Realtime: could not claim job " + jobId + " from the portal: "
                    + RuntimeDiagnostics.DescribeException(ex));
                answer = null;
            }
            string refusal;
            var claimed = ClaimFromPortal(jobId, answer, frameNotAfter, out refusal);
            if (claimed == null)
            {
                Log.Warn("Realtime: wake-up for job " + jobId + " declined (" + RuntimeDiagnostics.SafeToken(refusal, 40) + ").");
                await SendCmdAck(commandId, jobId, false, refusal, ct).ConfigureAwait(false);
                return;
            }
            string jobType = claimed.JobType;
            string payload = claimed.Payload;

            // Refuse if past the deadline — leave the job for the poller.
            if (NowUnix() > claimed.NotAfter)
            {
                await SendCmdAck(commandId, jobId, false, "expired", ct).ConfigureAwait(false);
                return;
            }

            // Claim the job id BEFORE executing, atomically. The portal claim above can take many
            // seconds; in that time the backend may have requeued the job and the polling path
            // (Worker.DrainJobs) may have taken it. Whoever records the id first runs it; the other
            // must not. If the poller won, answer as for a job already run and run nothing here.
            // Marking it seen also makes the poller recognize we own it if the socket dies mid-run:
            // it only re-reports once a concrete result lands in the outbox below.
            if (!_state.TryMarkJobSeen(jobId))
            {
                Log.Info("Realtime: job " + jobId + " was taken by the polling path while it was being claimed; not running it again.");
                await SendCmdAck(commandId, jobId, true, "already_ran", ct).ConfigureAwait(false);
                var raced = _state.FindResult(jobId);
                if (raced != null) await SendCmdResult(raced, ct).ConfigureAwait(false);
                return;
            }

            await SendCmdAck(commandId, jobId, true, "", ct).ConfigureAwait(false);

            // Run on the thread-pool with single-flight gating so we keep serving the socket.
            var pending = await Task.Run(() => RunJobGated(jobId, jobType, payload, claimed.NotAfter, receivedAt)).ConfigureAwait(false);

            // Persist the result to disk BEFORE we try to send, so a crash can't lose it.
            _state.EnqueueResult(pending);

            await SendCmdResult(pending, ct).ConfigureAwait(false);
        }

        /// <summary>The honest result for a job whose deadline passed before it could start.</summary>
        public const string DeadlinePassedOutput =
            "Not run: the job's deadline passed while this computer was busy with another job.";

        private PendingResult RunJobGated(int jobId, string jobType, string payload, long notAfter, long? receivedAt)
        {
            // Shared single-flight gate (JobRunner.ExecGate): never overlap a poll-path job.
            JobRunner.ExecGate.Wait();
            try
            {
                // The wait above can be long (another job was running). The deadline was checked
                // before it; check it again now, and do not start a job that is past it. The job id
                // is already claimed, so report an honest "not run" result instead of going silent.
                if (notAfter > 0 && NowUnix() > notAfter)
                {
                    Log.Warn($"Realtime: job {jobId} not run: its deadline passed while waiting for another job.");
                    return new PendingResult
                    {
                        JobId = jobId,
                        Status = "error",
                        ExitCode = -1,
                        Output = DeadlinePassedOutput,
                        Truncated = false,
                        ProducedTs = NowUnix(),
                    };
                }
                Log.Info($"Realtime: running job {jobId} ({jobType}).");
                JobResult r;
                try { r = _executor(jobType, payload, receivedAt); }
                catch (Exception ex)
                {
                    r = new JobResult { Success = false, ExitCode = -1,
                        Output = "Agent exception: " + RuntimeDiagnostics.DescribeException(ex) };
                }

                var output = r.Output ?? "";
                bool truncated = false;
                if (Encoding.UTF8.GetByteCount(output) > WireOutputCap)
                {
                    output = TruncateUtf8(output, WireOutputCap);
                    truncated = true;
                }

                return new PendingResult
                {
                    JobId = jobId,
                    Status = r.Success ? "done" : "error",
                    ExitCode = r.ExitCode,
                    Output = output,
                    Truncated = truncated,
                    ProducedTs = NowUnix(),
                };
            }
            finally { JobRunner.ExecGate.Release(); }
        }

        // ────────────────────────────────────────────────────────────────────
        //  Outbound message builders.
        // ────────────────────────────────────────────────────────────────────
        /// <summary>
        /// Hello v2 (docs/TERMINAL_USER_SHELL_DESIGN.md §6.1): the realtime backend never receives the
        /// bearer token. The hello carries a credential derived from it instead:
        /// lowercase-hex HMAC-SHA256(key: raw SHA-256(token), msg: "milepost-rt-hello-v1|" + agent_uid).
        /// The portal recomputes it from the stored token hash. Nothing that authenticates to the
        /// portal's agent endpoints can be built from it.
        /// </summary>
        public static string RtHelloCredential(string token, string agentUid)
        {
            byte[] digest;
            using (var sha = System.Security.Cryptography.SHA256.Create())
                digest = sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(token ?? ""));
            using (var hmac = new System.Security.Cryptography.HMACSHA256(digest))
            {
                var mac = hmac.ComputeHash(System.Text.Encoding.UTF8.GetBytes("milepost-rt-hello-v1|" + (agentUid ?? "")));
                return BitConverter.ToString(mac).Replace("-", "").ToLowerInvariant();
            }
        }

        private Task SendHello(string token, CancellationToken ct)
        {
            var d = new Dictionary<string, object>
            {
                ["agent_uid"] = _state.AgentUid ?? "",
                ["rt_cred"] = RtHelloCredential(token, _state.AgentUid ?? ""),
                ["agent_version"] = Worker.Version,
                ["caps"] = new[] { "metrics", "exec" },
                ["min_metrics_interval"] = 2,
                ["boot_ts"] = BootUnix(),
                ["rustdesk_id"] = _rustDeskIdProvider != null ? (_rustDeskIdProvider() ?? "") : "",
            };
            return TrySendAsync(BuildEnvelope("hello", NewId(), null, d), ct);
        }

        private async Task<bool> AwaitWelcome(CancellationToken ct)
        {
            var deadline = DateTime.UtcNow.AddSeconds(HelloTimeoutSecs);
            var buf = new byte[16 * 1024];
            var msg = new System.IO.MemoryStream();

            while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested && _ws.State == WebSocketState.Open)
            {
                using (var recvCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    var remaining = deadline - DateTime.UtcNow;
                    if (remaining <= TimeSpan.Zero) break;
                    recvCts.CancelAfter(remaining);
                    msg.SetLength(0);
                    WebSocketReceiveResult res;
                    try
                    {
                        do
                        {
                            res = await _ws.ReceiveAsync(new ArraySegment<byte>(buf), recvCts.Token).ConfigureAwait(false);
                            if (res.MessageType == WebSocketMessageType.Close)
                            {
                                await HandleServerClose(res).ConfigureAwait(false);
                                return false;
                            }
                            msg.Write(buf, 0, res.Count);
                        }
                        while (!res.EndOfMessage);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        return false; // welcome timeout
                    }
                    catch (WebSocketException) { return false; }
                }

                MarkInbound();
                var text = Encoding.UTF8.GetString(msg.GetBuffer(), 0, (int)msg.Length);
                Dictionary<string, object> env;
                try { env = _json.Deserialize<Dictionary<string, object>>(text); }
                catch { continue; }
                if (env == null) continue;

                if (Str(env, "t") == "welcome")
                {
                    var d = Dict(env, "d");
                    var mi = (int)Num(d, "metrics_interval", 60);
                    if (mi >= 2 && mi <= 3600) _metricsIntervalSecs = mi;
                    _lastMetricsTicks = Environment.TickCount - (_metricsIntervalSecs * 1000); // send soon
                    Volatile.Write(ref _welcomed, 1);
                    return true;
                }
                // Any other frame before welcome: ignore and keep waiting.
            }
            return false;
        }

        private Task SendCmdAck(string commandId, int jobId, bool accepted, string reason, CancellationToken ct)
        {
            var d = new Dictionary<string, object>
            {
                ["job_id"] = jobId,
                ["accepted"] = accepted,
                ["reason"] = reason ?? "",
            };
            return TrySendAsync(BuildEnvelope("cmd_ack", NewId(), commandId, d), ct);
        }

        private Task SendCmdResult(PendingResult r, CancellationToken ct)
        {
            var d = new Dictionary<string, object>
            {
                ["job_id"] = r.JobId,
                ["status"] = r.Status,
                ["exit_code"] = r.ExitCode,
                ["output"] = r.Output ?? "",
                ["truncated"] = r.Truncated,
            };
            return TrySendAsync(BuildEnvelope("cmd_result", NewId(), null, d), ct);
        }

        private async Task SendMetrics(CancellationToken ct)
        {
            if (Volatile.Read(ref _welcomed) != 1) return;
            Dictionary<string, object> d;
            try { d = _metrics.Sample(); }
            catch { return; }
            // metrics are fire-and-forget (id:null), lossy by design.
            await TrySendAsync(BuildEnvelope("metrics", null, null, d), ct).ConfigureAwait(false);
        }

        // ────────────────────────────────────────────────────────────────────
        //  Outbox: WS flush on connect, ack-gated; REST fallback after grace.
        // ────────────────────────────────────────────────────────────────────
        private async Task FlushOutboxViaWs(CancellationToken ct)
        {
            foreach (var r in _state.SnapshotOutbox())
            {
                if (ct.IsCancellationRequested) return;
                await SendCmdResult(r, ct).ConfigureAwait(false);
            }
        }

        // Write any result older than the grace via the existing REST path. Idempotent
        // by job_id: the second write hits a non-'running' row and no-ops on the portal.
        private void SweepOutboxFallback()
        {
            if (_restFallback == null) return;
            foreach (var r in _state.SnapshotOutbox())
            {
                if (NowUnix() - r.ProducedTs < RtResultFallbackSecs) continue;
                if (TryRestWriteResult(r))
                {
                    _state.RemoveResult(r.JobId);
                    Log.Info($"Realtime: result for job {r.JobId} delivered via REST fallback.");
                }
            }
        }

        private bool TryRestWriteResult(PendingResult r)
        {
            try
            {
                _restFallback.Post("/api/jobs.php", new Dictionary<string, object>
                {
                    ["job_id"] = r.JobId,
                    ["status"] = r.Status,
                    ["exit_code"] = r.ExitCode,
                    ["output"] = r.Output ?? "",
                });
                return true;
            }
            catch (ApiException aex)
            {
                // 401 will be handled by the polling loop (re-enroll); a terminal 4xx
                // (job already done) is effectively success for our purposes.
                if (aex.StatusCode >= 400 && aex.StatusCode < 500 && aex.StatusCode != 401)
                    return true;
                Log.Warn($"Realtime: REST fallback for job {r.JobId} failed: "
                    + RuntimeDiagnostics.DescribeException(aex));
                return false;
            }
            catch (Exception ex)
            {
                Log.Warn($"Realtime: REST fallback for job {r.JobId} error: "
                    + RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
        }

        /// <summary>
        /// Public entry point so Worker can drain the outbox via REST while WS is down
        /// (called each polling cycle). Safe to call from the polling thread.
        /// </summary>
        public void DrainResultOutboxViaRest()
        {
            if (_restFallback == null) return;
            foreach (var r in _state.SnapshotOutbox())
            {
                // While disconnected, don't wait for the grace — push it now.
                bool overdue = NowUnix() - r.ProducedTs >= RtResultFallbackSecs;
                if (!overdue && IsConnected) continue;
                if (TryRestWriteResult(r))
                {
                    _state.RemoveResult(r.JobId);
                    Log.Info($"Realtime: outbox job {r.JobId} flushed via REST (WS down).");
                }
            }
        }

        // ────────────────────────────────────────────────────────────────────
        //  Socket send / close helpers.
        // ────────────────────────────────────────────────────────────────────
        private async Task TrySendAsync(string text, CancellationToken ct)
        {
            var ws = _ws;
            var gate = _sendGate;
            if (ws == null || gate == null || ws.State != WebSocketState.Open) return;

            var bytes = Encoding.UTF8.GetBytes(text);
            if (bytes.Length > MaxFrameBytes)
            {
                Log.Warn("Realtime: outbound frame exceeds cap; dropping.");
                return;
            }

            bool taken = false;
            try
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                taken = true;
                await ws.SendAsync(new ArraySegment<byte>(bytes), WebSocketMessageType.Text, true, ct)
                        .ConfigureAwait(false);
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (WebSocketException wex)
            {
                Log.Warn("Realtime send failed: " + RuntimeDiagnostics.DescribeException(wex));
            }
            finally { if (taken) try { gate.Release(); } catch { } }
        }

        private async Task HandleServerClose(WebSocketReceiveResult res)
        {
            int code = res.CloseStatus.HasValue ? (int)res.CloseStatus.Value : 1000;
            if (code == 4401)
            {
                // Auth failed / token revoked / archived: stop WS for this token.
                _tokenRejected = true;
                Log.Warn("Realtime: auth rejected (4401). Halting WS until token rotates; polling continues.");
            }
            await SafeClose(WebSocketCloseStatus.NormalClosure, "ack close").ConfigureAwait(false);
        }

        private async Task SafeClose(WebSocketCloseStatus status, string desc)
        {
            var ws = _ws;
            if (ws == null) return;
            try
            {
                if (ws.State == WebSocketState.Open || ws.State == WebSocketState.CloseReceived)
                {
                    using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3)))
                        await ws.CloseOutputAsync(status, desc, cts.Token).ConfigureAwait(false);
                }
            }
            catch { /* best effort */ }
        }

        // ────────────────────────────────────────────────────────────────────
        //  Envelope + parsing helpers.
        // ────────────────────────────────────────────────────────────────────
        private string BuildEnvelope(string t, string id, string @ref, Dictionary<string, object> d)
        {
            var env = new Dictionary<string, object>
            {
                ["t"] = t,
                ["id"] = (object)id, // may be null (serialized as null)
                ["ts"] = NowUnix(),
                ["ref"] = (object)@ref,
                ["d"] = d ?? new Dictionary<string, object>(),
            };
            return _json.Serialize(env);
        }

        private static string NewId() => Guid.NewGuid().ToString();

        private static bool IsSecureWsUrl(string url)
        {
            if (string.IsNullOrEmpty(url)) return false;
            try { return string.Equals(new Uri(url).Scheme, "wss", StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }

        private static bool IsAllowedJobType(string t)
        {
            switch ((t ?? "").ToLowerInvariant())
            {
                case "powershell":
                case "cmd":
                case "restart":
                case "message":
                    return true;
                default:
                    return false;
            }
        }

        private void MarkInbound() => _lastInboundTicks = Environment.TickCount;

        private static long TickElapsedSecs(long sinceTick)
        {
            long ms = unchecked(Environment.TickCount - sinceTick);
            if (ms < 0) ms = 0; // TickCount wrapped; treat as fresh
            return ms / 1000;
        }

        private static long NowUnix() => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        private static long BootUnix()
        {
            try { return NowUnix() - Math.Max(0, Environment.TickCount / 1000); }
            catch { return NowUnix(); }
        }

        private static string TruncateUtf8(string s, int maxBytes)
        {
            if (string.IsNullOrEmpty(s)) return s;
            var bytes = Encoding.UTF8.GetBytes(s);
            if (bytes.Length <= maxBytes) return s;
            // Trim to a valid UTF-8 boundary.
            int len = maxBytes;
            while (len > 0 && (bytes[len] & 0xC0) == 0x80) len--; // back off continuation bytes
            return Encoding.UTF8.GetString(bytes, 0, len);
        }

        private static string Str(Dictionary<string, object> r, string k) =>
            r != null && r.ContainsKey(k) && r[k] != null ? r[k].ToString() : "";

        private static string StrOrNull(Dictionary<string, object> r, string k) =>
            r != null && r.ContainsKey(k) && r[k] != null ? r[k].ToString() : null;

        private static double Num(Dictionary<string, object> r, string k, double dflt) =>
            r != null && r.ContainsKey(k) && r[k] != null && double.TryParse(r[k].ToString(), out var v) ? v : dflt;

        private static bool ToBool(Dictionary<string, object> r, string k)
        {
            if (r == null || !r.ContainsKey(k) || r[k] == null) return false;
            try { return Convert.ToBoolean(r[k]); } catch { return string.Equals(r[k].ToString(), "true", StringComparison.OrdinalIgnoreCase); }
        }

        private static Dictionary<string, object> Dict(Dictionary<string, object> r, string k) =>
            r != null && r.ContainsKey(k) ? r[k] as Dictionary<string, object> : null;

        /// <summary>
        /// TerminalManager's outbound seam: every terminal frame is fire-and-forget
        /// (id:null) through the same serializing send gate as metrics/cmd_result, so
        /// term_out chunks interleave safely with the rest of milepost.v1 (spec §2).
        /// Sends from the pump/watchdog threads land here; failures are contained inside
        /// TrySendAsync.
        /// </summary>
        private sealed class RealtimeTerminalSink : ITerminalFrameSink
        {
            private readonly RealtimeClient _owner;
            public RealtimeTerminalSink(RealtimeClient owner) { _owner = owner; }

            public void Send(string type, Dictionary<string, object> d, string refId)
            {
                try { _ = _owner.TrySendAsync(_owner.BuildEnvelope(type, null, refId, d), CancellationToken.None); }
                catch { }
            }
        }
    }
}
