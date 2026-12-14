using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace EightWest.Agent
{
    /// <summary>Outbound seam used by <see cref="TerminalManager"/> to emit frames on the
    /// existing milepost.v1 socket. Implemented by RealtimeClient; faked by tests.</summary>
    public interface ITerminalFrameSink
    {
        /// <summary>Send one envelope (id:null — every terminal frame is fire-and-forget).</summary>
        void Send(string type, Dictionary<string, object> d, string refId);
    }

    /// <summary>One live pseudo-console shell. All methods must be safe to call after disposal.</summary>
    public interface ITerminalShell
    {
        void Write(byte[] data);
        void Resize(short cols, short rows);
        void Kill();
        void Dispose();
    }

    /// <summary>Spawn seam for the pseudo-console (spec §2 "pure seams for tests"). The real
    /// implementation drives ConPTY; tests substitute a scripted shell.</summary>
    public interface ITerminalShellSpawner
    {
        /// <summary>Throws on failure (mapped to term_open_ack reason "conpty_failed").
        /// onOutput/onExit are invoked from the spawner's own threads; onExit fires exactly
        /// once, with clean=true for a real process exit and clean=false for an abnormal
        /// pipe/pump loss.</summary>
        ITerminalShell Spawn(short cols, short rows, string commandLine,
            Action<byte[]> onOutput, Action<int, bool> onExit);
    }

    /// <summary>Result of a term_open decision (spec §1: term_open_ack d.accepted/d.reason).</summary>
    public sealed class TerminalOpenResult
    {
        public bool Accepted { get; private set; }
        public string Reason { get; private set; }
        public string Proof { get; private set; }
        public static readonly TerminalOpenResult AcceptedResult =
            new TerminalOpenResult { Accepted = true, Reason = "" };
        internal static TerminalOpenResult SignedSystem(string proof) =>
            new TerminalOpenResult { Accepted = true, Reason = "", Proof = proof };
        public static TerminalOpenResult Denied(string reason) =>
            new TerminalOpenResult { Accepted = false, Reason = reason ?? "" };

        /// <summary>The exact term_open_ack body sent by RealtimeClient. Legacy opens stay unsigned.</summary>
        public Dictionary<string, object> ToAck(string sid)
        {
            var ack = new Dictionary<string, object> { ["sid"] = sid, ["accepted"] = Accepted };
            if (!Accepted) ack["reason"] = Reason;
            else if (!string.IsNullOrEmpty(Proof))
            {
                ack["mode"] = "system";
                ack["session"] = 0;
                ack["user"] = "";
                ack["proof"] = Proof;
            }
            return ack;
        }
    }

    /// <summary>One heartbeat-state snapshot for both grant verification and its signed answer.
    /// AgentId must come from the authenticated HTTPS portal, never from the RT peer or grant.</summary>
    public sealed class TerminalGrantCredentials
    {
        public string KeyHex { get; }
        public long AgentId { get; }
        public TerminalGrantCredentials(string keyHex, long agentId)
        {
            KeyHex = keyHex ?? "";
            AgentId = agentId;
        }
    }

    /// <summary>
    /// Phase 6.4 (docs/PHASE_6_4_REALTIME_TERMINAL.md §2): the agent side of the real-time
    /// interactive terminal. Owns up to <see cref="MaxSessions"/> ConPTY sessions running
    /// powershell.exe, streams output back as term_out frames, and enforces the spec's limits
    /// agent-side: single-flight opens, 2 concurrent sessions, 15-minute idle (no term_in),
    /// 2-hour max age, and full teardown on socket loss (no orphan SYSTEM shells).
    ///
    /// Authorization: term_open carries a portal-minted grant, verified BEFORE any ConPTY work.
    /// Once a terminal key is held, only v2 SYSTEM/admin grants signed with that HTTPS-delivered
    /// key can open a shell. Keyless agents retain the legacy token-derived v1 verifier.
    /// A wrong/expired grant means nothing is ever spawned.
    ///
    /// Pure seams for the assertion harness: grant sign/verify, dimension normalization, close
    /// reason mapping, timeout decisions, output chunking, and the shell spawner — everything
    /// except ConPTY itself, which a smoke test covers on ConPTY-capable Windows hosts.
    /// </summary>
    public sealed class TerminalManager
    {
        // --- spec-pinned limits (docs/PHASE_6_4_REALTIME_TERMINAL.md §2) ---
        public const int MaxSessions = 2;
        public static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(15);
        public static readonly TimeSpan MaxAge = TimeSpan.FromHours(2);
        public const int MaxOutputChunkBytes = 32 * 1024;   // term_out: ≤ 32 KB decoded per frame

        // --- local pins (see header + session notes; not registry keys, PHASE1-SPEC §7.3) ---
        public const short DefaultCols = 80;
        public const short DefaultRows = 24;
        public const short MaxDimension = 512;              // clamp for cols/rows on open + resize
        public const int MaxSidLength = 64;
        public const int MaxGrantLength = 512;
        public const int MaxGrantFutureSecs = 150;          // portal mints exp ≤ now+120; slack only
        public const int MaxUsedGrantNonces = 256;
        // Retention margin matches the portal clock-skew allowance. Grant expiry itself
        // remains strict: this extends replay memory, never a grant's authorization window.
        public const int GrantReplayClockSkewSecs = 30;
        private const int WatchdogSweepSecs = 15;

        // term_open_ack reason vocabulary (spec §1, pinned by the spec; do not extend).
        public const string ReasonUnsupported = "unsupported";
        public const string ReasonGrantInvalid = "grant_invalid";
        public const string ReasonBusy = "busy";
        public const string ReasonConPtyFailed = "conpty_failed";

        // term_close reason vocabulary. "socket_lost" is NEVER sent by the agent — the socket is
        // already gone; the backend synthesizes it for the browser (spec §4/§6). It is used here
        // only as the local teardown label.
        public const string CloseShellExited = "shell_exited";
        public const string CloseError = "error";
        public const string CloseIdle = "idle";
        public const string CloseMaxAge = "max_age";
        public const string CloseSocketLost = "socket_lost";

        /// <summary>Shell launched inside the pseudo-console (spec §2, pinned by the spec).</summary>
        public const string ShellCommandLine = "powershell.exe -NoLogo -NoProfile";

        /// <summary>Domain separator for the grant subkey derivation (never the raw token hash).</summary>
        public const string GrantKeyContext = "milepost-terminal-grant-v1";

        private readonly Func<string> _tokenProvider;
        private readonly Func<TerminalGrantCredentials> _terminalCredentialsProvider;
        private readonly ITerminalFrameSink _sink;
        private readonly ITerminalShellSpawner _spawner;
        private readonly Func<DateTime> _utcNow;
        private readonly string _shellCommandLine;

        private readonly object _gate = new object();
        private readonly Dictionary<string, Session> _sessions = new Dictionary<string, Session>();
        // Used-grant memory. Not owned by this object: the service passes one for the whole
        // process, so rebuilding the realtime client (and this manager) never empties it.
        private readonly TerminalGrantReplayGuard _replayGuard;
        private readonly ManualResetEventSlim _shutdown = new ManualResetEventSlim(false);
        private readonly Thread _watchdog;

        private sealed class Session
        {
            public string Sid;
            public ITerminalShell Shell;
            public DateTime OpenedAtUtc;
            public DateTime LastInputAtUtc;
            public int Closed; // 0/1 via Interlocked — every teardown path funnels through one guard
        }

        public TerminalManager(
            Func<string> tokenProvider,
            ITerminalFrameSink sink,
            ITerminalShellSpawner spawner = null,     // test seam (spec §2)
            Func<DateTime> utcNow = null,             // test seam
            string shellCommandLine = null,           // test seam (spec §2 smoke test)
            Func<TerminalGrantCredentials> terminalCredentialsProvider = null,
            TerminalGrantReplayGuard replayGuard = null)   // default: the process-wide memory
        {
            _replayGuard = replayGuard ?? TerminalGrantReplayGuard.ProcessWide;
            if (replayGuard == null) _replayGuard.Start();
            _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
            _sink = sink ?? throw new ArgumentNullException(nameof(sink));
            _spawner = spawner ?? new ConPtyShellSpawner();
            _utcNow = utcNow ?? (() => DateTime.UtcNow);
            _shellCommandLine = string.IsNullOrWhiteSpace(shellCommandLine) ? ShellCommandLine : shellCommandLine;
            _terminalCredentialsProvider = terminalCredentialsProvider
                ?? (() => new TerminalGrantCredentials("", 0));
            _watchdog = BackgroundWork.Start("MilepostTerminal", WatchdogLoop);
        }

        /// <summary>
        /// ConPTY needs Windows 10 1809+. Probing the kernel32 export (instead of OS version
        /// numbers) is honest regardless of app manifests: no export → reason "unsupported".
        /// </summary>
        public static bool IsSupported
        {
            get
            {
                try
                {
                    var k = Native.GetModuleHandle("kernel32.dll");
                    return k != IntPtr.Zero && Native.GetProcAddress(k, "CreatePseudoConsole") != IntPtr.Zero;
                }
                catch { return false; }
            }
        }

        /// <summary>Live session ids (diagnostics/tests only).</summary>
        public string[] ActiveSessionIds
        {
            get { lock (_gate) return new List<string>(_sessions.Keys).ToArray(); }
        }

        // ────────────────────────────────────────────────────────────────────
        //  term_open (spec §1): grant first, then cap single-flight, then spawn.
        // ────────────────────────────────────────────────────────────────────
        public TerminalOpenResult Open(string sid, double cols, double rows, string grant)
        {
            if (!IsSupported)
                return TerminalOpenResult.Denied(ReasonUnsupported);

            var c = NormalizeDimension(cols, DefaultCols);
            var r = NormalizeDimension(rows, DefaultRows);

            // Validation, nonce consumption and spawning share the gate: concurrent opens
            // cannot both consume one grant, even with different session ids.
            lock (_gate)
            {
                var nowUtc = _utcNow();
                var now = new DateTimeOffset(nowUtc.ToUniversalTime()).ToUnixTimeSeconds();
                // Invalid opens also advance the clock and retire elapsed entries.
                _replayGuard.Prune();

                // One credential snapshot authenticates both the grant and its answer.
                var credentials = _terminalCredentialsProvider();
                if (credentials == null) return TerminalOpenResult.Denied(ReasonGrantInvalid);
                string snonce;
                long expiry;
                if (!TryValidateGrant(grant,
                        credentials.KeyHex.Length == 0 ? _tokenProvider() : "",
                        credentials, nowUtc, out snonce, out expiry)
                    || _replayGuard.WouldRefuse(snonce, expiry))
                    return TerminalOpenResult.Denied(ReasonGrantInvalid);

                // A verified grant is spent even when the session is busy or the spawn fails.
                if (!_replayGuard.TryUse(snonce, expiry, now))
                    return TerminalOpenResult.Denied(ReasonGrantInvalid);
                if (_sessions.Count >= MaxSessions || _sessions.ContainsKey(sid))
                    return TerminalOpenResult.Denied(ReasonBusy);

                var accepted = credentials.KeyHex.Length == 0 ? TerminalOpenResult.AcceptedResult
                    : TerminalOpenResult.SignedSystem(SystemAckProof(credentials.KeyHex, snonce));
                var s = new Session { Sid = sid, OpenedAtUtc = nowUtc, LastInputAtUtc = nowUtc };
                ITerminalShell shell;
                try
                {
                    shell = _spawner.Spawn(c, r, _shellCommandLine,
                        bytes => OnShellOutput(s, bytes),
                        (code, clean) => OnShellExit(s, code, clean));
                }
                catch (Exception ex)
                {
                    Log.Warn("Terminal: pseudo-console spawn failed: "
                        + RuntimeDiagnostics.DescribeException(ex));
                    return TerminalOpenResult.Denied(ReasonConPtyFailed);
                }
                s.Shell = shell;
                _sessions[sid] = s;
                Log.Info("Terminal: session opened (" + c + "x" + r + ").");
                return accepted;
            }
        }

        /// <summary>term_in (fire-and-forget): base64 → the session's input pipe. Any term_in
        /// for a live session resets its idle clock (spec §2); unknown sids are ignored.</summary>
        public void WriteInput(string sid, string base64Data)
        {
            Session s;
            lock (_gate) { if (sid == null || !_sessions.TryGetValue(sid, out s)) return; }
            s.LastInputAtUtc = _utcNow();

            byte[] bytes;
            try { bytes = Convert.FromBase64String(base64Data ?? ""); }
            catch { return; } // malformed payload: drop the frame, keep the session
            if (bytes.Length == 0) return;

            try { s.Shell.Write(bytes); }
            catch (Exception ex)
            {
                Log.Warn("Terminal: input write failed: " + RuntimeDiagnostics.DescribeException(ex));
            }
        }

        /// <summary>term_resize: clamped and forwarded to ResizePseudoConsole. Unknown sids ignored.</summary>
        public void Resize(string sid, double cols, double rows)
        {
            Session s;
            lock (_gate) { if (sid == null || !_sessions.TryGetValue(sid, out s)) return; }
            var c = NormalizeDimension(cols, DefaultCols);
            var r = NormalizeDimension(rows, DefaultRows);
            try { s.Shell.Resize(c, r); } catch { }
        }

        /// <summary>Backend-initiated term_close: tear down locally and kill the shell. The
        /// agent never echoes term_close for a backend-initiated close — the backend already
        /// knows and relays it to the browser itself (spec §4).</summary>
        public void Close(string sid, string reason = null)
        {
            Session s;
            lock (_gate) { if (sid == null || !_sessions.TryGetValue(sid, out s)) return; }
            Teardown(s, string.IsNullOrEmpty(reason) ? "remote_close" : reason, null, notify: false);
        }

        /// <summary>Socket teardown kills EVERY session (spec §2: no orphan SYSTEM shells).
        /// No frames are sent — the socket is gone; the backend synthesizes socket_lost for
        /// the browser (spec §4/§6).</summary>
        public void CloseAll(string reason)
        {
            List<Session> all;
            lock (_gate) all = new List<Session>(_sessions.Values);
            foreach (var s in all)
                Teardown(s, string.IsNullOrEmpty(reason) ? CloseSocketLost : reason, null, notify: false);
        }

        /// <summary>Stop the watchdog and kill every session (service stop).</summary>
        public void Shutdown()
        {
            try { _shutdown.Set(); } catch { }
            CloseAll("service_stop");
            try { _watchdog?.Join(TimeSpan.FromSeconds(3)); } catch { }
        }

        // ────────────────────────────────────────────────────────────────────
        //  Session lifecycle.
        // ────────────────────────────────────────────────────────────────────
        private void OnShellOutput(Session s, byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return;
            if (Volatile.Read(ref s.Closed) != 0) return;

            // Chunk to ≤ 32 KB decoded per term_out frame (spec §1); base64 rides in d.data.
            for (int off = 0; off < bytes.Length; off += MaxOutputChunkBytes)
            {
                if (Volatile.Read(ref s.Closed) != 0) return;
                int n = Math.Min(MaxOutputChunkBytes, bytes.Length - off);
                var d = new Dictionary<string, object>
                {
                    ["sid"] = s.Sid,
                    ["data"] = Convert.ToBase64String(bytes, off, n),
                };
                try { _sink.Send("term_out", d, null); }
                catch { return; } // a dead sink means the socket path is tearing down anyway
            }
        }

        private void OnShellExit(Session s, int exitCode, bool clean)
        {
            if (clean) Teardown(s, CloseShellExited, exitCode, notify: true);
            else Teardown(s, CloseError, null, notify: true);
        }

        /// <summary>Exactly-once session teardown: deregister, optionally report term_close
        /// (agent-initiated closes only), kill unless the shell already exited, then dispose.</summary>
        private void Teardown(Session s, string reason, int? exitCode, bool notify)
        {
            if (Interlocked.Exchange(ref s.Closed, 1) != 0) return;
            lock (_gate) _sessions.Remove(s.Sid);

            if (notify)
            {
                var d = new Dictionary<string, object>
                {
                    ["sid"] = s.Sid,
                    ["reason"] = reason,
                };
                if (exitCode.HasValue) d["exit_code"] = exitCode.Value;
                try { _sink.Send("term_close", d, null); } catch { }
            }

            if (reason != CloseShellExited)
                try { s.Shell.Kill(); } catch { }
            try { s.Shell.Dispose(); } catch { }
            Log.Info("Terminal: session closed, reason=" + RuntimeDiagnostics.SafeToken(reason, 32));
        }

        // ────────────────────────────────────────────────────────────────────
        //  Idle / max-age enforcement (spec §2). The watchdog sweeps on a slow cadence;
        //  the timeout DECISION is the pure seam below so tests pin it exactly.
        // ────────────────────────────────────────────────────────────────────
        private void WatchdogLoop()
        {
            while (!_shutdown.IsSet)
            {
                try { SweepOnce(); }
                catch (Exception ex)
                {
                    Log.Warn("Terminal: watchdog sweep failed: " + RuntimeDiagnostics.DescribeException(ex));
                }
                try { _shutdown.Wait(TimeSpan.FromSeconds(WatchdogSweepSecs)); } catch { }
            }
        }

        /// <summary>One idle/max-age sweep over all live sessions (public test seam).</summary>
        public void SweepOnce()
        {
            var now = _utcNow();
            List<KeyValuePair<Session, string>> toClose = null;
            lock (_gate)
            {
                foreach (var s in _sessions.Values)
                {
                    var reason = TimeoutReason(s.OpenedAtUtc, s.LastInputAtUtc, now, IdleTimeout, MaxAge);
                    if (reason != null)
                        (toClose ?? (toClose = new List<KeyValuePair<Session, string>>()))
                            .Add(new KeyValuePair<Session, string>(s, reason));
                }
            }
            if (toClose == null) return;
            foreach (var pair in toClose)
                Teardown(pair.Key, pair.Value, null, notify: true);
        }

        /// <summary>Pure timeout decision (spec §2): 2-hour hard cap wins over the 15-minute
        /// idle (no term_in) rule; null means the session stays open.</summary>
        public static string TimeoutReason(DateTime openedAtUtc, DateTime lastInputAtUtc,
            DateTime nowUtc, TimeSpan idleLimit, TimeSpan ageLimit)
        {
            if (nowUtc - openedAtUtc >= ageLimit) return CloseMaxAge;
            if (nowUtc - lastInputAtUtc >= idleLimit) return CloseIdle;
            return null;
        }

        /// <summary>Clamp a wire dimension into a sane pseudo-console size: non-positive or
        /// non-numeric falls back to the default, anything huge is capped (ConPTY allocates
        /// per cell). Used identically for term_open and term_resize.</summary>
        public static short NormalizeDimension(double v, short dflt)
        {
            if (double.IsNaN(v) || double.IsInfinity(v) || v <= 0) return dflt;
            if (v > MaxDimension) return MaxDimension;
            return (short)v;
        }

        // ────────────────────────────────────────────────────────────────────
        //  Grant verification (spec §3). Wire format, pinned byte-exactly:
        //
        //    token_hash = SHA-256(UTF-8(raw bearer token))            [32 binary bytes]
        //    grant_key  = HMAC-SHA256(key=token_hash, msg=GrantKeyContext)
        //    payload    = "v1." + agent_id + "." + user_id + "." + tenant_id + "."
        //                 + snonce + "." + exp
        //                 (decimal integers, snonce = 22 URL-safe chars = b64url of
        //                 16 bytes, exp = unix seconds, ≤ 120 s lifetime at mint)
        //    sig        = lowercase hex HMAC-SHA256(key=grant_key, msg=ASCII payload)
        //    grant      = payload + "." + sig
        //
        //  The token hash is the one secret all three parties hold: the portal stores it
        //  (agents.auth_token_hash), the backend computes it as its verify-cache key, and the
        //  agent derives it from the raw token it already holds for the channel. The spec's
        //  first-cut "key derived from service_secret" cannot hold on the agent (it never
        //  sees service_secret), so the derivation is rooted in the token hash instead —
        //  same short-lived-HMAC trust class as install tickets, bound to this agent by
        //  the key. The snonce rides inside the signature: it binds the grant to the one
        //  browser ticket carrying the same nonce, which is how the backend pairs the
        //  browser socket to this session (the agent treats the nonce as opaque).
        // ────────────────────────────────────────────────────────────────────
        public static byte[] DeriveTokenHash(string rawToken)
        {
            using (var sha = SHA256.Create())
                return sha.ComputeHash(Encoding.UTF8.GetBytes(rawToken ?? ""));
        }

        public static byte[] DeriveGrantKey(byte[] tokenHash)
        {
            if (tokenHash == null || tokenHash.Length == 0) throw new ArgumentNullException(nameof(tokenHash));
            using (var hmac = new HMACSHA256(tokenHash))
                return hmac.ComputeHash(Encoding.ASCII.GetBytes(GrantKeyContext));
        }

        /// <summary>Mint a grant exactly as the portal does. The agent never calls this in
        /// production — it exists so the assertion harness pins the byte-exact construction
        /// (including a fixed golden vector) that the portal and backend must match.</summary>
        public static string SignGrant(byte[] tokenHash, long agentId, long userId, long tenantId,
            string snonce, long exp)
        {
            var payload = "v1." + agentId + "." + userId + "." + tenantId + "." + snonce + "." + exp;
            byte[] mac;
            using (var hmac = new HMACSHA256(DeriveGrantKey(tokenHash)))
                mac = hmac.ComputeHash(Encoding.ASCII.GetBytes(payload));
            return payload + "." + BitConverter.ToString(mac).Replace("-", "").ToLowerInvariant();
        }

        /// <summary>Fail-closed grant check: shape, ids, snonce shape, expiry, then HMAC under a
        /// key derived from THIS agent's token hash (which binds the grant to this agent — the
        /// agent does not know its integer portal id, and does not need to).</summary>
        public static bool ValidateGrant(string grant, string rawToken, DateTime utcNow)
        {
            if (string.IsNullOrEmpty(grant) || grant.Length > MaxGrantLength) return false;
            if (string.IsNullOrEmpty(rawToken)) return false;

            var parts = grant.Split('.');
            if (parts.Length != 7 || parts[0] != "v1") return false;
            if (!IsPositiveDecimal(parts[1]) || !IsPositiveDecimal(parts[2]) || !IsPositiveDecimal(parts[3]))
                return false;
            if (!IsSnonceShape(parts[4])) return false;
            long exp;
            if (!IsPositiveDecimal(parts[5]) || !long.TryParse(parts[5], out exp)) return false;
            if (parts[6].Length != 64 || !IsLowerHex(parts[6])) return false;

            var now = new DateTimeOffset(utcNow.ToUniversalTime()).ToUnixTimeSeconds();
            if (exp <= now) return false;                    // expired
            if (exp - now > MaxGrantFutureSecs) return false; // absurd future; portal mints ≤ 120 s

            string expected;
            using (var hmac = new HMACSHA256(DeriveGrantKey(DeriveTokenHash(rawToken))))
            {
                var signed = "v1." + parts[1] + "." + parts[2] + "." + parts[3] + "."
                    + parts[4] + "." + parts[5];
                expected = BitConverter.ToString(hmac.ComputeHash(Encoding.ASCII.GetBytes(signed)))
                    .Replace("-", "").ToLowerInvariant();
            }
            return FixedTimeEquals(expected, parts[6]);
        }

        /// <summary>Production verifier: a held key permanently excludes the v1 path.
        /// Malformed held keys never enable fallback.</summary>
        public static bool ValidateGrant(string grant, string rawToken,
            TerminalGrantCredentials credentials, DateTime utcNow)
        {
            string snonce;
            long expiry;
            return TryValidateGrant(grant, rawToken, credentials, utcNow, out snonce, out expiry);
        }

        private static bool TryValidateGrant(string grant, string rawToken,
            TerminalGrantCredentials credentials, DateTime utcNow, out string snonce, out long expiry)
        {
            snonce = null;
            expiry = 0;
            if (credentials == null) return false;
            if (credentials.KeyHex.Length == 0)
            {
                if (!ValidateGrant(grant, rawToken, utcNow)) return false;
                var legacy = grant.Split('.');
                snonce = legacy[4];
                expiry = long.Parse(legacy[5], CultureInfo.InvariantCulture);
                return true;
            }
            if (!IsTerminalKey(credentials.KeyHex) || credentials.AgentId <= 0
                || string.IsNullOrEmpty(grant) || grant.Length > MaxGrantLength) return false;
            var parts = grant.Split('.');
            if (parts.Length != 9 || parts[0] != "v2") return false;
            if (!IsPositiveDecimal(parts[1]) || !IsPositiveDecimal(parts[2])
                || !IsPositiveDecimal(parts[3]) || !IsPositiveDecimal(parts[7])) return false;
            if (long.Parse(parts[1], CultureInfo.InvariantCulture) != credentials.AgentId) return false;
            // Admin shell only. Even a correctly signed user/tech grant cannot start SYSTEM.
            if (parts[4] != "system" || parts[5] != "admin" || !IsSnonceShape(parts[6])) return false;
            if (parts[8].Length != 64 || !IsLowerHex(parts[8])) return false;
            var exp = long.Parse(parts[7], CultureInfo.InvariantCulture);
            var now = new DateTimeOffset(utcNow.ToUniversalTime()).ToUnixTimeSeconds();
            if (exp <= now || exp - now > MaxGrantFutureSecs) return false;
            var payload = string.Join(".", parts, 0, 8);
            if (!FixedTimeEquals(SignTerminalPayload(credentials.KeyHex, payload), parts[8])) return false;
            snonce = parts[6];
            expiry = exp;
            return true;
        }

        public static bool IsTerminalKey(string keyHex) =>
            keyHex != null && keyHex.Length == 64 && IsLowerHex(keyHex);

        /// <summary>portal/lib/terminal_grant.php::mp_term_key_id hashes the ASCII hex key with
        /// its domain separator, NOT the raw key bytes shown in the older design prose.</summary>
        public static string TerminalKeyId(string keyHex)
        {
            if (!IsTerminalKey(keyHex)) return "";
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(
                    Encoding.ASCII.GetBytes("milepost-term-key-id|" + keyHex)))
                    .Replace("-", "").ToLowerInvariant().Substring(0, 16);
        }

        /// <summary>Only the implemented shell can be attested: SYSTEM, WTS session 0, empty
        /// user. The final dot is significant (base64url of the empty user is empty).</summary>
        public static string SystemAckProof(string keyHex, string snonce)
        {
            if (!IsTerminalKey(keyHex) || !IsSnonceShape(snonce)) return "";
            return SignTerminalPayload(keyHex, "ack.v2." + snonce + ".system.0.");
        }

        private static string SignTerminalPayload(string keyHex, string payload)
        {
            var key = new byte[32];
            for (var i = 0; i < key.Length; i++)
                key[i] = byte.Parse(keyHex.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            using (var hmac = new HMACSHA256(key))
                return BitConverter.ToString(hmac.ComputeHash(Encoding.ASCII.GetBytes(payload)))
                    .Replace("-", "").ToLowerInvariant();
        }

        /// <summary>The portal-minted session nonce shape: b64url of 16 bytes = exactly 22
        /// URL-safe chars (any 22-char URL-safe string decodes to 16 bytes, so the regex alone
        /// is the complete shape check).</summary>
        private static bool IsSnonceShape(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length != 22) return false;
            foreach (var ch in s)
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
                      || ch == '-' || ch == '_'))
                    return false;
            return true;
        }

        private static bool IsPositiveDecimal(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length > 18) return false;
            foreach (var ch in s) if (ch < '0' || ch > '9') return false;
            return long.Parse(s, CultureInfo.InvariantCulture) > 0;
        }

        private static bool IsLowerHex(string s)
        {
            foreach (var ch in s)
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
            return true;
        }

        private static bool FixedTimeEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        // ────────────────────────────────────────────────────────────────────
        //  ConPTY (Windows Pseudo Console): pipes + CreatePseudoConsole + an
        //  attribute-listed CreateProcess. System-pipe handles only; the child
        //  inherits nothing (the pseudoconsole owns the PTY side).
        // ────────────────────────────────────────────────────────────────────
        private sealed class ConPtyShellSpawner : ITerminalShellSpawner
        {
            public ITerminalShell Spawn(short cols, short rows, string commandLine,
                Action<byte[]> onOutput, Action<int, bool> onExit)
                => ConPtyShell.Start(cols, rows, commandLine, onOutput, onExit);
        }

        private sealed class ConPtyShell : ITerminalShell
        {
            private IntPtr _hpc = IntPtr.Zero;
            private IntPtr _inputWrite = IntPtr.Zero;   // our end: stdin bytes to the shell
            private IntPtr _outputRead = IntPtr.Zero;   // our end: stdout bytes from the shell
            private IntPtr _process = IntPtr.Zero;
            private IntPtr _thread = IntPtr.Zero;
            private Thread _pumpThread;
            private readonly object _writeGate = new object();
            private int _disposed;
            private int _exitSignaled;
            private Action<byte[]> _onOutput;
            private Action<int, bool> _onExit;

            public static ConPtyShell Start(short cols, short rows, string commandLine,
                Action<byte[]> onOutput, Action<int, bool> onExit)
            {
                var shell = new ConPtyShell { _onOutput = onOutput, _onExit = onExit };
                shell.StartPty(cols, rows, commandLine); // throws → conpty_failed
                return shell;
            }

            private void StartPty(short cols, short rows, string commandLine)
            {
                IntPtr ptyInputRead = IntPtr.Zero, ptyOutputWrite = IntPtr.Zero;
                IntPtr attrList = IntPtr.Zero;
                bool ok = false;
                try
                {
                    if (!Native.CreatePipe(out ptyInputRead, out _inputWrite, IntPtr.Zero, 0))
                        throw new System.ComponentModel.Win32Exception();
                    if (!Native.CreatePipe(out _outputRead, out ptyOutputWrite, IntPtr.Zero, 0))
                        throw new System.ComponentModel.Win32Exception();

                    var size = new Native.COORD { X = cols, Y = rows };
                    int hr = Native.CreatePseudoConsole(size, ptyInputRead, ptyOutputWrite, 0, out _hpc);
                    if (hr != 0) Marshal.ThrowExceptionForHR(hr);

                    // The pseudoconsole holds its own references to the ends it was given;
                    // our copies MUST close or the output pump never sees EOF.
                    Native.CloseHandle(ptyInputRead); ptyInputRead = IntPtr.Zero;
                    Native.CloseHandle(ptyOutputWrite); ptyOutputWrite = IntPtr.Zero;

                    IntPtr attrSize = IntPtr.Zero;
                    Native.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
                    attrList = Marshal.AllocHGlobal(attrSize);
                    if (!Native.InitializeProcThreadAttributeList(attrList, 1, 0, ref attrSize))
                        throw new System.ComponentModel.Win32Exception();
                    if (!Native.UpdateProcThreadAttribute(attrList, 0,
                            Native.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                            _hpc, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                        throw new System.ComponentModel.Win32Exception();

                    var si = new Native.STARTUPINFOEX();
                    si.StartupInfo.cb = Marshal.SizeOf(typeof(Native.STARTUPINFOEX));
                    si.lpAttributeList = attrList;

                    const uint flags = Native.EXTENDED_STARTUPINFO_PRESENT | Native.CREATE_UNICODE_ENVIRONMENT;
                    Native.PROCESS_INFORMATION pi;
                    bool created = CreateWithPty(commandLine, flags, ref si, out pi);
                    if (!created)
                        throw new System.ComponentModel.Win32Exception();
                    _process = pi.hProcess;
                    _thread = pi.hThread;

                    _pumpThread = BackgroundWork.Start("MilepostTerminalPump", PumpLoop);
                    BackgroundWork.Start("MilepostTerminalWait", WaitLoop);
                    ok = true;
                }
                finally
                {
                    if (ptyInputRead != IntPtr.Zero) Native.CloseHandle(ptyInputRead);
                    if (ptyOutputWrite != IntPtr.Zero) Native.CloseHandle(ptyOutputWrite);
                    if (attrList != IntPtr.Zero)
                    {
                        Native.DeleteProcThreadAttributeList(attrList);
                        Marshal.FreeHGlobal(attrList);
                    }
                    if (!ok) Dispose();
                }
            }

            /// <summary>
            /// CreateProcess with one workaround wrapped around it: when the HOST's own std
            /// handles are redirected (a harness pipe; a service's stale handles), a ConPTY
            /// child IMPLICITLY INHERITS them as its std handles even with the pseudoconsole
            /// attribute — the shell then writes to our pipe instead of the pseudo-console
            /// (verified empirically: the child's echo bypassed the PTY and never reached the
            /// output pipe). Hiding the host's std handles for the microsecond duration of
            /// CreateProcess makes the child fall back to its pseudoconsole console handles,
            /// as documented. The swap is process-global, so it is contained to this call and
            /// restored immediately; ConPTY spawns are single-flighted by the manager's gate.
            /// </summary>
            private static bool CreateWithPty(string commandLine, uint flags,
                ref Native.STARTUPINFOEX si, out Native.PROCESS_INFORMATION pi)
            {
                IntPtr saveIn = Native.GetStdHandle(Native.STD_INPUT_HANDLE);
                IntPtr saveOut = Native.GetStdHandle(Native.STD_OUTPUT_HANDLE);
                IntPtr saveErr = Native.GetStdHandle(Native.STD_ERROR_HANDLE);
                Native.SetStdHandle(Native.STD_INPUT_HANDLE, Native.INVALID_HANDLE_VALUE);
                Native.SetStdHandle(Native.STD_OUTPUT_HANDLE, Native.INVALID_HANDLE_VALUE);
                Native.SetStdHandle(Native.STD_ERROR_HANDLE, Native.INVALID_HANDLE_VALUE);
                try
                {
                    return Native.CreateProcess(null, new StringBuilder(commandLine),
                        IntPtr.Zero, IntPtr.Zero, false, flags, IntPtr.Zero, null, ref si, out pi);
                }
                finally
                {
                    Native.SetStdHandle(Native.STD_INPUT_HANDLE, saveIn);
                    Native.SetStdHandle(Native.STD_OUTPUT_HANDLE, saveOut);
                    Native.SetStdHandle(Native.STD_ERROR_HANDLE, saveErr);
                }
            }

            private void PumpLoop()
            {
                var buf = new byte[MaxOutputChunkBytes];
                while (Volatile.Read(ref _disposed) == 0)
                {
                    uint n = 0;
                    bool read;
                    try { read = Native.ReadFile(_outputRead, buf, (uint)buf.Length, out n, IntPtr.Zero); }
                    catch { read = false; }
                    if (!read || n == 0)
                    {
                        // EOF or a broken pipe under a live session = abnormal shell loss.
                        if (Volatile.Read(ref _disposed) == 0) SignalExit(-1, clean: false);
                        return;
                    }
                    var chunk = new byte[n];
                    Buffer.BlockCopy(buf, 0, chunk, 0, (int)n);
                    try { _onOutput(chunk); } catch { }
                }
            }

            private void WaitLoop()
            {
                Native.WaitForSingleObject(_process, 0xFFFFFFFF); // INFINITE
                if (Volatile.Read(ref _disposed) != 0) return;
                uint code = 0;
                try { Native.GetExitCodeProcess(_process, out code); } catch { }
                SignalExit(unchecked((int)code), clean: true);
            }

            private void SignalExit(int code, bool clean)
            {
                if (Interlocked.CompareExchange(ref _exitSignaled, 1, 0) != 0) return;
                try { _onExit(code, clean); } catch { }
            }

            public void Write(byte[] data)
            {
                if (data == null || data.Length == 0) return;
                lock (_writeGate)
                {
                    if (Volatile.Read(ref _disposed) != 0) return;
                    var rest = data;
                    while (rest.Length > 0)
                    {
                        uint n;
                        if (!Native.WriteFile(_inputWrite, rest, (uint)rest.Length, out n, IntPtr.Zero))
                            return; // broken pipe: the shell is gone; the exit path reports honestly
                        if (n == rest.Length) return;
                        var tail = new byte[rest.Length - (int)n];
                        Buffer.BlockCopy(rest, (int)n, tail, 0, tail.Length);
                        rest = tail;
                    }
                }
            }

            public void Resize(short cols, short rows)
            {
                if (Volatile.Read(ref _disposed) != 0) return;
                try { Native.ResizePseudoConsole(_hpc, new Native.COORD { X = cols, Y = rows }); }
                catch { }
            }

            public void Kill()
            {
                try { if (_process != IntPtr.Zero) Native.TerminateProcess(_process, 1); } catch { }
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
                // ClosePseudoConsole first: the ConPTY flushes and releases the PTY side,
                // which ends the pump's ReadFile once it has drained the final bytes the
                // shell wrote before exiting. Give the pump a short join so trailing output
                // is never clipped by teardown, then close the handles. Both threads exit
                // on their own afterwards (background threads, guarded by _disposed).
                try { if (_hpc != IntPtr.Zero) Native.ClosePseudoConsole(_hpc); } catch { }
                if (Thread.CurrentThread != _pumpThread)
                    try { _pumpThread?.Join(500); } catch { }
                try { if (_inputWrite != IntPtr.Zero) Native.CloseHandle(_inputWrite); } catch { }
                try { if (_outputRead != IntPtr.Zero) Native.CloseHandle(_outputRead); } catch { }
                try { if (_process != IntPtr.Zero) Native.CloseHandle(_process); } catch { }
                try { if (_thread != IntPtr.Zero) Native.CloseHandle(_thread); } catch { }
            }
        }

        private static class Native
        {
            public const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
            public const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
            public const int STD_INPUT_HANDLE = -10;
            public const int STD_OUTPUT_HANDLE = -11;
            public const int STD_ERROR_HANDLE = -12;
            public static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
            public static readonly IntPtr PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = (IntPtr)0x00020016;

            [StructLayout(LayoutKind.Sequential)]
            public struct COORD { public short X; public short Y; }

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            public struct STARTUPINFO
            {
                public int cb;
                public string lpReserved;
                public string lpDesktop;
                public string lpTitle;
                public int dwX;
                public int dwY;
                public int dwXSize;
                public int dwYSize;
                public int dwXCountChars;
                public int dwYCountChars;
                public int dwFillAttribute;
                public int dwFlags;
                public short wShowWindow;
                public short cbReserved2;
                public IntPtr lpReserved2;
                public IntPtr hStdInput;
                public IntPtr hStdOutput;
                public IntPtr hStdError;
            }

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            public struct STARTUPINFOEX
            {
                public STARTUPINFO StartupInfo;
                public IntPtr lpAttributeList;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct PROCESS_INFORMATION
            {
                public IntPtr hProcess;
                public IntPtr hThread;
                public int dwProcessId;
                public int dwThreadId;
            }

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe,
                IntPtr lpPipeAttributes, uint nSize);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern int CreatePseudoConsole(COORD size, IntPtr hInput, IntPtr hOutput,
                uint dwFlags, out IntPtr phPC);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern int ResizePseudoConsole(IntPtr hPC, COORD size);

            [DllImport("kernel32.dll")]
            public static extern void ClosePseudoConsole(IntPtr hPC);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool ReadFile(IntPtr hFile, byte[] lpBuffer,
                uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer,
                uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            public static extern bool CreateProcess(string lpApplicationName, StringBuilder lpCommandLine,
                IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles,
                uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
                ref STARTUPINFOEX lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList,
                int dwAttributeCount, uint dwFlags, ref IntPtr lpSize);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags,
                IntPtr Attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool CloseHandle(IntPtr hObject);

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            public static extern IntPtr GetModuleHandle(string lpModuleName);

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
            public static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern IntPtr GetStdHandle(int nStdHandle);

            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool SetStdHandle(int nStdHandle, IntPtr hHandle);
        }
    }
}
