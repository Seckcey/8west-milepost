using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    public sealed class ActiveFileTransfer
    {
        public int JobId { get; set; }
        public string Type { get; set; }
        public string PendingOutput { get; set; }
        public bool PendingOk { get; set; }
        public bool Publishing { get; set; }
        public long CreatedUtcTicks { get; set; }
        public int DeleteStatus { get; set; }
        public PublishedFile Published { get; set; }
    }

    /// <summary>
    /// A command result the agent must still deliver. Held in the on-disk outbox
    /// until the backend confirms durable persistence (<c>cmd_result_ack</c>) or the
    /// REST fallback writes it via the existing POST /api/jobs.php path
    /// (PHASE1-SPEC §5.4). Idempotent by <see cref="JobId"/> end to end.
    /// </summary>
    public class PendingResult
    {
        public int JobId { get; set; }
        public string Status { get; set; } = "done";   // "done" | "error"
        public int ExitCode { get; set; }
        public string Output { get; set; } = "";
        public bool Truncated { get; set; }
        /// <summary>How the script of this job was started. Null for other jobs.</summary>
        public ScriptLaunch Launch { get; set; }
        // Unix seconds when the result was produced; drives the REST fallback grace.
        public long ProducedTs { get; set; }
    }

    /// <summary>
    /// Persistent per-machine identity, stored in
    /// C:\ProgramData\8WestIT\Agent\state.json (writable by LocalSystem).
    ///
    /// Phase 1 adds two real-time concerns (PHASE1-SPEC §5):
    ///   - <see cref="SeenJobIds"/>: a small LRU of job_ids run in the last ~10 min,
    ///     the end-to-end idempotency guard against double execution (WS + poll).
    ///   - <see cref="ResultOutbox"/>: results awaiting ack / REST fallback.
    /// Both are persisted so a service restart never loses or re-runs a job.
    /// </summary>
    public class AgentState
    {
        public const string RustDeskProvisionOkStatus = "ok";
        public const string RustDeskProvisionDegradedStatus = "degraded";
        public const string RustDeskProvisionLegacyStatus = "legacy";
        public const string RustDeskProvisionRepairApplyingStatus = "repair_applying";
        public const string RustDeskProvisionRepairRequiredStatus = "repair_required";

        public string AgentUid { get; set; } = "";
        public string AuthToken { get; set; } = "";
        /// <summary>Per-agent terminal key delivered only by an authenticated HTTPS heartbeat.
        /// Never include it in a request, realtime frame, or diagnostic.</summary>
        public string TerminalKey { get; set; } = "";
        /// <summary>Numeric portal identity from HTTPS heartbeat agent_id, never a grant or RT
        /// welcome. Zero means unavailable; keyed v2 opens then refuse identity verification.</summary>
        public long TerminalAgentId { get; set; }
        private bool _terminalSavePending;
        // A token the portal issued that is in memory but not yet on disk (the save failed).
        private bool _tokenSavePending;
        /// <summary>The agent version that re-enrolled to retire any token the realtime backend may
        /// have seen before hello v2 ("" = not yet). Set only after a successful re-enrollment.</summary>
        public string TokenRotatedForVersion { get; set; } = "";
        /// <summary>How many times in a row the portal REFUSED the enrollment key during a token rotation,
        /// and when the next attempt is allowed (ISO 8601 UTC, "" = now). Persisted so a restart does not
        /// reset the back-off: an expired key must not turn into a burst of refused enrollments.</summary>
        public int TokenRotationRefusals { get; set; }
        public string TokenRotationNextAttemptUtc { get; set; } = "";
        /// <summary>The last real enrollment key seen in the registry (EnrollKeyGuard). Kept here, in the
        /// machine-only state file, so an installer placeholder can be undone. Never logged.</summary>
        public string LastGoodEnrollKey { get; set; } = "";
        public string PreviousEnrollKey { get; set; } = "";
        public string PendingEnrollFingerprint { get; set; } = "";
        public string EnrollStopUntilUtc { get; set; } = "";
        public string EnrollStopFingerprint { get; set; } = "";
        // Set durably immediately before launch. No second installer after a crash or timeout.
        public bool RustDeskInstallUnconfirmed { get; set; }
        public bool RustDeskFirstConfiguration { get; set; }
        public string RustDeskPassword { get; set; } = "";

        /// <summary>
        /// Portal-managed RustDesk server identity. Persisted because enrollment happens only
        /// once in the normal lifecycle: a service restart must not silently fall back to the
        /// public RustDesk network. The key is the relay server's PUBLIC key, not a credential.
        /// </summary>
        public string RustDeskRelayHost { get; set; } = "";
        public string RustDeskRelayKey { get; set; } = "";

        /// <summary>
        /// RustDesk credential provisioning state (reliability fix). A password is reported
        /// to the portal ONLY when <see cref="HasVerifiedRustDeskCredential"/> is true — i.e.
        /// the `--password` command verifiably succeeded on this endpoint. Canonical values:
        /// "" (never attempted), "applying", "ok", "degraded" (retryable optional failure),
        /// "legacy" (password predates verification), and "repair_required" (an explicit
        /// credential mutation may have occurred but could not be verified, so routine work
        /// may neither report nor rotate it). "repair_applying" is the durable crash marker
        /// for explicit Repair. Older "failed"/"interrupted" values
        /// normalize to "degraded" so the portal and runtime use one retryable-failure term.
        /// Detail strings are sanitized (never contain the password).
        /// </summary>
        public bool RustDeskPasswordApplied { get; set; } = false;
        public string RustDeskProvisionStatus { get; set; } = "";
        public string RustDeskProvisionDetail { get; set; } = "";
        public string RustDeskProvisionAtUtc { get; set; } = "";

        /// <summary>
        /// Persistent optional-provisioning retry ledger. A blocked/quarantined installer must
        /// not be relaunched immediately after every Milepost service restart. The Worker applies
        /// a bounded 10m/30m/1h/2h/6h schedule and clears it after verified success.
        /// </summary>
        public int RustDeskProvisionFailureCount { get; set; } = 0;
        public string RustDeskProvisionNextAttemptAtUtc { get; set; } = "";

        /// <summary>Last controlled RustDesk update outcome ("" | "ok" | "failed") + sanitized detail.</summary>
        public string RustDeskUpdateStatus { get; set; } = "";
        public string RustDeskUpdateDetail { get; set; } = "";
        public string RustDeskUpdateAtUtc { get; set; } = "";

        // Optional in older state files. The inbound watch owns these UTC timestamps.
        public RustDeskInboundLedger RustDeskInbound { get; set; }

        /// <summary>
        /// RustDesk-update backoff bookkeeping (mirrors the agent self-update fields): the
        /// same target version is never retried within the backoff window, so a portal that
        /// keeps a failing directive queued can't re-download the installer every cycle.
        /// </summary>
        public string RustDeskUpdateAttemptVersion { get; set; } = "";
        public string RustDeskUpdateAttemptAtUtc { get; set; } = "";

        /// <summary>
        /// Auto-update backoff bookkeeping (bounds crash-loops). The target version of
        /// the most recent self-update attempt and when it was launched (ISO-8601 "o"
        /// round-trip string, NOT a DateTime, to avoid JavaScriptSerializer's /Date()/
        /// format). The same target is never retried within the backoff window.
        /// </summary>
        public string LastUpdateAttemptVersion { get; set; } = "";
        public string LastUpdateAttemptAtUtc { get; set; } = "";
        public string LaunchedUpdateDirectory { get; set; } = "";
        public string LaunchedUpdateClockAtUtc { get; set; } = "";
        public string OfferedInstallerSha256 { get; set; } = "";
        public string FailedInstallerSha256 { get; set; } = "";
        public string LastFailedInstallAtUtc { get; set; } = "";
        public string RepairSourceDirectory { get; set; } = "";
        internal Func<bool> FronteraBusy { get; set; }
        internal UpdateSession ActiveUpdateSession { get; set; }

        /// <summary>
        /// Consecutive failed preparations share a retry window across all offered versions.
        /// Older state files already contain the count and timestamp.
        /// </summary>
        public string LastVerifyFailAtUtc { get; set; } = "";
        public int VerifyFailCount { get; set; } = 0;

        /// <summary>
        /// Self-heal (stale-binary) marker. When an update lands on disk but the live service
        /// process is never cycled (the SCM restart missed), the running image is OLDER than
        /// the on-disk exe. <see cref="SelfHeal"/> restarts the service to load the new binary —
        /// but AT MOST ONCE per detected on-disk version, guarded by this marker, so a restart
        /// that fails to fix the mismatch can never become a restart loop. Cleared once the
        /// running version has caught up to the on-disk version again.
        /// </summary>
        public string SelfHealRestartVersion { get; set; } = "";
        public string SelfHealRestartAtUtc { get; set; } = "";

        /// <summary>
        /// LAN discovery (Phase 5): when the last scan ran (ISO-8601 "o" round-trip
        /// string, NOT a DateTime, to avoid JavaScriptSerializer's /Date()/ format —
        /// the same convention as the update-backoff timestamps above). Persisted —
        /// unlike the patch/winget in-memory markers — because the scan interval can be
        /// many hours: an in-memory marker would re-sweep the LAN on every service restart.
        /// </summary>
        public string LanLastScanAtUtc { get; set; } = "";

        /// <summary>
        /// Last attempted Windows Update / winget periodic scan. Persisted so restarting the
        /// service cannot cause an immediate duplicate scan and patch work stays on its configured
        /// cadence. ISO-8601 round-trip strings, matching LanLastScanAtUtc.
        /// </summary>
        public string PatchLastScanAtUtc { get; set; } = "";
        public string WingetLastScanAtUtc { get; set; } = "";

        /// <summary>
        /// Governed host isolation (Phase 6.1c i2): the agent's UNDERSTANDING of the firewall
        /// state, persisted so a service restart or reboot mid-isolation resumes correctly (the
        /// rules themselves are machine state and survive on their own — spec §3.1).
        ///   Isolated                        the "Milepost Isolation" group is (believed) in force
        ///   IsolationSinceUtc               when the current isolation was applied (dead-man floor)
        ///   IsolationLastPortalContactUtc   last successful portal contact while isolated (D1 clock)
        ///   IsolationLastRtContactUtc       last moment the RT socket was connected while isolated
        ///   IsolationEvent                  a transition the NEXT heartbeat must report exactly once:
        ///                                   "self_lift_deadman" (§6.2) or "lift_external" (break-glass/
        ///                                   tamper watch); "" when nothing is pending.
        /// ISO-8601 "o" round-trip strings, NOT DateTimes (the JavaScriptSerializer convention above).
        /// </summary>
        public bool Isolated { get; set; } = false;
        public string IsolationSinceUtc { get; set; } = "";
        public string IsolationLastPortalContactUtc { get; set; } = "";
        public string IsolationLastRtContactUtc { get; set; } = "";
        public string IsolationEvent { get; set; } = "";
        /// <summary>
        /// i5 (take-six repair): the pre-isolation DefaultOutboundAction per managed profile,
        /// serialized by IsolationManager.SerializeOutboundActions ("1=1;2=1;4=1"). Written
        /// BEFORE the apply flips anything, so a crash/wedge mid-apply still has a restorable
        /// receipt; cleared on every successful lift path. Empty = nothing was ever flipped.
        /// </summary>
        public string IsolationCapturedOutbound { get; set; } = "";

        /// <summary>job_ids already executed (idempotency LRU). Oldest first.</summary>
        public List<int> SeenJobIds { get; set; } = new List<int>();

        /// <summary>Results produced but not yet confirmed persisted.</summary>
        public List<PendingResult> ResultOutbox { get; set; } = new List<PendingResult>();

        // Only one transfer runs. A prior result may still need its own REST acknowledgement.
        public List<ActiveFileTransfer> FileTransfers { get; set; } = new List<ActiveFileTransfer>();
        public uint TransferDirectoryVolume { get; set; }
        public long TransferDirectoryFileId { get; set; }

        private const int SeenJobIdCap = 256;

        // Guards the auto-update bookkeeping fields. A private field, so the
        // JavaScriptSerializer skips it (never leaks into state.json; no [ScriptIgnore]).
        private readonly object _updateLock = new object();

        // Assertion-harness seam. Null in production; tests point it at an isolated temp folder.
        public static string StorageDirectoryOverrideForTests;

        internal static string Dir => StorageDirectoryOverrideForTests ??
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                         "8WestIT", "Agent");

        private static string FilePath => Path.Combine(Dir, "state.json");
        private static string BackupFilePath => Path.Combine(Dir, "state.json.bak");

        // Static: an old background worker and a newly loaded AgentState must still serialize
        // access to the one machine file. An instance lock cannot protect that handoff.
        internal static readonly object FileGate = new object();

        public static AgentState Load()
        {
            lock (FileGate)
            {
                AgentState loaded;
                if (TryLoadFile(FilePath, out loaded)) return loaded;

                if (File.Exists(FilePath))
                    RuntimeDiagnostics.Phase("state_primary_invalid");

                if (TryLoadFile(BackupFilePath, out loaded))
                {
                    // A stale folder claim must not bypass adoption after state loss.
                    loaded.TransferDirectoryVolume = 0;
                    loaded.TransferDirectoryFileId = 0;
                    RuntimeDiagnostics.Phase("state_recovered_from_backup");
                    return loaded;
                }

                return new AgentState();
            }
        }

        private static bool TryLoadFile(string path, out AgentState state)
        {
            state = null;
            try
            {
                if (!File.Exists(path)) return false;
                var parsed = new JavaScriptSerializer().Deserialize<AgentState>(File.ReadAllText(path));
                if (parsed == null) return false;
                state = NormalizeLoaded(parsed);
                return true;
            }
            catch { return false; }
        }

        /// <summary>
        /// Repair a freshly-deserialized state (nulls from hand-edited/older state.json) and
        /// apply upgrade migrations. Public + pure (no I/O): exercised directly by tests.
        /// </summary>
        public static AgentState NormalizeLoaded(AgentState s)
        {
            if (s.PreviousEnrollKey == null) s.PreviousEnrollKey = "";
            if (s.PendingEnrollFingerprint == null) s.PendingEnrollFingerprint = "";
            if (s.TerminalKey == null) s.TerminalKey = "";
            if (s.TerminalAgentId < 0) s.TerminalAgentId = 0;
            if (s.SeenJobIds == null) s.SeenJobIds = new List<int>();
            if (s.ResultOutbox == null) s.ResultOutbox = new List<PendingResult>();
            if (s.FileTransfers == null) s.FileTransfers = new List<ActiveFileTransfer>();
            // Self-heal marker strings are read via .Length; guard against an explicit
            // null in a hand-edited/older state.json.
            if (s.SelfHealRestartVersion == null) s.SelfHealRestartVersion = "";
            if (s.SelfHealRestartAtUtc == null) s.SelfHealRestartAtUtc = "";
            // Null-guard the RustDesk provisioning fields (absent in pre-1.6.0 state.json).
            if (s.RustDeskProvisionStatus == null) s.RustDeskProvisionStatus = "";
            if (s.RustDeskProvisionDetail == null) s.RustDeskProvisionDetail = "";
            if (s.RustDeskProvisionAtUtc == null) s.RustDeskProvisionAtUtc = "";
            if (s.RustDeskProvisionFailureCount < 0) s.RustDeskProvisionFailureCount = 0;
            if (s.RustDeskProvisionNextAttemptAtUtc == null) s.RustDeskProvisionNextAttemptAtUtc = "";
            if (s.RustDeskRelayHost == null) s.RustDeskRelayHost = "";
            if (s.RustDeskRelayKey == null) s.RustDeskRelayKey = "";
            if (s.RustDeskUpdateStatus == null) s.RustDeskUpdateStatus = "";
            if (s.RustDeskUpdateDetail == null) s.RustDeskUpdateDetail = "";
            if (s.RustDeskUpdateAtUtc == null) s.RustDeskUpdateAtUtc = "";
            if (s.RustDeskUpdateAttemptVersion == null) s.RustDeskUpdateAttemptVersion = "";
            if (s.RustDeskUpdateAttemptAtUtc == null) s.RustDeskUpdateAttemptAtUtc = "";
            // Null-guard the LAN-scan marker (absent in pre-1.7.0 state.json).
            if (s.LanLastScanAtUtc == null) s.LanLastScanAtUtc = "";
            if (s.PatchLastScanAtUtc == null) s.PatchLastScanAtUtc = "";
            if (s.WingetLastScanAtUtc == null) s.WingetLastScanAtUtc = "";
            // Null-guard the isolation fields (absent in pre-1.11.0 state.json). A false/empty
            // set means "not isolated" — the safe direction: an upgraded agent never INVENTS an
            // isolation, and a genuinely-isolated endpoint's fields were written by 1.11.0+.
            if (s.IsolationSinceUtc == null) s.IsolationSinceUtc = "";
            if (s.IsolationLastPortalContactUtc == null) s.IsolationLastPortalContactUtc = "";
            if (s.IsolationLastRtContactUtc == null) s.IsolationLastRtContactUtc = "";
            if (s.IsolationEvent == null) s.IsolationEvent = "";
            if (s.IsolationCapturedOutbound == null) s.IsolationCapturedOutbound = "";   // i5
            // GRANDFATHER (agent upgrade path): a pre-1.6.0 state.json has a password but
            // no Applied flag. Do NOT re-apply or rotate it — mark it "legacy" so routine
            // check-ins keep reporting the same value and nothing mutates the endpoint.
            // An admin fixes a known-broken endpoint explicitly via Repair credentials.
            if (!s.RustDeskPasswordApplied && !string.IsNullOrEmpty(s.RustDeskPassword)
                && s.RustDeskProvisionStatus.Length == 0)
            {
                s.RustDeskPasswordApplied = true;
                s.RustDeskProvisionStatus = RustDeskProvisionLegacyStatus;
                s.RustDeskProvisionDetail = "password predates apply-verification (set by agent <= 1.5.x)";
            }
            // 1.21.1 used the same failed/applying tokens for first-time provisioning and
            // explicit credential Repair. A repair failure restored the old Applied=true flag
            // even after the daemon might have accepted a new password, so blindly converting
            // every old failure to retryable degraded can resurrect/report the wrong password.
            // Only the unmistakably unprovisioned shape (no applied proof, no stored password,
            // no repair/daemon-ack detail) may auto-retry. Every ambiguous credential-bearing
            // legacy shape requires another explicit Repair and is never reportable.
            var legacyFailure = s.RustDeskProvisionStatus == "failed"
                || s.RustDeskProvisionStatus == "interrupted"
                || s.RustDeskProvisionStatus == "applying";
            var detail = s.RustDeskProvisionDetail ?? "";
            var legacyMayBeRepair = s.RustDeskPasswordApplied
                || !string.IsNullOrEmpty(s.RustDeskPassword)
                || detail.IndexOf("repair", StringComparison.OrdinalIgnoreCase) >= 0
                || detail.IndexOf("daemon ack", StringComparison.OrdinalIgnoreCase) >= 0;
            if (legacyFailure && legacyMayBeRepair)
            {
                s.RustDeskPasswordApplied = false;
                s.RustDeskProvisionStatus = RustDeskProvisionRepairRequiredStatus;
                s.RustDeskProvisionDetail =
                    "legacy credential mutation was interrupted or unverified; explicit Repair is required";
            }
            else if (s.RustDeskProvisionStatus == "failed"
                || s.RustDeskProvisionStatus == "interrupted")
                s.RustDeskProvisionStatus = RustDeskProvisionDegradedStatus;
            // CRASH RECOVERY: "applying" is written just before a --password attempt. Seeing
            // it at load means the process died mid-apply — the endpoint's real password is
            // now UNKNOWN (the daemon may or may not have taken the new one). Treat the
            // stored credential as unproven so provisioning re-runs with a fresh verified
            // password instead of reporting a possibly-wrong one as "ok" forever.
            if (s.RustDeskProvisionStatus == "applying")
            {
                s.RustDeskPasswordApplied = false;
                s.RustDeskProvisionStatus = RustDeskProvisionDegradedStatus;
                s.RustDeskProvisionDetail = "a password apply was interrupted (service restart/power loss) — re-provisioning";
            }
            if (s.RustDeskProvisionStatus == RustDeskProvisionRepairApplyingStatus)
            {
                s.RustDeskPasswordApplied = false;
                s.RustDeskProvisionStatus = RustDeskProvisionRepairRequiredStatus;
                s.RustDeskProvisionDetail = "credential repair was interrupted; explicit Repair is required";
            }
            if (s.RustDeskProvisionStatus == RustDeskProvisionRepairRequiredStatus)
                s.RustDeskPasswordApplied = false;
            return s;
        }

        /// <summary>
        /// The ONLY value the heartbeat may report as rustdesk_pass: the stored password
        /// when (and only when) it verifiably applied on this endpoint, else "" — which the
        /// portal treats as "keep what you have". Centralized so no caller can bypass the
        /// applied-check. Exercised directly by tests.
        /// </summary>
        public bool HasVerifiedRustDeskCredential()
            => RustDeskPasswordApplied
               && !string.IsNullOrEmpty(RustDeskPassword)
               && RustDeskProvisionStatus != RustDeskProvisionLegacyStatus
               && RustDeskProvisionStatus != RustDeskProvisionRepairRequiredStatus
               && RustDeskProvisionStatus != RustDeskProvisionRepairApplyingStatus;

        public bool RustDeskCredentialNeedsExplicitRepair()
            => RustDeskProvisionStatus == RustDeskProvisionLegacyStatus
               || RustDeskProvisionStatus == RustDeskProvisionRepairRequiredStatus
               || RustDeskProvisionStatus == RustDeskProvisionRepairApplyingStatus;

        public string ReportablePassword()
            => HasVerifiedRustDeskCredential() ? (RustDeskPassword ?? "") : "";

        /// <summary>Pure retry schedule: first failure 10m, then 30m, 1h, 2h, capped at 6h.</summary>
        public static TimeSpan RustDeskProvisionRetryDelay(int consecutiveFailures)
        {
            if (consecutiveFailures <= 1) return TimeSpan.FromMinutes(10);
            if (consecutiveFailures == 2) return TimeSpan.FromMinutes(30);
            if (consecutiveFailures == 3) return TimeSpan.FromHours(1);
            if (consecutiveFailures == 4) return TimeSpan.FromHours(2);
            return TimeSpan.FromHours(6);
        }

        /// <summary>Pure/mutating seam; caller persists with Save/SaveStateQuiet.</summary>
        public TimeSpan ApplyRustDeskProvisionFailure(DateTime nowUtc)
        {
            if (RustDeskProvisionFailureCount < int.MaxValue) RustDeskProvisionFailureCount++;
            var delay = RustDeskProvisionRetryDelay(RustDeskProvisionFailureCount);
            RustDeskProvisionNextAttemptAtUtc = nowUtc.ToUniversalTime().Add(delay).ToString("o");
            return delay;
        }

        public bool ShouldAttemptRustDeskProvision(DateTime nowUtc)
        {
            if (!DateTime.TryParse(RustDeskProvisionNextAttemptAtUtc, null,
                    System.Globalization.DateTimeStyles.RoundtripKind, out var next)) return true;
            return nowUtc.ToUniversalTime() >= next.ToUniversalTime();
        }

        /// <summary>Pure/mutating seam; caller persists with Save/SaveStateQuiet.</summary>
        public void ResetRustDeskProvisionBackoff()
        {
            RustDeskProvisionFailureCount = 0;
            RustDeskProvisionNextAttemptAtUtc = "";
        }

        /// <summary>
        /// Apply a portal RustDesk directive to durable state. Pure/no I/O so callers can save
        /// once and tests can prove that identical heartbeats do not churn state or restart the
        /// RustDesk service. Returns true only when the effective server identity changed.
        /// </summary>
        public bool UpdateRustDeskRelay(string relayHost, string relayKey)
        {
            var host = (relayHost ?? "").Trim();
            var key = (relayKey ?? "").Trim();
            if (string.Equals(RustDeskRelayHost ?? "", host, StringComparison.Ordinal)
                && string.Equals(RustDeskRelayKey ?? "", key, StringComparison.Ordinal))
                return false;
            RustDeskRelayHost = host;
            RustDeskRelayKey = key;
            return true;
        }

        public TerminalGrantCredentials GetTerminalCredentials()
        {
            lock (FileGate) return new TerminalGrantCredentials(TerminalKey, TerminalAgentId);
        }

        /// <summary>Take a successful enrollment's token and clear only the terminal identity
        /// pin. The held key keeps v1 blocked until the next authenticated heartbeat re-pins us.
        ///
        /// When this runs the portal has ALREADY replaced the old token. So the new one is kept in
        /// memory even if it cannot be written: going back to the old token would leave this
        /// computer holding a token the portal no longer accepts, offline and re-enrolling for
        /// good. A failed write is retried by RetryPendingTokenSave (every heartbeat) and by any
        /// later Save. Returns false while the write is still owed.</summary>
        public bool ApplyEnrollmentToken(string authToken)
        {
            lock (FileGate)
            {
                AuthToken = authToken;
                TerminalAgentId = 0;
                _tokenSavePending = true;
                try { Save(); }
                catch (Exception ex)
                {
                    Log.Warn("The new sign-in token could not be saved (it is kept in memory and the save will be retried): "
                        + RuntimeDiagnostics.DescribeException(ex));
                    return false;
                }
                _terminalSavePending = false;
                return true;
            }
        }

        /// <summary>Is a token from the portal still waiting to be written to disk?</summary>
        public bool HasPendingTokenSave()
        {
            lock (FileGate) return _tokenSavePending;
        }

        /// <summary>Write a token that could not be saved when it was issued. Quiet: a failure is
        /// logged and tried again on the next call. True when nothing is owed afterwards.</summary>
        public bool RetryPendingTokenSave()
        {
            lock (FileGate)
            {
                if (!_tokenSavePending) return true;
                try { Save(); }
                catch (Exception ex)
                {
                    Log.Warn("The new sign-in token still could not be saved (will retry on the next heartbeat): "
                        + RuntimeDiagnostics.DescribeException(ex));
                    return false;
                }
                return true;
            }
        }

        /// <summary>PURE: must state.json be created and kept readable by SYSTEM and Administrators
        /// only? Yes whenever it holds a secret: the bearer token or the terminal key. The data
        /// folder is locked too, but that lock can fail (it is reported in the heartbeat); the file's
        /// own protection must not depend on it. Test overrides hold synthetic state and keep the
        /// test user's access.</summary>
        public static bool StateFileNeedsProtection(string terminalKey, string authToken, bool testOverride)
        {
            return !testOverride && (!string.IsNullOrEmpty(terminalKey) || !string.IsNullOrEmpty(authToken));
        }

        /// <summary>Consume only the HTTPS heartbeat's terminal fields. Absent/malformed keys
        /// never erase a held key or allow v1 again. A save failure retains these authenticated
        /// credentials in memory and retries on later heartbeats, without aborting other work.
        /// The first positive integer agent_id is pinned until successful enrollment; a conflicting
        /// identity rejects the entire terminal credential update, including its key.</summary>
        public bool ApplyTerminalHeartbeat(string portalUrl, Dictionary<string, object> response)
        {
            Uri origin;
            if (!Uri.TryCreate(portalUrl, UriKind.Absolute, out origin)
                || origin.Scheme != Uri.UriSchemeHttps || response == null) return false;
            lock (FileGate)
            {
                var nextId = TerminalAgentId;
                object value;
                if (response.TryGetValue("agent_id", out value)
                    && (value is int || value is long) && Convert.ToInt64(value) > 0)
                {
                    var receivedId = Convert.ToInt64(value);
                    // Only successful enrollment can reset an established identity.
                    // Keep the held credentials intact, including the prohibition on v1 fallback.
                    if (nextId > 0 && receivedId != nextId) return false;
                    nextId = receivedId;
                }
                var nextKey = TerminalKey ?? "";
                if (response.TryGetValue("terminal_key", out value)
                    && value is string && TerminalManager.IsTerminalKey((string)value))
                    nextKey = (string)value;
                if (nextKey == (TerminalKey ?? "") && nextId == TerminalAgentId && !_terminalSavePending)
                    return false;
                TerminalKey = nextKey;
                TerminalAgentId = nextId;
                _terminalSavePending = true;
                try { Save(); }
                catch (Exception ex)
                {
                    // The key came from the authenticated portal, so it can safely verify v2.
                    // Do not roll back to an empty key and accidentally permit legacy grants.
                    Log.Warn("Terminal credentials could not be persisted (will retry next heartbeat): "
                        + RuntimeDiagnostics.DescribeException(ex));
                    return false;
                }
                _terminalSavePending = false;
                return true;
            }
        }

        /// <summary>Machine-only DACL for every key-bearing state file, including atomic staging
        /// and the previous-state backup. Pure seam so the harness need not run as SYSTEM.</summary>
        public static FileSecurity TerminalStateFileSecurity()
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[] { "S-1-5-18", "S-1-5-32-544" })
                security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),
                    FileSystemRights.FullControl, AccessControlType.Allow));
            return security;
        }

        public void Save()
        {
            lock (FileGate)
            {
                string json;
                lock (SeenJobIds)
                lock (ResultOutbox)
                    json = new JavaScriptSerializer().Serialize(this);

                Directory.CreateDirectory(Dir);
                // Test overrides contain synthetic state and retain the test user's access.
                // Production creates a protected staging file BEFORE any key bytes are written.
                var protectTerminalState = StateFileNeedsProtection(TerminalKey, AuthToken,
                    StorageDirectoryOverrideForTests != null);
                // A computer that lost its sign-in can still hold the previous enrollment credential.
                protectTerminalState |= StorageDirectoryOverrideForTests == null
                    && (!string.IsNullOrEmpty(PreviousEnrollKey) || TransferDirectoryFileId != 0);
                if (protectTerminalState)
                {
                    if (File.Exists(FilePath)) File.SetAccessControl(FilePath, TerminalStateFileSecurity());
                    if (File.Exists(BackupFilePath)) File.SetAccessControl(BackupFilePath, TerminalStateFileSecurity());
                }
                var tempPath = Path.Combine(Dir, "state.json.tmp."
                    + Guid.NewGuid().ToString("N"));
                try
                {
                    // Same-volume, write-through staging: the live state file is never opened
                    // with truncate semantics. Flush(true) pushes data before the atomic rename.
                    using (var stream = protectTerminalState
                        ? new FileStream(tempPath, FileMode.CreateNew, FileSystemRights.Write,
                            FileShare.None, 4096, FileOptions.WriteThrough, TerminalStateFileSecurity())
                        : new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write,
                            FileShare.None, 4096, FileOptions.WriteThrough))
                    using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
                    {
                        writer.Write(json);
                        writer.Flush();
                        stream.Flush(true);
                    }

                    if (File.Exists(FilePath))
                        File.Replace(tempPath, FilePath, BackupFilePath, ignoreMetadataErrors: true);
                    else
                        File.Move(tempPath, FilePath);
                    _tokenSavePending = false;   // every save writes the whole state, token included
                }
                finally
                {
                    try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
                }
            }
        }

        public bool IsEnrolled =>
            !string.IsNullOrEmpty(AgentUid) && !string.IsNullOrEmpty(AuthToken);

        /* ---------- idempotency LRU (thread-safe; callers may run on the WS thread) ---------- */

        public bool HasSeenJob(int jobId)
        {
            lock (SeenJobIds) { return SeenJobIds.Contains(jobId); }
        }

        /// <summary>
        /// Atomically claim a job id for execution. True when THIS call recorded it; false when it
        /// was already recorded. The check and the record happen under one lock, so the realtime
        /// path and the polling path can never both decide to run the same job. Persists on success.
        /// </summary>
        public bool TryMarkJobSeen(int jobId)
        {
            lock (SeenJobIds)
            {
                if (SeenJobIds.Contains(jobId)) return false;
                SeenJobIds.Add(jobId);
                while (SeenJobIds.Count > SeenJobIdCap) SeenJobIds.RemoveAt(0);
            }
            SafeSave();
            return true;
        }

        /// <summary>Record a job_id as executed; trims the LRU to its cap. Persists.</summary>
        public void MarkJobSeen(int jobId)
        {
            lock (SeenJobIds)
            {
                SeenJobIds.Remove(jobId);          // move-to-end semantics
                SeenJobIds.Add(jobId);
                while (SeenJobIds.Count > SeenJobIdCap) SeenJobIds.RemoveAt(0);
            }
            SafeSave();
        }

        /* ---------- result outbox (thread-safe) ---------- */

        public void EnqueueResult(PendingResult r)
        {
            lock (ResultOutbox)
            {
                // Replace any existing entry for the same job_id (idempotent by job_id).
                ResultOutbox.RemoveAll(x => x.JobId == r.JobId);
                ResultOutbox.Add(r);
            }
            SafeSave();
        }

        public PendingResult FindResult(int jobId)
        {
            lock (ResultOutbox) { return ResultOutbox.Find(x => x.JobId == jobId); }
        }

        public List<PendingResult> SnapshotOutbox()
        {
            lock (ResultOutbox) { return new List<PendingResult>(ResultOutbox); }
        }

        public void RemoveResult(int jobId)
        {
            lock (ResultOutbox)
            {
                if (ResultOutbox.RemoveAll(x => x.JobId == jobId) == 0) return;
            }
            SafeSave();
        }

        /* ---------- auto-update backoff (thread-safe) ---------- */

        /// <summary>
        /// Record a self-update attempt for <paramref name="version"/> at UtcNow, then
        /// persist. Called BEFORE launching msiexec so a crash-loop is bounded: the same
        /// target is suppressed by <see cref="ShouldSkipUpdateForBackoff"/> within the window.
        /// </summary>
        public void RecordUpdateAttempt(string version)
        {
            try { RecordUpdateAttempt(version, ""); } catch { }
        }

        internal void RecordUpdateAttempt(string version, string directory)
        {
            lock (FileGate)
            lock (_updateLock)
            {
                var oldVersion = LastUpdateAttemptVersion;
                var oldTime = LastUpdateAttemptAtUtc;
                var oldDirectory = LaunchedUpdateDirectory;
                var oldClock = LaunchedUpdateClockAtUtc;
                LastUpdateAttemptVersion = version ?? "";
                // Task Scheduler reports its last start to the second.
                var now = DateTime.UtcNow;
                LastUpdateAttemptAtUtc = now.AddTicks(-(now.Ticks % TimeSpan.TicksPerSecond)).ToString("o");
                LaunchedUpdateDirectory = directory;
                LaunchedUpdateClockAtUtc = "";
                try { Save(); }
                catch
                {
                    LastUpdateAttemptVersion = oldVersion;
                    LastUpdateAttemptAtUtc = oldTime;
                    LaunchedUpdateDirectory = oldDirectory;
                    LaunchedUpdateClockAtUtc = oldClock;
                    throw;
                }
            }
        }

        internal DateTime UpdateWindowStart(DateTime attempted, DateTime now)
        {
            lock (FileGate)
            lock (_updateLock)
            {
                var start = attempted;
                if (DateTime.TryParseExact(LaunchedUpdateClockAtUtc, "o", System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.RoundtripKind, out var adjusted) && adjusted.Kind == DateTimeKind.Utc && adjusted < start)
                    start = adjusted;
                if (start <= now) return start;
                // Age the wait from the corrected clock. Keep the original stamp for the receipt.
                LaunchedUpdateClockAtUtc = now.ToString("o");
                SafeSave();
                return now;
            }
        }

        internal void FinishUpdate(bool promoted, DateTime? failedInstallAt = null)
        {
            lock (FileGate)
            lock (_updateLock)
            {
                var directory = LaunchedUpdateDirectory;
                var oldSource = RepairSourceDirectory;
                var oldClock = LaunchedUpdateClockAtUtc;
                if (promoted) RepairSourceDirectory = directory;
                if (failedInstallAt.HasValue) LastFailedInstallAtUtc = failedInstallAt.Value.ToString("o");
                LaunchedUpdateDirectory = "";
                LaunchedUpdateClockAtUtc = "";
                try { Save(); }
                catch
                {
                    LaunchedUpdateDirectory = directory;
                    RepairSourceDirectory = oldSource;
                    LaunchedUpdateClockAtUtc = oldClock;
                    throw;
                }
            }
        }

        internal void ClearUnusableUpdate()
        {
            lock (FileGate)
            lock (_updateLock)
            {
                LaunchedUpdateDirectory = "";
                LaunchedUpdateClockAtUtc = "";
                try { Save(); }
                catch { Log.Warn("The cleared installer record could not be saved."); }
            }
        }

        /// <summary>
        /// A recent failed installation holds all targets. Other launches hold their own target.
        /// </summary>
        public bool ShouldSkipUpdateForBackoff(string target, TimeSpan window)
            => ShouldSkipUpdateForBackoff(target, window, DateTime.UtcNow);

        internal bool ShouldSkipUpdateForBackoff(string target, TimeSpan window, DateTime now)
        {
            lock (_updateLock)
            {
                bool Recent(string stamp)
                {
                    if (!DateTime.TryParse(stamp, null, System.Globalization.DateTimeStyles.RoundtripKind, out var value)) return false;
                    var age = now - value.ToUniversalTime();
                    return age >= -TimeSpan.FromDays(1) && age < window;
                }
                if (Recent(LastFailedInstallAtUtc)) return true;
                if (!string.Equals(LastUpdateAttemptVersion, target, StringComparison.OrdinalIgnoreCase))
                    return false;
                return Recent(LastUpdateAttemptAtUtc);
            }
        }

        /// <summary>
        /// Extend the wait after an offer ends before its installer starts.
        /// </summary>
        public void RecordVerifyFailure()
        {
            lock (_updateLock)
            {
                if (VerifyFailCount < int.MaxValue) VerifyFailCount++;
                LastVerifyFailAtUtc = DateTime.UtcNow.ToString("o");
            }
            SafeSave();
        }

        /// <summary>
        /// A confirmed installer start ends the run of failed preparations.
        /// </summary>
        public void ResetVerifyFailure()
        {
            lock (_updateLock)
            {
                if (VerifyFailCount == 0) return;
                LastVerifyFailAtUtc = "";
                VerifyFailCount = 0;
            }
            SafeSave();
        }

        /// <summary>
        /// Wait longer for each consecutive failure, up to the maximum.
        /// </summary>
        public bool ShouldSkipUpdateForVerifyBackoff(TimeSpan baseWindow, TimeSpan maxWindow)
        {
            lock (_updateLock)
            {
                if (VerifyFailCount <= 0) return false;
                if (!DateTime.TryParse(LastVerifyFailAtUtc, null,
                        System.Globalization.DateTimeStyles.RoundtripKind, out var t))
                    return false;

                // Escalate: window = baseWindow * 2^(failures-1), capped at maxWindow.
                double mult = Math.Pow(2, Math.Min(VerifyFailCount - 1, 10));
                var ticks = (long)Math.Min(baseWindow.Ticks * mult, (double)maxWindow.Ticks);
                var window = TimeSpan.FromTicks(ticks);
                var age = DateTime.UtcNow - t.ToUniversalTime();
                return age >= TimeSpan.Zero && age < window;
            }
        }

        /* ---------- RustDesk update backoff (thread-safe) ---------- */

        /// <summary>Record a RustDesk-update attempt for <paramref name="version"/> at UtcNow, then persist.</summary>
        public void RecordRustDeskUpdateAttempt(string version)
        {
            lock (_updateLock)
            {
                RustDeskUpdateAttemptVersion = version ?? "";
                RustDeskUpdateAttemptAtUtc = DateTime.UtcNow.ToString("o");
            }
            SafeSave();
        }

        /// <summary>
        /// Forget the last RustDesk-update attempt (used when an update is POSTPONED by an
        /// active remote session: nothing was touched, so a retry must not be backoff-blocked).
        /// </summary>
        public void ClearRustDeskUpdateAttempt()
        {
            lock (_updateLock)
            {
                if (RustDeskUpdateAttemptVersion.Length == 0 && RustDeskUpdateAttemptAtUtc.Length == 0) return;
                RustDeskUpdateAttemptVersion = "";
                RustDeskUpdateAttemptAtUtc = "";
            }
            SafeSave();
        }

        /// <summary>
        /// True when the SAME RustDesk target version was last attempted within
        /// <paramref name="window"/> — bounds re-download loops on a persistently failing target.
        /// </summary>
        public bool ShouldSkipRustDeskUpdate(string target, TimeSpan window)
        {
            lock (_updateLock)
            {
                if (!string.Equals(RustDeskUpdateAttemptVersion, target, StringComparison.OrdinalIgnoreCase))
                    return false;
                if (!DateTime.TryParse(RustDeskUpdateAttemptAtUtc, null,
                        System.Globalization.DateTimeStyles.RoundtripKind, out var t))
                    return false;
                return (DateTime.UtcNow - t) < window;
            }
        }

        /* ---------- self-heal (stale-binary restart) bookkeeping (thread-safe) ---------- */

        /// <summary>
        /// True when a self-update was LAUNCHED within <paramref name="grace"/>. Used to hold
        /// off self-heal so the update path's own MSI + service restart can settle before we
        /// conclude the process is genuinely stuck (avoids racing an in-flight upgrade).
        /// </summary>
        public bool RecentUpdateAttempt(TimeSpan grace)
        {
            lock (_updateLock)
            {
                if (!DateTime.TryParse(LastUpdateAttemptAtUtc, null,
                        System.Globalization.DateTimeStyles.RoundtripKind, out var t))
                    return false;
                return (DateTime.UtcNow - t) < grace;
            }
        }

        /// <summary>
        /// Record that a one-shot self-heal restart was requested for <paramref name="onDiskVersion"/>,
        /// so we never request it again for that same on-disk version (loop-safe). Persists.
        /// </summary>
        public void RecordSelfHealRestart(string onDiskVersion)
        {
            lock (_updateLock)
            {
                SelfHealRestartVersion = onDiskVersion ?? "";
                SelfHealRestartAtUtc = DateTime.UtcNow.ToString("o");
            }
            SafeSave();
        }

        /// <summary>
        /// True when a self-heal restart was already requested for this exact on-disk version,
        /// so the caller must not request another (bounds a restart loop).
        /// </summary>
        public bool AlreadySelfHealedFor(string onDiskVersion)
        {
            lock (_updateLock)
                return SelfHealRestartVersion.Length > 0 &&
                       string.Equals(SelfHealRestartVersion, onDiskVersion, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Clear the self-heal marker (the running version has caught up to the on-disk binary),
        /// so a FUTURE update that lands the same way gets a fresh single self-restart. Persists
        /// only when something actually changed.
        /// </summary>
        public void ClearSelfHealMarker()
        {
            lock (_updateLock)
            {
                if (SelfHealRestartVersion.Length == 0 && SelfHealRestartAtUtc.Length == 0) return;
                SelfHealRestartVersion = "";
                SelfHealRestartAtUtc = "";
            }
            SafeSave();
        }

        internal void AcknowledgeInstallerFailure(string digest)
        {
            lock (FileGate)
            {
                if (string.IsNullOrEmpty(digest) || FailedInstallerSha256 != digest) return;
                FailedInstallerSha256 = "";
                SafeSave();
            }
        }

        private void SafeSave()
        {
            try { Save(); } catch { /* persistence is best-effort; never crash the loop */ }
        }

        public ModuleStatus[] ModuleStates { get; set; } = Array.Empty<ModuleStatus>();
        internal ModuleFetcher ActiveModuleFetcher { get; set; }
        public ModuleStatus[] PendingModules { get; set; } = Array.Empty<ModuleStatus>();
        public long LastModulePlanChangeTicks { get; set; }
        internal void SaveModules(ModuleStatus[] current, ModuleStatus[] pending, long lastChange)
        {
            lock (FileGate) { ModuleStates = current; PendingModules = pending; LastModulePlanChangeTicks = lastChange; Save(); }
        }
    }
}
