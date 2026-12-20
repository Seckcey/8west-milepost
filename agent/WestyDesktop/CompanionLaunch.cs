using System;

namespace EightWest.Desktop
{
    public enum FailureScope { Temporary, Task, Pairing }
    public enum Resume { None, SignIn, Reconnect }

    // Every successful automatic connection counts towards the rolling hour.
    // A click resets the failure delays without changing that count.
    public sealed class ReconnectSchedule
    {
        private static readonly int[] Delays = { 5, 15, 30, 60, 120, 300, 300, 300, 300, 300 };
        private int failures;
        private long retryAt;
        private long? lastSuccess, previousSuccess;
        public bool Exhausted => failures > Delays.Length;
        private bool CanRetry(long nowMs) => !Exhausted
            && (!lastSuccess.HasValue || nowMs - lastSuccess.Value >= 600000)
            && (!previousSuccess.HasValue || nowMs - previousSuccess.Value >= 3600000);
        public bool Due(long nowMs) => CanRetry(nowMs) && nowMs >= retryAt;
        public string RetryStatus(long nowMs) => CanRetry(nowMs) ? "reconnecting" : "reconnect_failed";
        public void Failed(long nowMs)
        {
            if (Exhausted) return;
            if (failures < Delays.Length) retryAt = nowMs + Delays[failures] * 1000;
            failures++;
        }
        public void ResetFailures() { failures = 0; retryAt = 0; }
        public void Connected(long nowMs)
        {
            ResetFailures();
            previousSuccess = lastSuccess;
            lastSuccess = nowMs;
        }
    }

    // One slow or failed check is not a lost connection. Computer work pauses only after
    // several checks in a row went unanswered, with no confirmed answer between them.
    public sealed class ConnectionHealth
    {
        public const int MissLimit = 3;
        private int misses;
        public int Misses => misses;
        public void Confirmed() { misses = 0; }
        // True once the misses in a row reach the limit: treat the connection as interrupted.
        public bool Missed() { if (misses < MissLimit) misses++; return misses >= MissLimit; }
    }

    // Each launch (manual, --show or the --background logon start) makes one ordinary
    // Connect through the agent broker, bound only by the person's own signed-in portal
    // session. Launching never consents to a task.
    public static class CompanionLaunch
    {
        public static Resume ResumeAfter(string reason, bool wasPaired, bool connectFailed, Exception error = null)
        {
            switch (reason)
            {
                case "pairing_expired": case "expired": case "session_expired":
                    return wasPaired ? Resume.Reconnect : Resume.SignIn;
                case "broker_unavailable": case "pairing_agent_unavailable": case "pairing_unavailable":
                case "pairing_backend_unavailable": case "pairing_timeout":
                    return connectFailed ? Resume.Reconnect : Resume.None;
                default:
                    return connectFailed && TemporaryConnectionFailure(error) ? Resume.Reconnect : Resume.None;
            }
        }

        public static bool RefreshSignIn(Resume pending, bool connected, bool paired, long pageAgeMs)
            => connected ? !paired && pageAgeMs > 240000 : pending == Resume.SignIn;

        // A task reply can also revoke the pairing. Its own expiry is not a
        // reason to reconnect, and an old reply cannot revoke a new pairing.
        public static bool RejectsCurrentPairing(string reason, string expected, string current)
            => expected != null && expected == current && EndsPairing(reason)
                && ResumeAfter(reason, true, false) == Resume.None;

        public static string ConnectButton(Resume pending)
            => pending == Resume.SignIn ? "Sign in to Westy" : "Reconnect Westy";

        // Only deliberate native controls pause new requests. Server task Stop
        // still ends its grant, without turning a completed/refused task into a
        // persistent device-wide pause. Windows/session loss cancels local work.
        public static bool PausesNewWork(string reason)
            => reason == "native_stop";

        // In the menu of the tray icon. It stops what Westy does here and nothing else, so it says so: a Frontera session has its own Stop.
        // The Agent also knows this menu by these words when it closes Westy for an update, see CompanionUpdateTray.StopNames.
        internal const string StopWesty = "Stop Westy computer control";
        public static bool ReportsNativeStop(string reason)
            => reason != "stopped" && reason != "task_expired";
        public static bool StopsAllWork(string reason)
            => PausesNewWork(reason) || reason == "desktop_locked" || reason == "session_unavailable"
                || reason == "connection_lost" || reason == "companion_closed" || reason == "chat_unavailable";

        // A task-bound reply refused because the server's current task changed, or
        // Windows leaving the default desktop, ends only that task,
        // with the Stop the lease and the desktop checks already use. Not login loss.
        public static string TaskEndReason(Exception error)
            => !(error is InvalidOperationException) ? null
                : error.Message == "task_changed" ? "session_unavailable"
                : error.Message == "desktop_locked" ? "desktop_locked" : null;

        // WebView2 ProcessFailedKind name -> chat recovery. WebView2 recreates GPU,
        // utility and helper processes itself, and a frame renderer never holds the
        // top-level chat. A main-frame renderer that exited or stopped responding
        // reopens the fixed workspace. Only a browser-process exit, or a kind not
        // known here, closes the chat and its pairing.
        public static string ChatProcessFailure(string kind)
        {
            switch (kind)
            {
                case "GpuProcessExited": case "UtilityProcessExited": case "SandboxHelperProcessExited":
                case "PpapiPluginProcessExited": case "PpapiBrokerProcessExited": case "FrameRenderProcessExited":
                    return "recovered";
                case "RenderProcessExited": case "RenderProcessUnresponsive":
                    return "reopen";
                default:
                    return "close";
            }
        }

        public static bool TemporaryConnectionFailure(Exception error)
            => error is System.IO.IOException || error is System.Net.Http.HttpRequestException
                || error is System.Threading.Tasks.TaskCanceledException
                || error is InvalidOperationException && error.Message == "desktop_clock_invalid";

        // Only the loss of the pairing itself ends the connection: its authority, its lifetime,
        // or the integrity of what the server sent. The person then reconnects and signs in again.
        public static bool EndsPairing(string reason)
        {
            switch (reason)
            {
                case "unauthorized": case "revoked": case "expired": case "session_expired": case "pairing_expired":
                case "actor_unavailable": case "device_reassigned": case "device_unavailable": case "tenant_mismatch":
                // The customer link the sign-in rests on is gone or changed: only a new sign-in can help.
                case "customer_unavailable": case "customer_access_changed":
                case "unsupported_platform": case "native_pairing_changed": case "connection_lease_invalid":
                case "invalid_response": case "redirect_refused": case "response_too_large":
                    return true;
                default:
                    return false;
            }
        }

        // How far a failed request reaches. Authority stays on the server either way; this decides
        // only what the Companion does next. A refusal is one short server reason word, and any
        // refusal that does not end the pairing ends at most the task it was sent for: a policy
        // or preference refusal, a busy computer, or a sign-in service that could not be read.
        // An error that is neither temporary nor a refusal still ends the pairing, as before.
        public static FailureScope Scope(Exception error)
        {
            if (TemporaryConnectionFailure(error)) return FailureScope.Temporary;
            return error is InvalidOperationException && error.Message != null
                && System.Text.RegularExpressions.Regex.IsMatch(error.Message, @"\A[a-z][a-z0-9_]{0,79}\z")
                && !EndsPairing(error.Message) ? FailureScope.Task : FailureScope.Pairing;
        }

        // The five-second connection check may be refused this many times in a row (two minutes)
        // before the connection ends. A refusal that clears sooner never asks for a new sign-in.
        public const int RefusedChecksBeforeDisconnect = 24;

        public static string IdleStatus(bool paired, bool interrupted, bool paused, string commands, bool afterLapse = false)
        {
            if (interrupted) return "Connection interrupted. Westy is checking the connection. Existing work will not be retried.";
            if (!paired && afterLapse) return "Westy was disconnected for a while, so it needs you to sign in again.";
            if (!paired) return "Waiting for sign-in to finish in this Westy window.";
            if (paused) return "Computer work is paused. Choose Resume computer checks to allow new requested work.";
            if (commands == "unavailable") return "Connected to your support account. Computer commands are temporarily unavailable; Westy is checking again.";
            if (commands != "ready") return "Connected to your support account. Checking computer tools…";
            return "Connected to your support account. Computer tools are ready for your requests.";
        }

        // Safeharbor's page after Sign out in this window. Sign-out revokes the pairing, so the next
        // poll or connection check disconnects within seconds; the page stays on screen so the
        // person can read it, with Reconnect beside it. Only a loss of the pairing's authority keeps
        // it: a failed reconnect or a chat that could not open still reports its own reason.
        public const string SignedOutPath = "/portal/signed-out.php";
        public const string SignedOutMessage = "You signed out of Westy. Choose Reconnect Westy to sign in again. Computer control is off.";
        public const string SignedOutTooltip = "Westy Companion - signed out";

        public static bool ShowsSignedOutPage(string pageUrl, string portalUrl)
        {
            var origin = DesktopContract.Origin(portalUrl);
            return origin != "" && DesktopContract.Origin(pageUrl) == origin
                && Uri.TryCreate(pageUrl, UriKind.Absolute, out var page) && page.AbsolutePath == SignedOutPath;
        }

        internal static bool ClearSignedOutProfile(string portalUrl, string page, string currentPage,
            int? cookieCount, bool current, bool exiting)
            => current && !exiting && cookieCount == 0 && page == currentPage && ShowsSignedOutPage(page, portalUrl);

        public static bool KeepsSignedOutPage(string reason, string pageUrl, string portalUrl)
        {
            switch (reason)
            {
                case "revoked": case "unauthorized": case "expired": case "session_expired": case "pairing_expired":
                    return ShowsSignedOutPage(pageUrl, portalUrl);
                default:
                    return false;
            }
        }

        public const string IdentityRefusalMessage = "Westy could not verify this Windows session. Open Milepost - Westy normally from Start, without Run as administrator. If it still cannot open, contact your support team.";

        public static bool TryParse(string[] args, out bool show)
        {
            show = false;
            if (args == null) return false;
            if (args.Length == 0) { show = true; return true; }
            if (args.Length != 1) return false;
            if (args[0] == "--show") { show = true; return true; }
            return args[0] == "--background";
        }

        public static string ConnectionMessage(string reason)
        {
            switch (reason)
            {
                case "reconnecting":
                    return "Westy lost its connection and is reconnecting. Nothing will be repeated.";
                case "reconnect_failed":
                    return "Westy couldn't reconnect. Check your internet connection, then choose Reconnect Westy. Computer control is off; nothing will be repeated.";
                case "sign_in_needed":
                    return "Sign in to use Westy on this computer.";
                case "connection_lease_invalid":
                    return "Westy's connection check failed. Choose Reconnect Westy to continue. Computer control is off; nothing will be repeated.";
                case "pairing_expired": case "session_expired": case "expired":
                    return "Your computer connection expired. Reconnect Westy to continue. Computer control is off.";
                case "revoked": case "unauthorized": case "actor_unavailable": case "device_reassigned":
                    return "This computer connection is no longer authorized. Reconnect and sign in again. Computer control is off.";
                case "broker_unavailable":
                case "pairing_agent_unavailable":
                    return "The Milepost service is unavailable. Ask your support team to check the agent, then try again.";
                case "pairing_identity_unavailable":
                    return "Westy could not verify your Windows sign-in. Contact your support team. Computer control is off.";
                case "pairing_unavailable":
                    return "The Milepost service did not complete this computer connection. Reconnect, or ask your support team to check the agent. Computer control is off.";
                case "pairing_backend_unavailable":
                    return "The Milepost service could not connect Westy to the server. Reconnect, or contact your support team. Computer control is off.";
                case "pairing_timeout":
                    return "This computer connection timed out. Reconnect Westy to try again. Computer control is off; interrupted actions will not repeat.";
                case "peer_signature": case "peer_publisher": case "peer_path": case "peer_session":
                case "peer_unreadable": case "peer_file": case "peer_reparse": case "broker_unverified": case "peer_service":
                case "pairing_invalid": case "invalid_response":
                    return "Westy could not verify this computer connection. Contact your support team.";
                case "capability_disabled": case "policy_unavailable": case "needs_setup":
                    return "Your organization has not enabled this connection. Contact your support team.";
                case "webview_unavailable":
                    return "Westy's chat could not open. Ask your support team to check Microsoft Edge WebView2, then reconnect.";
                default:
                    return "Westy could not connect. Check your internet connection, then reconnect. Computer control is off; interrupted actions will not repeat.";
            }
        }
    }
}
