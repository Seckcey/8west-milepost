using System;
using System.IO;
using System.Linq;

namespace EightWest.Desktop
{
    // Content-free, bounded local diagnostics. Never log URLs, bodies, auth,
    // window titles, exception messages/stacks, commands or typed text.
    internal static class CompanionDiagnostics
    {
        private static readonly object sync = new object();
        public static string DisconnectClass(string reason)
        {
            switch (reason)
            {
                case "pairing_expired": case "expired": case "session_expired":
                    return "expired";
                case "revoked": case "unauthorized": case "actor_unavailable": case "device_reassigned":
                case "device_unavailable": case "tenant_mismatch": case "customer_unavailable": case "customer_access_changed":
                    return "revoked";
                case "connection_lease_invalid":
                    return "lease_refused";
                default:
                    return "ended";
            }
        }

        internal static string Format(string operation, string reason, string task = null, Exception error = null, int status = 0, long? ageSeconds = null)
        {
            var operations = new[] { "poll", "lease", "connection", "connect", "activate", "result", "stop", "cua", "cua_ready", "cua_result" };
            var reasons = new[] { "http_failure", "connection_interrupted", "action_interrupted", "task_stopped", "disconnected", "recovered", "cleanup_unconfirmed", "runtime_unavailable",
                "missed", "refused", "read_failed", "hold_unsupported", "expired", "revoked", "lease_refused", "ended",
                "reconnecting", "reconnected", "reconnect_failed", "sign_in_needed" };
            return DateTime.UtcNow.ToString("O") + " operation=" + (operations.Contains(operation) ? operation : "other")
                + " reason=" + (reasons.Contains(reason) ? reason : "unclassified")
                + (ageSeconds >= 0 ? " age_s=" + ageSeconds.Value.ToString(System.Globalization.CultureInfo.InvariantCulture) : "")
                + (DesktopContract.IsId(task) ? " task=" + task : "")
                + (status >= 100 && status <= 599 ? " http_status=" + status : "")
                + (error == null ? "" : " exception=" + error.GetType().Name + " hresult=" + error.HResult.ToString("X8"));
        }

        internal static void Record(string operation, string reason, string task = null, Exception error = null, int status = 0, long? ageSeconds = null)
        {
            try
            {
                var line = Format(operation, reason, task, error, status, ageSeconds);
                lock (sync)
                {
                    var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "8WestIT", "Westy");
                    Directory.CreateDirectory(directory);
                    var path = Path.Combine(directory, "companion.log");
                    if (File.Exists(path) && new FileInfo(path).Length > 256 * 1024) File.WriteAllText(path, "");
                    File.AppendAllText(path, line + Environment.NewLine);
                }
            }
            catch { /* Diagnostics must never stop a task. */ }
        }

    }
}
