using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    public class JobResult
    {
        public bool Success;
        public int ExitCode;
        public string Output = "";
    }

    /// <summary>Executes a queued job on the local machine (runs as the service account = SYSTEM).</summary>
    public static class JobRunner
    {
        /// <summary>
        /// Process-wide single-flight gate. BOTH the real-time push path
        /// (<see cref="RealtimeClient"/>) and the polling path (<c>Worker.DrainJobs</c>)
        /// acquire this before running a job, so a SYSTEM shell from one path can never
        /// overlap one from the other on the same machine (Phase 1 review hardening).
        /// </summary>
        public static readonly SemaphoreSlim ExecGate = new SemaphoreSlim(1, 1);
        internal const int ExecutionTimeoutMilliseconds = 5 * 60 * 1000;

        internal static JobResult TimedOut(string output) => new JobResult {
            Success = false, ExitCode = -2, Output = output + "\n[timed out after 5 minutes]"
        };

        public static JobResult Execute(string type, string payload)
            => Execute(type, payload, RecycleCleanup.Run, RunPowerShell);

        internal static JobResult Execute(string type, string payload, long? receivedAt, WaitHandle stop = null)
            => Execute(type, payload, RecycleCleanup.Run, RunPowerShell, receivedAt, stop);

        internal static JobResult Execute(string type, string payload, Func<char, JobResult> runCleanup,
            Func<string, JobResult> runPowerShell, long? receivedAt = null, WaitHandle stop = null)
        {
            switch ((type ?? "").ToLowerInvariant())
            {
                case "powershell":
                    if (RecycleCleanup.TryMatch(payload, out char letter)) return runCleanup(letter);
                    return runPowerShell(payload);
                case "cmd":        return RunShell("cmd.exe", "/Q /C \"" + EscapeForCmd(payload) + "\"", null);
                case "restart":    return Restart(payload, receivedAt, stop);
                case "message":    return ShowMessage(payload);
                // LAN discovery (Phase 5): payload = the target MAC (any common form).
                // lan_scan is NOT here — it needs the API/state, so it lives in Worker.DrainJobs.
                case "wol_send":   return Wol.Send(payload);
                default:           return new JobResult { Success = false, ExitCode = -1, Output = "Unknown job type: " + type };
            }
        }

        /// <summary>
        /// Run a PowerShell job payload through the FULL script parser. The old
        /// "-Command -" stdin mode executes statements as they stream in and silently drops
        /// everything after certain multi-line constructs (observed in production 2026-09-01:
        /// output after a try/catch block never arrived, exit code stayed 0). -EncodedCommand
        /// parses the entire script up front, so try/catch, here-strings, and functions behave
        /// exactly as they do in -File. Scripts too large for a command line (~32k process
        /// limit) spill to a temp .ps1 under the job scratch dir and run with -File instead.
        /// </summary>
        private static JobResult RunPowerShell(string payload)
        {
            const string baseArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass ";
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(payload ?? ""));
            // EncodedCommand doubles+ the byte count; keep well under the 32k CreateProcess limit.
            if (encoded.Length <= 24000)
                return RunShell("powershell.exe", baseArgs + "-EncodedCommand " + encoded, null);

            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "8WestIT", "Agent", "jobs");
            var file = Path.Combine(dir, "job-" + Guid.NewGuid().ToString("N") + ".ps1");
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(file, payload ?? "", new UTF8Encoding(true));
                return RunShell("powershell.exe", baseArgs + "-File \"" + file + "\"", null);
            }
            finally
            {
                try { if (File.Exists(file)) File.Delete(file); } catch { /* next run's overwrite is harmless */ }
            }
        }

        private static JobResult RunShell(string exe, string args, string stdin)
        {
            if (exe == "shutdown.exe" && ShutdownForTests != null) return ShutdownForTests(args);
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = stdin != null,
                CreateNoWindow = true,
            };
            var sb = new StringBuilder();
            var outputGate = new object();
            try
            {
                using (var p = new Process { StartInfo = psi })
                {
                    // stdout/stderr callbacks run independently. They used to mutate the same
                    // StringBuilder concurrently; an exception on that framework callback can
                    // terminate a .NET Framework service process. Serialize and contain both.
                    p.OutputDataReceived += (s, e) => SafeAppend(sb, outputGate, e.Data);
                    p.ErrorDataReceived  += (s, e) => SafeAppend(sb, outputGate, e.Data);
                    p.Start();
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();
                    if (stdin != null)
                    {
                        p.StandardInput.Write(payloadOrEmpty(stdin));
                        p.StandardInput.Close();
                    }
                    if (!p.WaitForExit(ExecutionTimeoutMilliseconds))
                    {
                        try { p.Kill(); } catch { }
                        return TimedOut(Snapshot(sb, outputGate));
                    }
                    p.WaitForExit(); // flush async buffers
                    return new JobResult { Success = p.ExitCode == 0, ExitCode = p.ExitCode,
                        Output = Snapshot(sb, outputGate) };
                }
            }
            catch (Exception ex)
            {
                return new JobResult { Success = false, ExitCode = -3,
                    Output = Snapshot(sb, outputGate) + "\n" + RuntimeDiagnostics.DescribeException(ex) };
            }
        }

        private static void SafeAppend(StringBuilder sb, object gate, string line)
        {
            if (line == null) return;
            try { lock (gate) sb.AppendLine(line); } catch { }
        }

        private static string Snapshot(StringBuilder sb, object gate)
        {
            try { lock (gate) return sb.ToString(); } catch { return ""; }
        }

        private static string payloadOrEmpty(string s) => s ?? "";

        public class RestartPlan
        {
            public int WarningSeconds = 30;
            public string Comment = "8 West IT scheduled restart";
            internal string Refusal;
            internal DateTime? Deadline;
            internal int MaxWaitSeconds;
        }

        // JavaScriptSerializer also accepts unquoted keys, single quotes and non-JSON numbers.
        private static readonly Regex JsonToken = new Regex(
            @"\G(?:[ \t\r\n{}\[\],:]+|""(?:[^""\\\x00-\x1f]|\\(?:[""\\/bfnrt]|u[0-9a-fA-F]{4}))*""|"
            + @"(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)(?=[ \t\r\n]*[,}\]]))");

        public static RestartPlan ParseRestartPlan(string payload)
        {
            var plan = new RestartPlan();
            if (string.IsNullOrWhiteSpace(payload)) return plan;
            plan.Refusal = "The restart request is unreadable.";
            try
            {
                var d = new JavaScriptSerializer().DeserializeObject(payload) as Dictionary<string, object>;
                if (d == null) return plan;
                for (int i = 0; i < payload.Length;)
                {
                    var token = JsonToken.Match(payload, i);
                    if (!token.Success) return plan;
                    i += token.Length;
                }
                if (d.ContainsKey("patch_rollout_target_id"))
                {
                    plan.Refusal = "The restart deadline is missing or unreadable.";
                    if (!d.TryGetValue("not_after_utc", out var raw) || !(raw is string utc)
                        || utc.EndsWith(".Z", StringComparison.Ordinal)
                        || !DateTime.TryParseExact(utc, new[] { "yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'" },
                            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                            out var deadline)) return plan;
                    plan.Refusal = "The wait limit is missing or unreadable.";
                    if (!d.TryGetValue("max_wait_seconds", out var limit) || !(limit is int seconds)
                        || seconds < 1 || seconds > 86400) return plan;
                    plan.Refusal = "The restart warning is unreadable.";
                    if (d.TryGetValue("warning_seconds", out var warning) && !(warning is int)) return plan;
                    plan.Deadline = deadline;
                    plan.MaxWaitSeconds = seconds;
                }
                plan.Refusal = null;
                if (d.ContainsKey("warning_seconds"))
                    plan.WarningSeconds = Math.Max(30, Math.Min(900, Convert.ToInt32(d["warning_seconds"])));
                if (d.ContainsKey("comment"))
                {
                    var clean = new string((Convert.ToString(d["comment"]) ?? "")
                        .Where(ch => !char.IsControl(ch) && ch != '"' && ch != '\\').ToArray()).Trim();
                    if (clean.Length > 0) plan.Comment = clean.Substring(0, Math.Min(120, clean.Length));
                }
            }
            catch { /* Preserve legacy warning defaults without losing a refusal. */ }
            return plan;
        }

        internal static Func<string, JobResult> ShutdownForTests;
        internal static Func<string, JobResult> WarnForTests;
        internal static Action<int> DelayForTests;
        internal static Func<DateTime> UtcNowForTests;
        internal static Func<long> TicksForTests;
        private static DateTime UtcNow => UtcNowForTests?.Invoke() ?? DateTime.UtcNow;

        [DllImport("kernel32.dll")] private static extern ulong GetTickCount64();
        internal static long? ReceiptTime()
        {
            // Uptime includes sleep. Never substitute wall time for a missing reading.
            try { return TicksForTests?.Invoke() ?? (long)GetTickCount64(); }
            catch { return null; }
        }

        private static JobResult RefuseRestart(string reason)
        {
            var output = "Restart not run: " + reason;
            Log.Warn(output);
            return new JobResult { Success = false, ExitCode = 75, Output = output };
        }

        private static JobResult Shutdown(RestartPlan plan, int delay)
        {
            var args = "/r /t " + delay + " /d p:2:17 /c \"" + plan.Comment + "\"";
            var result = RunShell("shutdown.exe", args, null);
            if (result.Success) result.Output = "Restart scheduled in " + delay + " seconds.";
            return result;
        }

        // Windows owns the final 30 seconds. Only the earlier warning can be withdrawn.
        private static JobResult RolloutCountdown(RestartPlan plan, long started, WaitHandle stop)
        {
            const int windowsSeconds = 30;
            const string stopped = "The agent stopped during the warning.";
            var hold = (plan.WarningSeconds - windowsSeconds) * 1000L;
            bool TooLate() => plan.Deadline.Value - UtcNow < TimeSpan.FromSeconds(windowsSeconds);
            if (stop?.WaitOne(0) == true) return RefuseRestart(stopped);
            if (hold > 0)
            {
                var message = "Restart in " + plan.WarningSeconds + " seconds. " + plan.Comment;
                if (!ShowMessage(message, plan.WarningSeconds).Success)
                    Log.Warn("The early restart notice could not be shown.");
                long previous = started;
                while (true)
                {
                    if (stop?.WaitOne(0) == true) return RefuseRestart(stopped);
                    var current = ReceiptTime();
                    if (!current.HasValue || current < previous) return RefuseRestart("The wait time is unknown.");
                    previous = current.Value;
                    if (TooLate()) return RefuseRestart("The warning would end after the deadline.");
                    var elapsed = previous - started;
                    if (elapsed > hold + 30000) return RefuseRestart("The warning ran too long.");
                    if (elapsed >= hold) break;
                    int step = (int)Math.Min(1000, hold - elapsed);
                    if (DelayForTests != null) DelayForTests(step);
                    else if (stop != null) stop.WaitOne(step);
                    else Thread.Sleep(step);
                }
            }
            if (TooLate()) return RefuseRestart("The warning would end after the deadline.");
            if (stop?.WaitOne(0) == true) return RefuseRestart(stopped);
            return Shutdown(plan, windowsSeconds);
        }

        private static JobResult Restart(string payload, long? receivedAt, WaitHandle stop)
        {
            var plan = ParseRestartPlan(payload);
            if (plan.Refusal != null) return RefuseRestart(plan.Refusal);
            if (plan.Deadline.HasValue)
            {
                var now = ReceiptTime();
                if (!receivedAt.HasValue || !now.HasValue || receivedAt < 0 || now < receivedAt)
                    return RefuseRestart("The wait time is unknown.");
                if (now - receivedAt > plan.MaxWaitSeconds * 1000L)
                    return RefuseRestart("The wait limit was exceeded.");
                if (plan.Deadline.Value - UtcNow < TimeSpan.FromSeconds(plan.WarningSeconds))
                    return RefuseRestart("The warning would end after the deadline.");
                return RolloutCountdown(plan, now.Value, stop);
            }
            return Shutdown(plan, plan.WarningSeconds);
        }

        private static JobResult ShowMessage(string msg, int timeout = 0)
        {
            // msg.exe shows a message box to the active console user.
            try
            {
                if (WarnForTests != null) return WarnForTests(msg);
                var options = timeout > 0 ? "* /time:" + timeout + " " : "* ";
                Process.Start(new ProcessStartInfo("msg.exe", options + EscapeForCmd(msg))
                { UseShellExecute = false, CreateNoWindow = true });
                return new JobResult { Success = true, ExitCode = 0, Output = "Message sent." };
            }
            catch (Exception ex)
            {
                return new JobResult { Success = false, ExitCode = -1,
                    Output = RuntimeDiagnostics.DescribeException(ex) };
            }
        }

        private static string EscapeForCmd(string s) => (s ?? "").Replace("\"", "\\\"");
    }
}
