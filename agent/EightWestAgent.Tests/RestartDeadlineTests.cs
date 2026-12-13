using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace EightWest.Agent.Tests
{
    internal static class RestartDeadlineTests
    {
        private const string Tagged = "{\"patch_rollout_target_id\":null,";
        private const string Deadline = "\"not_after_utc\":\"2030-01-01T00:01:00Z\"";
        private const string Budget = "\"max_wait_seconds\":60";
        private const string Valid = Tagged + Deadline + "," + Budget + "}";
        private const string LongWarning = Tagged + "\"warning_seconds\":300,\"not_after_utc\":\"2030-01-01T00:05:00Z\"," + Budget + "}";
        private static readonly DateTime Start = new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        private const string Scheduled30 = "Restart scheduled in 30 seconds.";
        private const string TooLate = "Restart not run: The warning would end after the deadline.";
        private const string Stopped = "Restart not run: The agent stopped during the warning.";

        internal static void Run(Action<bool, string> check)
        {
            var calls = new List<string>();
            var original = JobRunner.ShutdownForTests;
            var originalWarning = JobRunner.WarnForTests;
            var originalLog = Log.SinkForTests;
            var log = new List<string>();
            Log.SinkForTests = (level, message) => { if (level == "WARN") log.Add(message); };
            var now = Start;
            long ticks = 90000;
            var warnings = new List<string>();
            var unsafeCall = false;
            JobRunner.UtcNowForTests = () => now;
            JobRunner.TicksForTests = () => ticks;
            JobRunner.ShutdownForTests = args => {
                unsafeCall |= args.Contains("/a") || args.Contains("/t 0");
                calls.Add(args);
                return new JobResult { Success = true };
            };
            JobRunner.WarnForTests = args => { warnings.Add(args); return new JobResult { Success = true }; };
            JobRunner.DelayForTests = ms => { ticks += ms; now = now.AddMilliseconds(ms); };
            try
            {
                foreach (var body in new[] { null, "", " \t\r\n", "{}", "{\"max_wait_seconds\":0}", "{\"warning_seconds\":88}",
                    "{\"nested\":{\"patch_rollout_target_id\":1},\"list\":[true,null,-1.2e3]}" })
                {
                    calls.Clear();
                    var result = JobRunner.Execute("restart", body);
                    var warning = body?.Contains("warning_seconds") == true ? 88 : 30;
                    check(result.Success && result.Output == "Restart scheduled in " + warning + " seconds."
                        && calls.Count == 1 && calls[0] == Arguments(warning),
                        "personal restart keeps its warning without receipt time");
                }
                foreach (var body in new[] { "broken PRIVATE", "null", "[]", "42", "\"string\"",
                    "{bad:1}", "{'bad':1}", "{\"a\":01}", "{\"a\":NaN}", "{} trailing",
                    Tagged + Deadline + "}", Tagged + Budget + "}", Valid })
                {
                    calls.Clear();
                    var result = JobRunner.Execute("restart", body);
                    check(Refused(result) && calls.Count == 0, "damaged payload or unknown wait refuses without shutdown");
                }
                check(log.Contains("Restart not run: The restart request is unreadable.")
                    && !log.Exists(line => line.Contains("PRIVATE")), "malformed request is logged without payload text");
                void Reject(string body, long received = 90000)
                {
                    calls.Clear();
                    check(Refused(JobRunner.Execute("restart", body, received)) && calls.Count == 0,
                        "refuse invalid or late rollout without shutdown: " + body);
                }
                Reject(Tagged + Deadline + "}");
                Reject(Tagged + Budget + "}");
                foreach (var value in new[] { "null", "true", "\"PRIVATE\"", "[]", "{}", "1.5", "2147483648" })
                    Reject(Valid.Replace("{", "{\"warning_seconds\":" + value + ","));
                foreach (var value in new[] { "0", "-1", "86401", "1.0", "1e2", "\"60\"", "true", "null", "[]", "01", "+1" })
                    Reject(Valid.Replace(":60}", ":" + value + "}"));
                foreach (var value in new[] { "PRIVATE", "2030-01-01", "2030-01-01 00:01:00Z", "2030-01-01T00:01:00",
                    "2030-01-01T00:01:00+00:00", "2030-01-01T00:01:00z", "2030-02-30T00:01:00Z", "2030-01-01T00:01:00.Z" })
                    Reject(Valid.Replace("2030-01-01T00:01:00Z", value));
                Reject(Valid, -1);
                Reject(Valid, ticks + 1);
                JobRunner.TicksForTests = () => throw new InvalidOperationException();
                Reject(Valid);
                JobRunner.TicksForTests = () => ticks;
                Reject(Valid, ticks - 60001);
                check(log.Contains("Restart not run: The wait limit was exceeded."), "gate refusal is logged");
                Reject(Valid.Replace(":60}", ":1}"), ticks - 1001);
                Reject(Valid.Replace("{", "{\"warning_seconds\":61,"));
                now = now.AddSeconds(30).AddTicks(1);
                Reject(Valid);
                now = now.AddTicks(-1);
                check(warnings.Count == 0, "no rollout warning for a personal or refused restart");
                var immediate = JobRunner.Execute("restart", Valid, ticks - 60000);
                check(immediate.Success && immediate.Output == "Restart scheduled in 30 seconds." && calls.Count == 1
                    && warnings.Count == 0 && ticks == 90000 && calls[0] == Arguments(30),
                    "DefaultWarning: exact wait and deadline, one Windows countdown without delay or notice");
                now = Start.AddSeconds(30);
                foreach (bool realtime in new[] { false, true })
                {
                    calls.Clear();
                    Delivery(check, realtime, Valid, TooLate, stop => now = now.AddTicks(1));
                    now = now.AddTicks(-1);
                    Delivery(check, realtime, Valid, "Restart not run: The wait limit was exceeded.", stop => ticks += 60001);
                    check(calls.Count == 0, "neither gate refusal launches shutdown");
                }
                ticks = 86400000;
                var longest = Valid.Replace(":60}", ":86400}").Replace("00Z", "00.123Z");
                check(JobRunner.Execute("restart", longest, 0).Success && calls.Count == 1,
                    "fractional UTC and the inclusive maximum wait are accepted");
                HoldAndHandoff(check, calls, warnings, log);
                DeliveryCases(check, calls, warnings);
                StopCases(check, calls, warnings);
                RealTickAndStop(check, calls);
                check(!unsafeCall, "every shutdown invocation excludes abort and zero timeout");
            }
            finally
            {
                JobRunner.ShutdownForTests = original;
                JobRunner.WarnForTests = originalWarning;
                Log.SinkForTests = originalLog;
                JobRunner.DelayForTests = null;
                JobRunner.UtcNowForTests = null;
                JobRunner.TicksForTests = null;
            }
        }

        private static void RealTickAndStop(Action<bool, string> check, List<string> calls)
        {
            JobRunner.TicksForTests = null;
            JobRunner.DelayForTests = null;
            JobRunner.UtcNowForTests = () => Start;
            var first = JobRunner.ReceiptTime();
            var second = JobRunner.ReceiptTime();
            check(first > 0 && second >= first, "Windows uptime is positive and non-decreasing");

            calls.Clear();
            using (var notice = new ManualResetEvent(false))
            using (var stop = new ManualResetEvent(false))
            {
                JobRunner.WarnForTests = message => { notice.Set(); return new JobResult { Success = true }; };
                var stopper = new Thread(() => {
                    if (!notice.WaitOne(2000)) return;
                    Thread.Sleep(75);
                    stop.Set();
                });
                var body = Valid.Replace("{", "{\"warning_seconds\":31,");
                stopper.Start();
                try
                {
                    var timer = System.Diagnostics.Stopwatch.StartNew();
                    var result = JobRunner.Execute("restart", body, JobRunner.ReceiptTime(), stop);
                    timer.Stop();
                    check(Refused(result) && result.Output == Stopped && calls.Count == 0 && stop.WaitOne(0)
                        && timer.ElapsedMilliseconds >= 50 && timer.ElapsedMilliseconds < 1000,
                        "another thread interrupts the real one-second hold before Windows hand-off");
                }
                finally { stopper.Join(); }
            }
        }

        private static void HoldAndHandoff(Action<bool, string> check, List<string> calls, List<string> warnings, List<string> log)
        {
            var now = Start;
            long ticks = 0;
            int steps = 0;
            bool bounded = true;
            JobRunner.UtcNowForTests = () => now;
            JobRunner.TicksForTests = () => ticks;
            JobResult Run(Action<int> delay, string payload = LongWarning)
            {
                calls.Clear();
                warnings.Clear();
                now = Start;
                ticks = steps = 0;
                JobRunner.DelayForTests = ms => {
                    bounded &= ms > 0 && ms <= 1000 && calls.Count == 0;
                    if (++steps > 900) throw new Exception("Unbounded restart hold");
                    delay(ms);
                };
                return JobRunner.Execute("restart", payload, ticks);
            }
            void Advance(int ms) { ticks += ms; now = now.AddMilliseconds(ms); }
            bool Scheduled(JobResult result) => result.Success && result.Output == "Restart scheduled in 30 seconds."
                && calls.Count == 1 && calls[0] == Arguments(30);

            check(Scheduled(Run(Advance)) && ticks == 270000 && warnings.Count == 1 && warnings[0].Contains("300 seconds"),
                "LongWarning: one early notice, 270 seconds held, hand-off exactly 30 seconds before deadline");
            var clamped = LongWarning.Replace(":300,", ":9999,").Replace("00:05:00Z", "00:15:00Z");
            check(Scheduled(Run(Advance, clamped)) && ticks == 870000 && warnings.Count == 1 && warnings[0].Contains("900 seconds"),
                "the longest warning holds 870 seconds before Windows takes over");
            check(Refused(Run(ms => { Advance(270000); now = now.AddTicks(1); })) && calls.Count == 0,
                "HandoffDeadline: one UTC tick late refuses");
            int finalReads = 0;
            JobRunner.UtcNowForTests = () => ticks == 270000 && ++finalReads == 2 ? now.AddTicks(1) : now;
            check(Refused(Run(Advance)) && calls.Count == 0, "HandoffDeadline: recheck UTC after the last hold step");
            JobRunner.UtcNowForTests = () => now;
            check(Refused(Run(ms => Advance(900000))) && calls.Count == 0 && warnings.Count == 1,
                "wake past deadline cancels only the pending rollout without a system-wide abort");
            check(Refused(Run(ms => ticks += 7200000)) && calls.Count == 0, "SleepJump: two hours with unchanged UTC refuses");
            check(Scheduled(Run(ms => ticks += 300000)), "Overrun: exactly 30 seconds allowed");
            check(Refused(Run(ms => ticks += 300001)) && calls.Count == 0, "Overrun: one tick more refuses");
            check(Refused(Run(ms => ticks += steps == 2 ? -1 : ms)) && calls.Count == 0,
                "hold refuses a backwards tick even when later than the start");
            JobRunner.TicksForTests = () => steps == 1 ? throw new InvalidOperationException() : ticks;
            check(Refused(Run(Advance)) && calls.Count == 0, "hold refuses a missing tick");
            JobRunner.TicksForTests = () => ticks;
            JobRunner.WarnForTests = message => { Advance(270500); return new JobResult { Success = true }; };
            check(Refused(Run(Advance)) && calls.Count == 0 && steps == 0, "notice startup cannot bypass the deadline");
            JobRunner.WarnForTests = message => new JobResult { Success = false, Output = "PRIVATE" };
            check(Scheduled(Run(Advance)) && ticks == 270000 && log.Exists(line => line.Contains("notice"))
                && !log.Exists(line => line.Contains("PRIVATE")), "NoticeFailed: logged without payload, Windows still warns");
            JobRunner.WarnForTests = message => throw new InvalidOperationException("PRIVATE");
            check(Scheduled(Run(Advance)) && ticks == 270000 && !log.Exists(line => line.Contains("PRIVATE")),
                "NoticeFailed: a launch exception does not refuse a restart");
            check(bounded, "every hold step is at most one second with zero shutdown calls");
        }

        private static void DeliveryCases(Action<bool, string> check, List<string> calls, List<string> warnings)
        {
            var now = Start;
            long ticks = 0;
            JobRunner.UtcNowForTests = () => now;
            JobRunner.TicksForTests = () => ticks;
            JobRunner.WarnForTests = message => { warnings.Add(message); return new JobResult { Success = true }; };
            foreach (bool realtime in new[] { false, true })
            {
                now = Start;
                ticks = 0;
                warnings.Clear();
                JobRunner.DelayForTests = ms => { ticks += ms; now = now.AddMilliseconds(ms); };
                foreach (var body in new[] { "", " \t\r\n", "{\"warning_seconds\":88,\"comment\":\"Save work\"}" })
                {
                    calls.Clear();
                    var custom = body.Contains("comment");
                    Delivery(check, realtime, body, custom ? "Restart scheduled in 88 seconds." : Scheduled30);
                    check(calls.Count == 1 && calls[0] == (custom ? Arguments(88, "Save work") : Arguments(30))
                        && ticks == 0 && warnings.Count == 0, "PersonalDelivery: full legacy arguments, no notice or hold");
                }
                calls.Clear();
                Delivery(check, realtime, Valid.Replace("{", "{\"warning_seconds\":30,"), Scheduled30);
                check(calls.Count == 1 && calls[0] == Arguments(30) && ticks == 0 && warnings.Count == 0,
                    "DefaultDelivery: one Windows countdown immediately");
                calls.Clear();
                Delivery(check, realtime, LongWarning, Scheduled30);
                check(calls.Count == 1 && calls[0] == Arguments(30) && ticks == 270000 && warnings.Count == 1,
                    "LongDelivery: one early notice, 270 seconds, one Windows countdown");
                now = Start;
                calls.Clear();
                JobRunner.DelayForTests = ms => { ticks += ms; now = Start.AddMinutes(5); };
                Delivery(check, realtime, LongWarning, TooLate);
                check(calls.Count == 0 && warnings.Count == 2, "DeadlineInHold: no shutdown");
            }
            now = Start;
            calls.Clear();
            Delivery(check, false, Valid, Scheduled30, failPost: true);
            check(calls.Count == 1, "retrying the result does not repeat shutdown");
            calls.Clear();
            Delivery(check, false, LongWarning, TooLate, failPost: true);
            check(calls.Count == 0, "refusal survives a failed POST without shutdown");
        }

        private static void StopCases(Action<bool, string> check, List<string> calls, List<string> warnings)
        {
            long ticks = 0;
            JobRunner.UtcNowForTests = () => Start;
            JobRunner.TicksForTests = () => ticks;
            foreach (bool realtime in new[] { false, true })
            {
                calls.Clear();
                warnings.Clear();
                ticks = 0;
                JobRunner.UtcNowForTests = () => Start;
                JobRunner.DelayForTests = ms => ticks += ms;
                Delivery(check, realtime, Valid, Stopped, stop => stop.Set());
                Delivery(check, realtime, LongWarning, Stopped, stop => stop.Set());
                check(calls.Count == 0 && warnings.Count == 0 && ticks == 0,
                    "StopBeforeHold: no notice, wait or shutdown, including a 30-second warning");
                Delivery(check, realtime, LongWarning, Stopped, stop => {
                    JobRunner.DelayForTests = ms => { ticks += ms; stop.Set(); };
                });
                check(calls.Count == 0 && warnings.Count == 1 && ticks > 0 && ticks <= 1000,
                    "StopDuringHold: exits within one step and never calls shutdown");
                ticks = 0;
                Delivery(check, realtime, LongWarning, Stopped, stop => {
                    JobRunner.DelayForTests = ms => ticks += ms;
                    JobRunner.UtcNowForTests = () => { if (ticks == 270000) stop.Set(); return Start; };
                });
                check(calls.Count == 0 && ticks == 270000, "StopAtHandoff: final stop check prevents shutdown");
            }
        }

        private static void Delivery(Action<bool, string> check, bool realtime, string body, string expected,
            Action<ManualResetEvent> beforeGate = null, bool failPost = false)
        {
            const BindingFlags flags = BindingFlags.NonPublic | BindingFlags.Instance;
            var state = new AgentState();
            var worker = new Worker();
            var answer = new Dictionary<string, object> {
                ["ok"] = true, ["job"] = new Dictionary<string, object> {
                    ["id"] = 41, ["job_type"] = "restart", ["payload"] = body,
                    ["not_after"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600
                }
            };
            var reports = new List<Dictionary<string, object>>();
            bool refused = expected.StartsWith("Restart not run:");
            string status = refused ? "error" : "done";
            int code = refused ? 75 : 0;
            bool Saved()
            {
                var saved = AgentState.Load().FindResult(41);
                return saved != null && saved.Output == expected && saved.Status == status && saved.ExitCode == code;
            }
            var polls = 0;
            var attempts = 0;
            var stop = (ManualResetEvent)typeof(Worker).GetField("_stop", flags).GetValue(worker);
            typeof(Worker).GetField("_state", flags).SetValue(worker, state);
            typeof(Worker).GetField("_cfg", flags).SetValue(worker, new Config());
            worker.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks {
                PollJobs = () => polls++ == 0 ? answer : new Dictionary<string, object>(),
                PortalPost = (path, request, auth) => {
                    attempts++;
                    check(!realtime && path == "/api/jobs.php" && auth && Saved(), "poll saves the result before POST");
                    if (failPost && attempts == 1) throw new InvalidOperationException("offline");
                    reports.Add((Dictionary<string, object>)request);
                    return null;
                }
            });
            try
            {
                using (var metrics = new MetricsCollector())
                using (var socket = new Program.TrackingWebSocket("milepost.v1"))
                using (var sendGate = new SemaphoreSlim(1, 1))
                {
                    var rt = new RealtimeClient("", () => "", worker.ExecuteJob, metrics, state, null,
                        jobFetcher: id => answer);
                    socket.Sent = text => {
                        var frame = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(text);
                        if ((string)frame["t"] != "cmd_result") return;
                        check(realtime && Saved(), "realtime saves the result before cmd_result");
                        reports.Add((Dictionary<string, object>)frame["d"]);
                    };
                    typeof(RealtimeClient).GetField("_ws", flags).SetValue(rt, socket);
                    typeof(RealtimeClient).GetField("_sendGate", flags).SetValue(rt, sendGate);
                    Task waiting;
                    JobRunner.ExecGate.Wait();
                    try
                    {
                        waiting = realtime
                            ? (Task)typeof(RealtimeClient).GetMethod("OnCommand", flags).Invoke(rt, new object[] {
                                "test", new Dictionary<string, object> { ["job_id"] = 41 }, CancellationToken.None })
                            : Task.Run(() => typeof(Worker).GetMethod("DrainJobs", flags).Invoke(worker, null));
                        check(SpinWait.SpinUntil(() => state.HasSeenJob(41) || waiting.IsCompleted, 5000)
                            && !waiting.IsCompleted, "claimed restart waits for the shared job gate");
                        beforeGate?.Invoke(stop);
                    }
                    finally { JobRunner.ExecGate.Release(); }
                    waiting.GetAwaiter().GetResult();
                    if (realtime)
                    {
                        check(state.SnapshotOutbox().Count == 1 && Saved(), "one realtime result awaits acknowledgment");
                        typeof(RealtimeClient).GetMethod("OnResultAck", flags).Invoke(rt, new object[] {
                            new Dictionary<string, object> { ["job_id"] = 41, ["persisted"] = true } });
                    }
                    if (failPost)
                    {
                        check(attempts == 1 && reports.Count == 0 && Saved(), "failed POST leaves the result saved");
                        state = AgentState.Load();
                        typeof(Worker).GetField("_state", flags).SetValue(worker, state);
                        var drain = typeof(Worker).GetMethod("DrainResultOutboxViaRest", flags);
                        drain.Invoke(worker, null);
                        drain.Invoke(worker, null);
                        check(attempts == 2, "PollRetry: delivered next cycle, never repeated");
                    }
                    check(reports.Count == 1 && (int)reports[0]["job_id"] == 41 && (string)reports[0]["status"] == status
                        && (int)reports[0]["exit_code"] == code && (string)reports[0]["output"] == expected
                        && state.FindResult(41) == null && AgentState.Load().FindResult(41) == null && JobRunner.ExecGate.CurrentCount == 1,
                        (realtime ? "realtime" : "poll") + " reports once and releases the gate: " + expected);
                }
            }
            finally
            {
                worker.ResetRuntimeTestHooksForTests();
                stop.Dispose();
            }
        }

        private static string Arguments(int seconds, string comment = "8 West IT scheduled restart") =>
            "/r /t " + seconds + " /d p:2:17 /c \"" + comment + "\"";

        private static bool Refused(JobResult result) => !result.Success && result.ExitCode == 75
            && result.Output.StartsWith("Restart not run:") && !result.Output.Contains("PRIVATE");
    }
}
