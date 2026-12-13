using System;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent.Tests
{
    internal static class RestartDeadlineTests
    {
        private const string Tagged = "{\"patch_rollout_target_id\":null,";
        private const string Deadline = "\"not_after_utc\":\"2030-01-01T00:01:00Z\"";
        private const string Budget = "\"max_wait_seconds\":60";
        private const string Valid = Tagged + Deadline + "," + Budget + "}";

        internal static void Run(Action<bool, string> check)
        {
            var calls = new List<string>();
            var original = JobRunner.ShutdownForTests;
            var now = new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            long ticks = 90000;
            var warnings = new List<string>();
            JobRunner.UtcNowForTests = () => now;
            JobRunner.TicksForTests = () => ticks;
            JobRunner.ShutdownForTests = args => { calls.Add(args); return new JobResult { Success = true }; };
            JobRunner.WarnForTests = args => { warnings.Add(args); return new JobResult { Success = true }; };
            JobRunner.DelayForTests = ms => { ticks += ms; now = now.AddMilliseconds(ms); };
            try
            {
                foreach (var body in new[] { "", "{}", "{\"max_wait_seconds\":0}", "{\"warning_seconds\":88}",
                    "{\"nested\":{\"patch_rollout_target_id\":1},\"list\":[true,null,-1.2e3]}" })
                {
                    calls.Clear();
                    var result = JobRunner.Execute("restart", body);
                    var warning = body.Contains("warning_seconds") ? 88 : 30;
                    check(result.Success && result.Output == "Restart scheduled in " + warning + " seconds."
                        && calls.Count == 1 && calls[0].StartsWith("/r /t " + warning + " "),
                        "personal restart keeps its warning without receipt time");
                }
                calls.Clear();
                foreach (var body in new[] { " ", "broken PRIVATE", "null", "[]", "42", "\"string\"",
                    "{bad:1}", "{'bad':1}", "{\"a\":01}", "{\"a\":NaN}", "{} trailing",
                    Tagged + Deadline + "}", Tagged + Budget + "}", Valid })
                {
                    var result = JobRunner.Execute("restart", body);
                    check(Refused(result) && calls.Count == 0, "damaged payload or unknown wait refuses without shutdown");
                }
                void Reject(string body, long received = 90000)
                {
                    calls.Clear();
                    check(Refused(JobRunner.Execute("restart", body, received)) && calls.Count == 0,
                        "refuse invalid or late rollout without shutdown: " + body);
                }
                Reject(Tagged + Deadline + "}");
                Reject(Tagged + Budget + "}");
                foreach (var value in new[] { "0", "-1", "86401", "1.0", "1e2", "\"60\"", "true", "null", "[]", "01", "+1" })
                    Reject(Valid.Replace(":60}", ":" + value + "}"));
                foreach (var value in new[] { "PRIVATE", "2030-01-01", "2030-01-01 00:01:00Z", "2030-01-01T00:01:00",
                    "2030-01-01T00:01:00+00:00", "2030-01-01T00:01:00z", "2030-02-30T00:01:00Z", "2030-01-01T00:01:00.Z" })
                    Reject(Valid.Replace("2030-01-01T00:01:00Z", value));
                Reject(Valid, ticks + 1);
                JobRunner.TicksForTests = () => throw new InvalidOperationException();
                Reject(Valid);
                JobRunner.TicksForTests = () => ticks;
                Reject(Valid, ticks - 60001);
                Reject(Valid.Replace(":60}", ":1}"), ticks - 1001);
                Reject(Valid.Replace("{", "{\"warning_seconds\":61,"));
                now = now.AddSeconds(30).AddTicks(1);
                Reject(Valid);
                now = now.AddTicks(-1);
                check(warnings.Count == 0, "no rollout warning for a personal or refused restart");
                check(JobRunner.Execute("restart", Valid, ticks - 60000).Success && calls.Count == 1
                    && warnings.Count == 1 && warnings[0].Contains("30 seconds") && calls[0].StartsWith("/r /t 0 "),
                    "exact wait budget and exact end of warning are allowed");
                now = now.AddSeconds(-30);
                foreach (bool realtime in new[] { false, true })
                {
                    calls.Clear();
                    Delivery(check, realtime, () => now = now.AddTicks(1), "The warning would end after the deadline.");
                    now = now.AddTicks(-1);
                    Delivery(check, realtime, () => ticks += 60001, "The wait limit was exceeded.");
                    check(calls.Count == 0, "neither gate refusal launches shutdown");
                }
                var start = now;
                JobRunner.DelayForTests = ms => { ticks += 900000; now = start.AddMinutes(15); };
                var late = JobRunner.Execute("restart", Valid, ticks);
                check(Refused(late) && calls.Count == 0 && warnings.Count == 2,
                    "wake past deadline cancels only the pending rollout without a system-wide abort");
                now = start;
                JobRunner.DelayForTests = ms => { ticks += ms; now = now.AddMilliseconds(ms); };
                ticks = 86400000;
                var longest = Valid.Replace(":60}", ":86400}").Replace("00Z", "00.123Z");
                check(JobRunner.Execute("restart", longest, 0).Success && calls.Count == 1,
                    "fractional UTC and the inclusive maximum wait are accepted");
                now = start;
                calls.Clear();
                JobRunner.WarnForTests = message => { ticks += 500; now = now.AddMilliseconds(500); return new JobResult { Success = true }; };
                check(Refused(JobRunner.Execute("restart", Valid, ticks)) && calls.Count == 0,
                    "time spent starting the warning cannot shorten it to fit the deadline");
                now = start.AddSeconds(-30);
                calls.Clear();
                JobRunner.WarnForTests = message => new JobResult { Success = false };
                check(Refused(JobRunner.Execute("restart", Valid, ticks)) && calls.Count == 0,
                    "a warning that cannot start never launches shutdown");
            }
            finally
            {
                JobRunner.ShutdownForTests = original;
                JobRunner.WarnForTests = null;
                JobRunner.DelayForTests = null;
                JobRunner.UtcNowForTests = null;
                JobRunner.TicksForTests = null;
            }
        }

        private static void Delivery(Action<bool, string> check, bool realtime, Action advance, string reason)
        {
            const BindingFlags flags = BindingFlags.NonPublic | BindingFlags.Instance;
            var state = new AgentState();
            var worker = new Worker();
            var answer = new Dictionary<string, object> {
                ["ok"] = true, ["job"] = new Dictionary<string, object> {
                    ["id"] = 41, ["job_type"] = "restart", ["payload"] = Valid,
                    ["not_after"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600
                }
            };
            var posts = new List<Dictionary<string, object>>();
            var polls = 0;
            typeof(Worker).GetField("_state", flags).SetValue(worker, state);
            worker.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks {
                PollJobs = () => polls++ == 0 ? answer : new Dictionary<string, object>(),
                PortalPost = (path, body, auth) => { posts.Add((Dictionary<string, object>)body); return null; }
            });
            try
            {
                using (var metrics = new MetricsCollector())
                {
                    var rt = new RealtimeClient("", () => "", JobRunner.Execute, metrics, state, null,
                        jobFetcher: id => answer);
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
                        advance();
                    }
                    finally { JobRunner.ExecGate.Release(); }
                    waiting.GetAwaiter().GetResult();
                    var pending = state.FindResult(41);
                    check(realtime
                        ? posts.Count == 0 && state.SnapshotOutbox().Count == 1 && pending.Status == "error"
                            && pending.ExitCode == 75 && pending.Output == "Restart not run: " + reason
                        : pending == null && posts.Count == 1 && (int)posts[0]["job_id"] == 41
                            && (string)posts[0]["status"] == "error" && (int)posts[0]["exit_code"] == 75
                            && (string)posts[0]["output"] == "Restart not run: " + reason,
                        (realtime ? "realtime" : "poll") + " reports one refusal: " + reason);
                }
            }
            finally { worker.ResetRuntimeTestHooksForTests(); }
        }

        private static bool Refused(JobResult result) => !result.Success && result.ExitCode == 75
            && result.Output.StartsWith("Restart not run:") && !result.Output.Contains("PRIVATE");
    }
}
