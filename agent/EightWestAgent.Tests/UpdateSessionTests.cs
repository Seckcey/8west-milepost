using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Endpoint;

namespace EightWest.Agent.Tests
{
    internal static class UpdateSessionTests
    {
        internal sealed class Fake : IUpdateOperations
        {
            internal readonly ManualResetEventSlim Started = new ManualResetEventSlim(), Release = new ManualResetEventSlim();
            internal readonly List<string> Events = new List<string>();
            internal bool Gate, LiveHold, Fail, Locked, RefuseTask;
            internal SemaphoreSlim SharedGate;
            internal Func<UpdateOffer, bool> Ready = o => true;
            internal int Downloads;
            public void Maintain(string current) { }
            internal Func<UpdateOffer, bool> MayPrepare = o => true;
            internal Action OnFailure;
            internal bool LocalEnabled = true;
            public bool Enabled() => LocalEnabled;
            public bool Allowed(UpdateOffer o) => MayPrepare(o);
            public bool ModulesReady(UpdateOffer o) => Ready(o);
            public string Prepare(UpdateOffer o, CancellationToken stop, Action<string> created)
            {
                Downloads++;
                created("attempt");
                Started.Set();
                Release.Wait(stop);
                if (Fail) throw new IOException();
                return "attempt/media";
            }
            public bool Enter() { Events.Add("gate"); return SharedGate?.Wait(0) ?? Gate; }
            public void Leave() { Events.Add("leave"); SharedGate?.Release(); }
            public void Verify(UpdateOffer o, string m, Action run)
            {
                Locked = true; Events.Add("verify");
                try { OnVerify?.Invoke(); run(); } finally { Locked = false; }
            }
            internal Action OnVerify, BeforeLaunchCheck;
            public bool RestartsHeld()
            {
                if (Locked) BeforeLaunchCheck?.Invoke();
                return LiveHold;
            }
            internal Action<UpdateOffer,string> OnRecord;
            internal Func<Func<bool>,TaskStart> Scheduler;
            public void Record(UpdateOffer o, string d) { Events.Add(Locked ? "record" : "unlocked"); OnRecord?.Invoke(o,d); }
            public TaskStart RunTask(string m, Func<bool> expired)
            {
                Events.Add(Locked ? "run" : "unlocked");
                return Scheduler?.Invoke(expired) ?? (RefuseTask ? TaskStart.NotStarted : TaskStart.Started);
            }
            public void CleanUnstarted(string path) { Events.Add(Locked ? "delete while held" : "remove unstarted " + path); }
            public void Failed() { Events.Add("failed"); OnFailure?.Invoke(); }
            public void Delete(string d) { Events.Add("delete " + d); }
        }

        internal static void Run(Action<bool,string> check)
        {
            var cfg = new Config { PortalUrl = "https://localhost" };
            var directive = ModuleTests.CoreDirective(ModulePins.Current);
            var offer = Updater.Offer(directive, cfg);
            var clock = DateTime.UtcNow;
            var interrupted = new AgentState();
            var transfer = new Updater.Operations(cfg, interrupted);
            typeof(Updater.Operations).GetField("preparedDigest", System.Reflection.BindingFlags.Instance |
                System.Reflection.BindingFlags.NonPublic).SetValue(transfer, new string('a', 64));
            transfer.Failed();
            check(interrupted.VerifyFailCount == 1 && string.IsNullOrEmpty(interrupted.FailedInstallerSha256),
                "A failed transfer backs off locally without reporting an installer result");
            var previous = new TaskInfo { Exists = true, State = SchedulerState.Queued, Definition = SelfHeal.BuildTaskXml() };
            var admission = new Updater.Operations(cfg, new AgentState(), query: _ => previous);
            var guarded = new Fake { Gate = true, MayPrepare = admission.Allowed };
            var guardedSession = new UpdateSession(guarded);
            try
            {
                guarded.Release.Set();
                foreach (var state in new[] { SchedulerState.Queued, SchedulerState.Running })
                {
                    previous.State = state;
                    guardedSession.Answer(offer, false);
                    check(SpinWait.SpinUntil(() => guardedSession.Quiet, 3000) && guarded.Downloads == 0,
                        "H2 active SYSTEM task waits before download regardless of action: " + state);
                }
                previous.Definition = previous.Definition.Replace("S-1-5-18", "S-1-5-19");
                guardedSession.Answer(offer, false);
                check(SpinWait.SpinUntil(() => guardedSession.Quiet, 3000) && guarded.Downloads == 1 && guarded.Events.Contains("run"),
                    "H2 running foreign task allows a download and registration");
            }
            finally { guardedSession.Stop(); }
            var logTime = TimeSpan.Zero;
            var missing = new Updater.Operations(cfg, new AgentState(), elapsed: () => logTime);
            var logs = new List<string>();
            var oldSink = Log.SinkForTests;
            try
            {
                Log.SinkForTests = (_, message) => logs.Add(message);
                void Skip(string v) => missing.Allowed(new UpdateOffer { Target = v, MissingPackage = true });
                Skip("1.0.1"); Skip("1.0.1"); Skip("1.0.2");
                logTime = TimeSpan.FromMinutes(59); Skip("1.0.3");
                logTime = TimeSpan.FromHours(1); Skip("1.0.3"); Skip("1.0.1");
                check(logs.Count == 2 && logs.All(l => l.Contains("1.0.1")), "H2 missing packages log a changed target at most once per hour");
            }
            finally { Log.SinkForTests = oldSink; }
            var refused = new Fake { Gate = true, RefuseTask = true };
            var refusedSession = new UpdateSession(refused);
            try
            {
                refused.Release.Set();
                refusedSession.Answer(offer, false);
                check(SpinWait.SpinUntil(() => refusedSession.Quiet, 5000) && refused.Events.SequenceEqual(new[] {
                    "gate", "verify", "record", "run", "leave", "failed", "remove unstarted attempt" }), "H2 task refusal releases media, backs off and cleans the attempt");
            }
            finally { refusedSession.Stop(); }
            using (var verifying = new ManualResetEventSlim())
            using (var resumeVerify = new ManualResetEventSlim())
            using (var released = new ManualResetEventSlim())
            {
                var state = new AgentState();
                var verifyPolicy = new Updater.Operations(cfg, state, query: _ => new TaskInfo());
                var fake = new Fake { Gate = true, OnRecord = verifyPolicy.Record, MayPrepare = verifyPolicy.Allowed,
                    OnVerify = () => { verifying.Set(); resumeVerify.Wait(); } };
                fake.BeforeLaunchCheck = () => released.Set();
                var session = new UpdateSession(fake, launchLimit: TimeSpan.FromMilliseconds(400));
                try
                {
                    fake.Release.Set(); session.Answer(offer, false);
                    check(verifying.Wait(3000) && SpinWait.SpinUntil(() => session.Quiet, 3000) && fake.Events.Contains("leave")
                        && fake.Locked && state.ShouldSkipUpdateForBackoff(offer.Target, TimeSpan.FromHours(6))
                        && string.IsNullOrEmpty(state.LaunchedUpdateDirectory), "H2 stalled verification releases the gate without recording an unverified MSI as launched");
                    resumeVerify.Set();
                    check(released.Wait(2000) && SpinWait.SpinUntil(() => !fake.Locked, 2000) && !fake.Events.Contains("run"),
                        "H2 verification returning after the deadline cannot submit a late task");
                }
                finally { resumeVerify.Set(); session.Stop(); }
            }
            foreach (bool hung in new[] { false, true })
            {
                var state = new AgentState();
                var operations = new Updater.Operations(cfg, state, query: _ => new TaskInfo());
                var fake = new Fake { Gate = true, OnRecord = operations.Record, MayPrepare = operations.Allowed };
                using (var entered = new ManualResetEventSlim())
                using (var resume = new ManualResetEventSlim())
                using (var jobGate = new SemaphoreSlim(1, 1))
                {
                    fake.SharedGate = jobGate;
                    fake.Scheduler = expired => {
                        entered.Set();
                        if (hung) resume.Wait();
                        return TaskStart.Unknown;
                    };
                    var session = new UpdateSession(fake, launchLimit: TimeSpan.FromMilliseconds(400));
                    try
                    {
                        fake.Release.Set();
                        session.Answer(offer, false);
                        check(entered.Wait(3000) && SpinWait.SpinUntil(() => session.Quiet, 3000) && fake.Events.Contains("leave")
                            && fake.Locked == hung, "H2 releases the job gate at the deadline and keeps file holds only on a blocked call: " + hung);
                        bool jobCanStart = jobGate.Wait(0);
                        check(jobCanStart, "H2 another job can take the launch semaphore while Scheduler is blocked or unreadable");
                        if (jobCanStart) jobGate.Release();
                        session.Answer(offer, false);
                        check(SpinWait.SpinUntil(() => session.Quiet, 1000) && fake.Downloads == 1 && !fake.Events.Contains("failed")
                            && !fake.Events.Any(e => e.Contains("delete") || e.Contains("remove"))
                            && AgentState.Load().LaunchedUpdateDirectory == "attempt" && state.ShouldSkipUpdateForBackoff(offer.Target, TimeSpan.FromHours(6)),
                            "H2 unreadable start retains the record, media and six-hour target wait: " + hung);
                    }
                    finally { resume.Set(); SpinWait.SpinUntil(() => !fake.Locked, 3000); session.Stop(); }
                }
            }
            foreach (var scenario in new[] { "repeat during verify", "withdraw at launch check", "new signer list during verify" })
            {
                var fake = new Fake { Gate = true };
                fake.MayPrepare = o => !fake.Events.Contains("record");
                var session = new UpdateSession(fake);
                try
                {
                    if (scenario == "repeat during verify")
                        fake.OnVerify = () => session.Answer(Updater.Offer(ModuleTests.CoreDirective(ModulePins.Current), cfg), false);
                    else if (scenario == "withdraw at launch check")
                        fake.BeforeLaunchCheck = () => session.Answer(null, false);
                    else
                    {
                        var changed = ModuleTests.CoreDirective(ModulePins.Current);
                        ((Dictionary<string,object>)changed["authenticode"])["allowed_thumbprints"] = new[] { new string('B', 40) };
                        fake.OnVerify = () =>
                        {
                            if (fake.Events.Count(x => x == "verify") > 1) throw new InvalidDataException();
                            session.Answer(Updater.Offer(changed, cfg), false);
                        };
                    }
                    fake.Release.Set();
                    session.Answer(offer, false);
                    bool quiet = SpinWait.SpinUntil(() => session.Quiet, 1500);
                    session.Stop();
                    if (scenario == "new signer list during verify")
                        check(quiet && fake.Events.Count(x => x == "verify") == 1 && !fake.Events.Contains("record")
                            && !fake.Events.Contains("run") && !fake.Events.Contains("failed") && fake.Downloads == 1
                            && fake.Events.Count(e => e == "delete attempt") == 1, "H2 " + scenario);
                    else check(scenario == "repeat during verify"
                        ? quiet && fake.Events.Contains("run") && fake.Downloads == 1
                        : !fake.Events.Contains("record") && !fake.Events.Contains("run") && fake.Events.Contains("delete attempt"), "H2 " + scenario);
                }
                finally { session.Stop(); }
            }
            foreach (var scenario in new[] { "launch", "withdraw preparing", "withdraw ready", "expired", "failure", "stop", "disabled", "local switch changed", "legacy" })
            {
                var state = new AgentState();
                var real = new Updater.Operations(cfg, state, query: _ => new TaskInfo());
                var fake = new Fake { MayPrepare = real.Allowed };
                var session = new UpdateSession(fake, () => clock);
                void Idle() { if (!SpinWait.SpinUntil(() => session.Quiet, 5000)) throw new TimeoutException("H2 " + scenario); }
                try
                {
                    var first = offer;
                    if (scenario == "legacy")
                    {
                        var legacy = new Dictionary<string,object>(directive);
                        legacy.Remove("package");
                        first = Updater.Offer(legacy, cfg);
                    }
                    var publish = Task.Run(() => session.Answer(first, false));
                    check(publish.Wait(1000), "H2 heartbeat returns independently of download");
                    if (scenario == "legacy")
                    {
                        Idle(); check(fake.Downloads == 0 && fake.Events.Count == 0 && state.VerifyFailCount == 0,
                            "H2 no package never downloads or penalizes a later package"); continue;
                    }
                    check(fake.Started.Wait(5000) && !fake.Events.Contains("gate"), "H2 no gate while downloading");
                    if (scenario == "withdraw preparing") session.Answer(null, false);
                    else if (scenario == "stop") session.Stop();
                    else
                    {
                        fake.Fail = scenario == "failure";
                        fake.Release.Set(); Idle();
                        if (scenario == "launch")
                        {
                            session.Answer(offer, false); Idle();
                            check(fake.Events.Count(s => s == "gate") >= 2 && !fake.Events.Contains("run"), "H2 busy gate keeps Ready");
                            fake.Gate = true; session.Answer(offer, true); Idle();
                            fake.LiveHold = true; session.Answer(offer, false); Idle();
                            check(!fake.Events.Contains("run"), "H2 held restarts never launch");
                            fake.LiveHold = false; session.Answer(offer, false); Idle();
                            check(fake.Events.SkipWhile(s => s != "verify").SequenceEqual(new[] { "verify", "record", "run", "leave" })
                                && fake.Downloads == 1, "H2 verifies, records and runs once with gate and file held");
                            continue;
                        }
                        if (scenario == "withdraw ready") session.Answer(null, false);
                        if (scenario == "disabled") session.Answer(Updater.Offer(directive, new Config { AutoUpdateEnabled = "0" }), false);
                        if (scenario == "local switch changed") { fake.LocalEnabled = false; session.Answer(offer, false); }
                        if (scenario == "expired") { clock = clock.AddDays(1); session.Answer(offer, false); }
                    }
                    Idle();
                    check(fake.Events.Count(e => e == "delete attempt") == 1 && fake.Events.Count(e => e == "failed") == (scenario == "failure" ? 1 : 0)
                        && !fake.Events.Contains("run") && fake.Downloads == 1, "H2 " + scenario + " cleans and records the expected failures");
                }
                finally { fake.Release.Set(); session.Stop(); }
            }
            var retry = new AgentState();
            var policy = new Updater.Operations(cfg, retry, query: _ => new TaskInfo());
            var alternating = new Fake { Fail = true, MayPrepare = policy.Allowed, OnFailure = policy.Failed };
            var alternatingSession = new UpdateSession(alternating);
            try
            {
                alternating.Release.Set();
                var next = ModuleTests.CoreDirective(ModulePins.Current);
                var versions = (Dictionary<string,object>)((Dictionary<string,object>)next["package"])["versions"];
                var later = Version.Parse(offer.Target);
                var other = new Version(later.Major, later.Minor, 1).ToString();
                next["target_version"] = versions["agent"] = other;
                versions["msi"] = other + ".0";
                foreach (var item in new[] { directive, next, directive, next })
                {
                    alternatingSession.Answer(Updater.Offer(item, cfg), false);
                    if (!SpinWait.SpinUntil(() => alternatingSession.Quiet, 5000)) throw new TimeoutException("Alternating offers");
                }
                check(alternating.Downloads == 1 && AgentState.Load().VerifyFailCount == 1,
                    "H2 alternating A, B, A, B downloads only once during the persisted retry window");

                var outcome = new AgentState();
                var finishedAt = DateTime.UtcNow;
                var dir = Path.Combine(WindowsPackageUpdate.CacheRoot, "milepost-package-" + new string('a',64) + "-" + new string('b',32));
                var policyAfterInstall = new Updater.Operations(cfg, outcome, query: _ => new TaskInfo());
                var failed = new Fake { Gate = true, MayPrepare = policyAfterInstall.Allowed,
                    OnRecord = (o,d) => outcome.RecordUpdateAttempt(o.Target, dir) };
                var failedSession = new UpdateSession(failed);
                try
                {
                    failed.Release.Set();
                    foreach (var item in new[] { directive, next, directive, next })
                    {
                        failedSession.Answer(Updater.Offer(item, cfg), false);
                        if (!SpinWait.SpinUntil(() => failedSession.Quiet, 3000)) throw new TimeoutException("Alternating installations");
                        Updater.Reconcile(outcome, finishedAt, _ => new TaskInfo { Exists = true, State = SchedulerState.Ready,
                            Definition = Updater.BuildUpgradeTaskXml(Path.Combine(dir,"download.msi")), LastResult = 1603, LastRunUtc = DateTime.UtcNow },
                            (t,s,c) => true, _ => true, d => {});
                    }
                    var saved = AgentState.Load();
                    check(failed.Downloads == 1 && failed.Events.Count(e => e == "run") == 1
                        && saved.ShouldSkipUpdateForBackoff(other, TimeSpan.FromHours(6), finishedAt.AddHours(6).AddTicks(-1))
                        && !saved.ShouldSkipUpdateForBackoff(other, TimeSpan.FromHours(6), finishedAt.AddHours(6)),
                        "H2 failing installers offered as A B A B launch once; every target waits six hours from the outcome");
                }
                finally { failedSession.Stop(); }
            }
            finally { alternatingSession.Stop(); }

            var statePath = Path.Combine(AgentState.StorageDirectoryOverrideForTests, "state.json");
            File.WriteAllText(statePath, new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(
                new { LastVerifyFailVersion = offer.Target, LastVerifyFailAtUtc = DateTime.UtcNow.ToString("o"), VerifyFailCount = 2 }));
            var migrated = AgentState.Load();
            check(migrated.VerifyFailCount == 2 && migrated.ShouldSkipUpdateForVerifyBackoff(TimeSpan.FromMinutes(5), TimeSpan.FromHours(6)),
                "H2 the last count and time from a version-keyed state file still apply");
            migrated.RecordVerifyFailure();
            check(AgentState.Load().VerifyFailCount == 3 && !File.ReadAllText(statePath).Contains("LastVerifyFailVersion"),
                "H2 the next failed preparation extends the saved wait without a target field");
            migrated.LastVerifyFailAtUtc = DateTime.UtcNow.AddDays(2).ToString("o");
            check(!migrated.ShouldSkipUpdateForVerifyBackoff(TimeSpan.FromMinutes(5), TimeSpan.FromHours(6)),
                "H2 a future failure timestamp cannot park every target after a clock correction");
        }
    }
}
