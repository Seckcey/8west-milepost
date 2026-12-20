using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Xml;

namespace EightWest.Agent.Tests
{
    internal static class LanInstallFlowTests
    {
        private const string Portal = "https://portal.example.test";
        private const string Sender = "192.0.2.201";
        private const string Ip = "192.0.2.1";
        private const string Mac = "02:00:00:00:00:01";
        private const int Job = 47;
        private static readonly string Digest = new string('a', 64);
        private static readonly string Folder = "milepost-" + new string('b', 32);
        private static readonly string Relative = @"Temp\" + Folder + @"\" + LanDeployStaging.PackageName;
        private static readonly string LocalMsi = @"E:\System Root\" + Relative;
        private static readonly string User = "fixture-" + Guid.NewGuid().ToString("N");
        private static readonly string Password = "fixture-" + Guid.NewGuid().ToString("N");
        private static readonly string Token = "k1-" + new string('a', 26);
        private static readonly DateTime Epoch = new DateTime(2040, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        private static bool Clean(string value) => value == null ||
            (!value.Contains(User) && !value.Contains(Password) && !value.Contains(Token));
        private static string Json(object value) => new JavaScriptSerializer().Serialize(value);
        private static bool ArgumentRejected(Action action)
        {
            try { action(); return false; }
            catch (ArgumentException e) { return Clean(e.Message); }
        }

        internal static void Run(Action<bool, string> check)
        {
            Console.WriteLine("== LAN install v2 flow ==");
            void Case(string label, Func<bool> verify)
            {
                int leaked = 0;
                var previous = Log.SinkForTests;
                Log.SinkForTests = (level, message) => { if (!Clean(message)) Interlocked.Exchange(ref leaked, 1); };
                try { check(verify() && Volatile.Read(ref leaked) == 0, label); }
                catch (Exception e)
                {
                    check(false, label + " threw " + e.GetType().Name);
                    if (!Clean(e.Message) || leaked != 0) check(false, label + " exposed a fixture secret");
                }
                finally { Log.SinkForTests = previous; }
            }
            Wire(Case);
            Pure(Case);
            Flow(Case);
            Limits(Case);
            Files(Case);
            Delivery(Case);
        }

        private static void Delivery(Action<string, Func<bool>> test)
        {
            test("stop with no outstanding result returns without waiting", () => {
                bool waited = false;
                var delivery = new LanInstallDelivery((signal, bound) => { waited = true; });
                delivery.Stop();
                return !waited && delivery.StopToken.IsCancellationRequested && !delivery.TryBegin();
            });
            test("stop waits for every in-flight handoff to finish", () => {
                bool observed = false;
                LanInstallDelivery delivery = null;
                delivery = new LanInstallDelivery((signal, bound) => {
                    bool initiallyPending = !signal.IsCompleted;
                    delivery.Finish();
                    bool secondPending = !signal.IsCompleted;
                    delivery.Finish();
                    observed = initiallyPending && secondPending && signal.IsCompleted;
                });
                if (!delivery.TryBegin() || !delivery.TryBegin()) return false;
                delivery.Stop();
                return observed && !delivery.TryBegin();
            });
            test("a missing delivery signal uses exactly the eight second stop allowance", () => {
                TimeSpan elapsed = TimeSpan.Zero;
                int waits = 0;
                var delivery = new LanInstallDelivery((signal, bound) => {
                    if (!signal.IsCompleted) elapsed += bound;
                    waits++;
                });
                if (!delivery.TryBegin()) return false;
                delivery.Stop();
                delivery.Finish();
                delivery.Stop();
                return elapsed == TimeSpan.FromSeconds(8) && waits == 1;
            });
            test("Init resets a stopped delivery coordinator when no handoff is pending", () => {
                LanInstaller.Stop();
                bool wasStopped = LanInstaller.Delivery.StopToken.IsCancellationRequested && !LanInstaller.Delivery.TryBegin();
                using (var serviceStop = new ManualResetEvent(false)) LanInstaller.Init(Portal, () => null, serviceStop);
                bool reopened = !LanInstaller.Delivery.StopToken.IsCancellationRequested && LanInstaller.Delivery.TryBegin();
                if (reopened) LanInstaller.Delivery.Finish();
                return wasStopped && reopened;
            });
            test("a late Init from the stopping service cannot admit another job", () => {
                using (var oldService = new ManualResetEvent(true))
                using (var newService = new ManualResetEvent(false)) {
                    LanInstaller.Stop();
                    LanInstaller.Init(Portal, () => null, oldService);
                    bool closed = LanInstaller.Delivery.StopToken.IsCancellationRequested && !LanInstaller.Delivery.TryBegin();
                    LanInstaller.Init(Portal, () => null, newService);
                    return closed && !LanInstaller.Delivery.StopToken.IsCancellationRequested;
                }
            });
            test("restarting releases the previous cancellation source after its callbacks finish", () => {
                var delivery = new LanInstallDelivery((signal, bound) => { });
                var prior = delivery.StopToken;
                var priorHandle = prior.WaitHandle.SafeWaitHandle;
                using (var callbackEntered = new ManualResetEventSlim())
                using (var release = new ManualResetEventSlim())
                using (var next = new ManualResetEvent(false))
                using (prior.Register(() => { callbackEntered.Set(); release.Wait(); })) {
                    delivery.Stop();
                    try {
                        if (!callbackEntered.Wait(TimeSpan.FromSeconds(5))) return false;
                        delivery.Reset(next);
                        if (priorHandle.IsClosed || delivery.StopToken.IsCancellationRequested) return false;
                    } finally { release.Set(); }
                    return SpinWait.SpinUntil(() => priorHandle.IsClosed, TimeSpan.FromSeconds(5));
                }
            });
        }

        private static bool Row(TargetResult r, string state, string reason, int? exit, string detail, string cleanup)
            => r != null && r.State == state && r.Reason == reason && r.MsiExit == exit &&
                r.Detail == detail && r.Cleanup == cleanup;

        private static void Wire(Action<string, Func<bool>> test)
        {
            var keys = new[] { "ip", "state", "reason_code", "msi_exit", "cleanup", "detail" };
            const string maxVocabularyDetail = "sched register hr 0xFFFFFFFF";
            var rows = Enumerable.Range(1, 32).Select(n => new TargetResult {
                Ip = "192.0.2." + n, State = "failed", Reason = "task_create_failed",
                MsiExit = null, Cleanup = "done", Detail = maxVocabularyDetail
            }).ToList();
            rows[0].State = "installed"; rows[0].Reason = null; rows[0].MsiExit = 3010; rows[0].Detail = "restart required";
            test("one bounded final JSON object preserves every row, key and numeric type", () => {
                var output = LanInstaller.BuildFinalOutput(rows);
                var body = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(output);
                var results = ((object[])body["targets"]).Cast<Dictionary<string, object>>().ToArray();
                return new HashSet<string>(body.Keys).SetEquals(new[] { "v", "targets" }) && Equals(body["v"], 1)
                    && Encoding.UTF8.GetByteCount(output) <= 60000 && !output.Contains("\n") && !output.Contains("\r")
                    && results.Length == rows.Count && results.Select(r => r["ip"]).SequenceEqual(rows.Select(r => r.Ip))
                    && results.All(r => new HashSet<string>(r.Keys).SetEquals(keys))
                    && results[0]["reason_code"] == null && Equals(results[0]["msi_exit"], 3010)
                    && results[0]["state"].Equals("installed") && results[0]["cleanup"].Equals("done")
                    && results[0]["detail"].Equals("restart required") && results.Skip(1).All(r =>
                        r["msi_exit"] == null && Equals(r["reason_code"], "task_create_failed")
                        && Equals(r["detail"], maxVocabularyDetail));
            });
            test("planted secrets are removed from final detail", () => {
                string hexSecret = Guid.NewGuid().ToString("N").Substring(0, 8).ToUpperInvariant();
                var survivingRow = new TargetResult { Ip = Ip, State = "failed", Detail = "sched connect hr 0x" + hexSecret, Cleanup = "none" };
                string unredacted = LanInstaller.BuildFinalOutput(new List<TargetResult> { survivingRow });
                string redacted = LanInstaller.BuildFinalOutput(new List<TargetResult> { survivingRow }, hexSecret);
                var rawRow = new TargetResult { Ip = Ip, State = "failed", Detail = string.Join(" ", User, Password, Token), Cleanup = "none" };
                return unredacted.Contains(hexSecret) && !redacted.Contains(hexSecret)
                    && Clean(LanInstaller.BuildFinalOutput(new List<TargetResult> { rawRow }, User, Password, Token));
            });
            foreach (var row in rows.Take(2)) test("progress has all seven correctly typed fields for " + row.State, () => {
                var b = LanInstallProgress.BuildBody(Job, row);
                return new HashSet<string>(b.Keys).SetEquals(keys.Concat(new[] { "job_id" }))
                    && Equals(b["job_id"], Job) && Equals(b["ip"], row.Ip) && Equals(b["state"], row.State)
                    && Equals(b["reason_code"], row.Reason) && Equals(b["msi_exit"], row.MsiExit)
                    && Equals(b["cleanup"], row.Cleanup) && b["detail"] is string d && d.Length <= 120 && d.All(c => c < 128)
                    && Encoding.UTF8.GetByteCount(Json(b)) <= 8192;
            });
            foreach (var behavior in new[] { "accepted", "refused", "throw" }) test("progress transport " + behavior, () => {
                int calls = 0;
                new LanInstallProgress(b => {
                    calls++;
                    if (behavior == "throw") throw new IOException("Fixture transport error.");
                    return behavior == "accepted";
                }).Report(Job, rows[0]);
                return calls == 1;
            });
            foreach (var reason in new[] { "package_untrusted", "package_changed", "package_revocation_offline", "download_failed" })
                test("job-level result for " + reason, () => {
                    using (var f = new Rig(3)) {
                        bool download = reason == "download_failed";
                        var failed = LanInstaller.AllFailed(f.Payload, reason);
                        return failed.Select(r => r.Ip).SequenceEqual(f.Payload.Targets.Select(t => t.Ip)) && failed.All(r =>
                            Row(r, "failed", download ? null : reason, null, download ? "download failed" : "", "none"));
                    }
                });
            test("invalid claim returns the empty envelope without throwing", () => {
                LanInstaller.Init(Portal, () => null);
                var result = LanInstaller.Run("[", Job);
                return !result.Success && result.Output == "{\"v\":1,\"targets\":[]}";
            });
            test("missing bearer fails before network access and returns all target rows", () => {
                // Frontera's Worker.Stop tests stop the shared delivery coordinator.
                // Model a running service here, as in the isolated LAN suite.
                using var serviceStop = new ManualResetEvent(false);
                LanInstaller.Init(Portal, () => null, serviceStop);
                if (LanInstaller.Delivery.StopToken.IsCancellationRequested) return false;
                var result = LanInstaller.Run(Claim(2), Job);
                var output = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(result.Output);
                var targets = ((object[])output["targets"]).Cast<Dictionary<string, object>>().ToArray();
                return !result.Success && result.ExitCode == 1 && Clean(result.Output) && targets.Length == 2
                    && targets.All(r => Equals(r["state"], "failed") && Equals(r["detail"], "download failed")
                        && r["reason_code"] == null && r["msi_exit"] == null && Equals(r["cleanup"], "none"));
            });
            test("Run owns a finally that wipes the parsed credential arrays", () => {
                var run = typeof(LanInstaller).GetMethod("Run", BindingFlags.Static | BindingFlags.NonPublic);
                var clear = typeof(LanInstallPayload).GetMethod("Clear", BindingFlags.Instance | BindingFlags.NonPublic);
                var body = run.GetMethodBody();
                var il = body.GetILAsByteArray();
                bool finallyClears = body.ExceptionHandlingClauses.Cast<ExceptionHandlingClause>().Any(c =>
                    c.Flags == ExceptionHandlingClauseOptions.Finally &&
                    Enumerable.Range(c.HandlerOffset, Math.Max(0, c.HandlerLength - 4)).Any(i =>
                        (il[i] == 0x28 || il[i] == 0x6f) && BitConverter.ToInt32(il, i + 1) == clear.MetadataToken));
                using (var f = new Rig()) {
                    var arrays = new[] { f.Payload.CredUser, f.Payload.CredPass, f.Payload.EnrollToken };
                    f.Payload.Clear();
                    return finallyClears && arrays.All(a => a.Length > 0 && a.All(c => c == '\0'));
                }
            });
            test("StoppedBeforeStart marks every target sender stopped without exposing secrets", () => {
                LanInstaller.Init(Portal, () => null);
                var valid = LanInstaller.StoppedBeforeStart(Claim(2));
                var parsed = (Dictionary<string, object>)new JavaScriptSerializer().DeserializeObject(valid.Output);
                var targets = ((object[])parsed["targets"]).Cast<Dictionary<string, object>>().ToArray();
                var invalid = LanInstaller.StoppedBeforeStart("[");
                return !valid.Success && valid.ExitCode == 1 && Clean(valid.Output) && targets.Length == 2
                    && targets[0]["ip"].Equals(Ip) && targets[1]["ip"].Equals("192.0.2.2")
                    && targets.All(r => Equals(r["state"], "failed") && r["reason_code"] == null
                        && r["msi_exit"] == null && Equals(r["cleanup"], "none") && Equals(r["detail"], "sender stopped"))
                    && !invalid.Success && invalid.ExitCode == 1 && invalid.Output == "{\"v\":1,\"targets\":[]}";
            });
            test("the target runner requires the job start from its caller", () => {
                var runTargets = typeof(LanInstaller).GetMethod("RunTargets", BindingFlags.Static | BindingFlags.NonPublic);
                var parameters = runTargets.GetParameters();
                return parameters.Length == 5 && parameters[4].ParameterType == typeof(DateTime) && !parameters[4].IsOptional;
            });
        }

        private static string Claim(int count, string mode = "stored", string first = Ip, string mac = null,
            string name = null, string account = null)
        {
            var claim = new Dictionary<string, object> {
                ["targets"] = Enumerable.Range(1, count).Select(n => new {
                    ip = n == 1 ? first : "192.0.2." + n, mac, name
                }).ToArray(),
                ["package"] = new { catalog_sha256 = Digest, sha256 = Digest, bytes = 8, version = Worker.Version },
                ["account"] = new { mode }, ["enroll_token"] = Token
            };
            if (mode != "machine") { claim["cred_user"] = account ?? User; claim["cred_pass"] = Password; }
            return Json(claim);
        }

        // All target operations below are observations in memory. Only test-owned barriers can block.
        private sealed class Rig : IRemoteStarter, IShareIo, IProgressSink, IDisposable
        {
            internal readonly LanInstallPayload Payload;
            internal readonly LanInstallDeps Deps;
            internal readonly CancellationTokenSource Stop = new CancellationTokenSource();
            internal readonly ManualResetEventSlim Release = new ManualResetEventSlim();
            internal readonly ConcurrentQueue<(string Step, string Address)> Events = new ConcurrentQueue<(string, string)>();
            internal readonly ConcurrentQueue<TargetResult> Posts = new ConcurrentQueue<TargetResult>();
            private readonly HashSet<string> _terminalIps = new HashSet<string>();
            private readonly TaskCompletionSource<bool> _terminalsReceived = new TaskCompletionSource<bool>();
            internal readonly ConcurrentQueue<TimeSpan> TargetWaits = new ConcurrentQueue<TimeSpan>();
            internal readonly ConcurrentQueue<(string Id, bool Stop)> Removes = new ConcurrentQueue<(string, bool)>();
            internal readonly ConcurrentQueue<Thread> Workers = new ConcurrentQueue<Thread>();
            internal Action<string, string> OnStep;
            internal Action OnCoordinatorWait;
            internal Action AfterFolderCreated;
            internal Func<int, (StartState State, int Result)> ReadTask = n => (StartState.Finished, 0);
            internal bool RemoveOk = true, CleanupOk = true, ThrowOnPost, AdvanceCoordinatorGrace;
            internal DateTime? JobStartUtc;
            internal string Root = @"E:\System Root";
            private int _coordinator, _badObservation, _starts;
            private long _ticks;
            internal DateTime Now => Epoch.AddTicks(Interlocked.Read(ref _ticks));
            internal void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
            internal int Count(string step) => Events.Count(e => e.Step == step);

            internal Rig(int count = 1, string mode = "stored", string first = Ip, string mac = null,
                string name = null, string account = null)
            {
                if (!LanInstallPayload.TryParse(Claim(count, mode, first, mac, name, account), Portal, out var p, out _))
                    throw new InvalidDataException("Invalid test claim.");
                Payload = p;
                p.JobId = Job;
                Deps = new LanInstallDeps {
                    Starter = this, Share = this, Sink = this, UtcNow = () => Now, Wait = Wait,
                    SenderAddresses = () => new[] { Sender }, PortalUrl = Portal,
                    Arp = ip => { Step("arp", ip); return new byte[] { 2, 0, 0, 0, 0, 1 }; },
                    Resolve = host => { Step("resolve", host); return new[] { IPAddress.Parse(first) }; },
                    Smb445Open = ip => { Step("445", ip); return true; }
                };
            }

            private bool Wait(TimeSpan interval, CancellationToken stop)
            {
                if (stop.IsCancellationRequested) return false;
                if (Thread.CurrentThread.ManagedThreadId == _coordinator)
                {
                    if (AdvanceCoordinatorGrace && Stop.IsCancellationRequested) Advance(interval);
                    OnCoordinatorWait?.Invoke();
                }
                else { TargetWaits.Enqueue(interval); Advance(interval); }
                Thread.Yield();
                return !stop.IsCancellationRequested;
            }

            internal void Step(string step, string address)
            {
                Events.Enqueue((step, address));
                OnStep?.Invoke(step, address);
            }

            private void Observe(bool valid)
            {
                if (!valid) Interlocked.Exchange(ref _badObservation, 1);
            }

            private void Credentials(char[] user, char[] pass)
            {
                Observe(Payload.AccountMode == "machine" ? user == null && pass == null :
                    user != null && pass != null && user.SequenceEqual(Payload.CredUser) && pass.SequenceEqual(Payload.CredPass));
                var t = Thread.CurrentThread;
                Observe(t.IsBackground && !t.IsThreadPoolThread && t.GetApartmentState() == ApartmentState.MTA &&
                    Regex.IsMatch(t.Name ?? "", @"\ALanInstallTarget-[0-9]+\z"));
                Workers.Enqueue(t);
            }

            public ShareSession Open(string address, char[] user, char[] pass)
            {
                Credentials(user, pass);
                Step("open", address);
                return new Share(this, address);
            }

            public RemoteSession Connect(string address, char[] user, char[] pass)
            {
                Credentials(user, pass);
                Step("connect", address);
                return new Session(this, address);
            }

            private sealed class Share : ShareSession
            {
                private readonly Rig _f;
                private readonly string _address;
                private StagedInstaller _owned;
                internal Share(Rig f, string address) { _f = f; _address = address; }
                internal override string AdminShareLocalPath() { _f.Step("path", _address); return _f.Root; }
                internal override StagedInstaller Stage(string sourcePath, string sha256, long bytes, Func<bool> giveUp)
                {
                    _f.Observe(sourcePath == "fixture.msi" && sha256 == Digest && bytes == 8 && !giveUp());
                    _f.Step("stage", _address);
                    if (giveUp()) throw new StageCanceledException("none");
                    _owned = new StagedInstaller { DirectoryCreated = true, MarkerCreated = true, MsiCreated = true,
                        RelativePath = Relative, UncDirectory = @"\\" + _address + @"\admin$\Temp\" + Folder,
                        UncMsi = @"\\" + _address + @"\admin$\" + Relative };
                    try
                    {
                        _f.AfterFolderCreated?.Invoke();
                        if (giveUp()) throw new OperationCanceledException();
                    }
                    catch (OperationCanceledException)
                    {
                        bool cleaned = ReleaseFolder(_owned, "stage unwind");
                        throw new StageCanceledException(cleaned ? "done" : "left");
                    }
                    catch (ShareException ex)
                    {
                        bool cleaned = ReleaseFolder(_owned, "stage unwind");
                        if (ex.CleanupResult == null) ex.CleanupResult = cleaned ? "done" : "left";
                        throw;
                    }
                    catch { ReleaseFolder(_owned, "stage unwind"); throw; }
                    return _owned;
                }
                internal override bool Cleanup(StagedInstaller staged) => ReleaseFolder(staged, "cleanup");
                private bool ReleaseFolder(StagedInstaller staged, string step)
                {
                    _f.Observe(staged == _owned && staged != null);
                    _f.Step(step, _address);
                    return _f.CleanupOk;
                }
                public override void Dispose() { _f.Step("share dispose", _address); }
            }

            private sealed class Session : RemoteSession
            {
                private readonly Rig _f;
                private readonly string _address;
                private readonly Thread _owner = Thread.CurrentThread;
                private int _polls;
                internal Session(Rig f, string address) { _f = f; _address = address; }
                private void Step(string step) { _f.Observe(_owner == Thread.CurrentThread); _f.Step(step, _address); }
                internal override string StartInstall(string msiexecPath, string arguments, DateTime endUtc)
                {
                    // Other targets may advance the shared virtual clock between construction and this observation.
                    var latestExpiry = _f.Now.AddHours(2);
                    _f.Observe(msiexecPath == _f.Root + @"\System32\msiexec.exe" &&
                        arguments == "/i \"" + LocalMsi + "\" /qn /norestart ENROLLTOKEN=" + Token + " PORTAL=" + Portal &&
                        (_f.Payload.Targets.Count == 1 ? endUtc == latestExpiry : endUtc >= Epoch.AddHours(2) && endUtc <= latestExpiry));
                    Step("start");
                    return "fixture-" + Interlocked.Increment(ref _f._starts);
                }
                internal override StartState Poll(string taskId, out int taskResult)
                {
                    Step("poll");
                    var value = _f.ReadTask(++_polls);
                    taskResult = value.Result;
                    return value.State;
                }
                internal override bool Remove(string taskId, bool stopFirst)
                {
                    Step("remove"); _f.Removes.Enqueue((taskId, stopFirst)); return _f.RemoveOk;
                }
                public override void Dispose() => Step("scheduler dispose");
            }

            public void Report(int jobId, TargetResult r)
            {
                Observe(jobId == Job);
                bool safe = Clean(r.Ip) && Clean(r.State) && Clean(r.Reason) && Clean(r.Cleanup) && Clean(r.Detail);
                Observe(safe);
                if (!safe) return;
                Posts.Enqueue(new TargetResult { Ip = r.Ip, State = r.State, Reason = r.Reason,
                    Cleanup = r.Cleanup, MsiExit = r.MsiExit, Detail = r.Detail });
                if (r.State == "failed" || r.State == "installed" || r.State == "skipped")
                {
                    lock (_terminalIps)
                        if (_terminalIps.Add(r.Ip) && _terminalIps.Count == Payload.Targets.Count) _terminalsReceived.TrySetResult(true);
                }
                Step("post " + r.State, r.Ip);
                if (ThrowOnPost) throw new IOException("Fixture sink error.");
            }

            internal List<TargetResult> RunToReturn()
            {
                List<TargetResult> results = null;
                Exception failure = null;
                var runner = new Thread(() => {
                    _coordinator = Thread.CurrentThread.ManagedThreadId;
                    try { results = LanInstaller.RunTargets(Payload, "fixture.msi", Deps, Stop.Token, JobStartUtc ?? Deps.UtcNow()); }
                    catch (Exception e) { failure = e; }
                }) { IsBackground = true };
                runner.SetApartmentState(ApartmentState.MTA);
                runner.Start();
                // A wall-clock watchdog detects a deadlocked implementation. Simulated waits advance only Now.
                if (!runner.Join(TimeSpan.FromSeconds(5)))
                {
                    Stop.Cancel(); Release.Set();
                    throw new TimeoutException("Flow did not return.");
                }
                if (failure != null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
                return results;
            }

            internal List<TargetResult> Execute()
            {
                var results = RunToReturn();
                // The sink owns this acknowledgement. RunTargets has already returned, even when a sink is blocked.
                if (!_terminalsReceived.Task.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("Missing terminal receipt.");
                if (Volatile.Read(ref _badObservation) != 0 || results == null ||
                    !results.Select(r => r.Ip).SequenceEqual(Payload.Targets.Select(t => t.Ip)) ||
                    results.Any(r => !Clean(r.Detail) || !Clean(r.Reason) || !Clean(r.State) || !Clean(r.Cleanup)) ||
                    Posts.Any(r => !Payload.Targets.Any(t => t.Ip == r.Ip)) ||
                    !Clean(LanInstaller.BuildFinalOutput(results, User, Password, Token)))
                    throw new InvalidDataException("Invalid flow observation.");
                var states = new[] { "queued", "checking", "copying", "starting", "installing", "installed", "failed", "skipped" };
                foreach (var result in results)
                {
                    var posts = Posts.Where(r => r.Ip == result.Ip).ToArray();
                    var order = posts.Select(r => Array.IndexOf(states, r.State)).ToArray();
                    if (order.Any(i => i < 0) || !order.SequenceEqual(order.Distinct().OrderBy(i => i))
                        || posts.Count(r => Array.IndexOf(states, r.State) >= 5) != 1 ||
                        !Row(posts.Last(), result.State, result.Reason, result.MsiExit, result.Detail, result.Cleanup)
                        || posts.Any(r => !Clean(Json(LanInstallProgress.BuildBody(Job, r)))))
                        throw new InvalidDataException("Invalid progress sequence.");
                }
                return results;
            }

            public void Dispose()
            {
                Release.Set();
                foreach (var worker in Workers.Distinct()) worker.Join(TimeSpan.FromSeconds(1));
                Payload.Clear();
                Stop.Dispose();
                Release.Dispose();
            }
        }

        private sealed class DelegatingStarter : IRemoteStarter
        {
            private readonly Func<string, char[], char[], RemoteSession> _connect;
            internal DelegatingStarter(Func<string, char[], char[], RemoteSession> connect) { _connect = connect; }
            public RemoteSession Connect(string address, char[] user, char[] pass) => _connect(address, user, pass);
        }

        private sealed class PostRegisterFailureFolder
        {
            internal int Stops;
            internal int Deletes;
            private PostRegisterFailureTask _task;

            public object RegisterTask(string name, string xml, int flags, object userId, object password, int logonType, string sddl)
            {
                _task = new PostRegisterFailureTask(this);
                return _task;
            }

            public object GetTask(string name) => _task;

            public void DeleteTask(string name, int flags)
            {
                Interlocked.Increment(ref Deletes);
                throw new COMException("Simulated RPC failure.", unchecked((int)0x800706BA));
            }
        }

        private sealed class PostRegisterFailureTask
        {
            private readonly PostRegisterFailureFolder _folder;
            internal PostRegisterFailureTask(PostRegisterFailureFolder folder) { _folder = folder; }
            public string GetSecurityDescriptor(int info) => RemoteTaskStarter.TaskSddl;
            public object Run(object parameters) => throw new COMException("Simulated RPC failure.", unchecked((int)0x800706BA));
            public void Stop(int flags) => Interlocked.Increment(ref _folder.Stops);
        }

        private sealed class BlockingProgressSink : IProgressSink
        {
            private readonly ManualResetEventSlim _entered;
            private readonly ManualResetEventSlim _release;
            internal BlockingProgressSink(ManualResetEventSlim entered, ManualResetEventSlim release)
            {
                _entered = entered;
                _release = release;
            }
            public void Report(int jobId, TargetResult r)
            {
                _entered.Set();
                _release.Wait(TimeSpan.FromSeconds(5));
            }
        }

        private static void Flow(Action<string, Func<bool>> test)
        {
            foreach (string mode in new[] { "machine", "stored", "once" }) test("complete ordered flow with " + mode + " account", () => {
                using (var f = new Rig(mode: mode, mac: Mac, name: "desk.example.test")) {
                    f.ReadTask = n => n == 1 ? (StartState.Running, 0) : (StartState.Finished, 0);
                    var result = f.Execute().Single();
                    string[] order = { "arp", "post checking", "445", "resolve", "open", "path", "connect", "post copying", "stage",
                        "post starting", "start", "poll", "post installing", "poll", "remove", "cleanup",
                        "scheduler dispose", "share dispose", "post installed" };
                    return Row(result, "installed", null, 0, "", "done") && f.Events.Select(e => e.Step).SequenceEqual(order)
                        && f.Events.Where(e => e.Step == "open" || e.Step == "connect").All(e => e.Address == "desk.example.test")
                        && f.TargetWaits.Contains(TimeSpan.FromSeconds(5));
                }
            });
            foreach (bool offSubnet in new[] { false, true }) test(offSubnet ? "off-subnet skips before ARP" : "changed MAC skips before TCP or DNS", () => {
                using (var f = new Rig(first: offSubnet ? "198.51.100.1" : Ip, mac: "02:00:00:00:00:02", name: "desk")) {
                    var result = f.Execute().Single();
                    return Row(result, "skipped", offSubnet ? "outside_subnet" : "mac_changed", null, "", "none")
                        && f.Count("arp") == (offSubnet ? 0 : 1) && f.Count("445") + f.Count("resolve") + f.Count("open") + f.Count("connect") == 0;
                }
            });
            test("closed SMB port has a numeric error and stops before lookup or login", () => {
                using (var f = new Rig(name: "desk")) {
                    f.Deps.Smb445Open = addr => { f.Step("445", addr); return false; };
                    var r = f.Execute().Single();
                    return Regex.IsMatch(r.Detail, @"\Asmb win32 [0-9]+\z") && Row(r, "failed", "smb_unreachable", null, r.Detail, "none")
                        && f.Count("arp") + f.Count("resolve") + f.Count("open") + f.Count("stage") == 0;
                }
            });
            void Fault(string label, string at, string reason, string detail, Exception error, bool staged = false,
                string mode = "stored", string account = null)
            {
                test(label, () => {
                    using (var f = new Rig(mode: mode, account: account)) {
                        f.OnStep = (step, addr) => { if (step == at) throw error; };
                        return Row(f.Execute().Single(), "failed", reason, null, detail, staged ? "done" : "none")
                            && f.Count("cleanup") == (staged ? 1 : 0) && (at == "stage" || staged || f.Count("stage") == 0);
                    }
                });
            }
            foreach (int code in new[] { 86, 1326, 1331, 1907, 1909, 2202, 53, 67, 64, 1219 }) {
                bool rejected = new[] { 86, 1326, 1331, 1907, 1909, 2202 }.Contains(code);
                string reason = rejected ? "auth_failed" : "smb_unreachable", detail = "smb win32 " + code;
                Fault("share refused with " + code, "open", reason, detail, new ShareException(reason, detail, code, rejected));
            }
            foreach (int code in new[] { 5, 1327 }) foreach (string form in new[] { "local", "domain", "machine" }) {
                string reason = form == "local" ? "auth_local_account_filtered" : "auth_failed", detail = "smb win32 " + code;
                Fault("per-device access refusal " + code + " for " + form, "open", reason, detail, new ShareException(reason, detail, code),
                    mode: form == "machine" ? "machine" : "once", account: form == "domain" ? @"LAB\" + User : User);
            }
            Fault("admin share path lookup refused", "path", "copy_failed", "share path win32 53",
                new ShareException("copy_failed", "share path win32 53", 53));
            test("invalid admin share path is rejected before scheduler connect", () => {
                using (var f = new Rig()) {
                    f.Root = @"..\Windows";
                    var r = f.Execute().Single();
                    return Regex.IsMatch(r.Detail, @"\Ashare path win32 [0-9]+\z") &&
                        Row(r, "failed", "copy_failed", null, r.Detail, "none") && f.Count("connect") + f.Count("stage") == 0;
                }
            });
            foreach (var row in new[] { ("connect", "connect", 0x800706BAu, "task_service_blocked"),
                ("connect", "connect", 0x8007052Eu, "auth_failed"), ("start", "register", 0x80070005u, "task_create_failed"),
                ("start", "run", 0x80070005u, "task_create_failed"), ("start", "register", 0x800706BAu, "task_service_blocked"),
                ("start", "run", 0x800706BAu, "task_service_blocked") }) {
                string detail = "sched " + row.Item2 + " hr 0x" + row.Item3.ToString("X8");
                Fault("scheduler " + row.Item2 + " refusal " + row.Item3.ToString("X8"), row.Item1, row.Item4, detail,
                    new RemoteStartException(row.Item4, detail, unchecked((int)row.Item3)), row.Item1 == "start");
            }
            foreach (string detail in new[] { "stage win32 5", "stage policy" })
                Fault(detail, "stage", "copy_failed", detail, new ShareException("copy_failed", detail, 5));
            test("staged hash mismatch never starts a task", () => {
                using (var f = new Rig()) {
                    f.AfterFolderCreated = () => {
                        throw new ShareException("copy_failed", "staged hash mismatch", 0) { CleanupResult = f.CleanupOk ? "done" : "left" };
                    };
                    var r = f.Execute().Single();
                    return Row(r, "failed", "copy_failed", null, "staged hash mismatch", "done")
                        && f.Count("start") + f.Count("cleanup") == 0 && f.Count("stage unwind") == 1;
                }
            });
            test("stage failure with unconfirmed folder cleanup reports left", () => {
                using (var f = new Rig()) {
                    f.CleanupOk = false;
                    f.AfterFolderCreated = () => { throw new ShareException("copy_failed", "staged hash mismatch", 0); };
                    var r = f.Execute().Single();
                    return Row(r, "failed", "copy_failed", null, "staged hash mismatch", "left")
                        && f.Count("start") + f.Count("cleanup") == 0 && f.Count("stage unwind") == 1;
                }
            });
            foreach (var stageCase in new[] { ("before-folder", true, "none"), ("cleaned", true, "done"), ("retained", false, "left") })
                test("target deadline during stage copy reports cleanup " + stageCase.Item1, () => {
                    using (var f = new Rig()) {
                        f.CleanupOk = stageCase.Item2;
                        if (stageCase.Item1 == "before-folder")
                            f.OnStep = (step, a) => { if (step == "stage") f.Advance(TimeSpan.FromMinutes(15)); };
                        else
                            f.AfterFolderCreated = () => f.Advance(TimeSpan.FromMinutes(15));
                        var r = f.Execute().Single();
                        return Row(r, "failed", "timeout", null, "", stageCase.Item3)
                            && f.Count("start") + f.Count("cleanup") == 0 && f.Count("stage unwind") == (stageCase.Item1 == "before-folder" ? 0 : 1);
                    }
                });
            test("register ok, run fails, delete fails reports cleanup left after stopping first", () => {
                using (var f = new Rig()) {
                    var fakeFolder = new PostRegisterFailureFolder();
                    f.Deps.Starter = new DelegatingStarter((addr, u, p) =>
                        new RemoteTaskStarter.ConnectedTaskSession(Job, new object(), fakeFolder));
                    var r = f.Execute().Single();
                    return Row(r, "failed", "task_service_blocked", null, "sched run hr 0x800706BA", "left")
                        && fakeFolder.Stops == 1 && fakeFolder.Deletes == 1 && f.Count("cleanup") == 1;
                }
            });
            test("unexpected poll exception stops and removes the started task and reports internal", () => {
                using (var f = new Rig()) {
                    f.ReadTask = n => throw new InvalidOperationException("Unexpected fixture failure.");
                    var r = f.Execute().Single();
                    return Row(r, "failed", null, null, "internal", "done")
                        && f.Removes.Count == 1 && f.Removes.Single().Stop && f.Count("cleanup") == 1;
                }
            });
            foreach (string field in new[] { "user", "password", "token" })
                test("wiped " + field + " records an internal failure before authentication", () => {
                    using (var f = new Rig()) {
                        var secret = field == "token" ? f.Payload.EnrollToken : field == "user" ? f.Payload.CredUser : f.Payload.CredPass;
                        Array.Clear(secret, 0, secret.Length);
                        return Row(f.Execute().Single(), "failed", null, null, "internal", "none") &&
                            f.Count("open") + f.Count("connect") + f.Count("stage") == 0;
                    }
                });
            test("argument preparation observes a token wiped after authentication", () => {
                using (var f = new Rig()) {
                    f.AfterFolderCreated = () => Array.Clear(f.Payload.EnrollToken, 0, f.Payload.EnrollToken.Length);
                    return Row(f.Execute().Single(), "failed", null, null, "internal", "done")
                        && f.Count("start") == 0 && f.Count("cleanup") == 1;
                }
            });
            test("cleared credential arrays record an internal failure without opening a session", () => {
                using (var f = new Rig()) {
                    f.Payload.Clear();
                    return Row(f.Execute().Single(), "failed", null, null, "internal", "none")
                        && f.Count("open") + f.Count("connect") == 0;
                }
            });
            test("a throwing resolver during sender inventory reaches the outer worker error handler", () => {
                using (var f = new Rig()) {
                    // The target-name and MAC helpers handle lookup errors locally. Sender inventory is enumerated by the worker.
                    f.Deps.Resolve = name => { f.Step("resolve sender", name); throw new IOException("Fixture lookup failed."); };
                    f.Deps.SenderAddresses = () => new[] { "sender.example.test" }.SelectMany(name => f.Deps.Resolve(name)).Select(ip => ip.ToString());
                    var previous = Log.SinkForTests;
                    int workerErrors = 0;
                    Log.SinkForTests = (level, message) => {
                        if (message.StartsWith("LAN install worker IOException ", StringComparison.Ordinal)) Interlocked.Increment(ref workerErrors);
                        previous(level, message);
                    };
                    try {
                        return Row(f.Execute().Single(), "failed", null, null, "internal", "none") && workerErrors == 1
                            && f.Count("resolve sender") == 1 && f.Count("445") + f.Count("open") == 0;
                    } finally { Log.SinkForTests = previous; }
                }
            });
            Fault("security read-back refused", "start", "task_create_failed", "task acl",
                new RemoteStartException("task_create_failed", "task acl", 0), true);
            test("argument refusal cleans the staged package", () => {
                using (var f = new Rig()) {
                    f.Deps.PortalUrl = Portal + "/%41";
                    return Row(f.Execute().Single(), "failed", "task_create_failed", null, "arguments", "done")
                        && f.Count("start") == 0 && f.Count("cleanup") == 1;
                }
            });
            foreach (int code in new[] { 0, 3010, 1, 1603, 1619, 65535, 65536, -2147024894, 0x41306 }) {
                bool valid = code >= 0 && code <= 65535, ok = code == 0 || code == 3010;
                string reason = !valid ? "task_create_failed" : ok ? null : "msi_exit";
                string detail = !valid ? "task result 0x" + unchecked((uint)code).ToString("X8") : code == 3010 ? "restart required" : "";
                int? exit = valid ? (int?)code : null;
                test("finished task result " + code, () => {
                    using (var f = new Rig()) {
                        f.ReadTask = n => (StartState.Finished, code);
                        return Row(f.Execute().Single(), ok ? "installed" : "failed", reason, exit, detail, "done");
                    }
                });
                test("pure result template " + code, () => {
                    var r = LanInstaller.ClassifyTaskResult(code, false);
                    return r.State == (ok ? "installed" : "failed") && r.Reason == reason && r.Detail == detail && r.MsiExit == exit;
                });
            }
            foreach (int retryResult in new[] { 0, 1618 }) test("one retry for busy MSI, second exit " + retryResult, () => {
                using (var f = new Rig()) {
                    f.ReadTask = n => (StartState.Finished, n == 1 ? 1618 : retryResult);
                    bool ok = retryResult == 0;
                    return Row(f.Execute().Single(), ok ? "installed" : "failed", ok ? null : "msi_busy", retryResult, "", "done")
                        && f.Count("start") == 2 && f.Removes.Select(r => r.Id).SequenceEqual(new[] { "fixture-1", "fixture-2" })
                        && f.Events.Select(e => e.Step).Where(s => s == "start" || s == "remove")
                            .SequenceEqual(new[] { "start", "remove", "start", "remove" })
                        && f.TargetWaits.Count(t => t == TimeSpan.FromSeconds(60)) == 1;
                }
            });
            test("pure busy result after retry", () => {
                var r = LanInstaller.ClassifyTaskResult(1618, true);
                return r.State == "failed" && r.Reason == "msi_busy" && r.MsiExit == 1618 && r.Detail == "";
            });
            foreach (int errors in new[] { 2, 3 }) test(errors + " consecutive poll failures", () => {
                using (var f = new Rig()) {
                    const string detail = "sched query hr 0x800706BA";
                    f.ReadTask = n => n <= errors ? throw new RemoteStartException("task_service_blocked", detail, unchecked((int)0x800706BA)) :
                        (StartState.Finished, 0);
                    var r = f.Execute().Single();
                    return f.Count("poll") == 3 && (errors == 3 ? Row(r, "failed", "task_service_blocked", null, detail, "done") :
                        Row(r, "installed", null, 0, "", "done"));
                }
            });
            test("disappeared task has no process exit", () => {
                using (var f = new Rig()) { f.ReadTask = n => (StartState.Missing, 0); return Row(f.Execute().Single(), "failed", null, null, "task missing", "done"); }
            });
            test("a successful poll resets the consecutive error count", () => {
                using (var f = new Rig()) {
                    f.ReadTask = n => n == 3 ? (StartState.Running, 0) : n == 6 ? (StartState.Finished, 0)
                        : throw new RemoteStartException("task_service_blocked", "sched query hr 0x800706BA", unchecked((int)0x800706BA));
                    return Row(f.Execute().Single(), "installed", null, 0, "", "done") && f.Count("poll") == 6;
                }
            });
            foreach (bool folderFails in new[] { false, true }) test("unconfirmed " + (folderFails ? "folder" : "task") + " cleanup reports left", () => {
                using (var f = new Rig()) {
                    f.RemoveOk = folderFails; f.CleanupOk = !folderFails;
                    return Row(f.Execute().Single(), "installed", null, 0, "", "left") && f.Count("cleanup") == (folderFails ? 5 : 1)
                        && (!folderFails || f.TargetWaits.Count(t => t == TimeSpan.FromSeconds(2)) == 4);
                }
            });
            test("a throwing progress sink cannot change the install outcome", () => {
                using (var f = new Rig()) { f.ThrowOnPost = true; return Row(f.Execute().Single(), "installed", null, 0, "", "done"); }
            });
        }

        private static void Limits(Action<string, Func<bool>> test)
        {
            test("one rejected login retires the credential for six targets", () => {
                using (var f = new Rig(6)) {
                    f.OnStep = (s, a) => { if (s == "open") throw new ShareException("auth_failed", "smb win32 1326", 1326, true); };
                    var rows = f.Execute();
                    return f.Count("open") == 1 && f.Count("stage") == 0 &&
                        rows.Count(r => Row(r, "failed", "auth_failed", null, "smb win32 1326", "none")) == 1 &&
                        rows.Count(r => Row(r, "failed", "auth_failed", null, "credential rejected earlier", "none")) == 5;
                }
            });
            test("a scheduler logon rejection retires the credential before subsequent logins", () => {
                using (var f = new Rig(6))
                using (var retired = new ManualResetEventSlim()) {
                    f.OnStep = (step, addr) => {
                        if (step == "445" && addr != Ip && !retired.Wait(TimeSpan.FromSeconds(2))) throw new TimeoutException();
                        if (step == "connect") throw new RemoteStartException("auth_failed", "sched connect hr 0x8007052E", unchecked((int)0x8007052E));
                        if (step == "post failed" && addr == Ip) retired.Set();
                    };
                    var rows = f.Execute();
                    return f.Count("open") == 1 && f.Count("connect") == 1 && f.Count("stage") == 0 &&
                        Row(rows[0], "failed", "auth_failed", null, "sched connect hr 0x8007052E", "none") &&
                        rows.Skip(1).All(r => Row(r, "failed", "auth_failed", null, "credential rejected earlier", "none"));
                }
            });
            test("one access denial leaves other targets eligible", () => {
                using (var f = new Rig(6)) {
                    f.OnStep = (s, a) => { if (s == "open" && a == Ip) throw new ShareException("auth_local_account_filtered", "smb win32 5", 5); };
                    var rows = f.Execute();
                    return Row(rows[0], "failed", "auth_local_account_filtered", null, "smb win32 5", "none")
                        && rows.Skip(1).All(r => Row(r, "installed", null, 0, "", "done")) && f.Count("open") == 6;
                }
            });
            test("scheduler connect access denial 0x80070005 is per-target and does not retire the credential", () => {
                using (var f = new Rig(6)) {
                    f.OnStep = (s, a) => {
                        if (s == "connect" && a == Ip)
                            throw new RemoteStartException("auth_failed", "sched connect hr 0x80070005", unchecked((int)0x80070005));
                    };
                    var rows = f.Execute();
                    return Row(rows[0], "failed", "auth_failed", null, "sched connect hr 0x80070005", "none")
                        && rows.Skip(1).All(r => Row(r, "installed", null, 0, "", "done")) && f.Count("connect") == 6;
                }
            });
            test("one login canary precedes concurrent authentication", () => {
                using (var f = new Rig(6))
                using (var firstProbes = new CountdownEvent(3))
                using (var laterLogins = new CountdownEvent(3)) {
                    int probes = 0, opens = 0, passed = 0, earlyOverlap = 0, later = 0;
                    f.OnStep = (step, addr) => {
                        if (step == "445" && Interlocked.Increment(ref probes) <= 3) firstProbes.Signal();
                        if (step != "open") return;
                        if (Interlocked.Increment(ref opens) == 1) {
                            if (!firstProbes.Wait(TimeSpan.FromSeconds(2))) throw new TimeoutException();
                            Volatile.Write(ref passed, 1);
                        } else {
                            if (Volatile.Read(ref passed) == 0) Interlocked.Increment(ref earlyOverlap);
                            if (Interlocked.Increment(ref later) <= 3) laterLogins.Signal();
                            if (!laterLogins.Wait(TimeSpan.FromSeconds(2))) throw new TimeoutException();
                        }
                    };
                    return f.Execute().All(r => r.State == "installed") && earlyOverlap == 0 && opens == 6 && laterLogins.IsSet;
                }
            });
            test("eight targets finish on three dedicated threads and retain claim order", () => {
                using (var f = new Rig(8))
                using (var anotherFinished = new ManualResetEventSlim())
                using (var three = new CountdownEvent(3)) {
                    int active = 0, peak = 0, staged = 0;
                    object gate = new object();
                    f.OnStep = (step, a) => {
                        if (step == "stage") {
                            lock (gate) { peak = Math.Max(peak, ++active); }
                            if (Interlocked.Increment(ref staged) <= 3) three.Signal();
                            if (!three.Wait(TimeSpan.FromSeconds(2))) throw new TimeoutException();
                        }
                        if (step == "poll" && a == Ip && !anotherFinished.Wait(TimeSpan.FromSeconds(2))) throw new TimeoutException();
                        if (step == "post installed" && a != Ip) anotherFinished.Set();
                        if (step == "share dispose") lock (gate) { active--; }
                    };
                    return f.Execute().All(r => Row(r, "installed", null, 0, "", "done")) && staged == 8 && peak == 3
                        && f.Workers.Distinct().Count() == 3 && active == 0
                        && f.Posts.First(r => r.State == "installed").Ip != Ip;
                }
            });
            foreach (bool pending in new[] { true, false }) test(pending ? "start confirmation expires at 120 seconds" : "running task expires at 15 minutes", () => {
                using (var f = new Rig()) {
                    f.ReadTask = n => (pending ? StartState.Pending : StartState.Running, 0);
                    var r = f.Execute().Single();
                    return Row(r, "failed", pending ? "task_create_failed" : "timeout", null, pending ? "task not started" : "", "done")
                        && f.Removes.Count == 1 && f.Removes.Single().Stop && f.Now == Epoch + (pending ? TimeSpan.FromSeconds(120) : TimeSpan.FromMinutes(15));
                }
            });
            test("start cutoff skips every unstarted target without a probe", () => {
                using (var f = new Rig(4, mac: Mac, name: "desk")) {
                    int reads = 0;
                    f.Deps.UtcNow = () => Interlocked.Increment(ref reads) == 1 ? Epoch : Epoch.AddMinutes(80);
                    return f.Execute().All(r => Row(r, "skipped", "budget", null, "", "none"))
                        && !f.Events.Any(e => !e.Step.StartsWith("post ", StringComparison.Ordinal));
                }
            });
            test("supplied job start time counts download duration against the 80 minute cutoff", () => {
                using (var f = new Rig(4, mac: Mac, name: "desk")) {
                    f.JobStartUtc = Epoch;
                    f.Advance(TimeSpan.FromMinutes(80));
                    return f.Execute().All(r => Row(r, "skipped", "budget", null, "", "none"))
                        && !f.Events.Any(e => !e.Step.StartsWith("post ", StringComparison.Ordinal));
                }
            });
            test("hard deadline finalises a blocked in-flight target at 88 minutes", () => {
                using (var f = new Rig())
                using (var polling = new ManualResetEventSlim()) {
                    int reads = 0, reached = 0;
                    f.Advance(TimeSpan.FromMinutes(79));
                    f.Deps.UtcNow = () => Interlocked.Increment(ref reads) == 1 ? Epoch : f.Now;
                    f.OnStep = (s, a) => { if (s == "poll") { polling.Set(); f.Release.Wait(); } };
                    f.OnCoordinatorWait = () => { if (polling.IsSet && Interlocked.Exchange(ref reached, 1) == 0) f.Advance(Epoch.AddMinutes(88) - f.Now); };
                    var r = f.Execute().Single();
                    return Row(r, "failed", "budget", null, "in flight", "left") && f.Now == Epoch.AddMinutes(88);
                }
            });
            test("hard deadline finalises an unblocked polling worker at 88 minutes", () => {
                using (var f = new Rig()) {
                    f.JobStartUtc = Epoch;
                    f.Advance(TimeSpan.FromMinutes(79));
                    f.ReadTask = n => (StartState.Running, 0);
                    var r = f.Execute().Single();
                    return Row(r, "failed", "budget", null, "in flight", "left") && f.Now == Epoch.AddMinutes(88)
                        && f.Count("remove") == 0;
                }
            });
            test("stop returns within grace with staged and unstaged workers still blocked", () => {
                using (var f = new Rig(2))
                using (var polling = new ManualResetEventSlim())
                using (var checking = new ManualResetEventSlim()) {
                    f.AdvanceCoordinatorGrace = true;
                    DateTime stopped = Epoch;
                    f.OnStep = (step, addr) => {
                        if (step == "poll") { polling.Set(); f.Release.Wait(); }
                        if (step == "445" && addr != Ip) { f.Workers.Enqueue(Thread.CurrentThread); checking.Set(); f.Release.Wait(); }
                        if (step == "post failed") f.Release.Wait();
                    };
                    f.OnCoordinatorWait = () => {
                        if (polling.IsSet && checking.IsSet && !f.Stop.IsCancellationRequested) { stopped = f.Now; f.Stop.Cancel(); }
                    };
                    var rows = f.Execute();
                    var elapsed = f.Now - stopped;
                    int posted = f.Posts.Count;
                    f.Release.Set();
                    bool exited = f.Workers.Distinct().All(t => t.Join(TimeSpan.FromSeconds(1)));
                    return exited && f.Stop.IsCancellationRequested
                        && elapsed == TimeSpan.FromSeconds(5)
                        && Row(rows[0], "failed", null, null, "sender stopped", "left")
                        && Row(rows[1], "failed", null, null, "sender stopped", "none")
                        && f.Count("remove") + f.Count("cleanup") == 0 && f.Count("open") == 1 && f.Posts.Count == posted;
                }
            });
            foreach (bool deadlineMode in new[] { false, true }) test("finalisation with a sink blocked in checking stays bounded on " + (deadlineMode ? "88m deadline" : "stop"), () => {
                using (var f = new Rig(6))
                using (var sinkEntered = new ManualResetEventSlim())
                using (var releaseSink = new ManualResetEventSlim()) {
                    f.Deps.Sink = new BlockingProgressSink(sinkEntered, releaseSink);
                    if (deadlineMode) f.Advance(TimeSpan.FromMinutes(79));
                    DateTime stopped = Epoch;
                    int coordId = 0, jumped = 0;
                    f.Deps.Wait = (interval, stop) => {
                        if (stop.IsCancellationRequested) return false;
                        if (Thread.CurrentThread.ManagedThreadId == coordId) {
                            if (sinkEntered.IsSet) {
                                if (deadlineMode) {
                                    if (Interlocked.Exchange(ref jumped, 1) == 0) f.Advance(Epoch.AddMinutes(88) - f.Now);
                                } else if (!f.Stop.IsCancellationRequested) {
                                    stopped = f.Now;
                                    f.Stop.Cancel();
                                } else {
                                    f.Advance(interval);
                                }
                            }
                        } else {
                            f.Advance(interval);
                        }
                        Thread.Yield();
                        return !stop.IsCancellationRequested;
                    };
                    List<TargetResult> rows = null;
                    var runner = new Thread(() => {
                        coordId = Thread.CurrentThread.ManagedThreadId;
                        rows = LanInstaller.RunTargets(f.Payload, "fixture.msi", f.Deps, f.Stop.Token, Epoch);
                    }) { IsBackground = true };
                    runner.SetApartmentState(ApartmentState.MTA);
                    runner.Start();
                    bool finishedInTime = runner.Join(TimeSpan.FromSeconds(3));
                    var finishedClock = f.Now;
                    releaseSink.Set();
                    if (!finishedInTime || rows == null || rows.Count != 6) return false;
                    string output = LanInstaller.BuildFinalOutput(rows, User, Password, Token);
                    return Clean(output) && (deadlineMode
                        ? finishedClock == Epoch.AddMinutes(88) && rows.All(r => r.Reason == "budget")
                        : (finishedClock - stopped) == TimeSpan.FromSeconds(5) && rows.All(r => Row(r, "failed", null, null, "sender stopped", "none")));
                }
            });
            foreach (bool blockInsideCleanup in new[] { false, true }) test("stop during cleanup preserves a determined install result, blocked=" + blockInsideCleanup, () => {
                using (var f = new Rig())
                using (var inCleanup = new ManualResetEventSlim()) {
                    f.CleanupOk = false;
                    if (blockInsideCleanup) {
                        f.AdvanceCoordinatorGrace = true;
                        f.OnStep = (step, a) => { if (step == "cleanup") { inCleanup.Set(); f.Release.Wait(); } };
                        f.OnCoordinatorWait = () => { if (inCleanup.IsSet && !f.Stop.IsCancellationRequested) f.Stop.Cancel(); };
                    } else {
                        f.OnStep = (step, a) => { if (step == "cleanup") f.Stop.Cancel(); };
                    }
                    var r = f.Execute().Single();
                    f.Release.Set();
                    bool exited = f.Workers.Distinct().All(t => t.Join(TimeSpan.FromSeconds(1)));
                    return exited && Row(r, "installed", null, 0, "", "left") && f.Count("cleanup") == 1 && f.Count("remove") == 1;
                }
            });
            foreach (bool created in new[] { false, true }) test("stop during a blocked Stage, directory created=" + created, () => {
                using (var f = new Rig())
                using (var blocked = new ManualResetEventSlim()) {
                    void Block() { blocked.Set(); f.Release.Wait(); }
                    if (created) f.AfterFolderCreated = Block;
                    else f.OnStep = (step, a) => { if (step == "stage") Block(); };
                    f.OnCoordinatorWait = () => { if (blocked.IsSet && !f.Stop.IsCancellationRequested) f.Stop.Cancel(); };
                    var row = f.Execute().Single();
                    f.Release.Set();
                    bool exited = f.Workers.Distinct().All(t => t.Join(TimeSpan.FromSeconds(1)));
                    return exited && Row(row, "failed", null, null, "sender stopped", "left")
                        && (!created || f.Count("stage unwind") == 1)
                        && f.Count("start") + f.Count("remove") + f.Count("cleanup") == 0;
                }
            });
            test("stop before Stage is entered reports cleanup none", () => {
                using (var f = new Rig())
                using (var blocked = new ManualResetEventSlim()) {
                    f.OnStep = (step, a) => { if (step == "connect") { blocked.Set(); f.Release.Wait(); } };
                    f.OnCoordinatorWait = () => { if (blocked.IsSet && !f.Stop.IsCancellationRequested) f.Stop.Cancel(); };
                    var row = f.Execute().Single();
                    f.Release.Set();
                    bool exited = f.Workers.Distinct().All(t => t.Join(TimeSpan.FromSeconds(1)));
                    return exited && Row(row, "failed", null, null, "sender stopped", "none")
                        && f.Count("stage") + f.Count("start") + f.Count("remove") + f.Count("cleanup") == 0;
                }
            });

            foreach (bool created in new[] { false, true })
                test("hard deadline while Stage is still blocked reports left, directory created=" + created, () => {
                    using (var f = new Rig())
                    using (var blocked = new ManualResetEventSlim()) {
                        f.JobStartUtc = Epoch;
                        void Block() { blocked.Set(); f.Release.Wait(); }
                        if (created) f.AfterFolderCreated = Block;
                        else f.OnStep = (step, address) => { if (step == "stage") Block(); };
                        f.OnCoordinatorWait = () => {
                            if (blocked.IsSet && f.Now < Epoch + LanInstaller.HardDeadline)
                                f.Advance(Epoch + LanInstaller.HardDeadline - f.Now);
                        };
                        var rows = f.Execute();
                        string envelope = LanInstaller.BuildFinalOutput(rows);
                        f.Release.Set();
                        return f.Workers.Distinct().All(t => t.Join(TimeSpan.FromSeconds(1))) &&
                            Row(rows.Single(), "failed", "budget", null, "in flight", "left") &&
                            envelope == LanInstaller.BuildFinalOutput(rows) && f.Count("stage unwind") == (created ? 1 : 0) &&
                            f.Count("start") + f.Count("remove") + f.Count("cleanup") == 0;
                    }
                });

            foreach (string boundary in new[] { "stop", "hard", "timeout" })
            foreach (bool shareError in new[] { false, true })
            foreach (string cleanup in new[] { "none", "done", "left" })
            {
                if (boundary == "timeout" && !shareError) continue; // Covered by the per-target Stage cancellation table.
                test("worker completes Stage unwind before " + boundary + " finalisation: " + cleanup + ", share error=" + shareError, () => {
                    using (var f = new Rig())
                    using (var coordinatorWaiting = new ManualResetEventSlim())
                    using (var workerUnwound = new ManualResetEventSlim()) {
                        f.JobStartUtc = Epoch;
                        f.CleanupOk = cleanup == "done";
                        f.OnCoordinatorWait = () => {
                            coordinatorWaiting.Set();
                            if (!workerUnwound.Wait(TimeSpan.FromSeconds(3))) throw new TimeoutException("Stage did not unwind.");
                        };
                        void AtBoundary() {
                            if (!coordinatorWaiting.Wait(TimeSpan.FromSeconds(3))) throw new TimeoutException("Coordinator did not start.");
                            if (boundary == "stop") f.Stop.Cancel();
                            else f.Advance(boundary == "hard" ? LanInstaller.HardDeadline : LanInstaller.TargetBudget);
                            if (shareError) throw new ShareException("copy_failed", "stage policy", 0);
                        }
                        f.OnStep = (step, address) => {
                            if (step == "stage" && cleanup == "none") AtBoundary();
                            if (step == "share dispose") workerUnwound.Set();
                        };
                        if (cleanup != "none") f.AfterFolderCreated = AtBoundary;
                        var r = f.Execute().Single();
                        return Row(r, "failed", boundary == "stop" ? null : boundary == "hard" ? "budget" : "timeout", null,
                                boundary == "stop" ? "sender stopped" : boundary == "hard" ? "in flight" : "", cleanup)
                            && f.Count("start") + f.Count("remove") + f.Count("cleanup") == 0 && f.Count("stage unwind") == (cleanup == "none" ? 0 : 1);
                    }
                });
            }

            foreach (bool refuseStart in new[] { false, true })
                test("final rows survive a " + (refuseStart ? "refused" : "deferred") + " terminal post thread", () => {
                    using (var f = new Rig(2))
                    using (var blocked = new ManualResetEventSlim()) {
                        Action deferred = null;
                        int attempts = 0;
                        f.Deps.StartFinalPost = post => {
                            attempts++;
                            if (refuseStart) throw new InvalidOperationException("Fixture post thread unavailable.");
                            deferred = post;
                        };
                        f.OnStep = (s, addr) => {
                            if (s == "445" && addr != Ip) { f.Workers.Enqueue(Thread.CurrentThread); blocked.Set(); f.Release.Wait(); }
                        };
                        f.OnCoordinatorWait = () => {
                            if (blocked.IsSet && f.Posts.Any(p => p.State == "installed")) f.Stop.Cancel();
                        };
                        var rows = f.RunToReturn();
                        var final = LanInstaller.BuildFinalOutput(rows);
                        bool seenEarly = f.Posts.Any(p => p.State == "failed");
                        deferred?.Invoke();
                        return attempts == 1 && !seenEarly && f.Posts.Count(p => p.State == "failed") == (refuseStart ? 0 : 1)
                            && rows.Count == 2 && Row(rows[0], "installed", null, 0, "", "done")
                            && Row(rows[1], "failed", null, null, "sender stopped", "none") && final == LanInstaller.BuildFinalOutput(rows);
                    }
                });
        }

        private static void Files(Action<string, Func<bool>> test)
        {
            bool InScratch(Func<string, bool> verify)
            {
                string root = Path.Combine(Path.GetTempPath(), "milepost-flow-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(root);
                try { return verify(root); }
                finally { Directory.Delete(root, true); }
            }
            string NewCache(string root, string name)
            {
                string dir = Directory.CreateDirectory(Path.Combine(root, name)).FullName;
                File.WriteAllBytes(Path.Combine(dir, "download.msi"), new byte[] { 1, 2 });
                return dir;
            }
            string Owned() => "lan-install-47-" + Guid.NewGuid().ToString("N");
            test("Remove deletes only the cached MSI and its containing job folder", () => InScratch(root => {
                var dir = NewCache(root, Owned());
                var other = NewCache(root, Owned());
                LanInstallPackage.Remove(Path.Combine(dir, "download.msi"));
                return !Directory.Exists(dir) && File.Exists(Path.Combine(other, "download.msi"));
            }));
            test("startup cache sweep preserves unexpected files, unrelated folders and junction targets", () => InScratch(root => {
                string cache = Directory.CreateDirectory(Path.Combine(root, "cache")).FullName;
                var owned = NewCache(cache, Owned());
                var extra = NewCache(cache, Owned());
                var other = NewCache(cache, "unrelated");
                var external = NewCache(root, "outside-cache");
                var link = Path.Combine(cache, Owned());
                var links = new List<string>();
                File.WriteAllBytes(Path.Combine(extra, "foreign"), new byte[] { 3 });
                try {
                    LanDeployLowTests.Junction(link, external, links);
                    LanInstallPackage.CleanStaleCache(cache);
                    return !Directory.Exists(owned) && File.Exists(Path.Combine(extra, "foreign")) && Directory.Exists(link)
                        && File.Exists(Path.Combine(external, "download.msi")) && File.Exists(Path.Combine(other, "download.msi"));
                }
                finally { foreach (var junction in links) if (Directory.Exists(junction)) Directory.Delete(junction, false); }
            }));
            test("startup sweep excludes a job reserved before its download directory exists", () => InScratch(root => {
                string active;
                string stale = NewCache(root, "lan-install-470-" + Guid.NewGuid().ToString("N"));
                using (LanInstallPackage.ReserveJobCache(Job)) {
                    active = NewCache(root, Owned());
                    LanInstallPackage.CleanStaleCache(root);
                    if (Directory.Exists(stale) || !File.Exists(Path.Combine(active, "download.msi"))) return false;
                }
                LanInstallPackage.CleanStaleCache(root);
                return !Directory.Exists(active);
            }));
            test("staging sweep preserves a freshly marked local folder", () => InScratch(root => {
                var dir = Directory.CreateDirectory(Path.Combine(root, "milepost-" + Guid.NewGuid().ToString("N"))).FullName;
                var now = DateTime.UtcNow;
                LanDeployStaging.MarkCreated(root, dir, true, now);
                return LanInstallStaging.CleanStaleLocal(root, now) == 0 && File.Exists(Path.Combine(dir, LanDeployStaging.MarkerName));
            }));
        }

        private static void Pure(Action<string, Func<bool>> test)
        {
            foreach (string url in new[] { Portal, Portal + ":8443", Portal + ":8443/first/sub-path_2" })
                test("accepted install arguments retain exact quoting and the configured portal", () =>
                    RemoteTaskStarter.BuildArguments(LocalMsi, Token, url) ==
                    "/i \"" + LocalMsi + "\" /qn /norestart ENROLLTOKEN=" + Token + " PORTAL=" + url);
            foreach (string path in new[] { LocalMsi.Replace(" Root", "\"Root"), LocalMsi.Replace(" Root", "%Root"),
                LocalMsi.Replace(" Root", "$(x)"), LocalMsi.Replace(" Root", "&Root"), LocalMsi.Replace(" Root", ";Root"),
                LocalMsi.Replace(" Root", "\nRoot"), Relative, @"\\host\share\" + Relative,
                LocalMsi.Replace(".msi", ".exe"), LocalMsi.Replace(" Root", "."), LocalMsi.Replace(" Root", " "),
                LocalMsi.Replace("System Root", ".."), LocalMsi.Replace("System Root", new string('a', 65)) })
                test("unsafe MSI path is refused", () => ArgumentRejected(() => RemoteTaskStarter.BuildArguments(path, Token, Portal)));
            foreach (string token in new[] { " " + Token, Token + "\"", Token.ToUpperInvariant(), "invalid", "", null })
                test("unsafe or noncanonical enrollment token is refused", () => ArgumentRejected(() => RemoteTaskStarter.BuildArguments(LocalMsi, token, Portal)));
            foreach (string url in new[] { "http://portal.example.test", Portal + "?q=x", Portal + "/a b", Portal + "/%41",
                Portal + "/$x", Portal + "/a&b", Portal + "/a;b", Portal + "/x\"", Portal + "/\n", Portal + "#x" })
                test("unsafe portal URL is refused", () => ArgumentRejected(() => RemoteTaskStarter.BuildArguments(LocalMsi, Token, url)));
            test("task XML round-trips escaped text and has exactly one explicit action and one expiry trigger", () => {
                var doc = new XmlDocument { XmlResolver = null };
                const string command = @"E:\System Root\System32\msiexec.exe";
                const string argument = "fixture < & \"quoted\"";
                doc.LoadXml(RemoteTaskStarter.BuildTaskXml(command, argument, Epoch.AddHours(2)));
                var ns = new XmlNamespaceManager(doc.NameTable);
                ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
                string Get(string path) => doc.SelectSingleNode("/t:Task/" + path, ns)?.InnerText;
                var expected = new Dictionary<string, string> {
                    ["t:Actions/t:Exec/t:Command"] = command, ["t:Actions/t:Exec/t:Arguments"] = argument,
                    ["t:Principals/t:Principal/t:UserId"] = "S-1-5-18", ["t:Principals/t:Principal/t:RunLevel"] = "HighestAvailable",
                    ["t:Triggers/t:TimeTrigger/t:StartBoundary"] = "2000-01-01T00:00:00Z",
                    ["t:Triggers/t:TimeTrigger/t:EndBoundary"] = "2040-01-01T02:00:00Z",
                    ["t:Settings/t:StartWhenAvailable"] = "false", ["t:Settings/t:AllowStartOnDemand"] = "true",
                    ["t:Settings/t:DeleteExpiredTaskAfter"] = "PT0S", ["t:Settings/t:MultipleInstancesPolicy"] = "IgnoreNew",
                    ["t:Settings/t:ExecutionTimeLimit"] = "PT20M", ["t:Settings/t:Hidden"] = "true",
                    ["t:Settings/t:DisallowStartIfOnBatteries"] = "false", ["t:Settings/t:StopIfGoingOnBatteries"] = "false"
                };
                return doc.DocumentElement.GetAttribute("version") == "1.2" && expected.All(x => Get(x.Key) == x.Value)
                    && doc.SelectNodes("//t:Triggers/*", ns).Count == 1 && doc.SelectNodes("//t:Actions/*", ns).Count == 1
                    && !new[] { "RunOnlyIfIdle", "RunOnlyIfNetworkAvailable" }.Any(k => Get("t:Settings/t:" + k) == "true");
            });
            test("task name belongs to the job and uses the entire lowercase nonce", () => {
                var id = Guid.NewGuid();
                return RemoteTaskStarter.TaskName(Job, id) == "Milepost install 47-" + id.ToString("N");
            });
            foreach (var row in new[] {
                (false, 4, 0, StartState.Missing), (true, 4, 0, StartState.Running),
                (true, 2, 7, StartState.Pending), (true, 0, 9, StartState.Pending),
                (true, 3, 0x41303, StartState.Pending), (true, 1, 0x41303, StartState.Pending),
                (true, 3, 0x41301, StartState.Running), (true, 1, 0x41301, StartState.Running),
                (true, 3, 3010, StartState.Finished), (true, 1, 0, StartState.Finished),
                (true, 3, 0x41306, StartState.Finished), (true, 3, -1, StartState.Finished) })
                test("poll " + row.Item2 + "/" + row.Item3 + " yields " + row.Item4, () =>
                    RemoteTaskStarter.ClassifyPoll(row.Item1, row.Item2, row.Item3, out int result) == row.Item4
                    && (row.Item4 != StartState.Finished || result == row.Item3));
            uint[] rpc = { 0x800706BA, 0x800706BE, 0x800706BF, 0x800706D9, 0x800706BB, 0x80070035, 0x8007274C };
            uint[] logon = { 0x80070005, 0x8007052E, 0x80070056, 0x8007052F, 0x80070533, 0x80070775, 0x80070721, 0x80070569 };
            uint[] retireHr = { 0x8007052E, 0x80070056, 0x8007052F, 0x80070533, 0x80070775, 0x80070569 };
            foreach (uint hr in rpc.Concat(logon).Concat(new uint[] { 0x80004005 })) {
                test("scheduler retirement class " + hr.ToString("X8"), () =>
                    RemoteTaskStarter.IsCredentialRejected(unchecked((int)hr)) == retireHr.Contains(hr));
                foreach (StartStage stage in Enum.GetValues(typeof(StartStage))) {
                    string expected = stage == StartStage.Connect && logon.Contains(hr) ? "auth_failed"
                        : ((stage == StartStage.Run || stage == StartStage.Register) && !rpc.Contains(hr)) ? "task_create_failed" : "task_service_blocked";
                    test("HRESULT " + hr.ToString("X8") + " at " + stage, () =>
                        RemoteTaskStarter.ReasonForHResult(unchecked((int)hr), stage) == expected);
                }
            }
            foreach (var row in new[] {
                (@"DOM\name", "name", "DOM", false), (@".\name", "name", (string)null, true),
                ("name@realm", "name@realm", (string)null, false), ("name", "name", (string)null, true),
                (@"DeSk\name", "name", "DeSk", true) }) {
                test("account split preserves the selected identity", () => {
                    RemoteTaskStarter.SplitAccount(row.Item1.ToCharArray(), out var name, out var domain);
                    return name == row.Item2 && domain == row.Item3;
                });
                test("local account form follows the selected address", () => LanInstallStaging.IsLocalAccountForm(row.Item1, "desk") == row.Item4);
            }
            foreach (int code in new[] { 86, 1326, 1331, 1907, 1909, 2202, 5, 1327, 53, 67, 1219, 64 }) {
                bool rejected = new[] { 86, 1326, 1331, 1907, 1909, 2202 }.Contains(code);
                test("credential retirement class " + code, () => LanInstallStaging.IsCredentialRejected(code) == rejected);
                foreach (bool local in new[] { false, true }) {
                    string expected = rejected ? "auth_failed" : (code == 5 || code == 1327)
                        ? (local ? "auth_local_account_filtered" : "auth_failed") : "smb_unreachable";
                    test("SMB class " + code + " local=" + local, () => LanInstallStaging.ReasonForSmbError(code, local) == expected);
                }
            }
            foreach (var row in new (string Label, string Sddl, bool Allowed)[] {
                ("requested descriptor", "D:P(A;;FA;;;SY)(A;;FA;;;BA)", true),
                ("reordered entries", "D:P(A;;FA;;;BA)(A;;FA;;;SY)", true),
                ("auto-inherited flag", "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)", true),
                ("auto-inherit requested flag", "D:PAR(A;;FA;;;SY)(A;;FA;;;BA)", true),
                ("owner and group present", "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)", true),
                ("multiple SYSTEM grants", "D:P(A;;0x1200a9;;;SY)(A;;0x1f01ff;;;SY)(A;;FA;;;BA)", true),
                ("real windows-2022 read-back", "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;SY)", true),
                ("SYSTEM and Administrators without P", "D:(A;;FA;;;SY)(A;;FA;;;BA)", true),
                ("additional Users grant", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)", false),
                ("additional Authenticated Users grant", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)", false),
                ("additional Authenticated Users grant without P", "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)", false),
                ("additional Everyone grant without P", "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)", false),
                ("deny entry", "D:P(D;;FA;;;SY)(A;;FA;;;BA)", false),
                ("deny entry without P", "D:(D;;FR;;;SY)(A;;FA;;;SY)(A;;FA;;;BA)", false),
                ("only SYSTEM without P", "D:(A;;FA;;;SY)(A;;FR;;;SY)", false),
                ("only Administrators without P", "D:(A;;FA;;;BA)(A;;FR;;;BA)", false),
                ("inherit-only entry", "D:P(A;IO;FA;;;SY)(A;;FA;;;BA)", false),
                ("zero-mask entry", "D:P(A;;0x0;;;SY)(A;;FA;;;BA)", false),
                ("callback allow entry", "D:(A;;FA;;;SY)(A;;FA;;;BA)(XA;;FR;;;SY;(@User.Department == \"fixture\"))", false),
                ("object allow entry", "D:(A;;FA;;;SY)(A;;FA;;;BA)(OA;;FR;00000000-0000-0000-0000-000000000001;;SY)", false),
                ("empty DACL", "D:", false),
                ("null DACL", "D:NO_ACCESS_CONTROL", false),
                ("empty input", "", false),
                ("null input", null, false),
                ("unparsable SID", "D:P(A;;FA;;;S-1-invalid)(A;;FA;;;BA)", false) })
                test("task DACL, " + row.Label, () => RemoteTaskStarter.SecurityMatches(row.Sddl) == row.Allowed);
            test("paths are derived from the share's actual drive", () =>
                LanInstallStaging.LocalMsiPath(@"E:\System Root", Relative) == LocalMsi
                && LanInstallStaging.SystemMsiexecPath(@"E:\System Root") == @"E:\System Root\System32\msiexec.exe");
            foreach (var invalid in new[] { @"\\host\admin$", @"Windows", @"E:Windows", @"E:\Windows.", @"E:\..\Windows", @"E:\Windows " }) {
                test("invalid admin path rejected for the package", () => ArgumentRejected(() => LanInstallStaging.LocalMsiPath(invalid, Relative)));
                test("invalid admin path rejected for the executable", () => ArgumentRejected(() => LanInstallStaging.SystemMsiexecPath(invalid)));
            }
            foreach (var relative in new[] { @"..\file.msi", @"E:\file.msi", @"\\host\file.msi", @"Temp\..\" + Relative })
                test("MSI path refuses an escaping relative portion", () => ArgumentRejected(() => LanInstallStaging.LocalMsiPath(@"E:\System Root", relative)));
            string suffix = new string('a', 32);
            foreach (var row in new[] { ("lan-install-1-" + suffix, true), ("lan-install-1234567890-" + suffix, true),
                ("lan-install-12345678901-" + suffix, false), ("lan-install--" + suffix, false),
                ("lan-install-1-" + suffix.ToUpperInvariant(), false), ("lan-install-1-" + suffix + "\n", false),
                ("lan-install-1-" + suffix.Substring(1), false), (@"other\lan-install-1-" + suffix, false) })
                test("cache directory grammar accepts only complete owned names", () => LanInstallPackage.IsJobDirectoryName(row.Item1) == row.Item2);
        }
    }
}
