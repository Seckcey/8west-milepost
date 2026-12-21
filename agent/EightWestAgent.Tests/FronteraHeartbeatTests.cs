using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent.Tests
{
    internal static class FronteraHeartbeatTests
    {
        internal const string Origin = "https://portal.frontera.test";
        internal const string InitialBearer = "fake-frontera-bearer";
        private const string NextBearer = "fake-frontera-rotated";
        private const BindingFlags Instance = BindingFlags.Instance | BindingFlags.NonPublic;

        internal static void Run(Action<bool, string> check)
        {
            var frame = FronteraFleetWake.Subscription(0x0102030405060708L, new string('a', 64));
            check(FronteraTunnelProof.Hex(frame) == "010203040506070838b0048bfbacb5cb92d41cc6d240f24074bf43cd0453a3cb2a050e8e43e315e8",
                "the wake frame has an eight byte network-order id and the domain separated lease hash");
            var invalidLease = false;
            try { FronteraFleetWake.Subscription(1, new string('A', 64)); }
            catch (ArgumentException) { invalidLease = true; }
            check(invalidLease, "wake only accepts a canonical registration lease");
            FailureAcknowledgement(check);
            ServiceConsoleChanges(check);
            RequestsAndExpiry(check);
            InFlightAndWithdrawal(check);
            EnrollmentIsolationAndStop(check);
            IdentityWhileSuppressed(check);
            ConsoleOfferWithoutParts(check);
        }

        private static void FailureAcknowledgement(Action<bool, string> check)
        {
            var rig = new Rig();
            string hash = new string('b', 64), newer = new string('c', 64);
            rig.State.FailedInstallerSha256 = hash;
            rig.Hooks.HeartbeatSend = (_, body) =>
            {
                var fields = (Dictionary<string, object>)body;
                var report = (Dictionary<string, string>)fields["frontera_update"];
                check(report.Count == 2 && report["installer_sha256"] == hash && report["state"] == "failed",
                    "failure report carries the offered installer and no local diagnostics");
                return new Dictionary<string, object> { ["ok"] = false };
            };
            rig.QuietHeartbeat();
            check(rig.State.FailedInstallerSha256 == hash, "a rejected heartbeat retains the report");
            rig.Respond(Reply());
            rig.QuietHeartbeat();
            check(rig.State.FailedInstallerSha256 == hash, "an ordinary heartbeat cannot lose a deferred report");
            var ack = Reply();
            ack["frontera_failure_ack"] = hash;
            rig.Hooks.HeartbeatSend = (_, __) => { rig.State.FailedInstallerSha256 = newer; return ack; };
            rig.QuietHeartbeat();
            check(rig.State.FailedInstallerSha256 == newer, "an old reply cannot clear a later failure");
            rig.Respond(ack);
            rig.QuietHeartbeat();
            check(rig.State.FailedInstallerSha256 == newer, "a mismatched receipt cannot clear a later failure");
            ack["frontera_failure_ack"] = newer;
            rig.Respond(ack);
            rig.QuietHeartbeat();
            check(rig.State.FailedInstallerSha256 == "", "an accepted heartbeat acknowledges exactly the sent report");
        }

        // Milepost offers sessions that follow the Windows screen, and this computer does not have the verified parts for them.
        private static void ConsoleOfferWithoutParts(Action<bool, string> check)
        {
            var rig = new Rig();
            Dictionary<string, object> sent = null;
            var offered = Reply(generation: 7);
            rig.Hooks.HeartbeatSend = (_, body) =>
            {
                sent = (Dictionary<string, object>)body;
                return offered;
            };
            rig.Heartbeat();
            check(rig.Worker.CurrentFronteraOffer() != null && !sent.ContainsKey("frontera_candidate_sha256")
                && !((string[])sent["capabilities"]).Contains("frontera_console_v2"), "without the parts the heartbeat is what it always was");
            var console = (Dictionary<string, object>)offered["frontera"];
            console["payload"] = "frontera_console_v2";
            console["candidate_sha256"] = new string('a', 64);
            rig.Clock += 1000;
            rig.Heartbeat();
            check(rig.Worker.CurrentFronteraOffer() == null, "an offer for parts that are not installed is none, and it ends the one before");
        }

        // Drive the actual ServiceBase callback on an unstarted service object.
        // No service registration, installed helper, real console or HTTP is involved.
        private static void ServiceConsoleChanges(Action<bool, string> check)
        {
            var service = typeof(Worker).Assembly.GetType("EightWest.Agent.AgentService", true);
            var notify = service.GetMethod("OnSessionChange", Instance);
            var change = notify.GetParameters()[0].ParameterType;
            var reason = change.GetProperty("Reason").PropertyType;
            using (var instance = (IDisposable)Activator.CreateInstance(service))
            {
                void Send(string name) => notify.Invoke(instance, new[] {
                    Activator.CreateInstance(change, Instance | BindingFlags.Public, null,
                        new object[] { Enum.Parse(reason, name), 17 }, null) });
                var worker = (Worker)service.GetField("_worker", Instance).GetValue(instance);
                var owner = typeof(Worker).GetField("_fronteraRun", Instance);
                Send("SessionLock");
                check((bool)service.GetProperty("CanHandleSessionChangeEvent").GetValue(instance)
                    && owner.GetValue(worker) == null, "Windows notifications cannot create an unprovisioned Frontera worker");

                int listener = 0, probes = 0, notices = 0, reads = 0;
                var state = (int)FronteraTunnelWindows.ConsoleState.Unlocked;
                FronteraTunnelOffer current = null;
                Func<bool> valid = null;
                using (var host = new FronteraInstalledForeground(() => 100, () => {
                    Interlocked.Increment(ref listener);
                    return false;
                }))
                {
                    var run = new WorkerFronteraRun(host, () => {
                        Interlocked.Increment(ref reads);
                        return Volatile.Read(ref current);
                    }, () => new FronteraTunnelRunTime(100, 1800000000000), null, null,
                    readConsole: () => {
                        var snapshot = Volatile.Read(ref state);
                        Interlocked.Increment(ref probes);
                        return (FronteraTunnelWindows.ConsoleState)snapshot;
                    }, reportLocked: (_, __, allowed) => {
                        Volatile.Write(ref valid, allowed);
                        Interlocked.Increment(ref notices);
                    });
                    owner.SetValue(worker, run);
                    run.Start();
                    try
                    {
                        check(SpinWait.SpinUntil(() => Volatile.Read(ref listener) > 0 && Volatile.Read(ref reads) >= 2, 3000)
                            && probes == 0, "no console read without a current offer");
                        FronteraTunnelOffer.TryRead(Reply(generation: 17), Origin, InitialBearer, 42, 100, out var offer);
                        Volatile.Write(ref current, offer.BindEpoch(null));
                        worker.SignalFronteraRun();
                        check(SpinWait.SpinUntil(() => Volatile.Read(ref probes) > 0 && Volatile.Read(ref listener) >= 2, 3000)
                            && notices == 0, "fresh authority wakes the parked observer and local availability check");

                        int prior = Volatile.Read(ref probes);
                        Send("SessionLock");
                        check(SpinWait.SpinUntil(() => Volatile.Read(ref probes) > prior, 500),
                            "a Windows lock signal wakes the observer before fallback");
                        prior = Volatile.Read(ref probes);
                        Send("SessionLogon");
                        check(SpinWait.SpinUntil(() => Volatile.Read(ref probes) > prior, 500) && Volatile.Read(ref notices) == 0,
                            "another session's lock cannot report an unlocked console as locked");
                        Volatile.Write(ref state, (int)FronteraTunnelWindows.ConsoleState.Locked);
                        Send("ConsoleDisconnect");
                        check(SpinWait.SpinUntil(() => Volatile.Read(ref notices) == 1, 500) && valid(),
                            "actual console state, not the reason or session number, drives a lock report");
                        Volatile.Write(ref state, (int)FronteraTunnelWindows.ConsoleState.Unlocked);
                        check(!valid(), "an unlock invalidates an unsent report even before the notification");
                        prior = Volatile.Read(ref probes);
                        Send("SessionUnlock");
                        check(SpinWait.SpinUntil(() => Volatile.Read(ref probes) > prior, 500),
                            "unlock wakes the monitor before its fallback timer");
                        Volatile.Write(ref state, (int)FronteraTunnelWindows.ConsoleState.Locked);
                        Send("SessionLock");
                        check(SpinWait.SpinUntil(() => Volatile.Read(ref notices) == 2, 500) && valid(),
                            "a quick relock reports again without waiting for a periodic refresh");
                        Volatile.Write(ref current, null);
                        Send("SessionLogoff");
                        check(!valid(), "a late lock report cannot use a withdrawn offer");
                    }
                    finally
                    {
                        run.Stop();
                        check(run.Completion.Wait(3000), "the service observer cannot hold the scheduler on Stop");
                        Send("SessionLogon");
                        check(!run.HadUnconfirmedStopCleanup && run.Completion.IsCompleted,
                            "a late Windows notification cannot revive a stopped owner or invent a media outcome");
                    }
                }
            }
        }

        private static void RequestsAndExpiry(Action<bool, string> check)
        {
            var rig = new Rig();
            HttpWebRequest sent = null;
            rig.Hooks.HeartbeatSend = (request, _) =>
            {
                sent = request;
                return Reply(generation: 7);
            };
            check(rig.Heartbeat() == 18 && sent?.RequestUri.AbsoluteUri == Origin + "/api/heartbeat.php"
                && sent.Method == "POST" && !sent.AllowAutoRedirect
                && sent.Headers[HttpRequestHeader.Authorization] == "Bearer " + InitialBearer,
                "Frontera uses the exact authenticated normal heartbeat request and preserves pending jobs");
            var first = rig.Worker.CurrentFronteraOffer();
            check(first != null && first.Generation == 7 && first.AgentId == 42 && first.ReceivedAt == rig.Clock
                && first.MatchesCredential(Origin, InitialBearer, 42) && rig.State.TerminalAgentId == 42,
                "first authenticated heartbeat pins the numeric identity and publishes the v2 offer");

            rig.Clock += 30_000;
            rig.QuietHeartbeat();
            var refreshed = rig.Worker.CurrentFronteraOffer();
            check(first?.IsCurrent(refreshed, rig.Clock) == true
                && refreshed.ReceivedAt == rig.Clock && sent.Headers[HttpRequestHeader.Authorization] == "Bearer " + InitialBearer,
                "post-repair heartbeat refreshes the same live epoch using its own authenticated request");

            rig.Clock += FronteraTunnelOffer.LifetimeMilliseconds - 1;
            check(rig.Worker.CurrentFronteraOffer() != null, "Frontera offer remains current one millisecond before expiry");
            rig.Clock++;
            rig.Heartbeat();
            var afterExpiry = rig.Worker.CurrentFronteraOffer();
            check(afterExpiry != null && first?.IsCurrent(afterExpiry, rig.Clock) == false,
                "same-generation heartbeat at exact expiry creates a new epoch even without an expiry read");
            rig.Clock += FronteraTunnelOffer.LifetimeMilliseconds;
            check(rig.Worker.CurrentFronteraOffer() == null, "offer is unusable at exact monotonic expiry");

            rig.Respond(Reply(agent: 43L, generation: 7));
            check(rig.Heartbeat() == 18 && rig.Worker.CurrentFronteraOffer() == null && rig.State.TerminalAgentId == 42,
                "a wrong numeric identity never publishes an offer or changes the terminal pin");
            rig.Respond(Reply(agent: "42", generation: 7));
            rig.QuietHeartbeat();
            check(rig.Worker.CurrentFronteraOffer() == null, "a string agent ID is refused");
            rig.Respond(Reply(agent: 42L, generation: 7, contract: "managed_pilot"));
            rig.QuietHeartbeat();
            check(rig.Worker.CurrentFronteraOffer() == null, "a legacy Frontera contract does not enter the v2 slot");

            rig.Respond(Reply(agent: 42L, generation: 7));
            rig.Api.SetToken("synthetic-client-out-of-sync");
            rig.Heartbeat();
            check(rig.Worker.CurrentFronteraOffer() == null,
                "a request prepared with a bearer different from the enrollment cannot publish");
            rig.Api.SetToken(InitialBearer);
            rig.Heartbeat();
            check(rig.Worker.CurrentFronteraOffer()?.AgentId == 42,
                "the matching Int64 agent identity works when the exact saved bearer is sent");
            rig.ChangePortal("http://portal.frontera.test");
            rig.QuietHeartbeat();
            check(rig.Worker.CurrentFronteraOffer() == null, "plain HTTP cannot publish or preserve the HTTPS offer");
            rig.ChangePortal("https://another.frontera.test");
            rig.Heartbeat();
            check(rig.Worker.CurrentFronteraOffer() == null, "the old shared client cannot answer for a different HTTPS portal");
            rig.QuietHeartbeat();
            check(rig.Worker.CurrentFronteraOffer()?.Origin == "https://another.frontera.test",
                "the correctly addressed post-repair heartbeat can bind a new HTTPS portal");
        }

        private static void InFlightAndWithdrawal(Action<bool, string> check)
        {
            var rig = new Rig();
            rig.Respond(Reply(generation: 3));
            rig.Heartbeat();
            var original = rig.Worker.CurrentFronteraOffer();
            rig.WithDelayedReply(rig.Heartbeat, Reply(generation: 3), () =>
            {
                rig.Respond(Reply());
                rig.QuietHeartbeat();
                check(rig.Worker.CurrentFronteraOffer() == null, "omission on the newer quiet heartbeat withdraws the offer");
            });
            check(rig.Worker.CurrentFronteraOffer() == null, "an older normal heartbeat cannot resurrect a withdrawn offer");
            rig.Respond(Reply(generation: 3));
            rig.Heartbeat();
            check(original?.IsCurrent(rig.Worker.CurrentFronteraOffer(), rig.Clock) == false,
                "advertising the same binding after withdrawal cannot revive its old epoch");
            rig.WithDelayedReply(rig.QuietHeartbeat, Reply(), () =>
            {
                rig.Respond(Reply(generation: 4));
                rig.Heartbeat();
            });
            var replacement = rig.Worker.CurrentFronteraOffer();
            check(replacement?.Generation == 4, "a late quiet omission cannot retire the newer normal heartbeat");

            rig.Hooks.HeartbeatSend = (_, __) => throw new ApiException(503, "synthetic");
            rig.QuietHeartbeat();
            check(ReferenceEquals(replacement, rig.Worker.CurrentFronteraOffer()),
                "a transient transport failure keeps the previously published TTL");
            rig.Hooks.HeartbeatSend = (_, __) => throw new ApiException(403, "synthetic");
            rig.QuietHeartbeat();
            check(rig.Worker.CurrentFronteraOffer() == null, "an authorization refusal retires the live offer");
        }

        private static void EnrollmentIsolationAndStop(Action<bool, string> check)
        {
            var rig = new Rig();
            rig.Respond(Reply(generation: 17));
            rig.Heartbeat();
            var initial = rig.Worker.CurrentFronteraOffer();
            rig.WithDelayedReply(rig.QuietHeartbeat, Reply(generation: 17), () =>
            {
                rig.Hooks.PortalPost = (path, _, auth) =>
                {
                    check(path == "/api/enroll.php" && auth && rig.Worker.CurrentFronteraOffer() == null,
                        "real enrollment fences Frontera before sending the credential exchange");
                    return new Dictionary<string, object> { ["ok"] = true, ["token"] = NextBearer };
                };
                check((bool)rig.Call("Enroll"), "synthetic credential rotation uses the real enrollment path");
                rig.Respond(Reply(agent: 43L, generation: 17));
                rig.Heartbeat();
            });
            var rotated = rig.Worker.CurrentFronteraOffer();
            check(rotated != null && rotated.MatchesCredential(Origin, NextBearer, 43)
                && initial?.IsCurrent(rotated, rig.Clock) == false,
                "old quiet reply cannot overwrite the offer bound to the rotated enrollment and identity");

            rig.WithDelayedReply(rig.Heartbeat, Reply(agent: 43L, generation: 17), () =>
            {
                rig.Call("BeginIsolationApply");
                rig.Respond(Reply(agent: 43L, generation: 17));
                rig.QuietHeartbeat();
                check(rig.Worker.CurrentFronteraOffer() == null, "an in-flight isolation apply retires and suppresses offers");
                // Release the simulated isolation without invoking any host firewall operation.
                rig.Set("_isolationApplyInFlight", false);
            });
            check(rig.Worker.CurrentFronteraOffer() == null, "an offer sent before isolation cannot return after lift");
            rig.Respond(Reply(agent: 43L, generation: 17));
            rig.QuietHeartbeat();
            check(rig.Worker.CurrentFronteraOffer() != null, "a fresh heartbeat may offer access after isolation lifts");
            rig.WithDelayedReply(rig.QuietHeartbeat, Reply(agent: 43L, generation: 17), () => rig.Worker.Stop());
            check(rig.Worker.CurrentFronteraOffer() == null, "shutdown retires the live offer and fences pending replies");
        }

        private static void IdentityWhileSuppressed(Action<bool, string> check)
        {
            var rig = new Rig();
            rig.State.Isolated = true;
            rig.Respond(Reply(generation: 21));
            rig.Heartbeat();
            check(rig.State.TerminalAgentId == 42 && rig.Worker.CurrentFronteraOffer() == null,
                "the first authenticated heartbeat establishes identity while isolation suppresses offers");
            rig.State.Isolated = false;
            rig.Respond(Reply(agent: 43L, generation: 21));
            rig.QuietHeartbeat();
            check(rig.State.TerminalAgentId == 42 && rig.Worker.CurrentFronteraOffer() == null,
                "an identity first observed during isolation prevents a wrong offer after lift");
            rig.Respond(Reply(generation: 21));
            rig.QuietHeartbeat();
            check(rig.Worker.CurrentFronteraOffer()?.AgentId == 42, "the correct authenticated identity offers access after lift");

            rig.WithDelayedReply(rig.QuietHeartbeat, Reply(generation: 21), () =>
            {
                rig.Hooks.PortalPost = (_, __, ___) => new Dictionary<string, object> { ["ok"] = true, ["token"] = NextBearer };
                check((bool)rig.Call("Enroll") && rig.State.TerminalAgentId == 0,
                    "a successful rotation resets the identity before the delayed old response");
            });
            check(rig.State.TerminalAgentId == 42 && rig.Worker.CurrentFronteraOffer() == null,
                "a late pre-rotation quiet response can still complete terminal handling without setting Frontera identity");
            rig.Respond(Reply(agent: 43L, generation: 21));
            rig.Heartbeat();
            check(rig.Worker.CurrentFronteraOffer()?.MatchesCredential(Origin, NextBearer, 43) == true,
                "the first authenticated new response pins Frontera to the new credential's identity");
        }

        internal static Dictionary<string, object> Reply(object agent = null, long? generation = null,
            string contract = FronteraTunnelWire.Protocol)
        {
            var reply = new Dictionary<string, object> { ["ok"] = true, ["agent_id"] = agent ?? 42, ["pending_jobs"] = 18 };
            if (generation.HasValue)
                reply["frontera"] = new Dictionary<string, object>
                {
                    ["contract"] = contract, ["generation"] = generation.Value, ["ttl_seconds"] = 90,
                };
            return reply;
        }

        internal sealed class Rig
        {
            internal readonly Worker Worker = new Worker();
            internal readonly AgentState State = new AgentState { AgentUid = "synthetic-agent", AuthToken = InitialBearer };
            internal readonly ApiClient Api = new ApiClient(Origin, InitialBearer);
            internal readonly WorkerRuntimeTestHooks Hooks;
            internal long Clock = 100;

            internal Rig()
            {
                Set("_state", State);
                Set("_api", Api);
                ChangePortal(Origin);
                Hooks = new WorkerRuntimeTestHooks
                {
                    EnrollmentElapsed = () => TimeSpan.FromMilliseconds(Interlocked.Read(ref Clock)),
                    HeartbeatLocalIp = () => "192.0.2.2",
                };
                Worker.SetRuntimeTestHooksForTests(Hooks);
            }

            internal int Heartbeat() => (int)Call("Heartbeat");
            internal void QuietHeartbeat() => Call("PushHeartbeatQuiet");
            internal void Respond(Dictionary<string, object> reply) => Hooks.HeartbeatSend = (_, __) => reply;
            internal object Call(string name, params object[] arguments)
                => typeof(Worker).GetMethod(name, Instance).Invoke(Worker, arguments);
            internal void Set(string name, object value) => typeof(Worker).GetField(name, Instance).SetValue(Worker, value);
            internal WorkerFronteraRun RunOwner => (WorkerFronteraRun)typeof(Worker).GetField("_fronteraRun", Instance).GetValue(Worker);
            internal void ChangePortal(string origin) => Call("SetWorkerConfig", new Config { PortalUrl = origin, EnrollKey = "fixture" });

            internal void WithDelayedReply<T>(Func<T> call, Dictionary<string, object> reply, Action later)
                => WithDelayedReply(() => { call(); }, reply, later);

            internal void WithDelayedReply(Action call, Dictionary<string, object> reply, Action later)
            {
                using (var requested = new ManualResetEventSlim())
                using (var release = new ManualResetEventSlim())
                {
                    Hooks.HeartbeatSend = (_, __) =>
                    {
                        requested.Set();
                        Wait(release);
                        return reply;
                    };
                    var pending = Task.Run(call);
                    try
                    {
                        Wait(requested);
                        later();
                    }
                    finally
                    {
                        release.Set();
                        if (!pending.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException("Heartbeat fixture did not settle");
                    }
                }
            }

            private static void Wait(ManualResetEventSlim gate)
            {
                if (!gate.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException("Heartbeat fixture rendezvous timed out");
            }
        }
    }
}
