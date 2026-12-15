using System;
using System.Collections.Generic;
using System.Net;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent.Tests
{
    internal static class FronteraHeartbeatTests
    {
        internal const string Origin = "https://portal.frontera.test";
        internal const string InitialBearer = "synthetic-frontera-bearer";
        private const string NextBearer = "synthetic-frontera-rotated";
        private const BindingFlags Instance = BindingFlags.Instance | BindingFlags.NonPublic;

        internal static void Run(Action<bool, string> check)
        {
            RequestsAndExpiry(check);
            InFlightAndWithdrawal(check);
            EnrollmentIsolationAndStop(check);
            IdentityWhileSuppressed(check);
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
