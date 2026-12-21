using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Threading;

namespace EightWest.Agent.Tests
{
    internal static class FleetSetupTests
    {
        internal static void Run(Action<bool,string> check, string root)
        {
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
            var worker = new Worker();
            var state = new AgentState { RustDeskInstallUnconfirmed = true };
            int applies = 0, restarts = 0, starts = 0;
            bool installed = false, running = true, startWorks = false;
            var manager = new RustDeskManager("relay.example.test", "PUBLIC_KEY_FIXTURE")
            {
                ServiceConfigDirectoryOverrideForTests = root,
                RelayConfigDirectoriesOverrideForTests = new[] { root },
                InstalledProbeForTests = () => installed,
                ServiceProbeForTests = () => new RustDeskServiceStatus
                    { Discovered = true, Running = running, State = running ? "running" : "stopped" },
                ServiceRecoveryForTests = timeout =>
                {
                    if (!running) starts++;
                    running |= startWorks;
                    return new KeyValuePair<bool, string>(running, "");
                },
                DeviceIdProbeForTests = () => "fixture-id",
                SessionProbe = () => false,
                EndpointReachabilityProbeForTests = (host, port, timeout) => true,
                ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                {
                    if (phase == "start") restarts++;
                    return new KeyValuePair<bool,string>(true, "");
                },
                PasswordApplyForTests = password =>
                {
                    applies++;
                    return new RustDeskPasswordApplyResult { Success = true, CommandAttempted = true };
                }
            };
            typeof(Worker).GetField("_state", flags).SetValue(worker, state);
            typeof(Worker).GetField("_rust", flags).SetValue(worker, manager);
            var args = new object[] { manager, 0L, null };
            bool Setup() => (bool)typeof(Worker).GetMethod("SetupRustDeskCore", flags).Invoke(worker, args);
            check(!Setup() && Equals(args[2], "installer_unconfirmed_repair_required") && applies == 0,
                "An uncertain launch is never replayed");
            installed = true;
            state.RustDeskInstallUnconfirmed = false;
            Setup();
            check(restarts == 0 && applies == 0, "An unmanaged existing installation is never claimed as fresh");
            state.RustDeskInstallUnconfirmed = true;
            Setup();
            Setup();
            check(!state.RustDeskInstallUnconfirmed && applies == 1 && state.HasVerifiedRustDeskCredential()
                && manager.ReadExistingRelay().Success, "A late service completes first configuration once");
            state.RustDeskPassword = "retained";
            state.RustDeskPasswordApplied = true;
            state.RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus;
            state.RustDeskFirstConfiguration = state.RustDeskInstallUnconfirmed = false;
            int applied = applies, writes = 0, recoveries = 0;
            bool idReadable = true;
            manager.RelayConfigWriterForTests = (directory, text) =>
            {
                writes++;
                File.WriteAllText(Path.Combine(directory, "RustDesk2.toml"), text);
                return true;
            };
            manager.DeviceIdProbeForTests = () => idReadable ? "fixture-id" : "";
            manager.ServiceRestartForTests = timeout =>
            {
                recoveries++;
                idReadable = true;
                return new KeyValuePair<bool, string>(true, "");
            };
            var ports = new List<int>();
            int blocked = 0;
            manager.EndpointReachabilityProbeForTests = (host, port, timeout) =>
            {
                ports.Add(port);
                return port != blocked;
            };

            // Exercise scheduling, SetupRustDeskCore, the manager, and the next heartbeat.
            // Replace external operations only. Each case starts with a cold worker cache.
            void Existing(string prior, string expected, string detail, bool hasId, bool probe,
                bool repairRelay = false, bool recoverId = false, bool firstSetup = false)
            {
                ports.Clear();
                idReadable = hasId;
                int before = restarts, priorWrites = writes, priorRecoveries = recoveries, priorStarts = starts;
                bool wasStopped = !running;
                var saved = new AgentState
                {
                    RustDeskPassword = prior == "" ? "" : state.RustDeskPassword,
                    RustDeskPasswordApplied = prior == "ok" || prior == "legacy",
                    RustDeskProvisionStatus = prior,
                    RustDeskFirstConfiguration = firstSetup,
                };
                var current = new Worker();
                typeof(Worker).GetField("_state", flags).SetValue(current, saved);
                typeof(Worker).GetField("_rust", flags).SetValue(current, manager);
                Dictionary<string, object> Fields() => (Dictionary<string, object>)typeof(Worker)
                    .GetMethod("BuildRustDeskHeartbeatFields", flags).Invoke(current,
                        new[] { typeof(Worker).GetField("_rustSnapshot", flags).GetValue(current), false });
                var cold = Fields();
                var status = (Dictionary<string, object>)cold["rustdesk_status"];
                check(Equals(cold["rustdesk_id"], "") && Equals(status["installed"], false)
                    && Equals(status["id_present"], false) && !Equals(status["provision_status"], "ok"),
                    "Cold heartbeat cannot reuse an old readiness receipt");
                using (var finished = new ManualResetEvent(false))
                {
                    current.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks
                    {
                        Heartbeat = () => 0, StartRealtime = () => { }, QueueSecurityPreflight = () => { },
                        RustDeskProvisioningFinished = () => finished.Set(),
                    });
                    current.RunCoreAndRustDeskCycleForTests();
                    if (!finished.WaitOne(TimeSpan.FromSeconds(5))) throw new TimeoutException("Fleet verification");
                }
                var fields = Fields();
                status = (Dictionary<string, object>)fields["rustdesk_status"];
                var summary = (string)status["provision_detail"];
                bool finalId = hasId || recoverId;
                check(Equals(status["installed"], true) && Equals(status["service"], running ? "running" : "stopped")
                    && Equals(fields["rustdesk_id"], finalId ? "fixture-id" : "") && Equals(status["id_present"], finalId)
                    && Equals(status["provision_status"], expected) && summary.StartsWith(detail, StringComparison.Ordinal)
                    && summary.Contains("id_recovery_attempted=" + (recoverId ? "true" : "false"))
                    && (prior != "legacy" || saved.RustDeskProvisionStatus == "legacy")
                    && saved.ReportablePassword() == (prior == "ok" ? state.RustDeskPassword : ""),
                    "Existing installation reports " + expected + " with " + detail
                        + (recoverId ? " after one ID recovery" : repairRelay ? " after relay repair" : ""));
                check(probe ? ports.Count == 2 && ports[0] == RustDeskManager.RendezvousTcpPort
                    && ports[1] == RustDeskManager.RelayTcpPort && summary.Contains("endpoints_checked=true")
                    && summary.Contains("rendezvous_reachable=" + (blocked == ports[0] ? "false" : "true"))
                    && summary.Contains("relay_reachable=" + (blocked == ports[1] ? "false" : "true"))
                    : ports.Count == 0 && summary.Contains("endpoints_checked=false"),
                    "Both endpoints checked only after local proof for " + detail);
                check(restarts - before == (repairRelay ? 1 : 0) && writes - priorWrites == (repairRelay ? 1 : 0)
                    && recoveries - priorRecoveries == (recoverId ? 1 : 0) && (starts > priorStarts) == wasStopped && applies == applied
                    && saved.RustDeskPassword == (prior == "" ? "" : state.RustDeskPassword),
                    "Only the expected repair runs and the credential is retained for " + detail);
            }
            Existing("ok", "ok", "outcome=remote_support_ready", true, true);
            blocked = RustDeskManager.RendezvousTcpPort;
            Existing("ok", "degraded", "outcome=rendezvous_endpoint_unreachable", true, true);
            blocked = RustDeskManager.RelayTcpPort;
            Existing("ok", "degraded", "outcome=relay_endpoint_unreachable", true, true);
            blocked = 0;
            void ReviewOnly(bool hasId)
            {
                Existing("", "degraded", "unmanaged_password_unknown ", hasId, false);
                Existing("legacy", "degraded", "legacy_password_unverified ", hasId, false);
            }
            ReviewOnly(true);
            ReviewOnly(false);
            running = false;
            ReviewOnly(true);
            startWorks = true;
            Existing("legacy", "degraded", "legacy_password_unverified ", true, false);
            check(running, "A stopped service is started without a known password, as before");
            running = false;
            Existing("", "degraded", "unmanaged_password_unknown ", true, false);
            check(running, "A stopped unmanaged service is started, nothing else changes");
            startWorks = false;
            Existing("ok", "ok", "outcome=remote_support_ready", false, true, recoverId: true);
            typeof(RustDeskManager).GetField("_relayHost", flags).SetValue(manager, "changed.example.test");
            ReviewOnly(true);
            ReviewOnly(false);
            Existing("legacy", "degraded", "legacy_password_unverified ", true, false, firstSetup: true);
            Existing("degraded", "degraded", "unmanaged_password_unknown ", true, false, firstSetup: true);
            int beforeDeferral = restarts;
            manager.SessionProbe = () => true;
            check(!Setup() && ((string)args[2]).StartsWith("outcome=active_session_deferred_before_config_change")
                && writes == 0 && restarts == beforeDeferral && !manager.ReadExistingRelay().Success,
                "Active session defers managed relay drift");
            manager.SessionProbe = () => false;
            Existing("ok", "ok", "outcome=remote_support_ready", true, true, repairRelay: true);
            check(manager.ReadExistingRelay().Success, "Managed relay repair persists the requested configuration");
            for (int i = 0; i < 3; i++)
                Existing("ok", "ok", "outcome=remote_support_ready", true, true);
            var config = new Config { RustDeskUrl = "https://fixture.invalid/setup", RustDeskSha256 = new string('a', 64) };
            typeof(Worker).GetField("_cfg", flags).SetValue(worker, config);
            var configured = typeof(Worker).GetMethod("NewRustDeskManager", flags).Invoke(worker, null);
            check(Equals(typeof(RustDeskManager).GetField("_installerUrl", flags).GetValue(configured), config.RustDeskUrl)
                && Equals(typeof(RustDeskManager).GetField("_installerSha256", flags).GetValue(configured), config.RustDeskSha256),
                "Both machine override fields reach the download manager");
        }
    }
}
