using System;
using System.Collections.Generic;
using System.Reflection;

namespace EightWest.Agent.Tests
{
    internal static class FleetSetupTests
    {
        internal static void Run(Action<bool,string> check, string root)
        {
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
            var worker = new Worker();
            var state = new AgentState { RustDeskInstallUnconfirmed = true };
            int applies = 0, restarts = 0;
            bool installed = false;
            var manager = new RustDeskManager("relay.example.test", "PUBLIC_KEY_FIXTURE")
            {
                ServiceConfigDirectoryOverrideForTests = root,
                RelayConfigDirectoriesOverrideForTests = new[] { root },
                InstalledProbeForTests = () => installed,
                ServiceProbeForTests = () => new RustDeskServiceStatus
                    { Discovered = true, Running = true, State = "running" },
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
            typeof(RustDeskManager).GetField("_relayHost", flags).SetValue(manager, "changed.example.test");
            int before = restarts, applied = applies;
            Setup();
            Setup();
            check(restarts == before + 1 && manager.ReadExistingRelay().Success && applies == applied
                && state.RustDeskPassword == "retained", "Verified relay drift repaired once without password rotation");
            var config = new Config { RustDeskUrl = "https://fixture.invalid/setup", RustDeskSha256 = new string('a', 64) };
            typeof(Worker).GetField("_cfg", flags).SetValue(worker, config);
            var configured = typeof(Worker).GetMethod("NewRustDeskManager", flags).Invoke(worker, null);
            check(Equals(typeof(RustDeskManager).GetField("_installerUrl", flags).GetValue(configured), config.RustDeskUrl)
                && Equals(typeof(RustDeskManager).GetField("_installerSha256", flags).GetValue(configured), config.RustDeskSha256),
                "Both machine override fields reach the download manager");
        }
    }
}
