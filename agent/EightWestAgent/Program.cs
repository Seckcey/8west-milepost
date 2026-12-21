using System;
using System.ServiceProcess;
using System.Diagnostics;

namespace EightWest.Agent
{
    /// <summary>
    /// Entry point. Runs as a Windows Service normally, or as a console app
    /// for debugging when started with the "console" argument.
    /// </summary>
    internal static class Program
    {
        internal const string ServiceName = "EightWestAgent";

        private static void Main(string[] args)
        {
            if (args.Length == 1 && args[0] == "--stage-receipt-source")
            {
                FleetInstaller.StageReceiptSource();
                return;
            }
            if (args.Length == 1 && args[0] == "--confirm-agent-start")
            {
                Environment.ExitCode = FleetInstaller.StableService() ? 0 : 1;
                return;
            }
            if (args.Length == 1 && args[0] == "--check-remote-maintenance")
            {
                Environment.ExitCode = FleetInstaller.CheckMaintenance() ? 0 : 1;
                return;
            }
            if (args.Length == 1 && args[0] == "--close-companion-before-cost")
            {
                Environment.ExitCode = CompanionUpdatePreflight.Run();
                return;
            }
            // The incoming MSI uses its own reviewed binary before replacing installed
            // files. Maintenance never starts the service, worker or diagnostics pipeline.
            if (args.Length == 1 && args[0] == "--close-companion-for-update")
            {
                Environment.ExitCode = CompanionUpdateShutdown.Run();
                return;
            }
            if (args.Length > 0 && args[0] == "--close-companion-user")
            {
                Environment.ExitCode = CompanionUpdateTray.Run(args);
                return;
            }
            RuntimeDiagnostics.InstallProcessHandlers();
            int pid = 0;
            try { using (var process = Process.GetCurrentProcess()) pid = process.Id; } catch { }
            RuntimeDiagnostics.Phase("process_started",
                "version=" + Worker.Version
                + " pid=" + pid
                + " process64=" + (Environment.Is64BitProcess ? "true" : "false")
                + " os64=" + (Environment.Is64BitOperatingSystem ? "true" : "false"));

            // MSI commit custom action. It is scheduled as Execute=commit, so this marker can
            // exist only after InstallFinalize succeeds. The runtime requires it before deleting
            // any legacy x86 configuration; failure leaves the old source intact.
            if (args.Length > 0 && args[0].Equals(
                    "--mark-install-committed", StringComparison.OrdinalIgnoreCase))
            {
                FleetInstaller.SaveInstallation();
                var marked = LegacyConfigFileMigration.TryWriteInstallCommitMarker(Worker.Version);
                RuntimeDiagnostics.Phase("install_commit_marker_completed",
                    "success=" + (marked ? "true" : "false"));
                Environment.ExitCode = marked ? 0 : 1;
                return;
            }

            // Service-internal helper (deliberately undocumented beyond this comment): a
            // lan_deploy job relaunches this exe as the CONSOLE user to raise a one-time
            // Windows credential prompt (see LanDeployer.TryPromptForCreds). The captured
            // credentials go to stdout — a pipe only the service reads — and are never
            // persisted. Exit code 0 = captured, 1 = cancelled/failed.
            if (args.Length > 0 && args[0].Equals("credprompt", StringComparison.OrdinalIgnoreCase))
            {
                Environment.ExitCode = LanDeployer.CredPromptMain();
                return;
            }

            if (args.Length > 0 && args[0].Equals("console", StringComparison.OrdinalIgnoreCase))
            {
                RuntimeDiagnostics.Phase("console_mode_entered");
                Console.WriteLine("8 West IT RMM Agent — console mode. Ctrl+C to quit.");
                var worker = new Worker();
                worker.Start();
                Console.CancelKeyPress += (s, e) =>
                {
                    try { worker.Stop(); }
                    catch (Exception ex)
                    {
                        RuntimeDiagnostics.Phase("console_stop_callback_failed",
                            RuntimeDiagnostics.DescribeException(ex));
                    }
                };
                System.Threading.Thread.Sleep(System.Threading.Timeout.Infinite);
                return;
            }

            RuntimeDiagnostics.Phase("service_dispatcher_entered");
            ServiceBase.Run(new AgentService());
        }
    }
}
