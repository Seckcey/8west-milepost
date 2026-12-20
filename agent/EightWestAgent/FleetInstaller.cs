using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace EightWest.Agent
{
    internal static class FleetInstaller
    {
        private const string Settings = @"SOFTWARE\8WestIT\Agent";
        private const string HelperVersion = "0.1.25";

        // Also executed by the incoming MSI before removing an older Agent or standalone helper.
        internal static bool RemoteIdle()
        {
            try
            {
                if (RustDeskManager.ProbeSession() != RustDeskSessionObservation.Clear) return false;
                foreach (var name in new[] { "Frontera", "Frontera.Peer", "Frontera.Console" })
                {
                    var images = Process.GetProcessesByName(name);
                    foreach (var image in images) image.Dispose();
                    if (images.Length != 0) return false;
                }
                return true;
            }
            catch { return false; }
        }

        // A checked deferred action before InstallFinalize. A service that cannot stay
        // started rolls back in the same transaction, independent of network availability.
        internal static bool StableService()
        {
            try
            {
                using (var service = new System.ServiceProcess.ServiceController(Program.ServiceName))
                {
                    for (int n = 0; n <= 10; n++)
                    {
                        if (n != 0) System.Threading.Thread.Sleep(1000);
                        service.Refresh();
                        if (service.Status != System.ServiceProcess.ServiceControllerStatus.Running) return false;
                    }
                    return true;
                }
            }
            catch { return false; }
        }

        // Service startup precedes the commit action. Never launch another installer
        // from that window. The optional download worker can wait without delaying heartbeats.
        internal static bool WaitForCommit(System.Threading.WaitHandle stop)
        {
            for (int i = 0; i < 60; i++)
            {
                try
                {
                    using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    using (var key = machine.OpenSubKey(Settings))
                        if (Equals(key?.GetValue("InstallCommitVersion"), Worker.Version)) return true;
                }
                catch { return false; }
                if (stop.WaitOne(1000)) break;
            }
            return false;
        }

        internal static bool CheckMaintenance()
        {
            if (RemoteIdle()) return true;
            try
            {
                using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = machine.OpenSubKey(Settings, true))
                    key?.SetValue("DeferredInstall-" + Worker.Version, DateTime.UtcNow.Ticks, RegistryValueKind.QWord);
            }
            catch { /* A missing diagnostic never lets maintenance proceed. */ }
            return false;
        }

        internal static bool WasDeferred(string target, DateTime start)
        {
            try
            {
                using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = machine.OpenSubKey(Settings))
                    return key?.GetValue("DeferredInstall-" + target) is long stamp && stamp >= start.Ticks;
            }
            catch { return false; }
        }

        private static string Digest(Stream file)
        {
            using (var hash = SHA256.Create()) return FronteraTunnelProof.Hex(hash.ComputeHash(file));
        }

        // The final MSI cannot contain its own hash. Hash the immutable signed source while
        // pinned at commit and bind it to the executable seal, before the installer cache rotates.
        internal static void SaveInstallation()
        {
            try
            {
                using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = machine.OpenSubKey(Settings, true))
                {
                    var source = key?.GetValue("InstallSource") as string;
                    if (string.IsNullOrEmpty(source) || !Path.IsPathRooted(source) || source.StartsWith(@"\\", StringComparison.Ordinal)
                        || !string.Equals(Path.GetExtension(source), ".msi", StringComparison.OrdinalIgnoreCase)) return;
                    using (var file = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
                    using (var agent = File.OpenRead(typeof(Worker).Assembly.Location))
                    {
                        if (file.Length >= 30000000 || PackageSignerPolicy.VerifyFile(source, null) == SignerRoute.None
                            || WindowsPackageUpdate.Property(source, "ProductVersion") != Worker.Version + ".0"
                            || WindowsPackageUpdate.Property(source, "MP_PACKAGE_LAYOUT") != "core-v2") return;
                        var seal = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(
                            WindowsPackageUpdate.Property(source, "MP_PACKAGE_FEATURES"));
                        if (!Equals(seal["agent_exe_sha256"], Digest(agent))) return;
                        key.SetValue("VerifiedInstaller", Worker.Version + "/" + Digest(file));
                    }
                }
            }
            catch { Log.Warn("Could not verify the signed installer source. Fleet discovery will wait for a valid receipt."); }
        }

        internal static FronteraTunnelOffer.FleetInstallation ReadInstallation(string console)
        {
            try
            {
                using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = machine.OpenSubKey(Settings))
                {
                    var receipt = (key?.GetValue("VerifiedInstaller") as string)?.Split('/');
                    if (receipt?.Length != 2 || receipt[0] != Worker.Version || !FronteraTunnelWire.IsDigest(receipt[1])
                        || FileVersionInfo.GetVersionInfo(console).ProductVersion != HelperVersion) return null;
                    return new FronteraTunnelOffer.FleetInstallation(Worker.Version, HelperVersion, receipt[1]);
                }
            }
            catch { return null; }
        }
    // End of fleet installation reader
    }
}
