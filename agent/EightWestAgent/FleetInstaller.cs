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
        private const string HelperVersion = "0.1.27";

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

        // MSI has stopped the old service and written the registry rows. A repair
        // that left the component alone must not reuse an earlier intake instruction.
        internal static void StageReceiptSource()
        {
            try
            {
                using (var key = InstallIntake.OpenRegistry()) StageReceiptSource(key);
            }
            catch { /* Optional evidence. Commit still clears the slot. */ }
        }

        internal static void StageReceiptSource(IInstallIntakeKey key)
        {
            if (key.Read("ReceiptSource") == "pending")
                key.Write("ReceiptSource", key.Read("InstallSource") ?? "");
        }

        internal static void SaveInstallation()
        {
            try
            {
                using (var key = InstallIntake.OpenRegistry()) SaveInstallation(key, VerifiedDigest);
            }
            catch { Log.Warn("Could not verify the signed installer source. Fleet discovery will wait for a valid receipt."); }
        }

        internal static void SaveInstallation(IInstallIntakeKey key, Func<string, string> verify)
        {
            // Consume before any file or publisher check. Even a malformed registry
            // value or a disappearing download must not leave a credential on disk.
            string source;
            try { source = key.Read("ReceiptSource"); }
            finally { key.Write("ReceiptSource", ""); }

            if (string.IsNullOrEmpty(source) || !Path.IsPathRooted(source) || source.StartsWith(@"\\", StringComparison.Ordinal)
                || !string.Equals(Path.GetExtension(source), ".msi", StringComparison.OrdinalIgnoreCase)) return;
            var digest = verify(source);
            if (digest != null) key.Write("VerifiedInstaller", Worker.Version + "/" + digest);
        }

        // The final MSI cannot contain its own hash. Hash the immutable signed source while
        // pinned at commit and bind it to the executable seal, before the installer cache rotates.
        private static string VerifiedDigest(string source)
        {
            using (var file = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var agent = File.OpenRead(typeof(Worker).Assembly.Location))
            {
                if (file.Length >= 30000000) return null;
                try
                {
                    if (PackageSignerPolicy.VerifyFile(source, null) == SignerRoute.None) return null;
                }
                catch (UpdateFailure)
                {
                    // Distinguish a refused publisher from a missing source without logging the filename.
                    RuntimeDiagnostics.Phase("installer_signature_refused", "version=" + Worker.Version);
                    return null;
                }
                if (WindowsPackageUpdate.Property(source, "ProductVersion") != Worker.Version + ".0"
                    || WindowsPackageUpdate.Property(source, "MP_PACKAGE_LAYOUT") != "core-v2") return null;
                var seal = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(
                    WindowsPackageUpdate.Property(source, "MP_PACKAGE_FEATURES"));
                return Equals(seal["agent_exe_sha256"], Digest(agent)) ? Digest(file) : null;
            }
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
