using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace EightWest.Agent
{
    /// <summary>Collects hardware/software inventory via WMI + registry.</summary>
    public static class Inventory
    {
        public static Dictionary<string, object> Collect()
        {
            var inv = new Dictionary<string, object>
            {
                ["system"]   = System(),
                ["cpu"]      = Cpu(),
                ["disks"]    = Disks(),
                ["network"]  = Network(),
                ["software"] = Software(),
                ["computer_clock"] = ComputerClock.Collect(),
                ["companion_inventory"] = CompanionInventory.Collect(),
            };
            return inv;
        }

        private static IEnumerable<ManagementObject> Query(string wql)
        {
            try { return new ManagementObjectSearcher(wql).Get().Cast<ManagementObject>().ToList(); }
            catch (Exception ex) { Log.Warn("WMI query failed: " + wql + " — " + ex.Message); return Enumerable.Empty<ManagementObject>(); }
        }

        private static string S(ManagementObject o, string p)
        {
            try { return o[p]?.ToString()?.Trim() ?? ""; } catch { return ""; }
        }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int NetGetAadJoinInformation(string tenantId, out IntPtr info);

        [DllImport("netapi32.dll", ExactSpelling = true)]
        private static extern void NetFreeAadJoinInformation(IntPtr info);

        private static bool EntraJoined()
        {
            IntPtr info = IntPtr.Zero;
            try
            {
                // DSREG_JOIN_INFO begins with joinType. A user workplace registration is not a device join.
                return NetGetAadJoinInformation(null, out info) == 0 && info != IntPtr.Zero && Marshal.ReadInt32(info) == 1;
            }
            catch (EntryPointNotFoundException) { return false; } // Older Windows versions.
            finally { if (info != IntPtr.Zero) NetFreeAadJoinInformation(info); }
        }

        private static Dictionary<string, object> System()
        {
            var d = new Dictionary<string, object>();
            string hostname = Environment.MachineName;
            d["hostname"] = hostname;
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName"))
                {
                    var pending = key?.GetValue("ComputerName") as string;
                    if (!string.IsNullOrEmpty(pending) && !string.Equals(pending, hostname, StringComparison.OrdinalIgnoreCase))
                        d["pending_hostname"] = pending;
                }
            }
            catch (Exception) { /* A missing optional name must not prevent the inventory report. */ }
            bool entra = EntraJoined();
            foreach (var cs in Query("SELECT * FROM Win32_ComputerSystem"))
            {
                if (bool.TryParse(S(cs, "PartOfDomain"), out var joined))
                {
                    d["join"] = joined ? (entra ? "hybrid" : "domain") : (entra ? "entra" : "workgroup");
                    if (joined) d["domain"] = S(cs, "Domain");
                }
                d["manufacturer"] = S(cs, "Manufacturer");
                d["model"] = S(cs, "Model");
                ulong ram = 0; ulong.TryParse(S(cs, "TotalPhysicalMemory"), out ram);
                d["ram_gb"] = Math.Round(ram / 1024d / 1024 / 1024, 1);
            }
            foreach (var os in Query("SELECT * FROM Win32_OperatingSystem"))
            {
                d["os"] = S(os, "Caption");
                d["os_build"] = S(os, "BuildNumber");
                try
                {
                    var boot = ManagementDateTimeConverter.ToDateTime(S(os, "LastBootUpTime"));
                    d["uptime"] = FormatSpan(DateTime.Now - boot);
                }
                catch { }
            }
            foreach (var bios in Query("SELECT SerialNumber FROM Win32_BIOS"))
                d["serial"] = S(bios, "SerialNumber");
            return d;
        }

        private static Dictionary<string, object> Cpu()
        {
            var d = new Dictionary<string, object>();
            foreach (var c in Query("SELECT Name, NumberOfCores FROM Win32_Processor"))
            {
                d["name"] = S(c, "Name");
                d["cores"] = S(c, "NumberOfCores");
                break;
            }
            return d;
        }

        // Map supplied logical disk rows without querying the host.
        internal static List<object> Disks(IEnumerable<Dictionary<string, object>> rows)
        {
            var list = new List<object>();
            foreach (var row in rows)
            {
                string Field(string key) => row.TryGetValue(key, out var value) ? value?.ToString() ?? "" : "";
                string type = Field("DriveType");
                if (type != "2" && type != "3") continue;
                double.TryParse(Field("Size"), out var size);
                if (type == "2" && size <= 0) continue;
                double.TryParse(Field("FreeSpace"), out var free);
                list.Add(new Dictionary<string, object>
                {
                    ["drive"] = Field("DeviceID"),
                    ["filesystem"] = Field("FileSystem"),
                    ["label"] = Field("VolumeName"),
                    ["kind"] = type == "2" ? "removable" : "fixed",
                    ["size_gb"] = Math.Round(size / 1e9, 1),
                    ["free_gb"] = Math.Round(free / 1e9, 1),
                });
            }
            return list;
        }

        private static List<object> Disks()
        {
            return Disks(Query("SELECT DeviceID, DriveType, Size, FreeSpace, FileSystem, VolumeName FROM Win32_LogicalDisk WHERE DriveType=2 OR DriveType=3").Select(ld =>
                new Dictionary<string, object>
                {
                    ["DeviceID"] = S(ld, "DeviceID"), ["DriveType"] = S(ld, "DriveType"),
                    ["Size"] = S(ld, "Size"), ["FreeSpace"] = S(ld, "FreeSpace"),
                    ["FileSystem"] = S(ld, "FileSystem"), ["VolumeName"] = S(ld, "VolumeName")
                }));
        }

        private static List<object> Network()
        {
            var list = new List<object>();
            foreach (var n in Query("SELECT * FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True"))
            {
                string ipv4 = "";
                try
                {
                    var ips = n["IPAddress"] as string[];
                    if (ips != null) ipv4 = ips.FirstOrDefault(x => !x.Contains(":")) ?? "";
                }
                catch { }
                // First IPv4 subnet mask (paired with ipv4 above; IPSubnet aligns with IPAddress).
                string subnet = "";
                try
                {
                    var masks = n["IPSubnet"] as string[];
                    if (masks != null) subnet = masks.FirstOrDefault(x => !x.Contains(":")) ?? "";
                }
                catch { }
                list.Add(new Dictionary<string, object>
                {
                    ["name"] = S(n, "Description"),
                    ["ipv4"] = ipv4,
                    ["subnet"] = subnet,
                    ["mac"] = S(n, "MACAddress"),
                });
            }
            return list;
        }

        /// <summary>Installed apps from the uninstall registry keys (both 64- and 32-bit).</summary>
        private static List<object> Software()
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = new List<object>();
            var roots = new[]
            {
                (RegistryHive.LocalMachine, RegistryView.Registry64),
                (RegistryHive.LocalMachine, RegistryView.Registry32),
            };
            foreach (var (hive, view) in roots)
            {
                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(hive, view))
                    using (var uninstall = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
                    {
                        if (uninstall == null) continue;
                        foreach (var sub in uninstall.GetSubKeyNames())
                        {
                            using (var k = uninstall.OpenSubKey(sub))
                            {
                                var name = k?.GetValue("DisplayName") as string;
                                if (string.IsNullOrWhiteSpace(name) || !seen.Add(name)) continue;
                                if ((k.GetValue("SystemComponent") as int?) == 1) continue;
                                list.Add(new Dictionary<string, object>
                                {
                                    ["name"] = name,
                                    ["version"] = (k.GetValue("DisplayVersion") as string) ?? "",
                                    ["publisher"] = (k.GetValue("Publisher") as string) ?? "",
                                });
                            }
                        }
                    }
                }
                catch (Exception ex) { Log.Warn("Software scan failed: " + ex.Message); }
            }
            return list.OrderBy(x => ((Dictionary<string, object>)x)["name"]).ToList();
        }

        private static string FormatSpan(TimeSpan t) =>
            $"{(int)t.TotalDays}d {t.Hours}h {t.Minutes}m";
    }
}
