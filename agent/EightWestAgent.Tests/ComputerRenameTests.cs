using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace EightWest.Agent.Tests
{
    internal static class ComputerRenameTests
    {
        private const string Domain = "{\"new_name\":\"FRONT-2\",\"domain\":true}";
        private const string Local = "{\"new_name\":\"FRONT-2\",\"domain\":false}";
        private static readonly string UserPart = Guid.NewGuid().ToString("N");
        private static readonly string Account = "EXAMPLE\\" + UserPart;
        private static readonly string Password = Guid.NewGuid().ToString("N");

        internal static void Run(Action<bool, string> check)
        {
            Console.WriteLine("== Computer rename and Windows inventory ==");
            void Case(string label, Func<bool> test)
            {
                var original = Log.SinkForTests;
                bool disclosed = false;
                Log.SinkForTests = (level, message) =>
                {
                    var line = level + " " + message;
                    disclosed |= line.Contains(Account) || line.Contains(UserPart) || line.Contains(Password);
                };
                try { check(test() && !disclosed, label); }
                catch (NotImplementedException) { check(false, label + " (not implemented)"); }
                catch (Exception ex) { check(false, label + " (" + ex.GetType().Name + ")"); }
                finally { Log.SinkForTests = original; }
            }

            foreach (var name in new[] { "FRONT-DESK-2", "pc1", "abcdefghijklmno", "Z" })
                Case("accept name " + name, () => ComputerRename.TryValidateName(name, "OLD", out _));
            foreach (var name in new[] { "", "abcdefghijklmnop", "-pc", "pc-", "12345", "pc_1", "pc 1", "pc.1", "oLd", "pc\n" })
                Case("reject name " + name.Replace("\n", "\\n"), () =>
                    !ComputerRename.TryValidateName(name, "OLD", out var reason) && !string.IsNullOrWhiteSpace(reason));

            Case("successful domain rename waits for restart", () =>
                Result(0, "Renamed to FRONT-2. It takes effect at the next restart."));
            Case("access denied", () =>
                Result(5, "Access was denied. The account may not be allowed to rename computers in this domain."));
            Case("domain logon refused", () =>
                Result(1326, "The domain account or password was not accepted."));
            Case("unknown return code ends the sentence", () => Result(98765, null));
            Case("duplicate computer name", () => Result(52, "That computer name is already in use. Windows code 52."));
            Case("existing domain name", () => Result(2224, "That computer name is already in use. Windows code 2224."));
            Case("domain controller unavailable", () => Result(1355, "The domain controller could not be reached. Windows code 1355."));
            Case("exception reveals only its type", () =>
            {
                string Output(string message) => ComputerRename.Run(Domain, Account, Password,
                    (name, password, account) => throw new InvalidOperationException(message), () => "OLD").Output;
                var first = Output(Account + Password);
                return Safe(first) && first.Contains(nameof(InvalidOperationException)) && first == Output("other");
            });
            Case("exception is a failure", () => !ComputerRename.Run(Domain, Account, Password,
                (name, password, account) => throw new InvalidOperationException(Account + Password), () => "OLD").Success);
            Case("missing domain credential never calls WMI", () => Refused(Domain, null, null, "OLD"));
            foreach (string missing in new[] { null, "" })
            {
                Case("incomplete domain account never calls WMI", () => Refused(Domain, missing, Password, "OLD"));
                Case("incomplete domain password never calls WMI", () => Refused(Domain, Account, missing, "OLD"));
            }
            foreach (var invalid in new[] { "pc_1", "abcdefghijklmnop", "12345" })
                Case("invalid payload name " + invalid, () => Refused(Domain.Replace("FRONT-2", invalid), Account, Password, "OLD"));
            Case("malformed payload never calls WMI", () => Refused("not JSON", Account, Password, "OLD"));
            Case("unchanged name never calls WMI", () => Refused(Domain, Account, Password, "front-2"));
            Case("workgroup never supplies credentials", () =>
            {
                int calls = 0;
                var result = ComputerRename.Run(Local, null, null, (name, password, account) =>
                {
                    calls++;
                    return name == "FRONT-2" && password == null && account == null ? 0u : 5u;
                }, () => "OLD");
                return calls == 1 && result.Success && Safe(result.Output);
            });

            Case("fixed inventory disk in decimal GB", () => Disk(3, 4000000000L, "fixed"));
            Case("removable inventory disk with media", () => Disk(2, 4000000000L, "removable"));
            Case("removable inventory disk without media", () => Disk(2, null, null));
            Case("network disk excluded", () => Disk(4, 4000000000L, null));
            Case("optical disk excluded", () => Disk(5, 4000000000L, null));
            Case("only ready fixed drives emit size in GiB", () =>
            {
                var series = new List<Dictionary<string, object>>();
                MetricsCollector.AddDiskSeries(series, @"C:\", DriveType.Fixed, true, 8L << 30, 2L << 30);
                MetricsCollector.AddDiskSeries(series, @"D:\", DriveType.Removable, true, 4L << 30, 1L << 30);
                MetricsCollector.AddDiskSeries(series, @"E:\", DriveType.Fixed, false, 4L << 30, 1L << 30);
                MetricsCollector.AddDiskSeries(series, @"F:\", DriveType.Fixed, true, 0, 0);
                return series.All(row => (string)row["i"] == "C:")
                    && Convert.ToDouble(series.Single(row => (string)row["k"] == "disk_size_gb")["v"]) == 8
                    && Convert.ToDouble(series.Single(row => (string)row["k"] == "disk_free_gb")["v"]) == 2
                    && Convert.ToDouble(series.Single(row => (string)row["k"] == "disk_pct")["v"]) == 75;
            });
            Case("Bitdefender reports downloading only after link exchange", () => Stages(true));
            Case("failed link exchange never reports downloading", () => Stages(false));
            Case("advertise computer_rename within 32 entries with and without a terminal key", () =>
            {
                var ready = new TerminalGrantCredentials(new string('a', 64), 1);
                return Worker.BuildAdvertisedCapabilities(ready).Contains("terminal_v2")
                    && new[] { Worker.AdvertisedCapabilities, Worker.BuildAdvertisedCapabilities(ready) }
                    .All(caps => caps.Contains("computer_rename") && caps.Length <= 32);
            });
        }

        private static bool Safe(string text) =>
            !string.IsNullOrWhiteSpace(text) && !text.Contains(Account) && !text.Contains(UserPart) && !text.Contains(Password);

        private static bool Result(uint code, string expected)
        {
            int calls = 0;
            bool exact = false;
            var result = ComputerRename.Run(Domain, Account, Password, (name, password, account) =>
            {
                calls++;
                exact = name == "FRONT-2" && password == Password && account == Account;
                return code;
            }, () => "OLD");
            return calls == 1 && exact && result.ExitCode == unchecked((int)code) && result.Success == (code == 0) && Safe(result.Output)
                && (expected == null ? Regex.IsMatch(result.Output, @"^[A-Za-z].*\b98765\)?\.?\z") : result.Output == expected);
        }

        private static bool Refused(string payload, string account, string password, string current)
        {
            int calls = 0;
            var result = ComputerRename.Run(payload, account, password, (n, p, a) => { calls++; return 0; }, () => current);
            return calls == 0 && !result.Success && Safe(result.Output) && Regex.IsMatch(result.Output, @"^[A-Z].+[.]\z");
        }

        private static bool Disk(int type, long? size, string kind)
        {
            var disk = new Dictionary<string, object>
            {
                ["DeviceID"] = "D:", ["DriveType"] = type, ["Size"] = size, ["FreeSpace"] = 1500000000L,
                ["FileSystem"] = "exFAT", ["VolumeName"] = "Field kit"
            };
            var rows = Inventory.Disks(new[] { disk });
            if (kind == null) return rows.Count == 0;
            var row = (Dictionary<string, object>)rows.Single();
            return (string)row["drive"] == "D:" && (string)row["kind"] == kind
                && (string)row["filesystem"] == "exFAT" && (string)row["label"] == "Field kit"
                && Convert.ToDouble(row["size_gb"]) == 4 && Convert.ToDouble(row["free_gb"]) == 1.5;
        }

        private static bool Stages(bool available)
        {
            var calls = new List<string>();
            var link = Worker.FetchBitdefenderLink(() =>
            {
                calls.Add("fetch");
                return available ? "https://example.invalid/setup.exe" : null;
            }, calls.Add);
            return available ? !string.IsNullOrEmpty(link) && calls.SequenceEqual(new[] { "fetch", "downloading" })
                : string.IsNullOrEmpty(link) && calls.SequenceEqual(new[] { "fetch" });
        }
    }
}
