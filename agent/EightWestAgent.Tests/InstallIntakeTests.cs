using System;
using System.Collections.Generic;
using System.IO;

namespace EightWest.Agent.Tests
{
    internal static class InstallIntakeTests
    {
        // Each registry write is visible immediately, including when the next operation fails.
        private sealed class FakeKey : IInstallIntakeKey
        {
            internal readonly Dictionary<string, object> Values;
            internal readonly List<string> Writes = new List<string>();
            internal string FailAt;

            internal FakeKey(string property, string path, string credential)
            {
                Values = new Dictionary<string, object> {
                    ["EnrollToken"] = property, ["InstallSource"] = path, ["EnrollKey"] = credential, ["InstallReported"] = 31
                };
            }

            private void Check(string operation)
            {
                if (FailAt == operation) throw new IOException("private file name or value");
            }

            public string Read(string name) { Check("read " + name); return Values[name] as string; }
            public void Write(string name, object value)
            {
                Check("write " + name);
                Values[name] = value;
                Writes.Add(name);
                Check("after " + name);
            }
            public void Dispose() { }
        }

        internal static void Run(Action<bool, string> check)
        {
            var token = "k1z-" + new string('a', 26);
            var other = "k1z141z3-" + new string('x', 26);
            var key = new string('a', 64);
            var source = @"C:\Downloads\Milepost-Client-" + token + ".msi";
            // WriteRegistryValues, deferred staging, StartServices (including
            // credential intake), then commit. No reset between the two processes.
            FakeKey StartService(string media)
            {
                var machine = new FakeKey("", media, EnrollKeyGuard.Placeholder);
                machine.Values["ReceiptSource"] = machine.Values["VerifiedInstaller"] = "pending";
                FleetInstaller.StageReceiptSource(machine);
                InstallIntake.Apply(() => machine, p => p);
                check(machine.Read("InstallSource") == "" && machine.Read("ReceiptSource") == media,
                    "service consumes only its own installer input");
                return machine;
            }
            var expired = StartService(source);
            expired.Values["InstallCommitVersion"] = "pending";
            check(FleetInstaller.ClearExpiredSource(expired) && expired.Read("ReceiptSource") == ""
                && expired.Read("VerifiedInstaller") == "pending" && expired.Read("EnrollKey") == token,
                "a missing commit clears only the staged path");
            var installed = StartService(source);
            var hash = new string('b', 64);
            check(FleetInstaller.ReceiptWait >= TimeSpan.FromMinutes(15), "The receipt watch never races a slow commit");
            var outcome = FleetInstaller.SaveInstallation(installed, path =>
                path == source && installed.Read("ReceiptSource") == "" ? hash : null);
            check(outcome == "verified" && installed.Read("VerifiedInstaller") == Worker.Version + "/" + hash
                && installed.Read("EnrollKey") == token && installed.Read("ReceiptSource") == "",
                "commit verifies the original named download after enrollment and erases its copy first");
            installed.Values["InstallCommitVersion"] = Worker.Version;
            check(!FleetInstaller.ClearExpiredSource(installed), "the service leaves a completed receipt alone");
            FleetInstaller.StageReceiptSource(installed);
            FleetInstaller.SaveInstallation(installed, _ => throw new Exception("stale media"));
            check(installed.Read("VerifiedInstaller") == Worker.Version + "/" + hash,
                "maintenance without a new registry write preserves the receipt");
            foreach (var media in new[] { @"\\share\folder\test.msi", "relative.msi", "", "pending", @"C:\test.txt" })
            {
                var machine = StartService(media);
                var reason = FleetInstaller.SaveInstallation(machine, _ => throw new Exception("unexpected media access"));
                check(reason == (media == "" || media == "pending" ? "no_source" : media.StartsWith(@"\\") ? "unc" : "invalid_source"),
                    "receipt diagnostics use fixed reasons");
                check(machine.Read("ReceiptSource") == "" && machine.Read("VerifiedInstaller") == "pending",
                    "unusable receipt source cleared without verification");
            }
            foreach (var failure in new[] { "read ReceiptSource", "gone", "refused", "write VerifiedInstaller" })
            {
                var machine = StartService(source);
                machine.FailAt = failure;
                try
                {
                    FleetInstaller.SaveInstallation(machine, _ => failure == "gone" ? throw new FileNotFoundException()
                        : failure == "refused" ? null : hash);
                }
                catch (IOException) when (failure != "refused") { }
                machine.FailAt = null;
                check(machine.Read("ReceiptSource") == "" && machine.Read("VerifiedInstaller") == "pending",
                    "commit leaves no path or false receipt on " + failure);
            }
            foreach (var noToken in new[] { null, "renamed.msi", @"C:\Downloads\" + token + @"\renamed.msi",
                "Milepost-" + token.Substring(1) + ".msi", "x" + token + ".msi", token + "y.msi" })
                check(EnrollToken.FromFileName(noToken) == null, "row 18 tokenless, broken or directory-only name");
            foreach (var suffix in new[] { ".msi", " (1).msi", " - Copy.msi" })
                check(EnrollToken.FromFileName(@"C:\Downloads\Acme-" + token + "-" + other.ToUpperInvariant() + suffix) == other,
                    "row 18 last candidate in the basename, case folded, browser suffix preserved");
            check(EnrollToken.FromFileName("Acme-" + token + "-" + other.Replace("141z3", "141z4") + ".msi") == null,
                "row 18 invalid final id cannot select an earlier token from the customer name");

            check(EnrollKeyGuard.IsRealKey(token) && EnrollKeyGuard.IsRealKey(other.ToUpperInvariant()) && EnrollKeyGuard.IsRealKey(key),
                "row 23 accepts the two credential forms including the maximum unsigned id");
            foreach (var bad in new[] { " " + token, token + "\n", token + "\0", token.Replace("k1z-", "k01z-"),
                other.Replace("141z3", "141z4"), token.Substring(0, token.Length - 1), token + "a",
                token.Replace('a', 'i'), token.Replace('a', 'l'), token.Replace('a', 'o'), token.Replace('a', 'u'),
                token.Replace('k', '\u212a'), EnrollKeyGuard.Placeholder })
                check(!EnrollKeyGuard.IsRealKey(bad), "row 23 rejects noncanonical, malformed and out-of-range credentials");
            check(EnrollKeyGuard.Decide(EnrollKeyGuard.Placeholder, token) == EnrollKeyGuard.Action.RestoreRegistry
                && EnrollKeyGuard.Decide(other, token) == EnrollKeyGuard.Action.SaveLastGood, "row 23 token survives the existing restore/save decisions");

            void Intake(string property, string path, string slot, string expected, string reason,
                        string expanded = null, int expectedExpansions = 0)
            {
                var registry = new FakeKey(property, path, slot);
                int expansions = 0;
                var summary = InstallIntake.Apply(() => registry, p => { ++expansions; return expanded; });
                check(summary == reason && (string)registry.Values["EnrollKey"] == expected && expansions == expectedExpansions,
                    "row 18 install instruction precedence and expansion: " + reason);
                check((string)registry.Values["EnrollToken"] == "" && (string)registry.Values["InstallSource"] == ""
                    && (int)registry.Values["InstallReported"] == (reason == "none" ? 31 : 0), "row 15 one-shot cleanup and stage marker");
            }
            Intake(" " + other.ToUpperInvariant() + " ", source, key, other, "from the property");
            Intake("bad", source, EnrollKeyGuard.Placeholder, token, "from the file name");
            Intake("", source, key, token, "from the file name");
            Intake("", source, key.ToUpperInvariant(), token, "from the file name");
            Intake("", source, other, token, "from the file name");
            Intake(token, source, token, token, "from the property");
            Intake(null, @"C:\Cache\update.msi", key, key, "none");
            Intake(null, @"C:\DOWNLO~1\MILEPO~1.MSI", "", token, "from the file name", source, 1);
            Intake(null, @"C:\DOWNLO~1\MILEPO~1.MSI", null, null, "none", null, 1);
            Intake(null, @"C:\DOWNLO~1\MILEPO~1.MSI", key, token, "from the file name", source, 1);
            Intake(null, @"C:\Cache\update.msi", other, other, "none");

            // Row 15. Exercise each read, each write and both sides of every write boundary.
            void RetryEveryStep(string property, string path, string slot, string expected, string expectedWrites)
            {
                var reference = new FakeKey(property, path, slot);
                string Expand(string p) => p != null && p.Contains("~") ? source : null;
                InstallIntake.Apply(() => reference, Expand);
                check(string.Join(",", reference.Writes) == expectedWrites && (string)reference.Values["EnrollKey"] == expected,
                    "row 15 ordered plain writes for an uninterrupted run");
                var failures = new List<string> { "read EnrollToken", "read InstallSource", "read EnrollKey" };
                foreach (var name in expectedWrites.Split(',')) failures.AddRange(new[] { "write " + name, "after " + name });
                foreach (var failure in failures)
                {
                    var registry = new FakeKey(property, path, slot) { FailAt = failure };
                    var summary = InstallIntake.Apply(() => registry, Expand);
                    check(summary == "failed:IOException", "row 15 reports only the exception type at " + failure);
                    if (failure.StartsWith("read "))
                        check(registry.Writes.Count == 0, "row 15 read failure before any write at " + failure);
                    var remainingPath = (string)registry.Values["InstallSource"];
                    check((string)registry.Values["EnrollKey"] == expected || (string)registry.Values["EnrollToken"] == expected
                        || EnrollToken.FromFileName(remainingPath) == expected || EnrollToken.FromFileName(Expand(remainingPath)) == expected,
                        "row 15 selected instruction survives interruption at " + failure);
                    registry.FailAt = null;
                    var retry = InstallIntake.Apply(() => registry, Expand);
                    check(!retry.StartsWith("failed:") && (string)registry.Values["EnrollKey"] == expected
                        && (string)registry.Values["EnrollToken"] == "" && (string)registry.Values["InstallSource"] == ""
                        && Equals(registry.Values["InstallReported"], reference.Values["InstallReported"]),
                        "row 15 retry converges at " + failure);
                }
            }
            const string allWrites = "EnrollKey,InstallReported,InstallSource,EnrollToken";
            RetryEveryStep(other, "renamed.msi", null, other, allWrites); // first enrollment, only the property carries the token
            RetryEveryStep(other, source, key, other, allWrites); // competing property and file-name tokens
            RetryEveryStep("", source, key, token, allWrites);
            RetryEveryStep("", @"C:\DOWNLO~1\MILEPO~1.MSI", key, token, allWrites);
            RetryEveryStep(other, source, other, other, "InstallReported,InstallSource,EnrollToken");
            RetryEveryStep("bad", "renamed.msi", key, key, "InstallSource,EnrollToken");
        }
    }
}
