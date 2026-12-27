using System;
using System.Globalization;
using System.IO;
using System.Text;
using EightWest.Agent;

namespace EightWest.Agent.Tests
{
    internal static class RecycleCleanupTests
    {
        private static string CatalogTemplate()
        {
            var source = File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixtures",
                "script_catalog.php"), Encoding.UTF8).Replace("\r\n", "\n");
            const string start = "$template = <<<'DATA_DRIVE_PS'\n";
            const string end = "\nDATA_DRIVE_PS;";
            int begin = source.IndexOf(start, StringComparison.Ordinal);
            int finish = source.IndexOf(end, StringComparison.Ordinal);
            if (begin < 0 || finish <= begin) throw new InvalidDataException("Missing catalog template.");
            return source.Substring(begin + start.Length, finish - begin - start.Length);
        }

        internal static void Run(Action<bool, string> assert)
        {
            string template = CatalogTemplate();
            foreach (char letter in "DEFGH")
            {
                string body = template.Replace("__DRIVE__", letter.ToString());
                assert(RecycleCleanup.TryMatch(body, out char matched) && matched == letter, "exact catalog body " + letter);
                assert(!RecycleCleanup.TryMatch("#" + body.Substring(1), out _), "one changed byte disables native cleanup " + letter);
                assert(!RecycleCleanup.TryMatch(body + " ", out _), "one extra byte disables native cleanup " + letter);
                assert(!RecycleCleanup.TryMatch(body.Replace("\n", "\r\n"), out _), "CRLF disables native cleanup " + letter);
            }
            foreach (string body in new[] { null, "", template.Replace("__DRIVE__", "C"), template.Replace("__DRIVE__", "I") })
                assert(!RecycleCleanup.TryMatch(body, out _), "empty or unlisted body takes the ordinary route");
            byte[] unpaired = { 0x00, 0xd8 }, replacement = { 0xfd, 0xff };
            assert(RecycleCleanup.DecodeEntryName(unpaired, 0, 2) == null &&
                RecycleCleanup.DecodeEntryName(replacement, 0, 2) == "\ufffd",
                "an undecodable NT entry never borrows another name");

            string pinned = template.Replace("__DRIVE__", "D");
            var refused = new JobResult { ExitCode = 1, Output = "fixture refusal" };
            var ordinary = new JobResult { Success = true, Output = "fixture script runner" };
            var hit = JobRunner.Execute("PowerShell", pinned, letter => letter == 'D' ? refused : null,
                _ => throw new Exception("Matched body reached the script runner."));
            assert(ReferenceEquals(hit, refused), "matched native refusal is final");
            var miss = JobRunner.Execute("powershell", pinned + " ", _ => throw new Exception("Wrong native route."),
                payload => payload == pinned + " " ? ordinary : null);
            assert(ReferenceEquals(miss, ordinary), "unmatched payload reaches the script runner byte for byte");
            var shell = ScriptFileTests.Execute("$ProgressPreference = 'SilentlyContinue'; [Console]::WriteLine('ordinary runner fixture')");
            assert(shell.Success && shell.ExitCode == 0 && shell.Output == "ordinary runner fixture" + Environment.NewLine,
                "the public entry point runs an unmatched harmless script in the ordinary interpreter");
            var originalCulture = CultureInfo.CurrentCulture;
            try
            {
                CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("fr-FR");
                RecycleCleanupFixtures.Timeouts(pinned, template.Replace("__DRIVE__", "E"), assert);
                RecycleCleanupFixtures.Run(assert);
            }
            finally { CultureInfo.CurrentCulture = originalCulture; }
        }
    }
}
