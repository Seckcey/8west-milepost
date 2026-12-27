using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace EightWest.Agent.Tests
{
    /// <summary>
    /// Scripts that start from a plain file. Real powershell.exe runs harmless scripts from a throwaway
    /// folder; nothing is written under C:\ProgramData.
    /// </summary>
    internal static class ScriptFileTests
    {
        /// <summary>One job in a folder of its own. commandWay: as if Group Policy blocked script files.</summary>
        internal static JobResult Execute(string script, bool commandWay = false) =>
            InRoot(root => { ScriptFile.PolicyBlocksForTests = commandWay; return JobRunner.Execute("powershell", script); });

        private static T InRoot<T>(Func<string, T> run)
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "mp-sf-" + Guid.NewGuid().ToString("N")));
            // TEMP can have an 8.3 spelling. The folder check wants its real name.
            using (var handle = EightWest.Endpoint.ModuleImage.HoldDirectory(root.FullName, true))
                root = new DirectoryInfo(new WindowsFileProbe().Inspect(handle).FinalPath);
            var prior = ProtectedRuntimeStaging.RootDirectoryOverrideForTests;
            var sink = Log.SinkForTests;
            try
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = root.FullName;
                ScriptFile.PolicyBlocksForTests = false;
                Log.SinkForTests = (level, text) => { };
                return run(root.FullName);
            }
            finally
            {
                ScriptFile.PolicyBlocksForTests = null;
                ScriptFile.WrittenForTests = null;
                ScriptFile.CreateForTests = null;
                Log.SinkForTests = sink;
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = prior;
                Program.DeleteScratch(root);
            }
        }

        private static string[] Left(string root) =>
            Directory.Exists(root) ? Directory.GetFiles(root, "*.ps1", SearchOption.AllDirectories) : new string[0];

        internal static void Run(Action<bool, string> check)
        {
            Console.WriteLine("== PowerShell scripts start from a plain file ==");
            Shapes(check);
            Policy(check);
            SameAsBefore(check);
            FileRun(check);
            Held(check);
            OldWay(check);
            TakenAway(check);
            Folder(check);
            Report(check);
        }

        private static void Shapes(Action<bool, string> check)
        {
            foreach (var script in new[] {
                "begin{'b'} end{'e'}", "  process { 1 }", "# note { }\n<# begin { #>\nparam([string]$a = 'x)', $b = @{ c = '}' })\nprocess\n{ 'p' }",
                "using namespace System.IO\n[CmdletBinding()]\nparam()\nend { 'e' }", "dynamicparam { } end { }",
                "process # each item\n{ 1 }", "process <# { #> { 1 }", "process { 'a'; echo b#c }", "process { echo `} `\" `' }", "param($a = \"`\")\") # ) {\nend { 1 }" })
                check(ScriptFile.HasNamedBlocks(script), "a script made of blocks is recognised: " + script.Split('\n')[0]);
            foreach (var script in new[] {
                "", "'a'", "function f { process { $_ } }\n1 | f", "'begin { x }'", "\"end { x }\"", "# begin {\n'a'", "$process = 1; if (1) { 'end' }",
                "@'\nbegin { }\n'@", "param($x)\nfunction g { begin { } end { } }\ng", "$end{0}", "'a' # process\n{ 1 }", "echo process `\n{ 1 }", "get-process | foreach { $_ }" })
                check(!ScriptFile.HasNamedBlocks(script), "an ordinary script keeps its last line: " + script.Split('\n')[0]);
        }

        private static void Policy(Action<bool, string> check)
        {
            check(ScriptFile.PolicyBlocksFiles(null, null) == null && ScriptFile.PolicyBlocksFiles(null, "AllSigned") == null
                && ScriptFile.PolicyBlocksFiles(1, null) == null && ScriptFile.PolicyBlocksFiles(1, "") == null,
                "no Group Policy setting blocks nothing");
            check(ScriptFile.PolicyBlocksFiles(0, "Unrestricted") == true && ScriptFile.PolicyBlocksFiles(1, "AllSigned") == true
                && ScriptFile.PolicyBlocksFiles(1, "restricted") == true && ScriptFile.PolicyBlocksFiles(1, "SomethingNew") == true,
                "Restricted, AllSigned, switched off and unknown policies block script files");
            check(ScriptFile.PolicyBlocksFiles(1, "RemoteSigned") == false && ScriptFile.PolicyBlocksFiles(1, "Unrestricted") == false
                && ScriptFile.PolicyBlocksFiles("1", "Bypass") == false, "policies that let a local file run are no obstacle");
        }

        /// <summary>Every script here ends the same way from a file as it did as an encoded command.</summary>
        private static void SameAsBefore(Action<bool, string> check)
        {
            const string gone = "Get-Item 'C:\\mp-not-there' -ErrorAction SilentlyContinue";
            var scripts = new Dictionary<string, int>
            {
                ["'a'\nexit 5"] = 5, ["exit 3010"] = 3010, ["exit -5"] = -5, ["exit 0"] = 0, ["[Environment]::Exit(7)"] = 7,
                ["'a'\nthrow 'x'"] = 1, ["'a'\nif("] = 1, ["$ErrorActionPreference='Stop'\nGet-Item 'C:\\mp-not-there'"] = 1,
                ["'a'\n" + gone] = 1, [gone + "\n'a'"] = 0, [gone + "\n# end"] = 1, [gone + "\nfunction g{}"] = 1, ["Write-Error bad"] = 1,
                ["'a'\ncmd /c exit 5"] = 1, ["cmd /c exit 5\n'a'"] = 0, ["if(1){cmd /c exit 5}"] = 1, ["cmd /c exit 5\nexit 0"] = 0,
                ["'a'\nreturn"] = 0, ["begin{'b'} end{'e'}"] = 0, ["param($q='d')\n$q"] = 0, ["#requires -version 5\n'r'"] = 0,
                ["using namespace System.IO\n[Path]::GetFileName('a\\b')"] = 0, ["$x=1; function f{$global:x}; f; $script:x"] = 0,
                ["[int][char]'\u00e9'; [int]'\u20ac'[0]; '\u4e2d'.Length"] = 0, ["$args.Count; @($input).Count"] = 0,
                ["Write-Output 'before'\ntry {\n  throw 'boom'\n} catch {\n  Write-Output 'caught'\n}\nWrite-Output 'after-catch'\n"] = 0,
                ["function Get-Thing { 'from-function' }\nGet-Thing\n$sb = 'raw''quote'\nWrite-Output $sb\n"] = 0,
            };
            foreach (var one in scripts)
            {
                var quiet = one.Key.StartsWith("using ") || one.Key.StartsWith("param") || one.Key.StartsWith("begin") || one.Key.StartsWith("#requires")
                    ? one.Key : "[Console]::SetError([IO.TextWriter]::Null); $ProgressPreference='SilentlyContinue'\n" + one.Key;
                var file = Execute(quiet);
                var command = Execute(quiet, commandWay: true);
                check(file.Launch.Way == "file" && command.Launch.Way == "encoded" && file.ExitCode == one.Value && command.ExitCode == one.Value
                    && file.Success == (one.Value == 0) && file.Success == command.Success && Said(file) == Said(command),
                    "the same result from a file and as a command (" + one.Value + "): " + one.Key.Replace("\n", " / ")
                        + (file.ExitCode == one.Value ? "" : " got " + file.ExitCode));
            }
        }

        /// <summary>The output without the error text, which a command gives as XML and a file as plain words.</summary>
        private static string Said(JobResult result) => string.Join("\n", result.Output.Replace("\r", "").Split('\n')
            .Where(line => line == "a" || line == "b" || line == "e" || line == "d" || line == "r" || line.Length > 0 && line.All(char.IsDigit)
                || line == "before" || line == "caught" || line == "after-catch" || line == "from-function" || line == "raw'quote"));

        private static void FileRun(Action<bool, string> check)
        {
            InRoot(root =>
            {
                string written = null, seen = null;
                ScriptFile.WrittenForTests = path => { written = path; seen = File.ReadAllText(path); };
                var before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var result = JobRunner.Execute("powershell", "\"pid=$PID\"; \"file=$PSCommandPath\"; [Environment]::CommandLine");
                check(result.Success && written != null && result.Output.Contains("file=" + written) && !result.Output.Contains("-EncodedCommand")
                    && result.Output.Contains("-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + written + "\""), "the command line names the plain file and nothing is encoded");
                check(Path.GetDirectoryName(written) == Path.Combine(root, "8WestIT", "Agent", "scripts")
                    && System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(written), "\\Ajob-[0-9a-f]{32}\\.ps1\\z"), "the file has a random name in the Agent's own folder");
                check(seen.StartsWith("\"pid=$PID\"") && seen.EndsWith(ScriptFile.LastLine), "the file holds the script as it was written, and one last line");
                check(result.Launch.File == written && result.Launch.Why == "" && result.Output.Contains("pid=" + result.Launch.Pid + "\r\n")
                    && result.Launch.At >= before - 1 && result.Launch.At <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 1, "the report names that file, that process and its start");
                check(!File.Exists(written), "the file is deleted after the run");
                var big = JobRunner.Execute("powershell", "# " + new string('x', 200000) + "\n'big'\nexit 4");
                check(big.ExitCode == 4 && big.Launch.Way == "file" && big.Output.Trim() == "big" && Left(root).Length == 0, "a script of any size runs the same way");
                var progress = JobRunner.Execute("powershell", "Write-Progress x; '{\"a\":1}'");
                check(progress.Output.Trim() == "{\"a\":1}", "progress no longer gets mixed into the output");
                return 0;
            });
        }

        private static void Held(Action<bool, string> check)
        {
            InRoot(root =>
            {
                using (var script = ScriptFile.Prepare("job", "'mine'"))
                {
                    var path = script.Launch.File;
                    bool Refused(Action act) { try { act(); return false; } catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException) { return true; } }
                    check(Refused(() => File.WriteAllText(path, "'theirs'")) && Refused(() => File.Delete(path)) && Refused(() => File.Move(path, path + "x"))
                        && Refused(() => Directory.Move(Path.GetDirectoryName(path), Path.GetDirectoryName(path) + "x")) && File.ReadAllText(path).StartsWith("'mine'"),
                        "nobody can change, delete, rename or replace the file or its folder while it waits and runs");
                }
                check(Left(root).Length == 0, "the file goes away with its run");
                foreach (var act in new Action<string>[] { path => File.WriteAllText(path, "'theirs'"), File.Delete })
                {
                    ScriptFile.WrittenForTests = path => act(path);
                    var result = JobRunner.Execute("powershell", "'mine'");
                    check(!result.Success && result.ExitCode == -3 && result.Launch == null && result.Output.StartsWith("Not run: the script file was blocked, changed or removed")
                        && !result.Output.Contains("theirs") && Left(root).Length == 0, "a file changed or removed before it is held never starts");
                }
                return 0;
            });
        }

        private static void OldWay(Action<bool, string> check)
        {
            const string tell = "'ran'; [Environment]::CommandLine";
            var policy = Execute(tell, commandWay: true);
            check(policy.Success && policy.Output.Contains("ran") && policy.Output.Contains("-EncodedCommand") && policy.Launch.Way == "encoded"
                && policy.Launch.Why == "policy" && policy.Launch.File == "" && policy.Launch.Pid > 0, "where Group Policy blocks files the script starts as a command and says why");
            var tooLong = Execute("# " + new string('x', 20000), commandWay: true);
            check(!tooLong.Success && tooLong.ExitCode == -3 && tooLong.Output == "Not run: Group Policy on this computer blocks script files. This script is too long to start without a file.",
                "a script too long for a command says so instead of failing without words");
            InRoot(root =>
            {
                ScriptFile.CreateForTests = path => throw new IOException("There is not enough space on the disk.", unchecked((int)0x80070070));
                var full = JobRunner.Execute("powershell", tell);
                check(full.Success && full.Launch.Why == "disk" && full.Output.Contains("-EncodedCommand"), "on a full disk a clean-up script still runs");
                ScriptFile.CreateForTests = null;
                Directory.Delete(ProtectedRuntimeStaging.ScriptsFolder, true);
                Directory.CreateDirectory(ProtectedRuntimeStaging.ScriptsFolder);   // with inherited rights, as someone else would make it
                var open = JobRunner.Execute("powershell", tell);
                check(open.Success && open.Launch.Why == "folder" && open.Output.Contains("-EncodedCommand") && Left(root).Length == 0, "nothing runs from a folder that others may write to");
                return 0;
            });
        }

        private static void TakenAway(Action<bool, string> check)
        {
            InRoot(root =>
            {
                foreach (var error in new Exception[] { new UnauthorizedAccessException("denied"), new IOException("infected", unchecked((int)0x800700E1)) })
                {
                    ScriptFile.CreateForTests = path => throw error;
                    var result = JobRunner.Execute("powershell", "'ran'");
                    check(!result.Success && result.ExitCode == -3 && result.Launch == null && result.Output.Contains("did not try another way"),
                        "a file that security software refuses is never followed by an encoded command");
                }
                ScriptFile.CreateForTests = null;
                using (var script = ScriptFile.Prepare("job", "'x'"))
                    check(script.Missing(1) == "" && script.Missing(unchecked((int)0xFFFD0000)) == "", "a script that ran gets no extra words");
                return 0;
            });
        }

        private static void Folder(Action<bool, string> check)
        {
            InRoot(root =>
            {
                JobRunner.Execute("powershell", "'x'");
                var rules = Directory.GetAccessControl(ProtectedRuntimeStaging.ScriptsFolder).GetAccessRules(true, true, typeof(SecurityIdentifier))
                    .Cast<FileSystemAccessRule>().Select(rule => rule.IdentityReference.Value).OrderBy(sid => sid).ToArray();
                using (var user = WindowsIdentity.GetCurrent())   // stands for SYSTEM in the harness
                    check(rules.SequenceEqual(new[] { "S-1-5-32-544", user.User.Value }.OrderBy(sid => sid)), "only the service and Administrators have rights in the folder");
                var left = Path.Combine(ProtectedRuntimeStaging.ScriptsFolder, "job-left.ps1");
                File.WriteAllText(left, "'secret'");
                ScriptFile.DeleteLeftovers();
                check(!File.Exists(left), "the Agent's start deletes what a crash left behind");
                return 0;
            });
            InRoot(root => { ScriptFile.DeleteLeftovers(); check(!Directory.Exists(Path.Combine(root, "8WestIT")), "a start without old files makes no folder"); return 0; });
        }

        private static void Report(Action<bool, string> check)
        {
            var launch = new ScriptLaunch { Way = "file", File = "C:\\x.ps1", Pid = 12, At = 34 };
            var json = new JavaScriptSerializer();
            check(json.Serialize(launch.ToWire()) == "{\"way\":\"file\",\"file\":\"C:\\\\x.ps1\",\"pid\":12,\"at\":34,\"why\":\"\"}", "the wire form of the report");
            var kept = json.Deserialize<PendingResult>(json.Serialize(new PendingResult { JobId = 1, Launch = launch }));
            check(kept.Launch.File == "C:\\x.ps1" && kept.Launch.Pid == 12 && kept.Launch.At == 34, "a result saved to disk keeps it");
            check(json.Deserialize<PendingResult>("{\"JobId\":1}").Launch == null && JobRunner.Execute("cmd", "ver").Launch == null, "other jobs and older saved results have none");
        }
    }
}
