using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace EightWest.Agent
{
    /// <summary>
    /// What the Agent started for a PowerShell job. The portal keeps it with the job, so that a
    /// threat naming this file and this process can be recognised as Milepost's own work.
    /// </summary>
    public class ScriptLaunch
    {
        public string Way { get; set; } = "";    // "file" | "encoded"
        public string File { get; set; } = "";   // the full path, only for "file"
        public int Pid { get; set; }             // 0 when it never started
        public long At { get; set; }             // Unix seconds when that process started
        public string Why { get; set; } = "";    // why not from a file: "policy" | "folder" | "disk"

        internal Dictionary<string, object> ToWire() => new Dictionary<string, object>
        {
            ["way"] = Way, ["file"] = File, ["pid"] = Pid, ["at"] = At, ["why"] = Why,
        };
    }

    /// <summary>
    /// A script on its way to Windows PowerShell: a plain file that only SYSTEM and Administrators can
    /// open, held open for reading from before the start until PowerShell has ended, so nobody can
    /// change, replace or delete it in between. Dispose deletes it.
    ///
    /// Where a file cannot work (Group Policy blocks script files, the folder is not safe, the disk is
    /// full) the script starts as an encoded command, as every script did before. A file that was
    /// refused or taken away is different: that is most likely the antivirus, so nothing else is tried.
    /// </summary>
    internal sealed class ScriptFile : IDisposable
    {
        internal const string BaseArguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass ";
        /// <summary>Base64 characters. A Windows command line ends at 32,767.</summary>
        internal const int EncodedMax = 24000;
        /// <summary>
        /// As a command, PowerShell answers 1 when the last statement failed. From a file it answers 0,
        /// and a failed script would count as done.
        /// </summary>
        internal const string LastLine = "\r\nif (-not $?) { exit 1 }\r\n";
        /// <summary>PowerShell's exit code when the file of -File is not there.</summary>
        private const int FileNotThere = unchecked((int)0xFFFD0000);

        internal static bool? PolicyBlocksForTests;
        internal static Action<string> WrittenForTests;
        internal static Func<string, Stream> CreateForTests;

        private ProtectedRuntimeStaging.ManagedDirectoryChain _folder;
        private FileStream _held;
        private string _path;

        internal string Arguments { get; private set; }
        /// <summary>Why the script must not start at all, in words for the technician. Null when it can.</summary>
        internal string Refusal { get; private set; }
        internal ScriptLaunch Launch { get; } = new ScriptLaunch();

        private ScriptFile() { }

        internal static ScriptFile Prepare(string prefix, string script)
        {
            var made = new ScriptFile();
            try { made.Make(prefix, script ?? ""); return made; }
            catch { made.Dispose(); throw; }
        }

        private void Make(string prefix, string script)
        {
            if (PolicyBlocksForTests ?? PolicyBlocksFiles()) { UseCommand(script, "policy"); return; }
            try { _folder = ProtectedRuntimeStaging.PrepareScripts(); }
            catch { UseCommand(script, "folder"); return; }

            var bytes = new UTF8Encoding(true).GetPreamble()
                .Concat(new UTF8Encoding(false).GetBytes(script + (HasNamedBlocks(script) ? "" : LastLine))).ToArray();
            _path = Path.Combine(_folder.Path, prefix + "-" + Guid.NewGuid().ToString("N") + ".ps1");
            try
            {
                using (var file = CreateForTests?.Invoke(_path)
                    ?? new FileStream(_path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    file.Write(bytes, 0, bytes.Length);
            }
            catch (IOException ex) when (DiskFull(ex)) { Delete(); UseCommand(script, "disk"); return; }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException) { Refuse(ex); return; }

            WrittenForTests?.Invoke(_path);
            try
            {
                _held = Hold(_path);
                if (!Same(_held, bytes)) { Refuse(null); return; }
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException) { Refuse(ex); return; }

            Launch.Way = "file";
            Launch.File = _path;
            Arguments = BaseArguments + "-File \"" + _path + "\"";
        }

        private void UseCommand(string script, string why)
        {
            var words = Reason(why);
            Log.Warn("Script not started from a file: " + words);
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            if (encoded.Length > EncodedMax)
            {
                Refusal = "Not run: " + words + " This script is too long to start without a file.";
                return;
            }
            Launch.Way = "encoded";
            Launch.Why = why;
            Arguments = BaseArguments + "-EncodedCommand " + encoded;
        }

        private static string Reason(string why) =>
            why == "policy" ? "Group Policy on this computer blocks script files."
            : why == "disk" ? "The disk is full, so the script file could not be written."
            : "The Agent's folder for script files could not be made safe.";

        private void Refuse(Exception ex)
        {
            Log.Warn("Script file refused: " + (ex == null ? "content changed" : RuntimeDiagnostics.DescribeException(ex)));
            Refusal = "Not run: the script file was blocked, changed or removed before it could start. "
                + "Security software on this computer probably did that, so the Agent did not try another way.";
        }

        /// <summary>Takes note of the process that runs this script.</summary>
        internal void Started(Process process)
        {
            Launch.Pid = process.Id;
            DateTimeOffset at;
            try { at = new DateTimeOffset(process.StartTime.ToUniversalTime()); }
            catch { at = DateTimeOffset.UtcNow; }   // it has already ended
            Launch.At = at.ToUnixTimeSeconds();
        }

        /// <summary>Words to add when PowerShell could not find the file. Empty otherwise.</summary>
        internal string Missing(int exitCode) =>
            _path != null && exitCode == FileNotThere && !File.Exists(_path)
                ? "\n[The script file was removed before Windows PowerShell could read it. Security software on this computer probably did that.]"
                : "";

        /// <summary>A virus scanner may still have a new file open for a moment.</summary>
        private static FileStream Hold(string path)
        {
            for (int tries = 0; ; tries++)
            {
                try { return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read); }
                catch (IOException ex) when (tries < 20 && (ex.HResult & 0xffff) == 32) { Thread.Sleep(100); }
            }
        }

        private static bool Same(FileStream file, byte[] bytes)
        {
            if (file.Length != bytes.Length) return false;
            var read = new byte[bytes.Length];
            int at = 0;
            for (int n; at < read.Length && (n = file.Read(read, at, read.Length - at)) > 0;) at += n;
            return at == read.Length && read.SequenceEqual(bytes);
        }

        private static bool DiskFull(IOException ex) => (ex.HResult & 0xffff) == 112 || (ex.HResult & 0xffff) == 39;

        /// <summary>
        /// Group Policy wins over -ExecutionPolicy Bypass. The computer's setting comes first, then that of
        /// the user, here SYSTEM. A setting that cannot be read is not known to block, so the file is tried.
        /// </summary>
        private static bool PolicyBlocksFiles()
        {
            const string at = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell";
            try
            {
                using (var machine = Registry.LocalMachine.OpenSubKey(at))
                using (var user = Registry.CurrentUser.OpenSubKey(at))
                    return PolicyBlocksFiles(machine?.GetValue("EnableScripts"), machine?.GetValue("ExecutionPolicy"))
                        ?? PolicyBlocksFiles(user?.GetValue("EnableScripts"), user?.GetValue("ExecutionPolicy")) ?? false;
            }
            catch { return false; }
        }

        /// <summary>PURE: whether this setting blocks our unsigned local file, or null when it sets nothing.</summary>
        internal static bool? PolicyBlocksFiles(object enableScripts, object executionPolicy)
        {
            var enabled = Convert.ToString(enableScripts);
            if (enabled == "0") return true;
            if (enabled != "1") return null;
            switch ((Convert.ToString(executionPolicy) ?? "").ToLowerInvariant())
            {
                case "": return null;
                case "remotesigned": case "unrestricted": case "bypass": return false;
                default: return true;   // AllSigned or Restricted. PowerShell takes every word it doesn't know for Restricted
            }
        }

        private static readonly Regex MaybeBlocks = new Regex(@"\b(?:begin|process|end|dynamicparam)\b", RegexOptions.IgnoreCase);
        private static readonly Regex Words = new Regex(
            "`.|<#.*?#>|@'[ \\t]*\\r?\\n.*?\\n'@|@\"[ \\t]*\\r?\\n.*?\\n\"@|'(?:[^']|'')*'|\"(?:[^\"`]|`.|\"\")*\"|#[^\\r\\n]*", RegexOptions.Singleline);
        private static readonly Regex Inner = new Regex(@"\([^()\[\]{}]*\)|\[[^()\[\]{}]*\]|\{[^()\[\]{}]*\}");
        private static readonly Regex TopBlocks = new Regex(
            "^\\s*(?:using\\s[^\\r\\n;]*[\\r\\n;]\\s*)*(?:\u0003\\s*)*(?:param\\s*\u0002\\s*)?(?:begin|process|end|dynamicparam)\\s*[\u0001{]", RegexOptions.IgnoreCase);

        /// <summary>
        /// PURE: whether the script itself is made of begin/process/end blocks. No other statement may
        /// stand beside those, so such a script gets no last line. Those of its functions don't count.
        /// </summary>
        internal static bool HasNamedBlocks(string script)
        {
            if (!MaybeBlocks.IsMatch(script)) return false;
            var text = Words.Replace(script, " ");
            for (string before = null; before != text;)
            {
                before = text;
                text = Inner.Replace(text, m => m.Value[0] == '{' ? "\u0001" : m.Value[0] == '(' ? "\u0002" : "\u0003");
            }
            return TopBlocks.IsMatch(text);
        }

        /// <summary>Files that a crash or a power cut left behind. Only at the Agent's start, when no script runs.</summary>
        internal static void DeleteLeftovers()
        {
            try
            {
                if (!Directory.Exists(ProtectedRuntimeStaging.ScriptsFolder)) return;
                using (var folder = ProtectedRuntimeStaging.PrepareScripts())
                    foreach (var file in Directory.GetFiles(folder.Path, "*.ps1"))
                        try { File.Delete(file); } catch { /* the next start tries again */ }
            }
            catch (Exception ex) { Log.Warn("Old script files could not be deleted: " + RuntimeDiagnostics.DescribeException(ex)); }
        }

        private void Delete()
        {
            if (_path == null) return;
            for (int tries = 0; tries < 10; tries++)
            {
                try { File.Delete(_path); return; }
                catch { Thread.Sleep(50); }   // a virus scanner may have it open. The next start deletes what stays
            }
        }

        public void Dispose()
        {
            _held?.Dispose();
            Delete();
            _folder?.Dispose();
        }
    }
}
