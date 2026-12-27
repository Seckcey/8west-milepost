using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Web.Script.Serialization;
using EightWest.Endpoint;

internal static class Program
{
    private static string powershell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    private static int checks;
    private static void Check(bool condition, string message)
    { if (!condition) throw new Exception(message); checks++; Console.WriteLine("PASS " + message); }
    public static int Main(string[] args)
    { try { Run(args).GetAwaiter().GetResult(); return 0; } catch (Exception e) { Console.Error.WriteLine(e); return 1; } }
    private static string[] Command(string script) => new[] { powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) };
    private static string StartSyntheticChild(string directory)
    {
        var sleep = Convert.ToBase64String(Encoding.Unicode.GetBytes("[Threading.Thread]::Sleep(90000)"));
        return "$start=[Diagnostics.ProcessStartInfo]::new(); $start.FileName='" + powershell.Replace("'", "''")
            + "'; $start.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand " + sleep
            + "'; $start.WorkingDirectory='" + directory.Replace("'", "''")
            + "'; $start.UseShellExecute=$false; $start.CreateNoWindow=$true; $child=[Diagnostics.Process]::Start($start); ";
    }
    private static async Task<RuntimeOutput> Until(CodexExecutionRuntime runtime, string id, Func<RuntimeOutput, bool> ready)
    {
        var watch = Stopwatch.StartNew(); long? after = null; RuntimeOutput last = null;
        var chunks = new List<RuntimeChunk>();
        while (watch.ElapsedMilliseconds < 10000)
        {
            var output = await runtime.Read(id, after, 65536, 200, CancellationToken.None);
            foreach (var chunk in output.Chunks)
            {
                if (after != null && chunk.Sequence <= after) throw new Exception("fixture received repeated or unordered output");
                chunks.Add(chunk);
                after = chunk.Sequence; // Acknowledge only bytes actually returned by this bounded read.
            }
            if (chunks.Sum(chunk => chunk.Bytes.Length) > 65536) throw new Exception("fixture output exceeded its bound");
            last = new RuntimeOutput(chunks.ToArray(), output.NextSequence, output.Exited, output.ExitCode, output.Closed, output.Failure);
            if (ready(last)) return last;
        }
        // This harness runs only fixed synthetic commands. Retain bounded output
        // and process evidence when a child-launch fixture fails on hosted Windows.
        if (last != null)
        {
            var diagnostic = new JavaScriptSerializer().Serialize(new { process = id, last.Exited, last.Closed, last.ExitCode,
                last.Failure, output = string.Concat(last.Chunks.Select(c => Encoding.UTF8.GetString(c.Bytes))) });
            Console.Error.WriteLine("synthetic fixture timeout: " + diagnostic.Substring(0, Math.Min(diagnostic.Length, 4096)));
        }
        throw new TimeoutException("process did not reach expected state: " + id + " exited=" + last?.Exited
            + " closed=" + last?.Closed + " exitCodePresent=" + last?.ExitCode.HasValue + " nextSequence=" + last?.NextSequence);
    }
    private static string Output(RuntimeOutput result, string stream = "stdout") => string.Concat(result.Chunks.Where(c => c.Stream == stream).Select(c => Encoding.UTF8.GetString(c.Bytes)));
    private static bool RuntimeProcessMatches(Func<string> readExecutable, Func<bool> hasExited, string executable)
    {
        try
        {
            var actual = readExecutable();
            if (!string.IsNullOrEmpty(actual)) return string.Equals(actual, executable, StringComparison.OrdinalIgnoreCase);
            if (hasExited()) return false;
            throw new IOException("Cannot identify a live runtime process during the orphan check.");
        }
        // .NET Framework can return a null module or throw from FileName as an
        // enumerated process exits. Unknown identity is safe to omit only when
        // that same Process confirms exit; a live or unqueryable process fails.
        catch (InvalidOperationException) when (hasExited()) { return false; }
        catch (System.ComponentModel.Win32Exception) when (hasExited()) { return false; }
        catch (NullReferenceException) when (hasExited()) { return false; }
    }
    private static int RuntimeProcessCount(string executable)
    {
        var count = 0;
        foreach (var process in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(executable)))
            using (process)
            {
                if (RuntimeProcessMatches(() => process.MainModule?.FileName, () => process.HasExited, executable)) count++;
            }
        return count;
    }
    private static ProcessStartInfo NativeStartInfo(string executable, string directory)
    {
        var start = new ProcessStartInfo(executable, "exec-server --listen stdio") { WorkingDirectory = directory };
        start.EnvironmentVariables.Clear();
        foreach (var item in CodexExecutionRuntime.CleanEnvironment()) start.EnvironmentVariables[item.Key] = item.Value;
        start.EnvironmentVariables["CODEX_HOME"] = directory;
        return start;
    }
    private static async Task StartupChecks(string executable, string root)
    {
        Check(RuntimeProcessMatches(() => executable, () => false, executable), "orphan census counts a matching live executable");
        Check(!RuntimeProcessMatches(() => Path.Combine(root, "other.exe"), () => false, executable), "orphan census excludes a positively identified different executable");
        Check(!RuntimeProcessMatches(() => null, () => true, executable), "orphan census omits a null module only after confirmed exit");
        var liveNullRefused = false;
        try { RuntimeProcessMatches(() => null, () => false, executable); }
        catch (IOException) { liveNullRefused = true; }
        Check(liveNullRefused, "orphan census refuses an unidentified live process");
        foreach (var failure in new Exception[] { new InvalidOperationException(), new System.ComponentModel.Win32Exception(5), new NullReferenceException() })
        {
            Check(!RuntimeProcessMatches(() => throw failure, () => true, executable), "orphan census accepts confirmed exit after " + failure.GetType().Name);
            var liveRefused = false;
            try { RuntimeProcessMatches(() => throw failure, () => false, executable); }
            catch (Exception error) { liveRefused = ReferenceEquals(error, failure); }
            Check(liveRefused, "orphan census preserves live query failure " + failure.GetType().Name);
        }
        var exitQueryRefused = false;
        try { RuntimeProcessMatches(() => null, () => throw new System.ComponentModel.Win32Exception(5), executable); }
        catch (System.ComponentModel.Win32Exception) { exitQueryRefused = true; }
        Check(exitQueryRefused, "orphan census refuses an unqueryable exit state");
        var originalEncoding = Console.InputEncoding;
        try
        {
            foreach (var encoding in new Encoding[] { new UTF8Encoding(true), new UTF8Encoding(false), Encoding.GetEncoding(437) })
            {
                Console.InputEncoding = encoding; // Fixture only: production never changes this process-global setting.
                var before = Console.InputEncoding;
                var home = Path.Combine(root, Guid.NewGuid().ToString("N")); Directory.CreateDirectory(home);
                using (var runtime = await CodexExecutionRuntime.Start(executable, home, CancellationToken.None))
                {
                    var file = Path.Combine(home, "unicode.txt");
                    var expected = "caf\u00e9 \u2603 \ud83d\ude80";
                    await runtime.WriteFile(file, Encoding.UTF8.GetBytes(expected), CancellationToken.None);
                    Check(Encoding.UTF8.GetString(await runtime.ReadFileBlock(file, 0, 100, CancellationToken.None)) == expected
                        && Console.InputEncoding.CodePage == before.CodePage && Console.InputEncoding.GetPreamble().SequenceEqual(before.GetPreamble()),
                        "byte-exact Unicode RPC preserves console encoding " + encoding.CodePage + " preamble=" + encoding.GetPreamble().Length);
                }
            }
            Console.InputEncoding = new UTF8Encoding(true);
            var homes = Enumerable.Range(0, 3).Select(_ => Path.Combine(root, Guid.NewGuid().ToString("N"))).ToArray();
            foreach (var home in homes) Directory.CreateDirectory(home);
            var starts = homes.Select(home => Task.Run(() => CodexExecutionRuntime.Start(executable, home, CancellationToken.None))).ToArray();
            try
            {
                var runtimes = await Task.WhenAll(starts);
                Check(runtimes.Select(runtime => runtime.SessionId).Distinct().Count() == 3, "concurrent starts retain three independent handshake/pipe sessions");
            }
            finally { foreach (var start in starts) if (start.Status == TaskStatus.RanToCompletion) start.Result.Dispose(); }
        }
        finally { Console.InputEncoding = originalEncoding; }

        // Allow the deliberately disposed runtime jobs to finish before measuring only failed starts.
        for (var attempt = 0; attempt < 50 && RuntimeProcessCount(executable) != 0; attempt++) await Task.Delay(20);
        var baselineProcesses = RuntimeProcessCount(executable);
        // Warm framework exception/cancellation machinery before measuring repeated
        // failures, so one-time CLR handles are not mistaken for leaked pipe handles.
        using (var warmJob = new EndpointProcessJob())
        {
            try { using (EndpointRuntimeProcess.Start(NativeStartInfo(Path.Combine(root, "missing.exe"), root), warmJob)) { } }
            catch (System.ComponentModel.Win32Exception) { }
            warmJob.Dispose();
            try { using (EndpointRuntimeProcess.Start(NativeStartInfo(executable, root), warmJob)) { } }
            catch (IOException) { }
        }
        using (var warmCancellation = new CancellationTokenSource(1))
        {
            try { using (await CodexExecutionRuntime.Start(executable, root, warmCancellation.Token)) { } }
            catch (OperationCanceledException) { }
            catch (IOException) { if (!warmCancellation.IsCancellationRequested) throw; }
        }
        await Task.Delay(250); GC.Collect(); GC.WaitForPendingFinalizers();
        using var self = Process.GetCurrentProcess(); self.Refresh(); var baselineHandles = self.HandleCount;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            using var job = new EndpointProcessJob();
            var refused = false;
            try { using (EndpointRuntimeProcess.Start(NativeStartInfo(Path.Combine(root, "missing.exe"), root), job)) { } }
            catch (System.ComponentModel.Win32Exception) { refused = true; }
            Check(refused, "native launch failure closes its pipe handles " + attempt);
            job.Dispose(); refused = false;
            try { using (EndpointRuntimeProcess.Start(NativeStartInfo(executable, root), job)) { } }
            catch (IOException error) { refused = error.Message == "runtime_job_unavailable"; }
            Check(refused, "failed job assignment refuses the still-suspended runtime " + attempt);
        }
        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var cancellation = new CancellationTokenSource(1);
            var refused = false;
            try { using (await CodexExecutionRuntime.Start(executable, root, cancellation.Token)) { } }
            catch (OperationCanceledException) { refused = true; }
            catch (IOException) { refused = cancellation.IsCancellationRequested; }
            Check(refused, "cancelled initialization returns no usable session " + attempt);
        }
        for (var attempt = 0; attempt < 100 && RuntimeProcessCount(executable) != baselineProcesses; attempt++) await Task.Delay(20);
        Check(RuntimeProcessCount(executable) == baselineProcesses, "failed launches, assignment and initialization leave no runtime orphan");
        await Task.Delay(250); GC.Collect(); GC.WaitForPendingFinalizers(); self.Refresh();
        Check(self.HandleCount <= baselineHandles + 2, "repeated failed startup does not leak pipe/process handles (before=" + baselineHandles + ", after=" + self.HandleCount + ")");
    }
    private static TerminalGrant Grant(string command, string directory, string context = "user", bool tty = false,
        bool renewable = false, int timeoutSeconds = 60, int startSeconds = 60)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var payload = new JavaScriptSerializer().Serialize(new { action_id = Guid.NewGuid().ToString("N"), run_id = Guid.NewGuid().ToString("N"), session_id = Guid.NewGuid().ToString("N"), command, working_directory = directory,
            execution_context = context, runtime = TerminalExecution.Runtime, tty, timeout_seconds = timeoutSeconds, expires_at = now / 1000 + startSeconds });
        if (renewable) {
            var json = new JavaScriptSerializer(); var fields = json.Deserialize<Dictionary<string, object>>(payload);
            fields["lease_version"] = 1; payload = json.Serialize(fields);
        }
        using (var sha = SHA256.Create()) return TerminalGrant.Parse(payload,
            BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(TerminalExecution.Contract + "\n" + payload))).Replace("-", "").ToLowerInvariant(), now, 0);
    }
    private static RawSecurityDescriptor StoragePolicy(string owner, params GenericAce[] entries)
    {
        var acl = new RawAcl(2, entries.Length);
        for (var i = 0; i < entries.Length; i++) acl.InsertAce(i, entries[i]);
        return new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected,
            new SecurityIdentifier(owner), null, null, acl);
    }
    private static CommonAce StorageAce(string sid, int rights, AceFlags flags = AceFlags.None, AceQualifier qualifier = AceQualifier.AccessAllowed)
        => new CommonAce(flags, qualifier, rights, new SecurityIdentifier(sid), false, null);
    private static void StoragePolicyChecks(string sid)
    {
        const string other = "S-1-5-21-1-2-3-4444", everyone = "S-1-1-0";
        var full = (int)FileSystemRights.FullControl;
        var inherited = AceFlags.ContainerInherit | AceFlags.ObjectInherit;
        Check(TerminalStorage.AcceptsPolicy(StoragePolicy(sid, StorageAce(sid, full, inherited)), sid, true), "private storage accepts exactly its current owner and protected inheritable full-control ACE");
        Check(!TerminalStorage.AcceptsPolicy(StoragePolicy(other, StorageAce(sid, full, inherited)), sid, true), "private storage refuses a different owner even with current-user full control");
        foreach (var right in new[] { (int)FileSystemRights.Delete, (int)FileSystemRights.DeleteSubdirectoriesAndFiles,
            (int)FileSystemRights.ChangePermissions, (int)FileSystemRights.TakeOwnership, (int)FileSystemRights.WriteAttributes,
            (int)FileSystemRights.WriteExtendedAttributes, 0x10000000, 0x40000000 })
        {
            var bad = StoragePolicy(sid, StorageAce(sid, full), StorageAce(everyone, right));
            Check(!TerminalStorage.AcceptsPolicy(bad, sid, false), "ancestor refuses untrusted mutation right " + right);
            var denied = StoragePolicy(sid, StorageAce(everyone, right, qualifier: AceQualifier.AccessDenied), StorageAce(everyone, right));
            Check(!TerminalStorage.AcceptsPolicy(denied, sid, false), "ancestor never relies on a deny to excuse unsafe allow " + right);
        }
        Check(TerminalStorage.AcceptsPolicy(StoragePolicy("S-1-5-18", StorageAce(everyone,
            (int)(FileSystemRights.ReadAndExecute | FileSystemRights.CreateDirectories | FileSystemRights.CreateFiles))), sid, false),
            "common machine ancestor may retain ordinary read and create-child rights");
        Check(TerminalStorage.AcceptsPolicy(StoragePolicy(sid, StorageAce(everyone, full, inherited | AceFlags.InheritOnly)), sid, false), "inherit-only rights do not apply to an existing ancestor");
        Check(TerminalStorage.AcceptsPolicy(StoragePolicy(sid, StorageAce("S-1-3-4", full)), sid, false), "OWNER RIGHTS is evaluated against the actual trusted owner");
        Check(!TerminalStorage.AcceptsPolicy(StoragePolicy(other, StorageAce("S-1-3-4", full)), sid, false), "OWNER RIGHTS cannot make an untrusted owner safe");
        Check(!TerminalStorage.AcceptsPolicy(StoragePolicy(sid, StorageAce("S-1-3-0", full)), sid, false), "effective CREATOR OWNER is never blindly trusted");
        Check(!TerminalStorage.AcceptsPolicy(new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent,
            new SecurityIdentifier(sid), null, null, null), sid, false), "null DACL refuses instead of treating unrestricted access as empty");
        var callback = new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, full, new SecurityIdentifier(sid), true, new byte[4]);
        Check(!TerminalStorage.AcceptsPolicy(StoragePolicy(sid, callback), sid, false), "uninterpreted callback ACE refuses");
        var objectAce = new ObjectAce(AceFlags.None, AceQualifier.AccessAllowed, full, new SecurityIdentifier(sid), ObjectAceFlags.None, Guid.Empty, Guid.Empty, false, null);
        Check(!TerminalStorage.AcceptsPolicy(StoragePolicy(sid, objectAce), sid, false), "uninterpreted object ACE refuses");
        Check(!TerminalStorage.AcceptsPolicy(StoragePolicy(sid, StorageAce(sid, full, inherited), StorageAce(everyone, (int)FileSystemRights.Read)), sid, true), "private child never adopts a broader existing DACL");
        foreach (var machine in new[] { "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" })
            Check(TerminalStorage.AcceptsPolicy(StoragePolicy(machine, StorageAce(machine, full)), "S-1-5-18", false), "SYSTEM policy accepts trusted machine ancestor " + machine);
        Check(!TerminalStorage.AcceptsPolicy(StoragePolicy(other, StorageAce(other, full)), "S-1-5-18", false), "SYSTEM policy rejects an ordinary-user-owned ancestor");
    }
    private static string StorageAcl(string path) => Directory.GetAccessControl(path, AccessControlSections.Owner | AccessControlSections.Access)
        .GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
    private static string StoragePrincipal(string sid, string current)
    {
        if (sid == current) return "current-token";
        switch (sid)
        {
            case "S-1-5-18": return "SYSTEM";
            case "S-1-5-32-544": return "Administrators";
            case "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": return "TrustedInstaller";
            case "S-1-5-32-545": return "Users";
            case "S-1-5-11": return "AuthenticatedUsers";
            case "S-1-1-0": return "Everyone";
            case "S-1-3-0": return "CREATOR_OWNER";
            case "S-1-3-4": return "OWNER_RIGHTS";
            default: return "other";
        }
    }
    private static void SystemStorageDiagnostics(string root, string profile)
    {
        // Test-only read-only diagnostics of the actual SYSTEM known-folder chain
        // and the fixed common-data/owned launcher roots. Never inspect user data.
        // No command lines, environment values, account names, raw SIDs or SDDL.
        using var token = WindowsIdentity.GetCurrent();
        Console.WriteLine("SYSTEM fixture token verified=" + token.IsSystem);
        var parents = new Stack<string>();
        for (var item = new DirectoryInfo(profile); item != null; item = item.Parent)
        {
            if (parents.Count == 32) throw new InvalidOperationException("SYSTEM profile ancestry exceeds its diagnostic bound");
            parents.Push(item.FullName);
        }
        var directories = parents.ToList();
        var labels = Enumerable.Range(0, directories.Count).Select(index => "system-profile-ancestor-" + index).ToList();
        directories.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)); labels.Add("common-app-data");
        directories.Add(root); labels.Add("owned-launcher");
        var serializer = new JavaScriptSerializer();
        for (var index = 0; index < directories.Count; index++)
        {
            var descriptor = new RawSecurityDescriptor(Directory.GetAccessControl(directories[index], AccessControlSections.Owner | AccessControlSections.Access)
                .GetSecurityDescriptorBinaryForm(), 0);
            var entries = new List<object>();
            if (descriptor.DiscretionaryAcl != null)
                foreach (GenericAce entry in descriptor.DiscretionaryAcl)
                {
                    if (entries.Count == 64) break;
                    var ace = entry as CommonAce;
                    entries.Add(new { type = entry.AceType.ToString(), flags = entry.AceFlags.ToString(),
                        principal = ace == null ? "uninterpreted" : StoragePrincipal(ace.SecurityIdentifier.Value, token.User.Value),
                        mask = ace == null ? 0 : ace.AccessMask });
                }
            Console.WriteLine("SYSTEM storage metadata: " + serializer.Serialize(new { label = labels[index],
                owner = descriptor.Owner == null ? "missing" : StoragePrincipal(descriptor.Owner.Value, token.User.Value),
                accepted = TerminalStorage.AcceptsPolicy(descriptor, token.User.Value, false),
                attributes = File.GetAttributes(directories[index]).ToString(), controls = descriptor.ControlFlags.ToString(),
                count = descriptor.DiscretionaryAcl?.Count, entries }));
        }
    }
    private static void DeleteSystemFixture(string path, string profile)
    {
        var full = Path.GetFullPath(path);
        if (!string.Equals(Path.GetDirectoryName(full), profile, StringComparison.OrdinalIgnoreCase)
            || !System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(full), "^\\.westy-storage-ci-[a-f0-9]{32}$"))
            throw new InvalidOperationException("Refusing cleanup outside the exact SYSTEM profile fixture");
        var pending = new Stack<string>(); pending.Push(full); var entries = 0;
        while (pending.Count > 0)
        {
            var item = pending.Pop();
            if (++entries > 10000 || !(string.Equals(item, full, StringComparison.OrdinalIgnoreCase)
                    || item.StartsWith(full + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                || (File.GetAttributes(item) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Refusing redirected or unbounded SYSTEM fixture cleanup");
            if ((File.GetAttributes(item) & FileAttributes.Directory) != 0)
                foreach (var child in Directory.GetFileSystemEntries(item)) pending.Push(child);
        }
        Directory.Delete(full, true);
    }
    // Creating a junction is fixture set-up, not something under test. It starts a PowerShell
    // process, and on a busy two-processor runner that process sometimes needed more than the ten
    // seconds it used to get, which failed the whole lane with "did not finish". Each attempt now
    // gets thirty seconds and a timed-out attempt is tried again, three attempts at most. A command
    // that RUNS and fails is still an immediate failure: only slowness is retried.
    private const int JunctionAttemptMilliseconds = 30000;
    private const int JunctionAttempts = 3;
    private static void SyntheticJunction(string path, string target)
    {
        var command = Command("$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path '" + path.Replace("'", "''")
            + "' -Target '" + target.Replace("'", "''") + "' | Out-Null");
        CreateJunctionBounded(path, target, new ProcessStartInfo(command[0], string.Join(" ", command.Skip(1))),
            JunctionAttemptMilliseconds, JunctionAttempts);
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle device, uint code, IntPtr input, uint inputSize,
        byte[] output, uint outputSize, out uint returned, IntPtr overlapped);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern uint GetLongPathName(string path, StringBuilder longPath, uint size);
    private const uint JunctionReparseTag = 0xA0000003;   // IO_REPARSE_TAG_MOUNT_POINT; a symbolic link is 0xA000000C

    /// <summary>Where the junction at this path leads, read from its own reparse data
    /// (FSCTL_GET_REPARSE_POINT). Null when the path is missing, is an ordinary folder, or is any
    /// other kind of reparse point (a symbolic link, for one).</summary>
    private static string JunctionTarget(string path)
    {
        try { if (!Directory.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0) return null; }
        catch (Exception error) when (error is IOException || error is UnauthorizedAccessException) { return null; }
        const uint shareAll = 7, openExisting = 3, backupSemantics = 0x02000000, openReparsePoint = 0x00200000, getReparsePoint = 0x000900A8;
        using (var handle = CreateFile(path, 0, shareAll, IntPtr.Zero, openExisting, backupSemantics | openReparsePoint, IntPtr.Zero))
        {
            if (handle.IsInvalid) return null;
            var data = new byte[16 * 1024]; uint returned;
            if (!DeviceIoControl(handle, getReparsePoint, IntPtr.Zero, 0, data, (uint)data.Length, out returned, IntPtr.Zero) || returned < 16) return null;
            if (BitConverter.ToUInt32(data, 0) != JunctionReparseTag) return null;
            // REPARSE_DATA_BUFFER, mount point form: tag(4) length(2) reserved(2), then substitute-name
            // offset(2) and length(2), print-name offset(2) and length(2), then the path buffer.
            int offset = BitConverter.ToUInt16(data, 8), length = BitConverter.ToUInt16(data, 10);
            if (length == 0 || 16 + offset + length > returned) return null;
            var name = Encoding.Unicode.GetString(data, 16 + offset, length);
            return name.StartsWith(@"\??\", StringComparison.Ordinal) ? name.Substring(4) : name;
        }
    }
    /// <summary>One folder, however it is spelled: full path, long names, no trailing separator, any case.</summary>
    private static bool SameFolder(string one, string other)
    {
        Func<string, string> normal = value =>
        {
            if (string.IsNullOrEmpty(value)) return null;
            string full;
            try { full = Path.GetFullPath(value); } catch (Exception error) when (error is ArgumentException || error is NotSupportedException || error is PathTooLongException) { return null; }
            var longName = new StringBuilder(32768); var size = GetLongPathName(full, longName, (uint)longName.Capacity);
            if (size > 0 && size < longName.Capacity) full = longName.ToString();
            return full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        };
        var a = normal(one); var b = normal(other);
        return a != null && b != null && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }
    /// <summary>Is there a junction at this path that leads to exactly this target?</summary>
    private static bool IsJunctionTo(string path, string target) => SameFolder(JunctionTarget(path), target);
    private static bool ProcessIsGone(int processId)
    {
        try { using (var process = Process.GetProcessById(processId)) return process.HasExited; }
        catch (ArgumentException) { return true; }
        catch (InvalidOperationException) { return true; }
    }
    /// <summary>Run the junction command with a bounded wait per attempt. Returns the number of
    /// attempts it took. A timed-out attempt is killed and tried again (the right junction may
    /// already exist by then, which counts as done). A non-zero exit, an exit without the right
    /// junction, anything else already at the path, and an attempt that cannot be stopped all fail
    /// at once.</summary>
    private static int CreateJunctionBounded(string path, string target, ProcessStartInfo start, int attemptMilliseconds, int attempts,
        List<int> started = null)
    {
        start.UseShellExecute = false; start.CreateNoWindow = true;
        start.RedirectStandardOutput = true; start.RedirectStandardError = true;
        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            // Only the junction this fixture asked for counts as done: the right kind of link, to
            // the right target. A killed attempt may have made it just before it was stopped. A
            // junction to somewhere else, or any other link here, is never accepted.
            if (IsJunctionTo(path, target)) return attempt - 1;
            if (JunctionTarget(path) != null)
                throw new IOException("a junction to a different target already exists at the synthetic junction path");
            using (var child = Process.Start(start))
            {
                started?.Add(child.Id);
                // Both streams are drained, so a chatty child can never block on a full pipe.
                var errors = child.StandardError.ReadToEndAsync(); var output = child.StandardOutput.ReadToEndAsync();
                if (child.WaitForExit(attemptMilliseconds))
                {
                    child.WaitForExit();
                    if (child.ExitCode == 0 && IsJunctionTo(path, target)) return attempt;
                    var detail = errors.Wait(5000) ? errors.Result.Trim() : "";
                    throw new IOException("synthetic junction creation failed (exit " + child.ExitCode + ")"
                        + (detail.Length == 0 ? "" : ": " + (detail.Length > 400 ? detail.Substring(0, 400) : detail)));
                }
                try { child.Kill(); }
                catch (Exception error) when (error is InvalidOperationException || error is System.ComponentModel.Win32Exception) { }
                // Never start another attempt, or go on, while the last one may still be running:
                // it could make the link behind the next attempt's back.
                if (!child.WaitForExit(5000))
                    throw new IOException("synthetic junction attempt " + attempt + " could not be stopped (process " + child.Id + " is still running)");
                Console.WriteLine("INFO synthetic junction attempt " + attempt + " of " + attempts + " did not finish in "
                    + attemptMilliseconds + " ms" + (attempt < attempts ? "; trying again" : ""));
            }
        }
        if (IsJunctionTo(path, target)) return attempts;
        throw new TimeoutException("synthetic junction creation did not finish (" + attempts + " attempts of "
            + attemptMilliseconds + " ms each)");
    }
    /// <summary>--junction-selftest: the junction helper against real processes, with no runtime,
    /// receipt or service state. Proves a real junction is made, that slowness is retried and
    /// bounded, and that a failing command is not retried.</summary>
    private static void JunctionSelfTest()
    {
        var root = Path.Combine(Path.GetTempPath(), "mp-junction-selftest-" + Guid.NewGuid().ToString("N"));
        var target = Path.Combine(root, "target"); var other = Path.Combine(root, "other");
        var link = Path.Combine(root, "link");
        Directory.CreateDirectory(target); File.WriteAllText(Path.Combine(target, "canary.txt"), "synthetic outside bytes");
        Directory.CreateDirectory(other);
        try
        {
            Check(JunctionTarget(link) == null && JunctionTarget(target) == null && JunctionTarget(Path.Combine(root, "missing")) == null
                && !IsJunctionTo(target, target), "a missing path and an ordinary folder are not junctions");
            SyntheticJunction(link, target);
            Check(IsJunctionTo(link, target) && SameFolder(JunctionTarget(link), target)
                && File.ReadAllText(Path.Combine(link, "canary.txt")) == "synthetic outside bytes",
                "the fixture makes a real junction, and its own reparse data names the target");
            Check(IsJunctionTo(link, target + Path.DirectorySeparatorChar) && IsJunctionTo(link, target.ToUpperInvariant())
                && !IsJunctionTo(link, other) && !IsJunctionTo(link, root) && !IsJunctionTo(link, link),
                "the target is compared as a folder (case and a trailing separator do not matter), and only the real one matches");

            var sleeper = Command("[Threading.Thread]::Sleep(60000)");
            Func<ProcessStartInfo> sleep = () => new ProcessStartInfo(sleeper[0], string.Join(" ", sleeper.Skip(1)));
            var started = new List<int>();
            Check(CreateJunctionBounded(link, target, sleep(), 1500, 3, started) == 0 && started.Count == 0,
                "the right junction already in place is done without starting anything");
            var wrong = false;
            try { CreateJunctionBounded(link, other, sleep(), 1500, 3, started); }
            catch (IOException error) { wrong = error.Message.Contains("different target"); }
            Check(wrong && started.Count == 0 && IsJunctionTo(link, target),
                "an existing junction to the wrong target fails at once, starts nothing and is left as it was");

            var slow = Path.Combine(root, "never-made"); var clock = Stopwatch.StartNew(); var timedOut = false;
            try { CreateJunctionBounded(slow, target, sleep(), 1500, 2, started); }
            catch (TimeoutException error) { timedOut = error.Message.Contains("2 attempts of 1500 ms each"); }
            Check(timedOut && clock.ElapsedMilliseconds >= 3000 && clock.ElapsedMilliseconds < 20000 && !Directory.Exists(slow),
                "a command that never finishes is tried the stated number of times, then fails with a bounded wait");
            Check(started.Count == 2 && started.Distinct().Count() == 2 && started.All(ProcessIsGone),
                "every attempt that was stopped has really exited before the next step");

            var failing = Command("exit 3"); var failed = false; clock.Restart(); started.Clear();
            try { CreateJunctionBounded(slow, target, new ProcessStartInfo(failing[0], string.Join(" ", failing.Skip(1))), 30000, 3, started); }
            catch (IOException error) { failed = error.Message.StartsWith("synthetic junction creation failed (exit 3)", StringComparison.Ordinal); }
            Check(failed && started.Count == 1 && clock.ElapsedMilliseconds < 30000, "a command that runs and fails is an immediate failure, not retried");

            var quiet = Command("exit 0"); var missing = false;
            try { CreateJunctionBounded(slow, target, new ProcessStartInfo(quiet[0], string.Join(" ", quiet.Skip(1))), 30000, 3); }
            catch (IOException) { missing = true; }
            Check(missing, "a command that exits cleanly without making the junction is a failure");
            Check(JunctionAttemptMilliseconds == 30000 && JunctionAttempts == 3, "the fixture allows three attempts of thirty seconds");
        }
        finally
        {
            // Directory.Delete on the link removes the junction itself, never what it points at. The
            // rest is removed only once no link is left, so nothing outside this folder is touched.
            Action<Action> quietly = step =>
            { try { step(); } catch (Exception error) when (error is IOException || error is UnauthorizedAccessException) { } };
            quietly(() => { if (JunctionTarget(link) != null) Directory.Delete(link, false); });
            quietly(() => { if (Directory.Exists(root) && !Directory.Exists(link)) Directory.Delete(root, true); });
        }
    }
    private static bool StorageRefuses(string path)
    {
        try { using (TerminalStorage.Open(path, Guid.NewGuid().ToString("N"))) { } return false; }
        catch (Exception error) when (error is IOException || error is UnauthorizedAccessException || error is InvalidOperationException) { return true; }
    }
    private static bool StorageRenameRefuses(string path)
    {
        try { Directory.Move(path, path + "-replaced"); Directory.Move(path + "-replaced", path); return false; }
        catch (IOException) { return Directory.Exists(path) && !Directory.Exists(path + "-replaced"); }
    }
    private static Process HoldSyntheticExecutor(string executable, DateTime startedAt)
    {
        Process selected = null;
        try
        {
            foreach (var process in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(executable)))
            {
                var keep = false;
                try
                {
                    if (!RuntimeProcessMatches(() => process.MainModule?.FileName, () => process.HasExited, executable)) continue;
                    if (selected != null) throw new IOException("Synthetic executor identity is not unique");
                    if (process.Handle == IntPtr.Zero || process.HasExited || process.StartTime.ToUniversalTime() < startedAt.AddSeconds(-1))
                        throw new IOException("Synthetic executor is not a new live process from this fixture");
                    selected = process; keep = true;
                }
                finally { if (!keep) process.Dispose(); }
            }
            if (selected == null) throw new IOException("Synthetic executor identity was not found");
            return selected;
        }
        catch { selected?.Dispose(); throw; }
    }
    private static async Task StorageChecks(string executable, string root, bool system)
    {
        using var token = WindowsIdentity.GetCurrent();
        Check(token.IsSystem == system, "actual storage test identity is " + (system ? "SYSTEM" : "current non-SYSTEM user"));
        StoragePolicyChecks(token.User.Value);
        foreach (var invalid in new[] { @"C:relative", @"\relative", @"\\localhost\admin$\westy", @"\\?\C:\westy", @"C:\westy:stream" })
            Check(StorageRefuses(invalid), "storage refuses nonlocal, nonabsolute or alternate-stream path syntax " + invalid);
        var missingParent = Path.Combine(root, "missing-app-parent");
        Check(StorageRefuses(Path.Combine(missingParent, "Terminal")) && !Directory.Exists(missingParent),
            "missing application parent refuses without creating an unchecked hierarchy");
        var canary = Path.Combine(root, "outside-canary"); Directory.CreateDirectory(canary);
        var canaryFile = Path.Combine(canary, "unchanged.txt"); File.WriteAllText(canaryFile, "synthetic outside bytes");
        var canaryAcl = StorageAcl(canary);
        var permissive = Path.Combine(root, "permissive"); Directory.CreateDirectory(permissive);
        var security = Directory.GetAccessControl(permissive);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-1-0"), FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        Directory.SetAccessControl(permissive, security); // Test-owned preplant only.
        var before = StorageAcl(permissive);
        Check(StorageRefuses(permissive) && StorageAcl(permissive) == before && Directory.GetFileSystemEntries(permissive).Length == 0,
            "permissive preplanted terminal directory is refused without ACL adoption or child writes");
        Check(StorageRefuses(Path.Combine(permissive, "child")) && !Directory.Exists(Path.Combine(permissive, "child")) && StorageAcl(permissive) == before,
            "permissive ancestor refuses before any child is created");
        if (system)
        {
            var wrongOwner = Path.Combine(root, "wrong-owner");
            var wrongSecurity = new DirectorySecurity(); wrongSecurity.SetAccessRuleProtection(true, false);
            wrongSecurity.SetOwner(new SecurityIdentifier("S-1-5-32-544"));
            wrongSecurity.AddAccessRule(new FileSystemAccessRule(token.User, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            Directory.CreateDirectory(wrongOwner, wrongSecurity);
            before = StorageAcl(wrongOwner);
            Check(StorageRefuses(wrongOwner) && StorageAcl(wrongOwner) == before && Directory.GetFileSystemEntries(wrongOwner).Length == 0,
                "actual differently owned private preplant is untouched by SYSTEM refusal");
        }
        var link = Path.Combine(root, "junction");
        try
        {
            SyntheticJunction(link, canary);
            Check(StorageRefuses(link) && StorageRefuses(Path.Combine(link, "child"))
                && StorageAcl(canary) == canaryAcl && File.ReadAllText(canaryFile) == "synthetic outside bytes"
                && Directory.GetFileSystemEntries(canary).Length == 1, "junction child and ancestor refuse without outside ACL or byte changes");
        }
        finally { if (Directory.Exists(link)) Directory.Delete(link, false); }
        foreach (var component in new[] { "Receipts", "Runtime", "action" })
        {
            var privateRoot = Path.Combine(root, "preplant-" + component);
            var privateId = Guid.NewGuid().ToString("N");
            using (TerminalStorage.Open(privateRoot, privateId)) { }
            var child = component == "action" ? Path.Combine(privateRoot, "Runtime", privateId) : Path.Combine(privateRoot, component);
            var childSecurity = Directory.GetAccessControl(child);
            childSecurity.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-1-0"), FileSystemRights.Read, AccessControlType.Allow));
            Directory.SetAccessControl(child, childSecurity); // Exact synthetic preplant only.
            before = StorageAcl(child);
            var entries = Directory.GetFileSystemEntries(child);
            var refused = false;
            try { using (TerminalStorage.Open(privateRoot, privateId)) { } }
            catch (InvalidOperationException) { refused = true; }
            Check(refused && StorageAcl(child) == before && entries.SequenceEqual(Directory.GetFileSystemEntries(child)),
                "existing " + component + " with broader ACL refuses without adoption or writes");
            // Every removed object is this fixture's empty, known private child.
            if (component == "Runtime") Directory.Delete(Path.Combine(child, privateId), false);
            Directory.Delete(child, false);
            try
            {
                SyntheticJunction(child, canary);
                refused = false;
                try { using (TerminalStorage.Open(privateRoot, privateId)) { } }
                catch (InvalidOperationException) { refused = true; }
                Check(refused && StorageAcl(canary) == canaryAcl && File.ReadAllText(canaryFile) == "synthetic outside bytes"
                    && Directory.GetFileSystemEntries(canary).Length == 1, "junction in private " + component + " refuses without outside changes");
            }
            finally { if (Directory.Exists(child)) Directory.Delete(child, false); }
        }
        var refusedMarker = Path.Combine(root, "refused-command.txt"); var refusedStarts = 0; var refusedStops = 0;
        var refusedGrant = Grant("[IO.File]::WriteAllText('" + refusedMarker.Replace("'", "''") + "','unexpected')", root, system ? "system" : "user");
        using (var peer = new TerminalPeer(executable, permissive, (operation, data, cancel) =>
        {
            if (operation == "terminal_poll") return Task.FromResult(new TerminalReply { State = "claimed", Grant = refusedGrant });
            if (operation == "terminal_start") refusedStarts++;
            if (operation == "terminal_stop") refusedStops++;
            return Task.FromResult(new TerminalReply { State = "stopped" });
        }))
            Check(await peer.RunOnce(null, null, CancellationToken.None) == "cancelled" && refusedStarts == 0 && refusedStops == 1
                && !File.Exists(refusedMarker) && Directory.GetFileSystemEntries(permissive).Length == 0,
                "unsafe storage refuses before authenticated start, receipt creation and command effects while settling the claim");
        var store = Path.Combine(root, "private"); var grant = Grant("Write-Output 'private-storage-runtime'", root, system ? "system" : "user");
        using (var lease = TerminalStorage.Open(store, grant.action_id))
        {
            lease.Claim(grant);
            Check(File.ReadAllText(Path.Combine(store, "Receipts", grant.action_id + ".receipt")) == grant.fingerprint + "\n" + grant.expires_at + "\n",
                "fresh private storage writes only immutable receipt identity");
            var duplicateRefused = false;
            try { lease.Claim(grant); } catch (IOException) { duplicateRefused = true; }
            Check(duplicateRefused, "held private receipt cannot replay through CreateNew");
            var recoveryBusy = false;
            try { using (TerminalStorage.OpenRecovery(store, grant.action_id)) { } }
            catch (IOException) { recoveryBusy = true; }
            Check(recoveryBusy, "recovery cannot take an active execution directory lease");
            var replacementRefused = await Task.Run(() => StorageRenameRefuses(store));
            Check(replacementRefused && Directory.Exists(store) && !Directory.Exists(store + "-replaced"), "held directory identity blocks concurrent rename and junction replacement");
            Process executedRuntime = null;
            var executionStartedAt = DateTime.UtcNow;
            try
            {
                var result = await new TerminalExecution(executable, lease.RuntimeDirectory).Execute(grant, (progress, cancellation) =>
                {
                    if (executedRuntime == null) executedRuntime = HoldSyntheticExecutor(executable, executionStartedAt);
                    return Task.FromResult(new TerminalControl { state = "running" });
                }, CancellationToken.None);
                var executorExited = executedRuntime != null && executedRuntime.WaitForExit(1000);
                if (result.state != "completed" || result.exit_code != 0 || !result.stdout.Contains("private-storage-runtime") || !executorExited)
                    Console.Error.WriteLine("Synthetic storage execution: " + new JavaScriptSerializer().Serialize(new {
                        result, executorHeld = executedRuntime != null, executorExited }));
                Check(result.state == "completed" && result.exit_code == 0 && result.stdout.Contains("private-storage-runtime")
                    && executorExited,
                    "actual runtime completes and its held executor exits with the private directory lease held under " + (system ? "SYSTEM" : "current user"));
                lease.SaveResult(result);
                Check(!Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(store, "Receipts", grant.action_id + ".final"))).Contains("private-storage-runtime"),
                    "retained final output is encrypted for this Windows identity");
            }
            finally { executedRuntime?.Dispose(); }
        }
        Directory.Move(store, store + "-released"); Directory.Move(store + "-released", store);
        Check(Directory.Exists(store), "disposing the storage lease releases all directory handles");
        using (var recovered = TerminalStorage.OpenRecovery(store, grant.action_id))
        {
            var result = recovered.ReadResult(grant.fingerprint);
            Check(result.state == "completed" && result.exit_code == 0 && result.stdout.Contains("private-storage-runtime"),
                "reopened private storage recovers the exact final output and exit without execution");
            var wrongFingerprint = false;
            try { recovered.ReadResult(new string('0', 64)); } catch (IOException) { wrongFingerprint = true; }
            Check(wrongFingerprint, "saved output cannot be read with a different command identity");
            recovered.AcknowledgeResult();
            Check(recovered.ReadResult(grant.fingerprint) == null && File.Exists(Path.Combine(store, "Receipts", grant.action_id + ".receipt")),
                "acknowledging output removes retained content while preserving the permanent replay receipt");
        }
        using (var reused = TerminalStorage.Open(store, Guid.NewGuid().ToString("N")))
            Check(Directory.Exists(reused.RuntimeDirectory), "existing exact private storage remains usable for a fresh action");
        var peerStore = Path.Combine(root, "peer-storage"); var startHeld = false; var finalHeld = false; var stopHeld = false;
        var peerGrant = Grant("Write-Output 'lease-through-stop'", root, system ? "system" : "user");
        var peerHome = Path.Combine(peerStore, "Runtime", peerGrant.action_id); var serializer = new JavaScriptSerializer();
        var storageDiagnostics = new List<TerminalDiagnostic>();
        Process peerRuntime = null; Exception peerCallbackFailure = null;
        var peerStartedAt = DateTime.UtcNow;
        try
        {
            using (var peer = new TerminalPeer(executable, peerStore, (operation, data, cancel) =>
            {
                if (operation == "terminal_poll") return Task.FromResult(new TerminalReply { State = "claimed", Grant = peerGrant });
                if (operation == "terminal_start") { startHeld = StorageRenameRefuses(peerHome); return Task.FromResult(new TerminalReply { State = "running" }); }
                if (operation == "terminal_stop") { stopHeld = StorageRenameRefuses(peerHome); return Task.FromResult(new TerminalReply { State = "stopped" }); }
                var progress = serializer.ConvertToType<TerminalProgress>(serializer.Deserialize<Dictionary<string, object>>(serializer.Serialize(data))["progress"]);
                if (progress.state == "running" && peerRuntime == null)
                {
                    try { peerRuntime = HoldSyntheticExecutor(executable, peerStartedAt); }
                    catch (Exception error) { peerCallbackFailure = error; throw; }
                }
                if (progress.state == "completed") finalHeld = StorageRenameRefuses(peerHome) && progress.exit_code == 0 && progress.stdout.Contains("lease-through-stop");
                return Task.FromResult(new TerminalReply { State = progress.state });
            }, storageDiagnostics.Add))
            {
                var peerResult = await peer.RunOnce(null, null, CancellationToken.None);
                if (peerResult != "completed" || !startHeld || !finalHeld || !stopHeld)
                    Console.Error.WriteLine("Synthetic storage peer: state=" + peerResult + " startHeld=" + startHeld + " finalHeld=" + finalHeld
                        + " stopHeld=" + stopHeld + " executorHeld=" + (peerRuntime != null) + " callbackFailure=" + peerCallbackFailure);
                Check(peerResult == "completed" && startHeld && finalHeld && stopHeld,
                    "native peer retains the action directory lease through start, actual final receipt and Stop under " + (system ? "SYSTEM" : "current user"));
                Check(storageDiagnostics.Any(e => e.Stage == TerminalStage.InitialAuthority && e.Outcome == TerminalOutcome.Succeeded)
                    && storageDiagnostics.Last().FinalAcknowledged && storageDiagnostics.Last().FinalSaved
                    && storageDiagnostics.All(e => !e.ToLogDetail().Contains("lease-through-stop") && !e.ToLogDetail().Contains(peerHome)),
                    "actual identity emits bounded stages through authority and acknowledgment under " + (system ? "SYSTEM" : "current user"));
            }
            Check(peerRuntime != null && peerRuntime.WaitForExit(1000) && !StorageRenameRefuses(peerHome),
                "native peer releases storage handles after Stop and the exact held executor exits");
        }
        finally { peerRuntime?.Dispose(); }
        await TerminalDeliveryTests.RunStorage(Check, executable, root, system);
        Check(StorageAcl(canary) == canaryAcl && File.ReadAllText(canaryFile) == "synthetic outside bytes", "storage test leaves outside canary ACL and bytes unchanged");
    }
    private static async Task DiagnosticInitializationChecks(string root)
    {
        const string fixtureText = "synthetic-command-path-token-must-not-appear";
        foreach (var error in new Exception[] { new IOException(fixtureText), new OperationCanceledException(fixtureText),
            new InvalidOperationException(fixtureText), new System.ComponentModel.Win32Exception(5, fixtureText) })
        {
            var grant = Grant(fixtureText, root); var events = new List<TerminalDiagnostic>(); var starts = 0; var exchanges = 0;
            var trace = new TerminalTrace(grant.action_id, events.Add);
            var execution = new TerminalExecution("unused-synthetic-image", root, trace, (image, home, token) =>
            { starts++; return Task.FromException<CodexExecutionRuntime>(error); });
            TerminalProgress result = null; Exception observed = null;
            try { result = await execution.Execute(grant, (progress, token) => { exchanges++; throw new Exception("unexpected authority exchange"); }, CancellationToken.None); }
            catch (Exception caught) { observed = caught; }
            Check(starts == 1 && exchanges == 0 && (error is System.ComponentModel.Win32Exception
                ? ReferenceEquals(error, observed) && result == null : observed == null && result.state == "unknown" && result.exit_code == null),
                "initialization fault preserves its existing return/throw behavior and never reaches process authority");
            Check(events.Count == 2 && events[0].Stage == TerminalStage.ExecutorInit && events[0].Outcome == TerminalOutcome.Started
                && events[1].Stage == TerminalStage.ExecutorInit && events[1].Outcome == TerminalOutcome.Failed
                && events[1].HResult == error.HResult && !events[1].InitialAuthorityAccepted,
                "initialization fault records exactly the failed stage and numeric failure");
            Check(events.All(e => !e.ToLogDetail().Contains(fixtureText) && e.ToLogDetail().Length < 500 && !e.ToLogDetail().Contains("unused-synthetic-image")),
                "initialization diagnostics exclude exception text, command and image path");
        }
        var attempts = 0; var throwing = new TerminalTrace(Guid.NewGuid().ToString("N"), e => { attempts++; throw new Exception(fixtureText); });
        throwing.Record(TerminalStage.ExecutorInit, TerminalOutcome.Started); throwing.Failure(new IOException(fixtureText));
        Check(attempts == 2, "a throwing diagnostic callback cannot escape or prevent later diagnostic events");
    }

    private static async Task DiagnosticPeerChecks(string executable, string root)
    {
        const string fixtureText = "synthetic-sensitive-command-and-output";
        var serializer = new JavaScriptSerializer();
        foreach (var invalidReply in new[] { false, true })
        {
            var grant = Grant("Write-Output '" + fixtureText + "'", root); var events = new List<TerminalDiagnostic>(); var starts = 0; var stops = 0; var progress = 0;
            var store = Path.Combine(root, invalidReply ? "diagnostic-invalid-start" : "diagnostic-lost-start");
            using (var peer = new TerminalPeer(executable, store, (operation, data, token) =>
            {
                if (operation == "terminal_poll") return Task.FromResult(new TerminalReply { State = "claimed", Grant = grant });
                if (operation == "terminal_start")
                {
                    starts++; // Simulates the server committing start before the reply is lost.
                    if (!invalidReply) throw new IOException(fixtureText);
                    return Task.FromResult(TerminalReply.Parse(new Dictionary<string, object> { ["ok"] = true, ["state"] = fixtureText }, "terminal_start", "user", null, 0));
                }
                if (operation == "terminal_stop") { stops++; return Task.FromResult(new TerminalReply { State = "unknown" }); }
                progress++; throw new Exception("unexpected progress after unaccepted start");
            }, events.Add))
            {
                Check(await peer.RunOnce(null, null, CancellationToken.None) == "cancelled" && starts == 1 && stops == 1 && progress == 0,
                    "lost or refused start reply preserves the actual pre-dispatch result without starting execution");
                Check(events.Any(e => e.Stage == TerminalStage.ClaimSaved && e.Outcome == TerminalOutcome.Succeeded)
                    && events.Any(e => e.Stage == TerminalStage.StartSend && e.Outcome == TerminalOutcome.Failed)
                    && !events.Any(e => e.Stage == TerminalStage.StartAccepted || e.Stage == TerminalStage.ExecutorInit),
                    "start diagnostics distinguish a saved claim from an accepted start and executor initialization");
                var receipt = File.ReadAllBytes(Path.Combine(store, "Receipts", grant.action_id + ".receipt"));
                Check(await peer.RunOnce(null, null, CancellationToken.None) == "cancelled" && starts == 1 && stops == 2 && progress == 0
                    && receipt.SequenceEqual(File.ReadAllBytes(Path.Combine(store, "Receipts", grant.action_id + ".receipt"))),
                    "another poll preserves the immutable claim and cannot replay the unacknowledged start");
                Check(events.All(e => !e.ToLogDetail().Contains(fixtureText) && !e.ToLogDetail().Contains(store) && e.ToLogDetail().Length < 500),
                    "start errors exclude raw reply, exception, command and storage path");
            }
        }
        foreach (var failSave in new[] { false, true })
        {
            var grant = Grant("Write-Output '" + fixtureText + "'", root); var store = Path.Combine(root, failSave ? "diagnostic-save-failure" : "diagnostic-callback-failure");
            var events = new List<TerminalDiagnostic>(); var starts = 0; var callbacks = 0; TerminalProgress final = null;
            using (var peer = new TerminalPeer(executable, store, (operation, data, token) =>
            {
                if (operation == "terminal_poll") return Task.FromResult(new TerminalReply { State = "claimed", Grant = grant });
                if (operation == "terminal_start")
                {
                    starts++;
                    // CreateNew must fail on this owned synthetic file. Existing
                    // actual final delivery must still proceed after that IO failure.
                    if (failSave) File.WriteAllText(Path.Combine(store, "Receipts", grant.action_id + ".final"), fixtureText);
                    return Task.FromResult(new TerminalReply { State = "running" });
                }
                if (operation == "terminal_stop") return Task.FromResult(new TerminalReply { State = "stopped" });
                var fields = serializer.Deserialize<Dictionary<string, object>>(serializer.Serialize(data));
                var result = serializer.ConvertToType<TerminalProgress>(fields["progress"]);
                if (result.state == "completed") final = result;
                return Task.FromResult(new TerminalReply { State = result.state });
            }, e => { callbacks++; events.Add(e); if (!failSave) throw new IOException(fixtureText); }))
            {
                Check(await peer.RunOnce(null, null, CancellationToken.None) == "completed" && starts == 1 && final.exit_code == 0 && final.stdout.Contains(fixtureText),
                    "callback or local persistence failure cannot suppress the actual completed result");
                Check(callbacks > 10 && events.Any(e => e.Stage == TerminalStage.FinalAck && e.FinalAcknowledged)
                    && events.Any(e => e.Stage == TerminalStage.FinalSave && e.Outcome == (failSave ? TerminalOutcome.Failed : TerminalOutcome.Succeeded))
                    && events.Last().FinalSaved == !failSave && events.Last().StartAccepted && events.Last().InitialAuthorityAccepted,
                    "diagnostics distinguish local result persistence from real server acknowledgment");
                Check(events.All(e => !e.ToLogDetail().Contains(fixtureText) && !e.ToLogDetail().Contains(store) && e.ToLogDetail().Length < 500),
                    "actual command output, paths and failing callback text never enter metadata");
                Check(await peer.RunOnce(null, null, CancellationToken.None) == "cancelled" && starts == 1,
                    "diagnostic and persistence faults never permit the completed action to replay");
            }
        }
        var authorityGrant = Grant("Write-Output '" + fixtureText + "'", root); var authorityEvents = new List<TerminalDiagnostic>();
        var authorityResult = await new TerminalExecution(executable, root, new TerminalTrace(authorityGrant.action_id, authorityEvents.Add))
            .Execute(authorityGrant, (progress, token) => { throw new IOException(fixtureText); }, CancellationToken.None);
        Check(authorityResult.state == "unknown" && authorityResult.exit_code == null
            && authorityEvents.Any(e => e.Stage == TerminalStage.ExecutorReady)
            && authorityEvents.Any(e => e.Stage == TerminalStage.InitialAuthority && e.Outcome == TerminalOutcome.Failed)
            && !authorityEvents.Any(e => e.Stage == TerminalStage.ProcessStart),
            "lost initial authority exchange is distinct from initialization and never starts the command");
    }

    private static async Task Run(string[] args)
    {
        if (args.Length == 1 && args[0] == "--plain-shell" || args.Length > 0 && File.Exists(args[0]))
        {
            await PlainShellTests.Run(name => {
                var argv = TerminalExecution.Arguments(powershell, name);
                Check(argv.Length == 6 && argv[0] == powershell, "terminal argument count and executable");
                return string.Join(" ", argv.Skip(1).Take(4)) + " \"" + argv[5] + "\"";
            }, TerminalExecution.WriteScript, false);
            if (args[0] == "--plain-shell") return;
        }
        if (args.Length == 2 && args[0] == "--reject-older-module")
        {
            try { using (CodexExecutionRuntime.LockVerifiedImage(args[1])) { } }
            catch (InvalidOperationException error) when (error.Message == "runtime_digest_mismatch")
            { Check(true, "genuine older image rejected by the compiled execution pin"); return; }
            throw new Exception("the older runtime was accepted");
        }
        if (args.Length == 2 && args[0] == "--module-image")
        {
            var pin = ModulePins.Execution;
            var store = new ModuleStore(Directory.GetParent(Path.GetDirectoryName(TerminalPeer.InstalledRuntime)).FullName);
            var expected = Path.GetFullPath(args[1]);
            string selected = null;
            var home = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "milepost-image-" + Guid.NewGuid().ToString("N")));
            try
            {
                using (var peer = new TerminalPeer(() => selected = store.Resolve(pin, TerminalPeer.InstalledRuntime), home.FullName,
                    (operation, body, cancel) => Task.FromResult(new TerminalReply { State = operation == "terminal_poll" ? "idle" : "unexpected" }),
                    checkLaunch: path => store.HoldLaunch(pin, path)))
                {
                    Check(await peer.RunOnce(null, null, CancellationToken.None) == "idle"
                        && string.Equals(selected, expected, StringComparison.OrdinalIgnoreCase), "terminal peer verified and polled with the expected image");
                    using (store.HoldLaunch(pin, selected))
                    using (var runtime = await CodexExecutionRuntime.Start(selected, home.FullName, CancellationToken.None))
                        Check(Guid.TryParse(runtime.SessionId, out _), "pinned executor initialized from " + selected);
                }
            }
            finally
            {
                if (home.Parent.FullName != new DirectoryInfo(Path.GetTempPath()).FullName.TrimEnd(Path.DirectorySeparatorChar))
                    throw new InvalidOperationException("unexpected runtime test directory");
                var cleanup = Stopwatch.StartNew();
                while ((File.GetAttributes(home.FullName) & FileAttributes.ReparsePoint) == 0)
                {
                    try { home.Delete(true); break; }
                    catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
                    {
                        if (cleanup.Elapsed < TimeSpan.FromSeconds(10)) { await Task.Delay(200); continue; }
                        try { ReportHolders(home); }
                        catch (Exception diagnostic) { Console.Error.WriteLine("Holder query failed: " + diagnostic.Message); }
                        throw;
                    }
                }

                // Query the directory itself (a process can hold it as its working directory)
                // and anything left after partial deletion, without following reparse points.
                void ReportHolders(FileSystemInfo entry)
                {
                    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
                    static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string path, uint access, uint share,
                        IntPtr security, uint creation, uint flags, IntPtr template);
                    [System.Runtime.InteropServices.DllImport("ntdll.dll", EntryPoint = "NtQueryInformationFile", ExactSpelling = true)]
                    static extern int NtQueryInformationFile(Microsoft.Win32.SafeHandles.SafeFileHandle file,
                        [System.Runtime.InteropServices.Out] IntPtr[] ioStatus, [System.Runtime.InteropServices.Out] IntPtr[] buffer,
                        int bytes, int informationClass);

                    using (var handle = CreateFileW(entry.FullName, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero))
                    {
                        if (handle.IsInvalid)
                            Console.Error.WriteLine("Cannot inspect " + entry.FullName + ", Win32 " + System.Runtime.InteropServices.Marshal.GetLastWin32Error());
                        else
                        {
                            // FILE_PROCESS_IDS_USING_FILE_INFORMATION starts with a count, then pointer-aligned PIDs.
                            var pids = new IntPtr[64];
                            int status;
                            while ((status = NtQueryInformationFile(handle, new IntPtr[2], pids, pids.Length * IntPtr.Size, 47)) != 0
                                && pids.Length < 65536 && (status == unchecked((int)0xC0000004)
                                    || status == unchecked((int)0x80000005) || status == unchecked((int)0xC0000023)))
                                Array.Resize(ref pids, checked(pids.Length * 2));
                            if (status != 0) Console.Error.WriteLine($"Holder query for {entry.FullName}: NTSTATUS 0x{status:X8}");
                            else
                            {
                                Console.Error.WriteLine($"Holder query for {entry.FullName}: {pids[0]} process IDs.");
                                for (int i = 1; i <= pids[0].ToInt32(); i++)
                                {
                                    try { using (var holder = Process.GetProcessById(pids[i].ToInt32())) Console.Error.WriteLine($"  PID {holder.Id} {holder.ProcessName}"); }
                                    catch (ArgumentException) { Console.Error.WriteLine($"  PID {pids[i]} exited"); }
                                    catch (InvalidOperationException) { Console.Error.WriteLine($"  PID {pids[i]} exited"); }
                                    catch (System.ComponentModel.Win32Exception e) { Console.Error.WriteLine($"  PID {pids[i]} name unavailable: {e.Message}"); }
                                }
                            }
                        }
                    }
                    if (entry is DirectoryInfo dir && (dir.Attributes & FileAttributes.ReparsePoint) == 0)
                        foreach (var child in dir.GetFileSystemInfos()) ReportHolders(child);
                }
            }
            return;
        }
        if (args.Length == 1 && args[0] == "--junction-selftest")
        {
            JunctionSelfTest();
            Console.WriteLine(checks + " junction fixture assertions passed (no runtime, receipt or service state).");
            return;
        }
        if (args.Length == 4 && args[0] == "--delivery-contender")
        {
            await TerminalDeliveryTests.RunContender(args[1], args[2], args[3]);
            return;
        }
        await TerminalDeliveryTests.RunPure(Check);
        if (args.Length == 0 || args[0] == "--diagnostics-only" || File.Exists(args[0]))
        {
            var file = Path.Combine(Environment.CurrentDirectory, "milepost-pause-" + Guid.NewGuid().ToString("N") + ".dat");
            File.WriteAllText(file, "inert wrong image");
            try
            {
                long tick = 0; int reports = 0;
                using (var peer = new TerminalPeer(() => file, null, null, rejected: p => reports++, monotonic: () => tick))
                {
                    await peer.RunOnce(null, null, CancellationToken.None);
                    tick += 59 * Stopwatch.Frequency;
                    await peer.RunOnce(null, null, CancellationToken.None);
                    Check(reports == 1, "bad image reported once and suppressed for 59 seconds");
                    tick += Stopwatch.Frequency;
                    await peer.RunOnce(null, null, CancellationToken.None);
                    Check(reports == 2, "bad image reevaluated at 60 seconds");
                }
            }
            finally { File.Delete(file); }
        }
        if (args.Length == 1 && args[0] == "--delivery-only")
        {
            Console.WriteLine(checks + " delivery lifecycle assertions passed (no runtime, receipt or filesystem mutation).");
            return;
        }
        if (args.Length == 1 && args[0] == "--diagnostics-only")
        {
            await DiagnosticInitializationChecks(Path.GetTempPath());
            Console.WriteLine(checks + " diagnostic initialization and module retry assertions passed.");
            return;
        }
        if (args.Length == 3 && args[1] == "--storage-system")
        {
            var systemRoot = Path.GetFullPath(args[2]);
            if (!string.Equals(Path.GetDirectoryName(systemRoot), Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), StringComparison.OrdinalIgnoreCase)
                || !System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(systemRoot), "^westy-storage-ci-[a-f0-9]{32}$"))
                throw new InvalidOperationException("Invalid disposable SYSTEM fixture root");
            using (var token = WindowsIdentity.GetCurrent()) if (!token.IsSystem) throw new InvalidOperationException("SYSTEM fixture requires actual SYSTEM identity");
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (string.IsNullOrEmpty(profile)) throw new InvalidOperationException("SYSTEM known-folder profile is unavailable");
            profile = Path.GetFullPath(profile).TrimEnd(Path.DirectorySeparatorChar);
            var drive = Path.GetPathRoot(profile);
            if (drive == null || drive.Length != 3 || new DriveInfo(drive).DriveType != DriveType.Fixed)
                throw new InvalidOperationException("SYSTEM known-folder profile must be on a fixed local drive");
            SystemStorageDiagnostics(systemRoot, profile);
            var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            var commonBefore = StorageAcl(common);
            using (var token = WindowsIdentity.GetCurrent())
                if (TerminalStorage.AcceptsPolicy(new RawSecurityDescriptor(commonBefore), token.User.Value, false))
                    throw new InvalidOperationException("Expected hosted shared-folder negative has changed; review the fixture");
            var refused = Path.Combine(common, "westy-system-refusal-" + Guid.NewGuid().ToString("N"));
            Check(StorageRefuses(refused) && !Directory.Exists(refused) && StorageAcl(common) == commonBefore,
                "actual SYSTEM refuses the unsafe ProgramData ancestry without creating a child or changing its ACL");
            var profileBefore = StorageAcl(profile);
            var cases = Path.Combine(profile, ".westy-storage-ci-" + Guid.NewGuid().ToString("N"));
            if (Directory.Exists(cases) || File.Exists(cases)) throw new InvalidOperationException("SYSTEM fixture identity already exists");
            TerminalStorage casesLease = null;
            Exception systemFailure = null;
            try
            {
                casesLease = TerminalStorage.Open(cases, Guid.NewGuid().ToString("N"));
                await StorageChecks(Path.GetFullPath(args[0]), cases, true);
            }
            catch (Exception error) { systemFailure = error; throw; }
            finally
            {
                casesLease?.Dispose();
                try { if (Directory.Exists(cases)) DeleteSystemFixture(cases, profile); }
                catch (Exception cleanup) { Console.Error.WriteLine("SYSTEM fixture cleanup failed: " + cleanup); if (systemFailure == null) throw; }
            }
            Check(!Directory.Exists(cases) && StorageAcl(profile) == profileBefore && StorageAcl(common) == commonBefore,
                "SYSTEM fixture cleanup removes only its private tree and preserves profile and ProgramData ACLs");
            using (var result = new StreamWriter(new FileStream(Path.Combine(systemRoot, "result.json"), FileMode.CreateNew, FileAccess.Write, FileShare.None)))
                result.Write(new JavaScriptSerializer().Serialize(new { system = true, assertions = checks, passed = true }));
            return;
        }
        if (args.Length < 1 || args.Length > 2 || !File.Exists(args[0])) throw new ArgumentException("Pass the official pinned Codex executable path and optional required TTY capability.");
        if (args.Length == 2)
        {
            if (args[1] != "--tty-required" && args[1] != "--tty-unavailable") throw new ArgumentException("Invalid required TTY capability.");
            Check(CodexExecutionRuntime.SupportsTty == (args[1] == "--tty-required"), "actual Windows TTY API capability matches this required CI lane");
        }
        var fixtureParent = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var root = Path.Combine(fixtureParent, ".westy-executor-test-" + Guid.NewGuid().ToString("N"));
        var fixtureLease = TerminalStorage.Open(root, Guid.NewGuid().ToString("N"));
        Exception primaryFailure = null;
        try
        {
            await StorageChecks(Path.GetFullPath(args[0]), root, false);
            await StartupChecks(Path.GetFullPath(args[0]), root);
            await DiagnosticInitializationChecks(root);
            await DiagnosticPeerChecks(Path.GetFullPath(args[0]), root);
            var wrong = Path.Combine(root, "wrong.exe"); File.WriteAllText(wrong, "not-the-runtime");
            var rejected = false;
            try { using (await CodexExecutionRuntime.Start(wrong, root, CancellationToken.None)) { } }
            catch (InvalidOperationException e) { rejected = e.Message == "runtime_digest_mismatch"; }
            Check(rejected, "modified runtime rejected before execution");
            Environment.SetEnvironmentVariable("WESTY_SYNTHETIC_SECRET", "never-forward-this");
            Check(!CodexExecutionRuntime.CleanEnvironment().ContainsKey("WESTY_SYNTHETIC_SECRET"), "unlisted environment secrets excluded");
            using (var runtime = await CodexExecutionRuntime.Start(args[0], root, CancellationToken.None))
            {
                Check(Guid.TryParse(runtime.SessionId, out _), "pinned runtime starts without login");
                var syntheticFile = Path.Combine(root, "sample.txt");
                await runtime.WriteFile(syntheticFile, Encoding.UTF8.GetBytes("first\nsecond\n"), CancellationToken.None);
                Check(Encoding.UTF8.GetString(await runtime.ReadFileBlock(syntheticFile, 6, 7, CancellationToken.None)) == "second\n", "actual runtime file write and bounded offset read");
                Check(Convert.ToBoolean((await runtime.Metadata(syntheticFile, CancellationToken.None))["isFile"]), "actual runtime file metadata");
                Check(((System.Collections.IEnumerable)(await runtime.ReadDirectory(root, CancellationToken.None))["entries"]).Cast<object>().Any(), "actual runtime directory listing");
                var foreignHome = Path.Combine(root, "other-owner"); Directory.CreateDirectory(foreignHome);
                using (var foreign = await CodexExecutionRuntime.Start(args[0], foreignHome, CancellationToken.None))
                {
                    Check(await foreign.Write("input", "foreign-write", Encoding.UTF8.GetBytes("must-not-arrive\n"), CancellationToken.None) == "unknownProcess", "process input cannot cross executor sessions");
                }
                await runtime.StartProcess("plain", Command("[Console]::WriteLine('ready'); [Console]::Error.WriteLine('diagnostic'); exit 7"), root, false, false, CancellationToken.None);
                var result = await Until(runtime, "plain", r => r.Closed);
                Check(result.Exited && result.ExitCode == 7 && Output(result).Contains("ready") && Output(result, "stderr").Contains("diagnostic"), "exit code and separated stdout/stderr preserved");
                rejected = false;
                try { await runtime.StartProcess("plain", Command("'duplicate'"), root, false, false, CancellationToken.None); }
                catch (RuntimeRpcException) { rejected = true; }
                Check(rejected, "duplicate process identity cannot replay");
                await runtime.StartProcess("input", Command("[Console]::WriteLine('ready'); while($true){$s=[Console]::ReadLine(); if($null -eq $s){break}; [Console]::WriteLine('echo:'+ $s)}"), root, false, true, CancellationToken.None);
                var first = await Until(runtime, "input", r => Output(r).Contains("ready"));
                Check(await runtime.Write("input", "input-1", Encoding.UTF8.GetBytes("hello\n"), CancellationToken.None) == "accepted", "follow-up input accepted");
                Check(await runtime.Write("input", "input-1", Encoding.UTF8.GetBytes("hello\n"), CancellationToken.None) == "accepted", "duplicate write receipt recovered");
                result = await Until(runtime, "input", r => Output(r).Contains("echo:hello"));
                Check(Output(result).Split(new[] { "echo:hello" }, StringSplitOptions.None).Length == 2, "same write identity executes only once");
                var cursor = first.Chunks.Max(c => c.Sequence);
                result = await runtime.Read("input", cursor, 65536, 0, CancellationToken.None);
                Check(result.Chunks.All(c => c.Sequence > cursor) && Output(result).Contains("echo:hello"), "sequence cursor returns fresh output without a gap");
                await runtime.Terminate("input", CancellationToken.None);
                result = await Until(runtime, "input", r => r.Closed);
                Check(result.Exited, "Stop settles a running input process");
                if (CodexExecutionRuntime.SupportsTty)
                {
                await runtime.StartProcess("tty-input", Command("[Console]::WriteLine('tty-input-ready'); $line=[Console]::ReadLine(); [Console]::WriteLine('tty-echo:'+ $line); exit 0"), root, true, false, CancellationToken.None);
                result = await Until(runtime, "tty-input", r => Output(r, "pty").Contains("tty-input-ready"));
                Check(await runtime.Write("tty-input", "tty-write-1", Encoding.UTF8.GetBytes("hello-tty\n"), CancellationToken.None) == "accepted", "ConPTY accepts follow-up input");
                result = await Until(runtime, "tty-input", r => r.Closed);
                Check(result.Exited && result.ExitCode == 0 && Output(result, "pty").Contains("tty-echo:hello-tty"), "ConPTY natural exit drains actual follow-up output");
                var terminalPidFile = Path.Combine(root, "terminal.pid");
                var terminalDescendantFile = Path.Combine(root, "terminal-child.pid");
                var terminalStartedAt = DateTime.UtcNow;
                await runtime.StartProcess("terminal", Command("[IO.File]::WriteAllText('" + terminalPidFile.Replace("'", "''") + "',[string]$PID); "
                    + "[Console]::WriteLine('synthetic-before-child-launch'); "
                    + StartSyntheticChild(root)
                    + "[IO.File]::WriteAllText('" + terminalDescendantFile.Replace("'", "''") + "',[string]$child.Id); [Console]::WriteLine('terminal-ready'); Start-Sleep -Seconds 90"), root, true, false, CancellationToken.None);
                result = await Until(runtime, "terminal", r => r.Chunks.Any(c => Encoding.UTF8.GetString(c.Bytes).Contains("terminal-ready")));
                Check(result.Chunks.Count > 0, "Windows ConPTY terminal emits output");
                using (var terminalChild = Process.GetProcessById(int.Parse(File.ReadAllText(terminalPidFile))))
                using (var terminalDescendant = Process.GetProcessById(int.Parse(File.ReadAllText(terminalDescendantFile))))
                {
                    // Hold the exact live process before Stop; a later PID lookup can observe reuse.
                    Check(terminalChild.Handle != IntPtr.Zero && !terminalChild.HasExited
                        && terminalChild.StartTime.ToUniversalTime() >= terminalStartedAt.AddSeconds(-1)
                        && string.Equals(terminalChild.MainModule.FileName, powershell, StringComparison.OrdinalIgnoreCase),
                        "ConPTY child identity is held before Stop");
                    Check(terminalDescendant.Handle != IntPtr.Zero && !terminalDescendant.HasExited
                        && terminalDescendant.StartTime.ToUniversalTime() >= terminalStartedAt.AddSeconds(-1)
                        && string.Equals(terminalDescendant.MainModule.FileName, powershell, StringComparison.OrdinalIgnoreCase),
                        "ConPTY descendant identity is held before Stop");
                    await runtime.Terminate("terminal", CancellationToken.None);
                    try { Check((await Until(runtime, "terminal", r => r.Closed)).Exited, "Stop settles Windows ConPTY process"); }
                    catch (TimeoutException)
                    {
                        Console.Error.WriteLine("ConPTY drain timeout: heldChildExited=" + terminalChild.HasExited + " heldDescendantExited=" + terminalDescendant.HasExited);
                        throw;
                    }
                    Check(terminalChild.WaitForExit(1000), "the exact held ConPTY child has exited after its confirmed Stop receipt");
                    Check(terminalDescendant.WaitForExit(1000), "the exact held ConPTY descendant has exited after its confirmed Stop receipt");
                }
                }
                else
                {
                    var refusedMarker = Path.Combine(root, "unsupported-tty-must-not-run.txt");
                    rejected = false;
                    try { await runtime.StartProcess("unsupported-tty", Command("[IO.File]::WriteAllText('" + refusedMarker.Replace("'", "''") + "','unexpected')"), root, true, false, CancellationToken.None); }
                    catch (NotSupportedException error) { rejected = error.Message == "runtime_tty_unsupported"; }
                    Check(rejected && !File.Exists(refusedMarker), "unsupported TTY is refused before process/start with no command effects");
                    rejected = false;
                    try { await runtime.Read("unsupported-tty", null, 4096, 0, CancellationToken.None); }
                    catch (RuntimeRpcException) { rejected = true; }
                    Check(rejected, "unsupported TTY created no executor process identity");
                    await runtime.StartProcess("after-tty-refusal", Command("[Console]::WriteLine('pipe-still-available'); exit 0"), root, false, false, CancellationToken.None);
                    result = await Until(runtime, "after-tty-refusal", r => r.Closed);
                    Check(result.Exited && result.ExitCode == 0 && Output(result).Contains("pipe-still-available"), "ordinary piped commands remain available after unsupported TTY refusal");
                }
                var pidFile = Path.Combine(root, "child.pid");
                var quote = pidFile.Replace("'", "''");
                var childStartedAt = DateTime.UtcNow;
                await runtime.StartProcess("tree", Command("[Console]::WriteLine('synthetic-before-child-launch'); " + StartSyntheticChild(root)
                    + "[IO.File]::WriteAllText('" + quote + "',[string]$child.Id); [Console]::WriteLine('synthetic-descendant-published'); [Threading.Thread]::Sleep(90000)"), root, false, false, CancellationToken.None);
                // Existence is visible before WriteAllText closes its handle.
                // Publish only after that synchronous write has completed.
                await Until(runtime, "tree", r => Output(r).Contains("synthetic-descendant-published"));
                Check(File.Exists(pidFile), "synthetic descendant started");
                var childPid = int.Parse(File.ReadAllText(pidFile));
                using (var child = Process.GetProcessById(childPid))
                {
                    Check(child.Handle != IntPtr.Zero && !child.HasExited && child.StartTime.ToUniversalTime() >= childStartedAt.AddSeconds(-1)
                        && string.Equals(child.MainModule.FileName, powershell, StringComparison.OrdinalIgnoreCase),
                        "non-TTY descendant identity is held before transport disposal");
                    runtime.Dispose();
                    Check(child.WaitForExit(5000), "transport disposal terminates the exact held descendant");
                }
                rejected = false;
                try { await runtime.Read("tree", null, 4096, 0, CancellationToken.None); }
                catch (ObjectDisposedException) { rejected = true; }
                Check(rejected, "lost transport stays unknown instead of reconnecting or replaying");
            }
            Check(!File.Exists(Path.Combine(root, "auth.json")), "execution needs no Codex auth file");
            var changed = Grant("'original'", root); changed.command = "'replacement'";
            rejected = false;
            try { changed.Validate(); } catch (InvalidOperationException) { rejected = true; }
            Check(rejected, "grant mutation cannot substitute command after validation");
            var terminal = new TerminalExecution(args[0], root);
            var taskGrant = Grant("Write-Output 'terminal-task-ready'; $line=[Console]::ReadLine(); Write-Output ('reply:'+ $line)", root);
            var supplied = false;
            var final = await terminal.Execute(taskGrant, (progress, cancel) => {
                var control = new TerminalControl { state = "running" };
                if (!supplied && progress.stdout.Contains("terminal-task-ready")) { supplied = true; control.input = new TerminalInput { sequence = 1, write_id = Guid.NewGuid().ToString("N"), chars = "from-task\n" }; }
                return Task.FromResult(control);
            }, CancellationToken.None);
            Check(final.state == "completed" && final.exit_code == 0 && final.stdout.Contains("reply:from-task") && final.input_sequence == 1, "shared task executor continues stdin and returns actual verified output");
            var modulePath = Path.Combine(root, "SyntheticCustomModule.psm1");
            File.WriteAllText(modulePath, "function Get-SyntheticCustomValue { Write-Output 'custom-module-proof' }; Export-ModuleMember -Function Get-SyntheticCustomValue");
            var moduleGrant = Grant("Import-Module '" + modulePath.Replace("'", "''") + "'; Get-SyntheticCustomValue", root);
            var moduleResult = await terminal.Execute(moduleGrant, (progress, token) => Task.FromResult(new TerminalControl { state = "running" }), CancellationToken.None);
            Check(moduleResult.state == "completed" && moduleResult.exit_code == 0 && moduleResult.stdout.Contains("custom-module-proof"),
                "ordinary commands can still import and invoke a user-selected module");
            var revoke = Grant("[Console]::WriteLine('running-before-stop'); Start-Sleep -Seconds 90", root);
            final = await terminal.Execute(revoke, (progress, cancel) => Task.FromResult(new TerminalControl { state = progress.stdout.Contains("running-before-stop") ? "cancelled" : "running" }), CancellationToken.None);
            Check(final.state == "unknown" && final.exit_code == null && final.stdout.Contains("running-before-stop"), "task lease revocation preserves output and reports unknown effects");
            var peerGrant = Grant("[Console]::WriteLine('peer-proof')", root);
            var startCount = 0; var stopCount = 0; var actualCapabilityAdvertised = false; var currentStartCapability = false; TerminalProgress returned = null;
            var serializer = new JavaScriptSerializer();
            Func<string, object, CancellationToken, Task<TerminalReply>> transport = (operation, data, cancel) =>
            {
                if (operation == "terminal_poll")
                {
                    var presence = serializer.Deserialize<Dictionary<string, object>>(serializer.Serialize(data));
                    actualCapabilityAdvertised = presence.Count == 3 && (int)presence["recovery_version"] == 1 && (string)presence["runtime"] == TerminalExecution.Runtime
                        && presence["tty_supported"] is bool && (bool)presence["tty_supported"] == CodexExecutionRuntime.SupportsTty;
                    return Task.FromResult(new TerminalReply { State = "claimed", Grant = peerGrant });
                }
                if (operation == "terminal_start")
                {
                    var start = serializer.Deserialize<Dictionary<string, object>>(serializer.Serialize(data));
                    currentStartCapability = start.Count == 4 && start["tty_supported"] is bool
                        && (bool)start["tty_supported"] == CodexExecutionRuntime.SupportsTty;
                    startCount++; return Task.FromResult(new TerminalReply { State = "running" });
                }
                if (operation == "terminal_stop") { stopCount++; return Task.FromResult(new TerminalReply { State = "stopped" }); }
                var fields = serializer.Deserialize<Dictionary<string, object>>(serializer.Serialize(data));
                returned = serializer.ConvertToType<TerminalProgress>(fields["progress"]);
                return Task.FromResult(new TerminalReply { State = returned.state });
            };
            using var peer = new TerminalPeer(args[0], Path.Combine(root, "peer"), transport);
            Check(await peer.RunOnce(null, null, CancellationToken.None) == "completed" && returned.stdout.Contains("peer-proof") && startCount == 1,
                "native participant authenticates start, streams output and delivers verified final receipt");
            Check(actualCapabilityAdvertised, "native presence advertises actual TTY API capability separately from ordinary execution");
            Check(currentStartCapability, "authenticated native start reports current actual TTY capability after any local approval");
            var concurrentGrants = new Queue<TerminalGrant>(new[] {
                Grant("[Console]::WriteLine('parallel-one-entry:'+ $PID); Write-Output 'parallel-one-pipeline'; [Console]::WriteLine('parallel-one-ready:'+ $PID); Start-Sleep -Seconds 90", root, renewable: true, timeoutSeconds: 0),
                Grant("[Console]::WriteLine('parallel-two-entry:'+ $PID); Write-Output 'parallel-two-pipeline'; [Console]::WriteLine('parallel-two-ready:'+ $PID); Start-Sleep -Seconds 90", root, renewable: true, timeoutSeconds: 0) });
            var ready = new HashSet<string>(); var parallelReady = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously); var parallelStarts = 0;
            var parallelProgress = new Dictionary<string, TerminalProgress>();
            var parallelProcesses = new Dictionary<string, Process>();
            var parallelStartedAt = DateTime.UtcNow;
            using (var parallel = new TerminalPeer(args[0], Path.Combine(root, "parallel"), (operation, data, token) =>
            {
                if (operation == "terminal_poll") return Task.FromResult(new TerminalReply { State = "claimed", Grant = concurrentGrants.Dequeue() });
                if (operation == "terminal_start") { Interlocked.Increment(ref parallelStarts); return Task.FromResult(new TerminalReply { State = "running" }); }
                if (operation == "terminal_stop") return Task.FromResult(new TerminalReply { State = "stopped" });
                var fields = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(new JavaScriptSerializer().Serialize(data));
                var progress = new JavaScriptSerializer().ConvertToType<TerminalProgress>(fields["progress"]);
                lock (ready)
                {
                    parallelProgress[progress.action_id] = progress;
                    // Identify the exact live child after ordinary cmdlet output,
                    // then prove that Stop terminates both held process identities.
                    var marker = System.Text.RegularExpressions.Regex.Match(progress.stdout, @"parallel-(one|two)-ready:([0-9]+)\r?\n");
                    if (progress.state == "running" && marker.Success && progress.stdout.Contains("parallel-" + marker.Groups[1].Value + "-pipeline")
                        && !parallelProcesses.ContainsKey(progress.action_id))
                    {
                        var child = Process.GetProcessById(int.Parse(marker.Groups[2].Value));
                        parallelProcesses.Add(progress.action_id, child);
                        if (child.Handle == IntPtr.Zero || child.HasExited || child.StartTime.ToUniversalTime() < parallelStartedAt.AddSeconds(-1)
                            || !string.Equals(child.MainModule.FileName, powershell, StringComparison.OrdinalIgnoreCase))
                            throw new Exception("Concurrency fixture did not identify its actual live PowerShell child.");
                        ready.Add(progress.action_id);
                        if (ready.Count == 2) parallelReady.TrySetResult(true);
                    }
                }
                return Task.FromResult(new TerminalReply { State = progress.state });
            }))
            {
                var parallelWatch = Stopwatch.StartNew();
                var first = parallel.RunOnce(null, null, CancellationToken.None);
                var second = parallel.RunOnce(null, null, CancellationToken.None);
                try
                {
                    var bothRunning = await Task.WhenAny(parallelReady.Task, Task.Delay(15000)) == parallelReady.Task;
                    var activeCount = parallel.ActiveCount;
                    bool childrenRunning;
                    lock (ready)
                    {
                        childrenRunning = parallelProcesses.Count == 2 && parallelProcesses.Values.Select(child => child.Id).Distinct().Count() == 2
                            && parallelProcesses.Values.All(child => !child.HasExited);
                        ThreadPool.GetMinThreads(out var workerThreads, out var ioThreads);
                        Console.WriteLine("Synthetic peer concurrency before Stop: " + new JavaScriptSerializer().Serialize(new {
                            bothRunning, childrenRunning, activeCount, parallelStarts, ready = ready.Count, first = first.Status.ToString(), second = second.Status.ToString(),
                            elapsedMs = parallelWatch.ElapsedMilliseconds,
                            processors = Environment.ProcessorCount, workerThreads, ioThreads, progress = parallelProgress.Values.ToArray() }));
                    }
                    parallel.Stop();
                    await Task.WhenAll(first, second);
                    Check(bothRunning && childrenRunning && activeCount == 2 && parallelStarts == 2,
                        "two independent real processes run concurrently through one Companion peer");
                    Check(parallel.ActiveCount == 0 && parallel.Current == null && first.Result != "completed" && second.Result != "completed"
                        && parallelProcesses.Values.All(child => child.WaitForExit(5000)),
                        "one native Stop cancels every owned running process and preserves uncertain outcomes");
                }
                finally
                {
                    parallel.Stop();
                    await Task.WhenAll(first, second);
                    foreach (var child in parallelProcesses.Values) child.Dispose();
                }
            }
            var durable = Grant("Start-Sleep -Seconds 7; Write-Output 'past-delivery-expiry'", root, renewable: true, timeoutSeconds: 0, startSeconds: 5);
            var durableResult = await terminal.Execute(durable, (progress, token) => Task.FromResult(new TerminalControl { state = "running" }), CancellationToken.None);
            Check(durableResult.state == "completed" && durableResult.stdout.Contains("past-delivery-expiry") && durable.RemainingMilliseconds == 0,
                "renewable command continues beyond its delivery deadline while actual authority remains active");
            var limited = Grant("Start-Sleep -Seconds 30", root, renewable: true, timeoutSeconds: 2);
            var limitedResult = await terminal.Execute(limited, (progress, token) => Task.FromResult(new TerminalControl { state = "running" }), CancellationToken.None);
            Check(limitedResult.state == "unknown" && limitedResult.duration_ms >= 1500 && limitedResult.duration_ms < 10000,
                "explicit task timeout still stops the original process without inventing completion");
            var claimPending = new TaskCompletionSource<TerminalReply>(); var stoppedBeforeClaim = 0;
            using (var racing = new TerminalPeer(args[0], Path.Combine(root, "claim-stop"), (operation, data, token) =>
            {
                if (operation == "terminal_poll") return claimPending.Task;
                if (operation == "terminal_start") stoppedBeforeClaim++;
                return Task.FromResult(new TerminalReply { State = "stopped" });
            }))
            {
                var waiting = racing.RunOnce(null, null, CancellationToken.None); racing.Stop();
                claimPending.SetResult(new TerminalReply { State = "claimed", Grant = Grant("Write-Output 'must-not-start'", root) });
                Check(await waiting == "cancelled" && stoppedBeforeClaim == 0, "Stop during a pending claim prevents its late response from starting a command");
            }
            await peer.RunOnce(null, null, CancellationToken.None);
            Check(startCount == 1 && stopCount == 2, "durable native receipt rejects reconnect replay before start");
            Check(!Directory.GetFiles(Path.Combine(root, "peer"), "*.receipt", SearchOption.AllDirectories).Any(p => File.ReadAllText(p).Contains("peer-proof")),
                "durable receipt does not retain script or output");
            var retryFrames=0;
            using(var retryPeer=new TerminalPeer(args[0],Path.Combine(root,"retry"),(operation,data,token)=>{
                Check(operation=="terminal_progress","transport retry never changes operation to start");
                if(++retryFrames<3)throw new IOException("synthetic brief outage");
                return Task.FromResult(new TerminalReply { State="running" });
            }))
                Check((await retryPeer.SendProgress(new { sequence=4 },CancellationToken.None)).State=="running"&&retryFrames==3,
                    "identical progress tolerates two brief network failures without a new execution");
            var recoveryStore=Path.Combine(root,"recover-final");var recoveryStarts=0;var finalFailures=0;var recoverMode=false;var recoveryAttempts=0;
            var recoveryGrant=Grant("[Console]::WriteLine('recovered-final-once')",root);
            var recoveryDiagnostics = new List<TerminalDiagnostic>();
            using(var recoverPeer=new TerminalPeer(args[0],recoveryStore,(operation,data,token)=>{
                if(operation=="terminal_poll"||operation=="terminal_reconcile")return Task.FromResult(recoverMode
                    ?new TerminalReply { State="reconciling",Recovery=new TerminalRecovery { ActionId=recoveryGrant.action_id,Fingerprint=recoveryGrant.fingerprint } }
                    :new TerminalReply { State="claimed",Grant=recoveryGrant });
                if(operation=="terminal_start"){recoveryStarts++;return Task.FromResult(new TerminalReply { State="running" });}
                if(operation=="terminal_stop")return Task.FromResult(new TerminalReply { State="unknown" });
                var fields=serializer.Deserialize<Dictionary<string,object>>(serializer.Serialize(data));
                var result=serializer.ConvertToType<TerminalProgress>(fields["progress"]);
                if(operation=="terminal_recovery"){
                    Check(result.state=="completed"&&result.exit_code==0&&result.stdout.Contains("recovered-final-once"),"recovery transports the actual retained final output");
                    if(++recoveryAttempts==1)throw new IOException("synthetic lost recovery response");
                    return Task.FromResult(new TerminalReply { State="completed" });
                }
                if(result.state=="completed"){finalFailures++;throw new IOException("synthetic lost final response");}
                return Task.FromResult(new TerminalReply { State="running" });
            }, recoveryDiagnostics.Add)){
                Check(await recoverPeer.RunOnce(null,null,CancellationToken.None)=="unknown"&&recoveryStarts==1&&finalFailures==3,
                    "lost final delivery retains one actual execution and a durable result");
                Check(recoveryDiagnostics.Any(e => e.Stage == TerminalStage.FinalAck && e.Outcome == TerminalOutcome.Failed && e.FinalSaved && !e.FinalAcknowledged)
                    && recoveryDiagnostics.Count(e => e.Stage == TerminalStage.StartAccepted) == 1,
                    "lost final acknowledgment is distinct from a saved actual result and unchanged progress-only retries");
                var diagnosticsBeforeRecovery = recoveryDiagnostics.Count;
                recoverMode=true;var lost=false;
                try{await recoverPeer.RunOnce(null,null,CancellationToken.None,true);}catch(IOException){lost=true;}
                Check(lost&&File.Exists(Path.Combine(recoveryStore,"Receipts",recoveryGrant.action_id+".final")),"lost recovery acknowledgment preserves retained evidence");
                Check(await recoverPeer.RunOnce(null,null,CancellationToken.None,true)=="reconciled"&&recoveryStarts==1
                    &&!File.Exists(Path.Combine(recoveryStore,"Receipts",recoveryGrant.action_id+".final")),
                    "Stop-compatible evidence-only recovery settles output without another start");
                Check(recoveryDiagnostics.Count == diagnosticsBeforeRecovery, "evidence-only recovery emits no new execution stages or polling diagnostics");
            }
            var wrongContext = false;
            var wirePayload = serializer.Serialize(new { peerGrant.action_id, peerGrant.run_id, peerGrant.session_id, peerGrant.command, peerGrant.working_directory,
                peerGrant.execution_context, peerGrant.runtime, peerGrant.tty, peerGrant.timeout_seconds, peerGrant.expires_at });
            var wire = serializer.Deserialize<Dictionary<string, object>>(serializer.Serialize(new { ok = true, state = "claimed",
                terminal = new { contract = TerminalExecution.Contract, payload_json = wirePayload, fingerprint = peerGrant.fingerprint, approval_required = false, effect = "Print synthetic text" },
                server_unix_ms = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() }));
            try { TerminalReply.Parse(wire, "terminal_poll", "system", null, 0); } catch (InvalidOperationException) { wrongContext = true; }
            Check(wrongContext, "service rejects a signed-in-user grant rather than elevating it");
            wrongContext = false;
            try { TerminalReply.Parse(wire, "terminal_poll", "user", Guid.NewGuid().ToString("N"), 0); } catch (InvalidOperationException) { wrongContext = true; }
            Check(wrongContext, "companion refuses a grant for another logon pairing");
            var approvalCalled = false;
            using var dangerous = new TerminalPeer(args[0], Path.Combine(root, "review"), (operation, data, token) => Task.FromResult(
                operation == "terminal_poll" ? new TerminalReply { State = "claimed", Grant = Grant("Write-Output 'approval-fixture'", root), ApprovalRequired = true }
                : operation == "terminal_stop" ? new TerminalReply { State = "stopped" } : throw new Exception("declined work reached start")));
            Check(await dangerous.RunOnce((grant, effect) => { approvalCalled = true; return Task.FromResult(false); }, null, CancellationToken.None) == "cancelled"
                && approvalCalled, "human decline prevents process start");
            if (!CodexExecutionRuntime.SupportsTty)
            {
                var unsupportedStops = 0;
                using var unsupported = new TerminalPeer(args[0], Path.Combine(root, "unsupported-tty"), (operation, data, token) =>
                {
                    if (operation == "terminal_poll") return Task.FromResult(new TerminalReply { State = "claimed", Grant = Grant("'must-not-run'", root, tty: true), ApprovalRequired = true });
                    if (operation == "terminal_stop") { unsupportedStops++; return Task.FromResult(new TerminalReply { State = "stopped" }); }
                    throw new Exception("unsupported TTY reached dispatch");
                });
                Check(await unsupported.RunOnce((grant, effect) => throw new Exception("unsupported TTY requested approval"), null, CancellationToken.None) == "unsupported"
                    && unsupportedStops == 1 && !Directory.Exists(Path.Combine(root, "unsupported-tty")),
                    "unsupported claimed TTY refuses before approval, durable claim and dispatch while settling its claim");
            }
            var invalidImage = Path.Combine(root, "invalid-runtime.exe");
            File.WriteAllText(invalidImage, "not the pinned runtime");
            var advertised = false;
            using (var invalid = new TerminalPeer(invalidImage, Path.Combine(root, "invalid"), (operation, data, token) =>
                { advertised = true; throw new Exception("invalid runtime advertised readiness"); }))
                Check(await invalid.RunOnce(null, null, CancellationToken.None) == "unsupported" && !advertised,
                    "altered runtime never advertises availability or claims work");
            using (CodexExecutionRuntime.LockVerifiedImage(args[0]))
            {
                var blocked = false;
                try { using (File.Open(args[0], FileMode.Open, FileAccess.Write, FileShare.ReadWrite)) { } }
                catch (IOException) { blocked = true; }
                Check(blocked, "verified presence lease prevents runtime replacement while cached");
            }
            Console.WriteLine(checks + " assertions passed.");
        }
        catch (Exception error) { primaryFailure = error; throw; }
        finally
        {
            Environment.SetEnvironmentVariable("WESTY_SYNTHETIC_SECRET", null);
            fixtureLease.Dispose();
            var fullRoot = Path.GetFullPath(root);
            try
            {
                if (Path.GetDirectoryName(fullRoot).Equals(Path.GetFullPath(fixtureParent).TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase)
                    && System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(fullRoot), "^\\.westy-executor-test-[a-f0-9]{32}$")) Directory.Delete(fullRoot, true);
            }
            catch (Exception cleanup)
            {
                Console.Error.WriteLine("Synthetic fixture cleanup failed: " + cleanup);
                if (primaryFailure == null) throw;
            }
        }
    }
}
