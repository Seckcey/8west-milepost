using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Text;
using System.Web.Script.Serialization;
using static EightWest.Agent.FileTransferRules;

namespace EightWest.Agent.Tests
{
    internal static class FileTransferTests
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
        private static readonly string Digest = new string('a', 64);
        private static string Push(string name, long bytes, string sha) =>
            Json.Serialize(new { v = 1, transfer = 1, name, bytes, sha256 = sha });
        private static string Pull(string path) =>
            Json.Serialize(new { v = 1, transfer = 1, path, max_bytes = MaxBytes });

        internal static void Run(Action<bool, string> check)
        {
            Console.WriteLine("== Administrator file transfer ==");
            Payloads(check);
            // TEMP can itself have an 8.3 spelling. The positive cases must use its resolved name.
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "mp-ft-" + Guid.NewGuid().ToString("N")));
            using (var handle = EightWest.Endpoint.ModuleImage.HoldDirectory(root.FullName, true))
                root = new DirectoryInfo(new WindowsFileProbe().Inspect(handle).FinalPath);
            var priorRoot = ProtectedRuntimeStaging.RootDirectoryOverrideForTests;
            var priorState = AgentState.StorageDirectoryOverrideForTests;
            var priorLog = Log.SinkForTests;
            try
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = root.FullName;
                AgentState.StorageDirectoryOverrideForTests = root.CreateSubdirectory("state").FullName;
                Log.SinkForTests = (level, text) => { };
                SourceChecks(check, root);
                FolderChecks(check, root);
                FolderIdentity(check, root);
                Transport(check);
                Transfers(check, root);
                Lifecycle(check, root);
            }
            finally
            {
                Log.SinkForTests = priorLog;
                AgentState.StorageDirectoryOverrideForTests = priorState;
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = priorRoot;
                Program.DeleteScratch(root);
            }
            Fixture(check);
        }

        private static void Payloads(Action<bool, string> check)
        {
            var push = Push("sample.bin", 0, Digest);
            var pull = Pull(@"C:\sample.bin");
            check(TryParsePush(push, out _) && TryParsePull(pull, out _)
                && TryParsePush(Push("é.bin", MaxBytes, Digest).Replace("\"transfer\":1", "\"transfer\":4294967295"), out _),
                "both v1 payloads and the inclusive unsigned transfer and size ceilings");
            foreach (var json in new[] { push, pull })
            {
                foreach (var bad in new[] { json.Replace("\"v\":1", "\"v\":2"), json.Replace("\"v\":1,", ""),
                    json.Insert(1, "\"extra\":1,"), json.Insert(1, "\"v\":1,"), json.Insert(1, "\"\\u0076\":1,"),
                    json.Replace("\"v\":1", "\"v\":1.0"), json.Replace("\"transfer\":1", "\"transfer\":\"1\""),
                    json.Replace("\"transfer\":1", "\"transfer\":0"), json.Replace("\"transfer\":1", "\"transfer\":4294967296"),
                    json.Replace("\"v\"", "v"), json.Replace("\"v\":1", "\"v\":01"), json + new string(' ', 2048) })
                    check(!TryParsePush(bad, out _) && !TryParsePull(bad, out _), "reject malformed or ambiguous transfer payload");
            }
            check(!TryParsePush(Push("../sample.bin", 1, Digest), out _) && !TryParsePush(Push("sample.", 1, Digest), out _)
                && !TryParsePush(Push("sample", 1, Digest.ToUpperInvariant()), out _)
                && !TryParsePush(Push("sample", MaxBytes + 1, Digest), out _)
                && !TryParsePush(push.Replace("\"bytes\":0", "\"bytes\":\"0\""), out _), "exact push fields");
            check(!TryParsePush(push.Replace("sample", "\\ud800"), out _)
                && TryParsePush(push.Replace("sample", "\\ud83d\\udcbe"), out var unicode) && unicode.Name == "💾.bin",
                "reject invalid UTF-16 escapes without rewriting valid non-BMP filenames");
            check(!TryParsePull(pull.Replace("104857600", "1"), out _) && !TryParsePull(Pull(@"C:\sample:stream"), out _)
                && !TryParsePull(Pull(@"C:\.ssh\secret"), out _), "exact pull fields");
            check(CleanName("dir/ \u0001file\u200b.txt. ", true) == "file.txt" && CleanName("LPT¹.log", true) == null
                && CleanName(new string('é', 61), true) == null && CleanName(new string('é', 61), false) == new string('é', 60),
                "cleaning follows UTF-8 byte boundaries, controls and device names");
            check(new[] { "SYSTEM", "sam.hive", "SECURITY.reg", "id_dsa-cert.pub", "a.key", "a.pem", "lsass-1.dmp",
                    ".ſsh\\a", ".Kube\\a" }.All(n => IsCredentialStore(@"C:\" + n))
                && new[] { "system.log", "sam.hives", "id_dsa.pub", "lsass.txt", "notlsass.dmp", "a.keys" }
                    .All(n => !IsCredentialStore(@"C:\" + n)), "closed credential exclusions and Unicode aliases");
            var prefix = "{\"ok\":true,\"bytes\":0,\"sha256\":\"" + Digest + "\",";
            check(SuccessPush(0, Digest, "a") == prefix + "\"saved_as\":\"C:\\\\ProgramData\\\\Milepost\\\\Transfers\\\\a\"}"
                && SuccessPull(0, Digest, "A") == prefix + "\"name\":\"A\"}"
                && Failure("not_found") == "{\"ok\":false,\"reason\":\"not_found\"}", "exact result strings");
            foreach (var type in new[] { "file_push", "file_pull" })
                check(JobRunner.Execute(type, "").Output == "Unknown job type: " + type, "generic execution cannot transfer files");
        }

        private static bool Refused(string reason, Action work)
        {
            try { work(); return false; }
            catch (FileTransferRefused e) { return e.Reason == reason; }
        }

        internal sealed class Probe : IFileProbe
        {
            internal FileFacts Facts = new FileFacts { Disk = true, Links = 1, FinalPath = @"C:\sample.bin" };
            internal bool Fixed = true;
            internal Action BeforeOpen, BeforeInspect;
            public bool IsFixed(string root) => Fixed;
            public SafeFileHandle Open(string path)
            {
                BeforeOpen?.Invoke();
                return new SafeFileHandle(IntPtr.Zero, false);
            }
            public FileFacts Inspect(SafeFileHandle file) { BeforeInspect?.Invoke(); return Facts; }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateHardLink(string link, string source, IntPtr reserved);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle file, uint control, IntPtr input, int inputSize,
            IntPtr output, int outputSize, out int returned, IntPtr overlapped);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool CreateSymbolicLink(string link, string target, uint flags);

        private static void SourceChecks(Action<bool, string> check, DirectoryInfo root)
        {
            OpenedSource Open(string path, IFileProbe probe = null, int ms = 5000) =>
                FileTransferSource.Open(path, MaxBytes, probe ?? new WindowsFileProbe(), TimeSpan.FromMilliseconds(ms));
            void Reject(string reason, Action<Probe> change, string path = @"C:\sample.bin")
            {
                var probe = new Probe();
                change(probe);
                check(Refused(reason, () => Open(path, probe).Dispose()), "opened source refuses " + reason);
            }
            Reject("not_a_file", p => p.Fixed = false);
            Reject("not_a_file", p => p.Facts.Disk = false);
            foreach (var bit in new uint[] { 0x10, 0x40, 0x1000, 0x40000, 0x400000 })
                Reject("not_a_file", p => p.Facts.Attributes = bit);
            Reject("is_a_link", p => p.Facts.Attributes = 0x400);
            Reject("is_a_link", p => p.Facts.Links = 2);
            Reject("is_a_link", p => p.Facts.FinalPath = null);
            Reject("is_a_link", p => p.Facts.FinalPath = @"\\?\UNC\share\sample.bin");
            Reject("is_a_link", p => p.Facts.FinalPath = @"C:\other\sample.bin");
            Reject("is_a_link", p => p.Facts.FinalPath = @"C:\Long name\sample.bin", @"C:\LONGNA~1\sample.bin");
            Reject("protected_path", p => p.Facts.FinalPath = @"C:\.ſsh\sample.bin");
            Reject("protected_path", p => p.Facts.FinalPath = @"C:\Vault\sample.bin");
            Reject("too_large", p => p.Facts.Length = MaxBytes + 1);
            foreach (var code in new[] { 2, 3, 15, 21, 53, 67, 123, 5, 32, 33, 1314, 6000, 995 })
                Reject(code == 995 ? "timed_out" : code == 5 || code == 32 || code == 33 || code >= 1314
                    ? "access_denied" : "not_found", p => p.BeforeOpen = () => throw new Win32Exception(code));
            var mutable = new Probe();
            using (var source = Open(@"C:\sample.bin", mutable))
            {
                mutable.Facts.Attributes = 2;
                check(Refused("is_a_link", source.RecheckIdentity), "attribute change prevents sealing");
            }
            using (var release = new ManualResetEventSlim())
            {
                using (var source = Open(@"C:\sample.bin", mutable))
                {
                    mutable.BeforeInspect = () => release.Wait(5000);
                    check(Refused("timed_out", () => source.RecheckIdentity(TimeSpan.FromMilliseconds(100))),
                        "blocked identity recheck is bounded");
                }
                var blocked = new Probe { BeforeOpen = () => release.Wait(5000) };
                var timer = Stopwatch.StartNew();
                try { check(Refused("timed_out", () => Open(@"C:\sample.bin", blocked, 100).Dispose())
                    && timer.ElapsedMilliseconds < 2000, "blocked open is bounded"); }
                finally { release.Set(); }
            }

            var file = Path.Combine(root.FullName, "source.bin");
            File.WriteAllBytes(file, new byte[] { 1, 2, 3 });
            check(Refused("protected_path", () => Open(file + ":stream").Dispose()), "no alternate data stream");
            check(Refused("not_a_file", () => Open(root.FullName).Dispose()), "classify directories without backup semantics");
            using (File.Open(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                check(Refused("access_denied", () => Open(file).Dispose()), "exclusive lock is respected");
            var alias = file + ".link";
            if (!CreateHardLink(alias, file, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
            check(Refused("is_a_link", () => Open(file).Dispose()), "real hard link refused");
            File.Delete(alias);
            if (CreateSymbolicLink(alias, file, 0))
            {
                try { check(Refused("is_a_link", () => Open(alias).Dispose()), "real file symlink refused"); }
                finally { File.Delete(alias); }
            }
            else check(Marshal.GetLastWin32Error() == 1314, "symlink fixture requires symbolic-link privilege");
            var junction = Path.Combine(root.FullName, "junction");
            var target = root.CreateSubdirectory("target");
            File.WriteAllText(Path.Combine(target.FullName, "test"), "fixture");
            LanDeployLowTests.Junction(junction, target.FullName, new List<string>());
            try { check(Refused("is_a_link", () => Open(Path.Combine(junction, "test")).Dispose()), "junction refused"); }
            finally { Directory.Delete(junction); }
            using (var source = Open(file))
            {
                File.Move(file, alias);
                File.WriteAllText(file, "replacement");
                var bytes = new byte[3];
                check(source.Read(bytes, bytes.Length) == 3 && bytes[0] == 1, "rename cannot redirect reads");
                check(Refused("is_a_link", source.RecheckIdentity), "renamed identity cannot be sealed");
            }
            using (var source = Open(file))
            {
                var size = source.Length;
                using (var writer = File.Open(file, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) writer.WriteByte(1);
                var bytes = new byte[64];
                check(source.Read(bytes, 64) == size && source.Read(bytes, 64) == 0, "growth capped at open size");
            }
            using (var source = Open(file))
            {
                using (File.Open(file, FileMode.Truncate, FileAccess.Write, FileShare.ReadWrite)) { }
                check(Refused("upload_failed", () => source.Read(new byte[64], 64)), "truncation prevents sealing");
            }
            using (var writer = File.OpenWrite(file))
            {
                if (!DeviceIoControl(writer.SafeFileHandle, 0x900c4, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                writer.SetLength(MaxBytes + 1);
            }
            check((File.GetAttributes(file) & FileAttributes.SparseFile) != 0 && Refused("too_large", () => Open(file).Dispose()),
                "oversized sparse file refused before a read");
        }

        private static void FolderChecks(Action<bool, string> check, DirectoryInfo root)
        {
            const string system = ProtectedRuntimeStaging.LocalSystemSid, admins = ProtectedRuntimeStaging.AdministratorsSid;
            const string users = "S-1-5-32-545";
            StagingAclRule Allow(string sid, FileSystemRights rights = FileSystemRights.FullControl) => new StagingAclRule {
                Sid = sid, Rights = rights, Inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit
            };
            var exact = new[] { Allow(system), Allow(admins) };
            foreach (var row in new[] {
                (true, system, exact, new[] { system, admins }, true),
                (true, admins, exact, Array.Empty<string>(), false),
                (true, users, exact, Array.Empty<string>(), false),
                (false, system, exact, Array.Empty<string>(), false),
                (true, system, exact, new[] { admins, users }, false),
                (true, system, exact, new[] { (string)null }, false),
                (true, system, new[] { Allow(system) }, Array.Empty<string>(), false)
            })
                check(ProtectedRuntimeStaging.CanAdoptTransferDirectory(row.Item1, row.Item2, row.Item3, row.Item4) == row.Item5,
                    "transfer adoption checks protected ACL, exact owner and every child owner");
            foreach (var rights in new[] { FileSystemRights.CreateFiles, FileSystemRights.CreateDirectories,
                FileSystemRights.Delete, FileSystemRights.ChangePermissions, FileSystemRights.Read })
                check(!ProtectedRuntimeStaging.CanAdoptTransferDirectory(true, system, exact.Concat(new[] { Allow(users, rights) }),
                    Array.Empty<string>()), "an extra ACE is never repaired");
            check(FileTransferFolder.IsStandardRoot(@"C:\ProgramData") && !FileTransferFolder.IsStandardRoot(@"D:\ProgramData")
                && !FileTransferFolder.IsStandardRoot(@"C:\Elsewhere"), "refuse redirected common data");
            var parent = Path.Combine(root.FullName, "Milepost");
            var target = root.CreateSubdirectory("other");
            LanDeployLowTests.Junction(parent, target.FullName, new List<string>());
            try { check(Refused("write_failed", () => FileTransferFolder.PrepareSendDirectory().Dispose()),
                "a redirected delivery directory is refused"); }
            finally { Directory.Delete(parent); }
            Directory.CreateDirectory(parent);
            var original = Directory.GetAccessControl(parent).GetSecurityDescriptorBinaryForm();
            check(Refused("write_failed", () => FileTransferFolder.PrepareSendDirectory().Dispose()),
                "a pre-planted unmanaged directory is refused");
            check(original.SequenceEqual(Directory.GetAccessControl(parent).GetSecurityDescriptorBinaryForm()),
                "refusal leaves the directory ACL intact");
            Directory.Delete(parent);
            using (var send = FileTransferFolder.PrepareSendDirectory())
            using (var stage = FileTransferFolder.PrepareStaging())
            {
                var policy = Directory.GetAccessControl(send.Path);
                var rules = policy.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
                using (var user = WindowsIdentity.GetCurrent())
                    check(policy.AreAccessRulesProtected && policy.GetOwner(typeof(SecurityIdentifier)).Equals(user.User)
                        && rules.Length == 2 && rules.All(r => !r.IsInherited && r.AccessControlType == AccessControlType.Allow
                            && r.FileSystemRights == FileSystemRights.FullControl
                            && r.InheritanceFlags == (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit))
                        && rules.Any(r => r.IdentityReference.Equals(user.User))
                        && rules.Any(r => r.IdentityReference.Value == ProtectedRuntimeStaging.AdministratorsSid),
                        "protected staging policy with the test principal standing in for SYSTEM");
                var path = Path.Combine(send.Path, "item.bin");
                File.WriteAllText(path, "old");
                PublishedFile receipt;
                using (var file = FileTransferFolder.CreatePart(stage.Path, 1))
                {
                    file.WriteByte(42);
                    file.Flush(true);
                    FileTransferFolder.MarkFromInternet(file.SafeFileHandle);
                    check(File.ReadAllText(path) == "old", "old file remains until verification");
                    receipt = FileTransferFolder.Publish(file, send, "item.bin");
                }
                check(File.ReadAllBytes(path).SequenceEqual(new byte[] { 42 }), "atomic replacement");
                using (var zone = WindowsFileProbe.OpenFile(path + ":Zone.Identifier", 0x80000000, FileShare.Read, FileMode.Open, 0))
                using (var reader = new StreamReader(new FileStream(zone, FileAccess.Read)))
                    check(reader.ReadToEnd() == "[ZoneTransfer]\r\nZoneId=3\r\n", "Internet zone survives publication");
                File.Move(path, path + ".moved");
                File.WriteAllText(path, "replacement");
                check(!FileTransferFolder.DeletePublished(receipt) && File.ReadAllText(path) == "replacement",
                    "a replacement is never deleted on a late refusal");
                File.Delete(path);
                File.Move(path + ".moved", path);
                using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    bool matched;
                    try { matched = FileTransferFolder.MatchPublished(receipt); }
                    catch (Win32Exception) { matched = false; }
                    check(matched, "restart identity check coexists with readers");
                }
                check(FileTransferFolder.DeletePublished(receipt) && !File.Exists(path), "the exact rejected identity is removed");
                Directory.CreateDirectory(path);
                using (var file = FileTransferFolder.CreatePart(stage.Path, 2))
                    check(Refused("write_failed", () => FileTransferFolder.Publish(file, send, "item.bin")), "no directory replacement");
                Directory.Delete(path);
                File.WriteAllText(path, "old");
                if (!CreateHardLink(path + ".second", path, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
                using (var file = FileTransferFolder.CreatePart(stage.Path, 3))
                    check(Refused("write_failed", () => FileTransferFolder.Publish(file, send, "item.bin"))
                        && File.ReadAllText(path) == "old", "no replacement of a linked target");
                File.Delete(path + ".second");
                File.Delete(path);
                foreach (int error in new[] { 1, 50, 87, 5, 32 })
                {
                    File.WriteAllText(path, "prior");
                    using (var part = FileTransferFolder.CreatePart(stage.Path, 4))
                    {
                        part.WriteByte(42);
                        part.Flush(true);
                        bool refused = Refused("write_failed", () => FileTransferFolder.Publish(part, send, "item.bin",
                            tryPosix: (handle, rename) => error));
                        check(refused == (error == 5 || error == 32), "only unsupported POSIX replace permits fallback");
                    }
                    check(error == 5 || error == 32 ? File.ReadAllText(path) == "prior"
                        : File.ReadAllBytes(path).SequenceEqual(new byte[] { 42 }), "classic by-handle replace or preserve old file");
                    File.Delete(path);
                }
                File.WriteAllText(Path.Combine(stage.Path, "retain.txt"), "other");
                FileTransferFolder.PurgeStaging(stage.Path);
                check(Directory.GetFiles(stage.Path).Length == 1 && Directory.GetFiles(stage.Path, "*.part").Length == 0,
                    "purge removes only regular parts");
                var locked = Path.Combine(stage.Path, "busy.part");
                using (File.Open(locked, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    var other = Path.Combine(stage.Path, "other.part");
                    File.WriteAllText(other, "old");
                    try { FileTransferFolder.PurgeStaging(stage.Path); }
                    catch (Win32Exception) { check(false, "purge tolerates a sharing violation"); }
                    check(File.Exists(locked) && !File.Exists(other), "purge continues after a locked part");
                    var api = new Delivery();
                    TryParsePush(Push("next.bin", api.Bytes.Length, Hash(api.Bytes)), out var request);
                    var result = FileTransferJob.RunPush(request, 5, api, default, new Clock());
                    check(result.Success && FileTransferFolder.DeletePublished(result.Published), "a busy orphan cannot block a push");
                }
                File.Delete(locked);
            }
        }

        private static void FolderIdentity(Action<bool, string> check, DirectoryInfo root)
        {
            var prior = ProtectedRuntimeStaging.RootDirectoryOverrideForTests;
            var log = Log.SinkForTests;
            var lines = new List<string>();
            var fixture = root.CreateSubdirectory("identity");
            try
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = fixture.FullName;
                Log.SinkForTests = (level, message) => lines.Add(message);
                var api = new Delivery();
                TryParsePush(Push("sent.bin", api.Bytes.Length, Hash(api.Bytes)), out var request);
                TransferResult Send(AgentState state) => FileTransferJob.RunPush(request, 31, api, default, new Clock(), state: state);
                var first = Send(new AgentState());
                var state = AgentState.Load();
                var path = Path.Combine(fixture.FullName, @"Milepost\Transfers");
                check(first.Success && state.TransferDirectoryVolume != 0 && state.TransferDirectoryFileId != 0,
                    "first push persists the identity of the folder it created");
                Directory.CreateDirectory(Path.Combine(path, "extracted"));
                var second = Send(state);
                check(second.Success && FileTransferFolder.MatchPublished(second.Published, state: state)
                    && FileTransferFolder.DeletePublished(second.Published, state: state),
                    "agent-created folder permits extracted subfolders on send, recovery and deletion");
                var damaged = AgentState.Load();
                damaged.TransferDirectoryVolume++;
                check(Send(damaged).Reason == "write_failed" && Send(new AgentState()).Reason == "write_failed",
                    "lost or mismatched state restores strict adoption");
                state.Save();
                File.WriteAllText(Path.Combine(AgentState.StorageDirectoryOverrideForTests, "state.json"), "{");
                check(Send(AgentState.Load()).Reason == "write_failed", "backup recovery does not revive a lost folder claim");
                state.Save();
                Directory.Move(path, path + ".old");
                using (FileTransferFolder.PrepareSendDirectory()) { }
                var foreign = new AgentState();
                check(Send(foreign).Success && foreign.TransferDirectoryFileId == 0, "existing exact folder is never claimed");
                Directory.CreateDirectory(Path.Combine(path, "external"));
                check(Send(state).Reason == "write_failed" && Send(foreign).Reason == "write_failed",
                    "replacement folder with a different id stays strict");
                Directory.Delete(Path.Combine(path, "external"));
                using (var send = FileTransferFolder.PrepareSendDirectory())
                {
                    var policy = Directory.GetAccessControl(path);
                    policy.SetAccessRuleProtection(false, true);
                    Directory.SetAccessControl(path, policy);
                    try { send.Verify(); check(false, "changed folder was accepted"); }
                    catch (InvalidOperationException) { check(true, "held folder policy rechecked"); }
                }
                check(Send(state).Reason == "write_failed" && lines.Contains("File transfer folder is not managed.")
                    && lines.Contains("File transfer folder policy changed.") && lines.Contains("File transfer folder has an unsafe entry.")
                    && lines.All(l => !l.Contains(fixture.FullName) && !l.Contains(request.Name)), "distinct path-free folder diagnostics");
            }
            finally
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = prior;
                Log.SinkForTests = log;
            }
        }

        private sealed class Exchange
        {
            internal string Headers;
            internal byte[] Body;
            internal int Status = 200;
            internal byte[] Response = Array.Empty<byte>();
            internal string Extra = "";
            internal int? Declared;
            internal bool Drop;
            internal void Reply(string json) => Response = Encoding.UTF8.GetBytes(json);
        }

        private static void Loopback(Action<ApiClient> test, params Action<Exchange>[] steps)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var url = "http://" + listener.LocalEndpoint;
            var server = Task.Run(() => {
                foreach (var step in steps)
                {
                    using (var client = listener.AcceptTcpClient())
                    using (var stream = client.GetStream())
                    {
                        stream.ReadTimeout = stream.WriteTimeout = 5000;
                        var header = new StringBuilder();
                        int length = 0;
                        while (!header.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                        {
                            int b = stream.ReadByte();
                            if (b < 0 || header.Length > 8192) throw new IOException("incomplete request");
                            header.Append((char)b);
                        }
                        var request = new Exchange { Headers = header.ToString() };
                        foreach (var line in request.Headers.Split('\n'))
                            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                                length = int.Parse(line.Substring(15).Trim());
                        void Write(string s)
                        {
                            byte[] bytes = Encoding.ASCII.GetBytes(s);
                            stream.Write(bytes, 0, bytes.Length);
                        }
                        if (request.Headers.IndexOf("Expect: 100-continue", StringComparison.OrdinalIgnoreCase) >= 0)
                            Write("HTTP/1.1 100 Continue\r\n\r\n");
                        request.Body = new byte[length];
                        for (int offset = 0; offset < length;)
                        {
                            int n = stream.Read(request.Body, offset, length - offset);
                            if (n == 0) throw new IOException("incomplete upload");
                            offset += n;
                        }
                        step(request);
                        if (request.Drop) continue;
                        Write("HTTP/1.1 " + request.Status + " Synthetic\r\nConnection: close\r\nContent-Length: "
                            + (request.Declared ?? request.Response.Length) + "\r\n" + request.Extra + "\r\n");
                        stream.Write(request.Response, 0, request.Response.Length);
                    }
                }
                listener.Stop();
            });
            try
            {
                test(new ApiClient(url, "synthetic"));
                if (!server.Wait(5000)) throw new Exception("expected more transfer requests");
            }
            finally { listener.Stop(); }
        }

        private sealed class WriteProbe : MemoryStream
        {
            internal int Largest;
            internal Action Written;
            public override void Write(byte[] buffer, int offset, int count)
            {
                Largest = Math.Max(Largest, count);
                base.Write(buffer, offset, count);
                Written?.Invoke();
            }
        }

        private static void Transport(Action<bool, string> check)
        {
            using (var stream = new WriteProbe())
            using (var stop = new CancellationTokenSource())
            {
                var data = new byte[ChunkBytes];
                data[ChunkBytes - 2] = 1;
                ApiClient.WriteTransferBody(stream, data, data.Length - 1, default);
                check(stream.Largest <= 16384 && stream.ToArray().SequenceEqual(data.Take(data.Length - 1)),
                    "upload uses bounded writes and preserves the exact payload");
                stream.Written = stop.Cancel;
                try { ApiClient.WriteTransferBody(stream, data, data.Length, stop.Token); check(false, "upload cancellation"); }
                catch (OperationCanceledException) { check(stream.Length == data.Length - 1 + stream.Largest, "cancel between slices"); }
            }
            const string jsonHeader = "Content-Type: application/json; charset=utf-8\r\n";
            const string refusal = "{\"ok\":false,\"error\":\"Transfer unavailable\"}";
            foreach (int status in new[] { 404, 410 })
            {
                foreach (var body in new[] { "", "<html>missing</html>", refusal + "x", refusal + new string(' ', 2049),
                    refusal.Replace("unavailable", "missing"), refusal.Replace("false", "true"), refusal })
                    Loopback(client => check(((ITransferApi)client).PostTransferResult(28, true, "{}", default) == 0,
                        "proxy or ambiguous refusal is transient"), r => {
                            r.Status = status; r.Reply(body);
                            r.Extra = body == refusal ? "Content-Type: text/plain\r\n" : jsonHeader;
                        });
                Loopback(client => check(((ITransferApi)client).PostTransferResult(28, true, "{}", default) == status,
                    "portal refusal carries authority"), r => { r.Status = status; r.Extra = jsonHeader; r.Reply(refusal); });
            }
            Loopback(client => {
                ITransferApi api = client;
                using (var response = api.OpenTransferContent(27, 5, CancellationToken.None))
                    check(response.Status == 206 && response.Length == 2 && response.Range == "bytes 5-6/7"
                        && response.Stream.ReadByte() == 1, "read range response");
                var reply = api.PostTransferChunk(27, 0, new byte[] { 2, 3, 4 }, 2, CancellationToken.None);
                check(reply.Status == 409 && reply.Bytes == 2, "conflict returns committed bytes");
                check(api.PostTransferFinal(27, 2, Digest, CancellationToken.None).Status == 410, "seal preserves 410");
                check(api.PostTransferResult(27, true, SuccessPull(2, Digest, "a"), CancellationToken.None) == 404,
                    "REST result exposes rejection");
            }, r => {
                check(r.Headers.StartsWith("GET /api/file_transfer_content.php?job=27 ")
                    && r.Headers.Contains("Authorization: Bearer synthetic") && r.Headers.Contains("Range: bytes=5-")
                    && r.Headers.Contains("Accept-Encoding: identity"), "authenticated identity-encoded range request");
                r.Status = 206; r.Response = new byte[] { 1, 2 }; r.Extra = "Content-Range: bytes 5-6/7\r\n";
            }, r => {
                check(r.Headers.StartsWith("POST /api/file_transfer_upload.php?job=27&offset=0 ")
                    && r.Body.SequenceEqual(new byte[] { 2, 3 }), "raw chunk is bounded");
                r.Status = 409; r.Reply("{\"ok\":false,\"bytes\":2}");
            }, r => {
                check(r.Headers.StartsWith("POST /api/file_transfer_upload.php?job=27&offset=2&final=1&sha256=" + Digest + "&bytes=2 ")
                    && r.Body.Length == 0, "separate empty seal");
                r.Status = 410;
            }, r => {
                var body = Json.Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(r.Body));
                check(r.Headers.StartsWith("POST /api/jobs.php ") && body.Count == 4 && (int)body["job_id"] == 27
                    && (string)body["status"] == "done" && (int)body["exit_code"] == 0
                    && (string)body["output"] == SuccessPull(2, Digest, "a"), "normal REST result with an exact string receipt");
                r.Status = 404;
                r.Extra = jsonHeader;
                r.Reply(refusal);
            });
        }

        private sealed class Clock : ITransferClock
        {
            internal readonly List<int> Waits = new List<int>();
            public TimeSpan Elapsed { get; private set; }
            public void Wait(int seconds, CancellationToken stop)
            {
                stop.ThrowIfCancellationRequested();
                Waits.Add(seconds);
                Elapsed += TimeSpan.FromSeconds(seconds);
            }
        }

        internal static string Hash(byte[] buffer)
        {
            using (var hash = SHA256.Create())
                return BitConverter.ToString(hash.ComputeHash(buffer)).Replace("-", "").ToLowerInvariant();
        }

        private static void Transfers(Action<bool, string> check, DirectoryInfo root)
        {
            var staging = Path.Combine(root.FullName, @"8WestIT\Agent\transfers-incoming");
            var send = Path.Combine(root.FullName, @"Milepost\Transfers");
            var dest = Path.Combine(send, "sample.txt");
            byte[] data = Encoding.UTF8.GetBytes("synthetic"), empty = Array.Empty<byte>();
            void PushCase(byte[] expected, string reason, int[] waits, params Action<Exchange>[] steps)
            {
                var clock = new Clock();
                int seen = 0;
                using (var drained = new ManualResetEventSlim())
                using (var watcher = new FileSystemWatcher(send))
                {
                    var sentinel = Guid.NewGuid().ToString("N");
                    watcher.Created += (_, e) => {
                        if (e.Name == sentinel) drained.Set();
                        else Interlocked.Exchange(ref seen, 1);
                    };
                    watcher.Renamed += (_, e) => Interlocked.Exchange(ref seen, 1);
                    watcher.Error += (_, e) => Interlocked.Exchange(ref seen, 1);
                    watcher.EnableRaisingEvents = true;
                    Loopback(api => {
                        TryParsePush(Push("sample.txt", expected.Length, Hash(expected)), out var request);
                        var result = FileTransferJob.RunPush(request, 7, api, CancellationToken.None, clock);
                        check(result.Success == (reason == null) && result.Output == (reason == null
                            ? SuccessPush(expected.Length, Hash(expected), "sample.txt") : Failure(reason)),
                            "push result " + (reason ?? "done"));
                        check(clock.Waits.SequenceEqual(waits), "push backoff");
                        check(Directory.GetFiles(staging, "*.part").Length == 0, "no part after push");
                        var barrier = Path.Combine(send, sentinel);
                        File.WriteAllText(barrier, "");
                        check(drained.Wait(5000), "watcher reached the post-transfer sentinel");
                        File.Delete(barrier);
                        check(reason == null ? File.ReadAllBytes(dest).SequenceEqual(expected) : !File.Exists(dest) && Volatile.Read(ref seen) == 0,
                            "only verified files published");
                    }, steps);
                }
                if (File.Exists(dest)) File.Delete(dest);
            }
            void Cut(Exchange r)
            {
                check(!r.Headers.Contains("Range:") && !File.Exists(dest), "no range or visible file on first request");
                r.Declared = data.Length; r.Response = data.Take(3).ToArray();
            }
            void Resume(Exchange r)
            {
                check(r.Headers.Contains("Range: bytes=3-") && !File.Exists(dest), "resume only the remaining bytes");
                r.Status = 206; r.Response = data.Skip(3).ToArray(); r.Extra = "Content-Range: bytes 3-8/9\r\n";
            }
            var none = Array.Empty<int>();
            PushCase(data, null, none, r => r.Response = data);
            PushCase(empty, null, none, r => check(!r.Headers.Contains("Range:"), "empty file uses ordinary GET"));
            PushCase(data, null, new[] { 2 }, Cut, Resume);
            PushCase(data, null, new[] { 30, 2 }, r => { r.Status = 429; r.Extra = "Retry-After: 100\r\n"; },
                r => r.Status = 503, r => r.Response = data);
            PushCase(data, "download_failed", new[] { 2 }, Cut, r => { Resume(r); r.Extra = "Content-Range: bytes 2-8/9\r\n"; });
            PushCase(data, "download_failed", new[] { 2 }, Cut, r => r.Status = 404);
            PushCase(data, "download_failed", none, r => r.Response = new byte[10]);
            PushCase(data, "download_failed", none, r => { r.Status = 302; r.Extra = "Location: /redirect\r\n"; });
            PushCase(data, "download_failed", none, r => { r.Response = data; r.Extra = "Content-Encoding: gzip\r\n"; });
            using (var cancel = new CancellationTokenSource())
            {
                Loopback(api => {
                    TryParsePush(Push("sample.txt", data.Length, Hash(data)), out var interrupted);
                    var stopped = FileTransferJob.RunPush(interrupted, 7, api, cancel.Token, new Clock());
                    check(stopped.Output == Failure("timed_out") && !File.Exists(dest) && !Directory.GetFiles(staging, "*.part").Any(),
                        "cancelling an in-flight HTTP request leaves no part or publication");
                }, r => { cancel.Cancel(); r.Drop = true; });
            }
            PushCase(data, "hash_mismatch", none, r => r.Status = 410);
            PushCase(data, "hash_mismatch", new[] { 2 }, Cut, r => { Resume(r); r.Response[0] ^= 1; },
                r => { check(!r.Headers.Contains("Range:"), "hash retry starts at zero"); r.Response = new byte[9]; });

            string source = Path.Combine(root.FullName, "Upload.bin");
            void PullCase(byte[] expected, string reason, int[] waits, params Action<Exchange>[] steps)
            {
                var clock = new Clock();
                File.WriteAllBytes(source, expected);
                Loopback(api => {
                    TryParsePull(Pull(Path.Combine(root.FullName, "UPLOAD.bin")), out var request);
                    var result = FileTransferJob.RunPull(request, 8, api, CancellationToken.None, clock);
                    check(result.Success == (reason == null) && result.Output == (reason == null
                        ? SuccessPull(expected.Length, Hash(expected), "UPLOAD.bin") : Failure(reason)),
                        "pull result and requested casing " + (reason ?? "done"));
                    check(clock.Waits.SequenceEqual(waits), "pull backoff");
                }, steps);
            }
            Action<Exchange> Committed(long bytes) => r => r.Reply("{\"ok\":true,\"bytes\":" + bytes + "}");
            Action<Exchange> Seal(byte[] bytes) => r => {
                check(r.Body.Length == 0 && r.Headers.Contains("&offset=" + bytes.Length + "&final=1&sha256=" + Hash(bytes)
                    + "&bytes=" + bytes.Length + " "), "seal hashes each chunk once");
                Committed(bytes.Length)(r);
            };
            PullCase(data, null, none, Committed(9), Seal(data));
            PullCase(empty, null, none, Seal(empty));
            PullCase(data, null, new[] { 2 }, r => { r.Drop = true; File.WriteAllText(source, "otherfile"); },
                r => { check(r.Body.SequenceEqual(data), "lost reply resends original buffer"); r.Status = 409;
                    r.Reply("{\"ok\":false,\"bytes\":9}"); }, Seal(data));
            PullCase(data, null, new[] { 2 }, r => { r.Status = 409; r.Reply("{\"ok\":false,\"bytes\":0}"); },
                Committed(9), Seal(data));
            PullCase(data, "upload_failed", none, r => { r.Status = 409; r.Reply("{\"ok\":false,\"bytes\":8}"); });
            PullCase(data, "upload_failed", none, r => { r.Status = 409; r.Reply("{\"ok\":false,\"bytes\":\"9\"}"); });
            PullCase(data, "upload_failed", none, r => r.Reply("{\"ok\":true,\"bytes\":8}"));
            PullCase(data, null, new[] { 1 }, r => { r.Status = 429; r.Extra = "Retry-After: 0\r\n"; }, Committed(9), Seal(data));
            PullCase(data, "hash_mismatch", none, Committed(9), r => r.Status = 410);
            PullCase(new byte[ChunkBytes * 3 + 1], "upload_failed", none, Committed(ChunkBytes),
                Committed(ChunkBytes * 2), Committed(ChunkBytes * 3), r => r.Status = 404);
            var stall = new Clock();
            var throttled = new Delivery { Throttled = true };
            TryParsePush(Push("sample.txt", data.Length, Hash(data)), out var slow);
            var timeout = FileTransferJob.RunPush(slow, 27, throttled, CancellationToken.None, stall);
            check(timeout.Output == Failure("timed_out") && stall.Elapsed == TimeSpan.FromMinutes(20)
                && !Directory.GetFiles(staging, "*.part").Any(), "rate limits cannot renew the progress deadline");
            using (var resume = new ManualResetEventSlim())
            using (var saving = new ManualResetEventSlim())
            {
                var api = new Delivery();
                TryParsePush(Push("sample.txt", api.Bytes.Length, Hash(api.Bytes)), out var pending);
                var timer = Stopwatch.StartNew();
                var push = Task.Run(() => FileTransferJob.RunPush(pending, 28, api, default, new Clock(),
                    (identity, output) => { saving.Set(); resume.Wait(5000); }, TimeSpan.FromMilliseconds(300)));
                try { check(saving.Wait(2000) && !push.Wait(1300), "timeout waits for the publication save to end"); }
                finally { resume.Set(); }
                var result = push.GetAwaiter().GetResult();
                check(result.Reason == "timed_out" && timer.ElapsedMilliseconds < 3000, "blocked local push releases its caller");
                check(!Directory.GetFiles(staging, "*.part").Any(), "no abandoned part when push returns");
                check(SpinWait.SpinUntil(() => !Directory.GetFiles(staging, "*.part").Any(), 3000) && !File.Exists(dest),
                    "a late push cannot publish");
            }
            using (var cancel = new CancellationTokenSource())
            {
                var api = new Delivery();
                TryParsePush(Push("sample.txt", api.Bytes.Length, Hash(api.Bytes)), out var request);
                File.WriteAllText(dest, "old");
                var result = FileTransferJob.RunPush(request, 29, api, cancel.Token, new Clock(),
                    afterRename: () => { cancel.Cancel(); Thread.Sleep(900); });
                check(result.Success && File.ReadAllBytes(dest).SequenceEqual(api.Bytes)
                    && FileTransferFolder.DeletePublished(result.Published), "cancellation after rename preserves success and receipt");
            }
            using (var cancel = new CancellationTokenSource())
            {
                int interrupts = 0;
                using (var watch = new FileTransferSource.PushWatchdog(cancel.Token, () => Interlocked.Increment(ref interrupts)))
                {
                    watch.Enable(false);
                    cancel.Cancel();
                    Thread.Sleep(300);
                    check(Volatile.Read(ref interrupts) == 0, "a state save cannot receive native cancellation");
                    watch.Enable(true);
                    check(SpinWait.SpinUntil(() => Volatile.Read(ref interrupts) >= 2, 2000), "repeat native cancellation until work ends");
                    watch.Enable(false);
                    int stopped = interrupts;
                    Thread.Sleep(300);
                    check(interrupts == stopped, "native cancellation stops at publication");
                }
            }
            using (var progress = new FileTransferJob.Progress(new Clock(), default, TimeSpan.FromMilliseconds(600)))
            {
                progress.Local();
                Thread.Sleep(350);
                progress.Local();
                Thread.Sleep(350);
                check(!progress.Token.IsCancellationRequested && progress.Token.WaitHandle.WaitOne(1000),
                    "each local step gets its own deadline");
            }
        }

        internal sealed class Delivery : ITransferApi
        {
            internal int Status = 200;
            internal bool Block;
            internal bool Throttled;
            internal Action Downloaded;
            internal readonly ManualResetEventSlim Entered = new ManualResetEventSlim();
            internal readonly Dictionary<int, string> Results = new Dictionary<int, string>();
            internal readonly byte[] Bytes = Encoding.UTF8.GetBytes("synthetic content");
            internal int Posts;
            public ContentResponse OpenTransferContent(int job, long offset, CancellationToken stop)
            {
                if (Throttled) return new ContentResponse { Status = 429, RetryAfter = 30 };
                if (Block)
                {
                    Entered.Set();
                    stop.WaitHandle.WaitOne(10000);
                    stop.ThrowIfCancellationRequested();
                }
                Downloaded?.Invoke();
                return new ContentResponse { Status = 200, Stream = new MemoryStream(Bytes), Length = Bytes.Length };
            }
            public UploadReply PostTransferChunk(int job, long offset, byte[] buffer, int count, CancellationToken stop) =>
                throw new InvalidOperationException();
            public UploadReply PostTransferFinal(int job, long bytes, string sha, CancellationToken stop) =>
                throw new InvalidOperationException();
            public int PostTransferResult(int job, bool ok, string output, CancellationToken stop)
            {
                lock (Results)
                {
                    Posts++;
                    Results[job] = output;
                    if (Status == 0) throw new WebException();
                    return Status;
                }
            }
        }

        private static void Lifecycle(Action<bool, string> check, DirectoryInfo root)
        {
            var logs = new List<string>();
            var oldLog = Log.SinkForTests;
            Log.SinkForTests = (level, message) => { lock (logs) logs.Add(message); };
            var api = new Delivery();
            var worker = new Worker();
            var state = new AgentState();
            const string name = "lifecycle.bin";
            var path = Path.Combine(root.FullName, @"Milepost\Transfers", name);
            var stage = Path.Combine(root.FullName, @"8WestIT\Agent\transfers-incoming");
            var sha = Hash(api.Bytes);
            var payload = Push(name, api.Bytes.Length, sha);
            void Begin(int id) => FileTransfers.Begin(id, "file_push", payload, state, () => api);
            void Wait() { if (!FileTransfers.WaitForIdle(5000)) throw new Exception("transfer did not finish"); }
            try
            {
                foreach (var type in new[] { "file_pull", "file_push" })
                {
                    File.WriteAllText(Path.Combine(stage, "orphan.part"), "abandoned");
                    state.FileTransfers.Add(new ActiveFileTransfer { JobId = 9, Type = type });
                    state.Save();
                    state = AgentState.Load();
                    FileTransfers.StartupRecover(state, () => api);
                    Wait();
                    check(api.Results[9] == Failure(type == "file_push" ? "download_failed" : "upload_failed")
                        && AgentState.Load().FileTransfers.Count == 0 && !Directory.GetFiles(stage, "*.part").Any(),
                        "startup closes interrupted work and purges parts");
                }
                api.Block = true;
                JobRunner.ExecGate.Wait();
                try
                {
                    Loopback(client => {
                        const BindingFlags fields = BindingFlags.Instance | BindingFlags.NonPublic;
                        typeof(Worker).GetField("_state", fields).SetValue(worker, state);
                        typeof(Worker).GetField("_api", fields).SetValue(worker, client);
                        worker.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks { TransferApi = () => api });
                        var drain = Task.Run(() => typeof(Worker).GetMethod("DrainJobs", fields).Invoke(worker, null));
                        check(drain.Wait(3000) && api.Entered.Wait(3000) && state.HasSeenJob(10)
                            && AgentState.Load().FileTransfers.Single().JobId == 10, "poll returns while blocked without the execution gate");
                    }, r => r.Reply(Json.Serialize(new { job = new { id = 10, job_type = "file_push", payload } })),
                        r => r.Reply("{\"job\":null}"));
                }
                finally { JobRunner.ExecGate.Release(); }
                api.Block = false;
                api.Status = 404;
                Begin(11);
                Wait();
                check(api.Results[10] == Failure("timed_out") && api.Results[11] == SuccessPush(api.Bytes.Length, sha, name)
                    && !File.Exists(path), "second job cancels its predecessor and a 404 removes only its own publication");
                api.Entered.Reset();
                api.Block = true;
                int before = api.Posts;
                Begin(12);
                check(api.Entered.Wait(3000), "stop fixture entered download");
                FileTransfers.Stop();
                Wait();
                check(api.Posts == before + 1 && api.Results[12] == Failure("timed_out") && !Directory.GetFiles(stage, "*.part").Any(),
                    "stop cleans up and makes one failure post");
                FileTransfers.StartupRecover(state, () => api);
                Wait();
                api.Block = false;
                api.Status = 0;
                Begin(13);
                Wait();
                state = AgentState.Load();
                check(state.FileTransfers.Single().Published.Name == name && state.ResultOutbox.Count == 0 && File.Exists(path),
                    "lost success persists the identity and bypasses the shared outbox");
                api.Status = 503;
                FileTransfers.StartupRecover(state, () => api);
                Wait();
                check(File.Exists(path) && AgentState.Load().FileTransfers.Single().PendingOutput == api.Results[13],
                    "5xx retains the published file and original receipt");
                api.Status = 410;
                FileTransfers.RetryPendingResult(state, () => api);
                Wait();
                check(!File.Exists(path) && AgentState.Load().FileTransfers.Count == 0, "late 410 uses persisted volume and id");
                api.Status = 503;
                Begin(14);
                Wait();
                File.Move(path, path + ".prior");
                File.WriteAllText(path, "replacement");
                api.Status = 404;
                state = AgentState.Load();
                FileTransfers.StartupRecover(state, () => api);
                Wait();
                check(File.ReadAllText(path) == "replacement" && state.FileTransfers.Count == 0, "restart keeps replacement on 404");
                api.Status = 403;
                Begin(15);
                Wait();
                check(File.Exists(path) && state.FileTransfers.Count == 0, "other terminal statuses do not remove published files");
                api.Status = 503;
                Begin(16);
                Wait();
                api.Status = 200;
                Begin(17);
                Wait();
                check(state.FileTransfers.Single().JobId == 16, "a new job preserves an older pending receipt");
                FileTransfers.RetryPendingResult(state, () => api);
                Wait();
                check(state.FileTransfers.Count == 0 && File.Exists(path) && state.ResultOutbox.Count == 0,
                    "successful replay clears only the pending marker");
                FileTransfers.Begin(18, "file_push", Push("a", MaxBytes + 1, sha), state, () => api);
                Wait();
                FileTransfers.Begin(19, "file_pull", Pull(@"C:\.ssh\file"), state, () => api);
                Wait();
                check(api.Results[18] == Failure("too_large") && api.Results[19] == Failure("protected_path"),
                    "payload refusal reports the closed reason before file access");
                var storage = AgentState.StorageDirectoryOverrideForTests;
                api.Entered.Reset();
                api.Block = true;
                try
                {
                    AgentState.StorageDirectoryOverrideForTests = path;
                    Begin(20);
                    Wait();
                    check(!api.Entered.IsSet && api.Results[20] == Failure("write_failed"),
                        "an unpersisted marker cannot start byte transfer");
                }
                finally { AgentState.StorageDirectoryOverrideForTests = storage; }
                api.Block = false;
                File.WriteAllText(path, "prior contents");
                api.Downloaded = () => AgentState.StorageDirectoryOverrideForTests = path;
                try
                {
                    Begin(21);
                    Wait();
                    check(api.Results[21] == Failure("write_failed") && File.ReadAllText(path) == "prior contents"
                        && !Directory.GetFiles(stage, "*.part").Any(), "failure to persist the publication identity preserves the old file");
                }
                finally { AgentState.StorageDirectoryOverrideForTests = storage; api.Downloaded = null; }
                api.Status = 503;
                Begin(22);
                Wait();
                state = AgentState.Load();
                state.FileTransfers.Single().Publishing = true;
                state.Save();
                api.Status = 200;
                state = AgentState.Load();
                FileTransfers.StartupRecover(state, () => api);
                Wait();
                check(api.Results[22] == SuccessPush(api.Bytes.Length, sha, name) && File.Exists(path),
                    "restart after rename confirms the prepared identity and replays success");
                api.Status = 503;
                Begin(23);
                Wait();
                state = AgentState.Load();
                state.FileTransfers.Single().Publishing = true;
                state.Save();
                File.Move(path, path + ".unpublished");
                File.WriteAllText(path, "different identity");
                api.Status = 404;
                state = AgentState.Load();
                FileTransfers.StartupRecover(state, () => api);
                Wait();
                check(api.Results[23] == Failure("download_failed") && File.ReadAllText(path) == "different identity",
                    "restart before rename cannot claim or delete another file");
                api.Status = 408;
                Begin(24);
                Wait();
                check(state.FileTransfers.Count == 1 && File.Exists(path), "408 keeps a pending success");
                var now = DateTime.UtcNow.Ticks;
                state.FileTransfers.Single().CreatedUtcTicks = DateTime.UtcNow.AddHours(1).Ticks;
                api.Status = 429;
                FileTransfers.RetryPendingResult(state, () => api);
                Wait();
                check(state.FileTransfers.Count == 1 && File.Exists(path), "429 keeps a pending success");
                check(AgentState.Load().FileTransfers.Any(m => m.CreatedUtcTicks >= now && m.CreatedUtcTicks <= DateTime.UtcNow.Ticks),
                    "clock rollback re-dates and persists a future receipt");
                api.Status = 407;
                FileTransfers.RetryPendingResult(state, () => api);
                Wait();
                check(state.FileTransfers.Count == 0 && File.Exists(path), "407 stops without deletion");
                api.Status = 503;
                Begin(25);
                Wait();
                state = AgentState.Load();
                state.FileTransfers.Single().Publishing = true;
                state.Save();
                before = api.Posts;
                using (EightWest.Endpoint.ModuleImage.OpenEntry(Path.GetDirectoryName(path), true, 1, 0))
                {
                    FileTransfers.StartupRecover(state, () => api);
                    Wait();
                    check(AgentState.Load().FileTransfers.Single().Publishing && api.Posts == before,
                        "an inaccessible publication remains unconfirmed across restart");
                }
                using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    api.Status = 410;
                    FileTransfers.RetryPendingResult(state, () => api);
                    Wait();
                    check(File.Exists(path) && AgentState.Load().FileTransfers.Single().DeleteStatus == 410
                        && api.Results[25] == SuccessPush(api.Bytes.Length, sha, name), "busy deletion stays pending");
                }
                state = AgentState.Load();
                before = api.Posts;
                using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    FileTransfers.StartupRecover(state, () => api);
                    Wait();
                }
                check(!File.Exists(path) && api.Posts == before && state.FileTransfers.Count == 0,
                    "restart retries only deletion while a delete-sharing reader is open");
                foreach (bool sameSize in new[] { true, false })
                {
                    api.Status = 503;
                    Begin(sameSize ? 35 : 36);
                    Wait();
                    using (File.OpenRead(path))
                    {
                        api.Status = 404;
                        FileTransfers.RetryPendingResult(state, () => api);
                        Wait();
                    }
                    var time = File.GetLastWriteTimeUtc(path);
                    if (sameSize) File.WriteAllBytes(path, new byte[api.Bytes.Length]);
                    else File.AppendAllText(path, "edit");
                    File.SetLastWriteTimeUtc(path, sameSize ? time.AddSeconds(5) : time);
                    state = AgentState.Load();
                    int prior = logs.Count;
                    FileTransfers.StartupRecover(state, () => api);
                    Wait();
                    check(File.Exists(path) && state.FileTransfers.Count == 0
                        && logs.Skip(prior).Count(l => l.Contains("modified")) == 1,
                        sameSize ? "delayed deletion preserves a same-size edit" : "delayed deletion preserves a size-only edit");
                }
                api.Status = 503;
                for (int id = 26; id <= 34; id++) { Begin(id); Wait(); }
                check(AgentState.Load().FileTransfers.Select(m => m.JobId).SequenceEqual(Enumerable.Range(27, 8))
                    && File.Exists(path), "only eight newest markers survive");
                state.FileTransfers.Last().DeleteStatus = 404;
                state.FileTransfers.Last().CreatedUtcTicks = DateTime.UtcNow.AddDays(-3).Ticks;
                state.Save();
                state = AgentState.Load();
                before = api.Posts;
                FileTransfers.StartupRecover(state, () => api);
                Wait();
                check(api.Posts == before + 7 && AgentState.Load().FileTransfers.Count == 7 && File.Exists(path),
                    "three-day cleanup expiry never deletes the publication");
                foreach (var marker in state.FileTransfers) marker.CreatedUtcTicks = DateTime.UtcNow.AddDays(-4).Ticks;
                FileTransfers.RetryPendingResult(state, () => api);
                Wait();
                check(AgentState.Load().FileTransfers.Count == 0 && logs.Count(l => l.Contains("marker dropped")) == 9,
                    "heartbeat expires old markers and logs each eviction once");
                using (var started = new ManualResetEventSlim())
                using (var resume = new ManualResetEventSlim())
                {
                    api.Status = 200;
                    before = api.Posts;
                    api.Downloaded = () => { started.Set(); resume.Wait(5000); };
                    try
                    {
                        Begin(37);
                        check(started.Wait(2000), "first push owns the slot");
                        Begin(38);
                        check(!FileTransfers.WaitForIdle(1200) && api.Posts == before
                            && AgentState.Load().FileTransfers.Count(m => m.PendingOutput == null) == 2,
                            "superseding job cannot report or overtake blocked push work");
                    }
                    finally { resume.Set(); Wait(); api.Downloaded = null; }
                    check(api.Posts == before + 2 && api.Results[37] == Failure("timed_out")
                        && api.Results[38] == SuccessPush(api.Bytes.Length, sha, name) && state.FileTransfers.Count == 0,
                        "one final result per push after cancellation and release");
                }
                check(logs.Count > 0 && logs.All(line => !line.Contains(root.FullName) && !line.Contains(name)
                    && !line.Contains(sha) && !line.Contains("synthetic content") && !line.Contains(SendDir)),
                    "no name, path, digest or content in logs");
            }
            finally { FileTransfers.Stop(); Wait(); worker.ResetRuntimeTestHooksForTests(); Log.SinkForTests = oldLog; }
        }

        private static void Fixture(Action<bool, string> check)
        {
            var path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
                @"..\..\..\..\..\portal\tests\fixtures\file_transfer_paths.json");
            if (!File.Exists(path)) { check(false, "shared portal file transfer fixture is present"); return; }
            var data = Json.DeserializeObject(File.ReadAllText(path)) as Dictionary<string, object>;
            check((int)data["v"] == 1, "shared fixture version");
            foreach (var key in new[] { "names", "paths", "final_paths" })
            {
                var rows = (object[])data[key];
                check(rows.Length > 0, "shared cases present for " + key);
                foreach (Dictionary<string, object> row in rows)
                {
                    if (key == "names")
                        check(CleanName((string)row["in"], (bool)row["complete"]) == (string)row["out"], "shared name");
                    else
                    {
                        var p = (string)row["path"];
                        if (key == "final_paths") check(IsCredentialStore(p) == (bool)row["protected"], "shared resolved path");
                        else check((!IsPullPath(p) ? "format" : IsCredentialStore(p) ? "protected" : "ok")
                            == (string)row["verdict"], "shared requested path");
                    }
                }
            }
        }
    }
}
