using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using static EightWest.Agent.ProtectedRuntimeStaging;
using static EightWest.Agent.WindowsFileProbe;

namespace EightWest.Agent
{
    public sealed class PublishedFile
    {
        public string Name { get; set; }
        public uint Volume { get; set; }
        public long FileId { get; set; }
        public long Length { get; set; }
        public long LastWrite { get; set; }
    }

    internal static class FileTransferFolder
    {
        private const uint Delete = 0x10000, ReadAttributes = 0x80;
        private static readonly WindowsFileProbe Probe = new WindowsFileProbe();
        private static readonly byte[] Zone = Encoding.ASCII.GetBytes("[ZoneTransfer]\r\nZoneId=3\r\n");

        internal static bool IsStandardRoot(string root) =>
            string.Equals(root, @"C:\ProgramData", StringComparison.OrdinalIgnoreCase);

        private static string Root
        {
            get
            {
                if (RootDirectoryOverrideForTests != null) return RootDirectoryOverrideForTests;
                var root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (AgentState.StorageDirectoryOverrideForTests != null || !IsStandardRoot(root))
                    throw new FileTransferRefused("write_failed");
                return root;
            }
        }

        private static ManagedDirectoryChain Prepare(params string[] order)
        {
            try { return SecureManagedDirectoryChain(order); }
            catch (Exception e) { throw WriteError(e); }
        }

        internal static ManagedDirectoryChain PrepareSendDirectory(AgentState state = null, Action beforeSave = null)
        {
            var parent = Path.Combine(Root, "Milepost");
            var send = Prepare(parent, Path.Combine(parent, "Transfers"));
            try
            {
                var id = send.Identity;
                if (state != null && id.Volume != 0 && id.FileId != 0)
                {
                    if (send.Created) beforeSave?.Invoke();
                    lock (AgentState.FileGate)
                    {
                        if (send.Created)
                        {
                            state.TransferDirectoryVolume = id.Volume;
                            state.TransferDirectoryFileId = id.FileId;
                            try { state.Save(); }
                            catch { state.TransferDirectoryVolume = 0; state.TransferDirectoryFileId = 0; throw; }
                        }
                        if (state.TransferDirectoryVolume == id.Volume && state.TransferDirectoryFileId == id.FileId) return send;
                    }
                }
                send.RequireManagedFiles();
                return send;
            }
            catch (Exception e) { send.Dispose(); throw WriteError(e); }
        }

        // FILE_OPEN_IF reports creation on the very handle we inspect and hold.
        internal static SafeFileHandle OpenDirectory(string path, byte[] policy, out bool created)
        {
            string full = @"\??\" + path;
            var name = new UnicodeString { Length = checked((ushort)(full.Length * 2)), Maximum = checked((ushort)(full.Length * 2 + 2)) };
            var attributes = new ObjectAttributes { Length = Marshal.SizeOf(typeof(ObjectAttributes)), Attributes = 0x40 };
            try
            {
                name.Buffer = Marshal.StringToHGlobalUni(full);
                attributes.Name = Marshal.AllocHGlobal(Marshal.SizeOf(name));
                Marshal.StructureToPtr(name, attributes.Name, false);
                attributes.Security = Marshal.AllocHGlobal(policy.Length);
                Marshal.Copy(policy, 0, attributes.Security, policy.Length);
                int status = NtCreateFile(out var handle, 0x120081, ref attributes, out var result, IntPtr.Zero,
                    0, FileShare.ReadWrite, 3, OpenReparsePoint | 0x21, IntPtr.Zero, 0);
                created = result.Information == (IntPtr)2;
                if (status == 0 && !handle.IsInvalid && (created || result.Information == (IntPtr)1)) return handle;
                handle.Dispose();
                throw new FileTransferRefused("write_failed", status);
            }
            finally
            {
                Marshal.FreeHGlobal(attributes.Security);
                Marshal.FreeHGlobal(attributes.Name);
                Marshal.FreeHGlobal(name.Buffer);
            }
        }

        internal static ManagedDirectoryChain PrepareStaging()
        {
            var order = ManagedDirectoryOrder(Root);
            return Prepare(order[0], order[1], Path.Combine(order[1], "transfers-incoming"));
        }

        internal static FileTransferRefused WriteError(Exception error)
        {
            int code = error is Win32Exception native ? native.NativeErrorCode : error.HResult & 0xffff;
            return new FileTransferRefused(code == 112 || code == 39 ? "no_space" : "write_failed", code);
        }

        internal static bool HasSpace(long bytes) =>
            new DriveInfo(Path.GetPathRoot(Root)).AvailableFreeSpace >= bytes + 256L * 1024 * 1024;

        internal static FileStream CreatePart(string staging, int jobId)
        {
            var path = Path.Combine(staging, jobId + "-" + Guid.NewGuid().ToString("N") + ".part");
            var handle = OpenFile(path, 0xc0000000 | Delete, FileShare.None, FileMode.CreateNew, OpenReparsePoint);
            try
            {
                RequireRegular(handle, path);
                return new FileStream(handle, FileAccess.ReadWrite);
            }
            catch
            {
                try { Discard(handle); }
                finally { handle.Dispose(); }
                throw;
            }
        }

        private static FileFacts RequireRegular(SafeFileHandle file, string path)
        {
            var info = Probe.Inspect(file);
            if (!info.Disk || (info.Attributes & 0x441450) != 0 || info.Links != 1
                || !string.Equals(info.FinalPath, path, StringComparison.OrdinalIgnoreCase))
                throw new FileTransferRefused("write_failed");
            return info;
        }

        internal static void PurgeStaging()
        {
            if (!Directory.Exists(Path.Combine(ManagedDirectoryOrder(Root)[1], "transfers-incoming"))) return;
            using (var stage = PrepareStaging()) PurgeStaging(stage.Path);
        }

        internal static void PurgeStaging(string staging)
        {
            string[] paths;
            try { paths = Directory.GetFiles(staging, "*.part"); }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException) { return; }
            foreach (var path in paths)
            {
                if (!path.EndsWith(".part", StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    using (var file = OpenFile(path, Delete | ReadAttributes, FileShare.None, FileMode.Open, OpenReparsePoint | OpenNoRecall))
                    {
                        RequireRegular(file, path);
                        Discard(file);
                    }
                }
                catch (Exception e) when (e is Win32Exception || e is FileTransferRefused)
                { Log.Warn("File transfer staging cleanup skipped a part."); }
            }
        }

        internal static void Discard(SafeFileHandle file)
        {
            if (!SetFileInformationByHandle(file, 4, BitConverter.GetBytes(1), sizeof(int)))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        internal static bool DeletePublished(PublishedFile receipt, Func<bool> pending = null, Action modified = null,
            AgentState state = null) => MatchPublished(receipt, pending ?? (() => true), modified, state);

        internal static bool MatchPublished(PublishedFile receipt, Func<bool> delete = null, Action modified = null,
            AgentState state = null)
        {
            if (receipt == null || receipt.FileId == 0 || receipt.Name == null
                || FileTransferRules.CleanName(receipt.Name, true) != receipt.Name)
                return false;
            using (var send = PrepareSendDirectory(state))
            {
                var path = Path.Combine(send.Path, receipt.Name);
                SafeFileHandle opened;
                try
                {
                    opened = OpenFile(path, delete != null ? Delete | ReadAttributes : ReadAttributes,
                        FileShare.Read | FileShare.Delete, FileMode.Open, OpenReparsePoint | OpenNoRecall);
                }
                catch (Win32Exception e) when (e.NativeErrorCode == 2) { return false; }
                using (var file = opened)
                {
                    var info = RequireRegular(file, path);
                    if (info.FileId != receipt.FileId || info.Volume != receipt.Volume) return false;
                    if (delete != null)
                    {
                        if (receipt.LastWrite <= 0 || info.LastWrite != receipt.LastWrite || info.Length != receipt.Length)
                        {
                            modified?.Invoke();
                            return false;
                        }
                        if (!delete()) return false;
                        Discard(file);
                    }
                    return true;
                }
            }
        }

        private static int TryPosixReplace(SafeFileHandle file, byte[] rename) =>
            SetFileInformationByHandle(file, 22, rename, rename.Length) ? 0 : Marshal.GetLastWin32Error();

        internal static PublishedFile Publish(FileStream part, ManagedDirectoryChain send, string name,
            Action<PublishedFile> beforeRename = null, Func<SafeFileHandle, byte[], int> tryPosix = null,
            Action check = null, Action renamed = null)
        {
            if (name == null || FileTransferRules.CleanName(name, true) != name) throw new FileTransferRefused("write_failed");
            var path = Path.Combine(send.Path, name);
            SafeFileHandle old = null;
            try
            {
                var staged = Probe.Inspect(part.SafeFileHandle);
                if (!staged.Disk || staged.Links != 1 || staged.FinalPath == null || staged.FileId == 0)
                    throw new FileTransferRefused("write_failed");
                var identity = new PublishedFile {
                    Name = name, Volume = staged.Volume, FileId = staged.FileId, Length = staged.Length, LastWrite = staged.LastWrite
                };
                beforeRename?.Invoke(identity);
                check?.Invoke();
                send.Verify();
                check?.Invoke();
                try
                {
                    old = OpenFile(path, Delete | ReadAttributes, FileShare.Read | FileShare.Delete,
                        FileMode.Open, OpenReparsePoint | OpenNoRecall);
                }
                catch (Win32Exception e) when (e.NativeErrorCode == 2) { }
                if (old != null) RequireRegular(old, path);
                var bytes = Encoding.Unicode.GetBytes(path);
                int lengthOffset = 2 * IntPtr.Size, nameOffset = lengthOffset + sizeof(int);
                var rename = new byte[nameOffset + bytes.Length + 2];
                // FileRenameInfoEx permits atomic replacement while the inspected target is still open.
                BitConverter.GetBytes(bytes.Length).CopyTo(rename, lengthOffset);
                bytes.CopyTo(rename, nameOffset);
                if (old != null)
                {
                    rename[0] = 3; // REPLACE_IF_EXISTS | POSIX_SEMANTICS
                    check?.Invoke();
                    int error = (tryPosix ?? TryPosixReplace)(part.SafeFileHandle, rename);
                    if (error != 0)
                    {
                        if (error != 1 && error != 50 && error != 87) throw new Win32Exception(error);
                        old.Dispose();
                        old = null;
                        check?.Invoke();
                        send.Verify();
                        rename[0] = 1;
                    }
                }
                if (old == null)
                {
                    check?.Invoke();
                    if (!SetFileInformationByHandle(part.SafeFileHandle, 3, rename, rename.Length))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                renamed?.Invoke();
                var info = RequireRegular(part.SafeFileHandle, path);
                if (info.Volume != identity.Volume || info.FileId != identity.FileId)
                    throw new FileTransferRefused("write_failed");
                return identity;
            }
            catch (FileTransferRefused) { throw; }
            catch (Exception e) { throw WriteError(e); }
            finally { old?.Dispose(); }
        }

        // Open the named stream relative to the pinned file, even while the data stream denies sharing.
        internal static void MarkFromInternet(SafeFileHandle part)
        {
            const string stream = ":Zone.Identifier";
            var name = new UnicodeString { Length = (ushort)(stream.Length * 2), Maximum = (ushort)(stream.Length * 2 + 2) };
            bool held = false;
            var attributes = new ObjectAttributes { Length = Marshal.SizeOf(typeof(ObjectAttributes)) };
            try
            {
                part.DangerousAddRef(ref held);
                attributes.Root = part.DangerousGetHandle();
                name.Buffer = Marshal.StringToHGlobalUni(stream);
                attributes.Name = Marshal.AllocHGlobal(Marshal.SizeOf(name));
                Marshal.StructureToPtr(name, attributes.Name, false);
                int status = NtCreateFile(out var handle, 0x100083, ref attributes, out var result, IntPtr.Zero,
                    0, FileShare.Delete, 2, 0x60, IntPtr.Zero, 0);
                using (handle)
                {
                    if (status != 0 || handle.IsInvalid || result.Information != (IntPtr)2)
                        throw new FileTransferRefused("write_failed", status);
                    using (var zone = new FileStream(handle, FileAccess.ReadWrite))
                    {
                        zone.Write(Zone, 0, Zone.Length);
                        zone.Flush(true);
                        zone.Position = 0;
                        foreach (byte b in Zone)
                            if (zone.ReadByte() != b) throw new FileTransferRefused("write_failed");
                        if (zone.ReadByte() != -1) throw new FileTransferRefused("write_failed");
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(attributes.Name);
                Marshal.FreeHGlobal(name.Buffer);
                if (held) part.DangerousRelease();
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct UnicodeString { internal ushort Length, Maximum; internal IntPtr Buffer; }
        [StructLayout(LayoutKind.Sequential)]
        private struct ObjectAttributes
        {
            internal int Length;
            internal IntPtr Root, Name;
            internal int Attributes;
            internal IntPtr Security, Quality;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct IoStatus { internal IntPtr Status, Information; }
        [DllImport("ntdll.dll")]
        private static extern int NtCreateFile(out SafeFileHandle file, uint access, ref ObjectAttributes attributes,
            out IoStatus status, IntPtr size, uint flags, FileShare share, uint disposition, uint options, IntPtr ea, uint length);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind, byte[] data, int length);
    }
}
