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
    }

    internal static class FileTransferFolder
    {
        private const uint Delete = 0x10000, ReadAttributes = 0x80;
        private static readonly WindowsFileProbe Probe = new WindowsFileProbe();
        private static readonly byte[] Zone = Encoding.ASCII.GetBytes("[ZoneTransfer]\r\nZoneId=3\r\n");

        private static string Root
        {
            get
            {
                if (RootDirectoryOverrideForTests != null) return RootDirectoryOverrideForTests;
                var root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (AgentState.StorageDirectoryOverrideForTests != null
                    || !string.Equals(root, @"C:\ProgramData", StringComparison.OrdinalIgnoreCase))
                    throw new FileTransferRefused("write_failed");
                return root;
            }
        }

        private static ManagedDirectoryChain Prepare(params string[] order)
        {
            try { return SecureManagedDirectoryChain(order); }
            catch (Exception e) { throw WriteError(e); }
        }

        internal static ManagedDirectoryChain PrepareSendDirectory()
        {
            var parent = Path.Combine(Root, "Milepost");
            return Prepare(parent, Path.Combine(parent, "Transfers"));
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
            foreach (var path in Directory.EnumerateFiles(staging, "*.part"))
            {
                if (!path.EndsWith(".part", StringComparison.OrdinalIgnoreCase)) continue;
                using (var file = OpenFile(path, Delete | ReadAttributes, FileShare.None, FileMode.Open, OpenReparsePoint | OpenNoRecall))
                {
                    try { RequireRegular(file, path); }
                    catch (FileTransferRefused) { continue; }
                    Discard(file);
                }
            }
        }

        internal static void Discard(SafeFileHandle file)
        {
            if (!SetFileInformationByHandle(file, 4, BitConverter.GetBytes(1), sizeof(int)))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        internal static bool DeletePublished(PublishedFile receipt) => MatchPublished(receipt, true);

        internal static bool MatchPublished(PublishedFile receipt, bool delete = false)
        {
            if (receipt == null || receipt.Name == null || FileTransferRules.CleanName(receipt.Name, true) != receipt.Name)
                return false;
            using (var send = PrepareSendDirectory())
            {
                var path = Path.Combine(send.Path, receipt.Name);
                using (var file = OpenFile(path, delete ? Delete | ReadAttributes : ReadAttributes,
                    FileShare.None, FileMode.Open, OpenReparsePoint | OpenNoRecall))
                {
                    var info = RequireRegular(file, path);
                    if (info.FileId != receipt.FileId || info.Volume != receipt.Volume) return false;
                    if (delete) Discard(file);
                    return true;
                }
            }
        }

        internal static PublishedFile Publish(FileStream part, ManagedDirectoryChain send, string name,
            Action<PublishedFile> beforeRename = null)
        {
            if (name == null || FileTransferRules.CleanName(name, true) != name) throw new FileTransferRefused("write_failed");
            var path = Path.Combine(send.Path, name);
            SafeFileHandle old = null;
            try
            {
                var staged = Probe.Inspect(part.SafeFileHandle);
                if (!staged.Disk || staged.Links != 1 || staged.FinalPath == null || staged.FileId == 0)
                    throw new FileTransferRefused("write_failed");
                var identity = new PublishedFile { Name = name, Volume = staged.Volume, FileId = staged.FileId };
                beforeRename?.Invoke(identity);
                send.Verify();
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
                const int fileRenameInfo = 3, fileRenameInfoEx = 22;
                if (old != null) rename[0] = 3; // REPLACE_IF_EXISTS | POSIX_SEMANTICS
                BitConverter.GetBytes(bytes.Length).CopyTo(rename, lengthOffset);
                bytes.CopyTo(rename, nameOffset);
                if (!SetFileInformationByHandle(part.SafeFileHandle, old == null ? fileRenameInfo : fileRenameInfoEx, rename, rename.Length))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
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
