using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace EightWest.FronteraLocal
{
    internal sealed class FronteraInstalledImages : IDisposable
    {
        private const string Publisher = "8 West Ventures, LLC";
        private const uint CanReplace = 0x000d0040, CanWrite = 0x00000116;
        private const AccessControlSections Security = AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group;
        private readonly List<IDisposable> held = new List<IDisposable>();
        internal static string Agent => Path.Combine(ProgramFiles(), "8 West IT", "Agent", "EightWestAgent.exe");
        internal static string Companion => Path.Combine(Path.GetDirectoryName(Agent), "Westy", "WestyDesktop.exe");
        internal static string Helper => Path.Combine(Path.GetDirectoryName(Agent), "Frontera", "Frontera.exe");

        internal bool StaffMedia { get; private set; }

        internal static FronteraInstalledImages Pin(SafeAccessTokenHandle client)
        {
            var result = new FronteraInstalledImages();
            try
            {
                var agent = Agent;
                var companion = Companion;
                var helper = Helper;
                var agentDirectory = Path.GetDirectoryName(agent);
                var root = Path.GetPathRoot(agentDirectory);
                Require(!string.IsNullOrEmpty(root) && !root.StartsWith(@"\\", StringComparison.Ordinal)
                    && new DriveInfo(root).DriveType == DriveType.Fixed);

                Require(DuplicateToken(client, 1, out var token));
                using (token)
                {
                    var directories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var leaf in new[] { Path.GetDirectoryName(companion), Path.GetDirectoryName(helper) })
                    {
                        var lineage = new Stack<string>();
                        for (var dir = new DirectoryInfo(leaf); dir != null; dir = dir.Parent) lineage.Push(dir.FullName);
                        foreach (var path in lineage)
                        {
                            if (!directories.Add(path)) continue;
                            result.held.Add(Pin(path, true));
                            Require(Protected(Directory.GetAccessControl(path, Security), token,
                                string.Equals(path, root, StringComparison.OrdinalIgnoreCase) ? CanReplace : CanReplace | CanWrite));
                        }
                    }

                    var serviceFile = result.OpenFile(agent, token);
                    var ownFile = result.OpenFile(companion, token);
                    var hostFile = result.OpenFile(helper, token);
                    var leafCertificate = VerifyLeaf(agent, serviceFile);
                    Require(leafCertificate.SequenceEqual(VerifyLeaf(companion, ownFile))
                        && leafCertificate.SequenceEqual(VerifyLeaf(helper, hostFile)));
                    result.StaffMedia = FronteraPanelMarker.MatchesStaffMedia(hostFile);
                    Require(result.StaffMedia || FronteraPanelMarker.Matches(hostFile));
                }
                return result;
            }
            catch { result.Dispose(); throw; }
        }

        internal static bool Match(string actual, string expected)
            => !string.IsNullOrEmpty(actual) && string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);

        private static string ProgramFiles()
        {
            if (!Environment.Is64BitOperatingSystem || Environment.Is64BitProcess)
                return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            // Milepost's MSI always uses ProgramFiles64Folder.
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var version = machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion"))
                return version?.GetValue("ProgramFilesDir") as string
                    ?? throw new InvalidOperationException("The installed Frontera package could not be located.");
        }

        private FileStream OpenFile(string path, SafeAccessTokenHandle token)
        {
            var handle = Pin(path, false);
            try
            {
                Require(Protected(File.GetAccessControl(path, Security), token, CanReplace | CanWrite));
                var file = new FileStream(handle, FileAccess.Read);
                held.Add(file);
                return file;
            }
            catch { handle.Dispose(); throw; }
        }

        private static SafeFileHandle Pin(string path, bool directory)
        {
            const uint openReparsePoint = 0x00200000, directorySemantics = 0x02000000;
            var handle = CreateFile(path, directory ? 0x80u : 0x80000000u, directory ? 3u : 1u, IntPtr.Zero, 3,
                openReparsePoint | (directory ? directorySemantics : 0), IntPtr.Zero);
            try
            {
                Require(!handle.IsInvalid && GetFileInformationByHandle(handle, out var file)
                    && (file.Attributes & (uint)FileAttributes.ReparsePoint) == 0
                    && ((file.Attributes & (uint)FileAttributes.Directory) != 0) == directory
                    && (directory || file.Links == 1));
                var resolved = new StringBuilder(32768);
                var size = GetFinalPathNameByHandle(handle, resolved, (uint)resolved.Capacity, 0);
                Require(size != 0 && size < resolved.Capacity && string.Equals(resolved.ToString(), @"\\?\" + path,
                    StringComparison.OrdinalIgnoreCase));
                return handle;
            }
            catch { handle.Dispose(); throw; }
        }

        private static bool Protected(FileSystemSecurity descriptor, SafeAccessTokenHandle token, uint unsafeAccess)
        {
            var map = new AccessMapping { Read = 0x120089, Write = 0x120116, Execute = 0x1200a0, All = 0x1f01ff };
            var privileges = new byte[256];
            uint size = (uint)privileges.Length;
            return AccessCheck(descriptor.GetSecurityDescriptorBinaryForm(), token, 0x02000000, ref map,
                privileges, ref size, out var access, out var status) && (!status || (access & unsafeAccess) == 0);
        }

        private static byte[] VerifyLeaf(string path, FileStream stream)
        {
            var file = new TrustFile { Size = (uint)Marshal.SizeOf(typeof(TrustFile)), Path = path,
                Handle = stream.SafeFileHandle.DangerousGetHandle() };
            var data = new TrustData { Size = (uint)Marshal.SizeOf(typeof(TrustData)), UI = 2, Revocation = 1, Choice = 1,
                StateAction = 1, Flags = 0x3080, File = Marshal.AllocHGlobal((int)file.Size) };
            Marshal.StructureToPtr(file, data.File, false);
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            try
            {
                Require(WinVerifyTrust(new IntPtr(-1), ref action, ref data) == 0 && data.State != IntPtr.Zero);
                var provider = WTHelperProvDataFromStateData(data.State);
                var signer = provider != IntPtr.Zero ? WTHelperGetProvSignerFromChain(provider, 0, false, 0) : IntPtr.Zero;
                var cert = signer != IntPtr.Zero ? WTHelperGetProvCertFromChain(signer, 0) : IntPtr.Zero;
                Require(cert != IntPtr.Zero);
                var context = Marshal.PtrToStructure<ProviderCertificate>(cert).Context;
                Require(context != IntPtr.Zero);
                using (var leaf = new X509Certificate2(context))
                {
                    Require(leaf.GetNameInfo(X509NameType.SimpleName, false) == Publisher);
                    return leaf.RawData;
                }
            }
            finally
            {
                data.StateAction = 2;
                WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                Marshal.DestroyStructure<TrustFile>(data.File);
                Marshal.FreeHGlobal(data.File);
                GC.KeepAlive(stream);
            }
        }

        private static void Require(bool condition)
        { if (!condition) throw new InvalidOperationException("The installed Frontera package could not be verified."); }

        public void Dispose()
        {
            for (int i = held.Count - 1; i >= 0; i--) held[i].Dispose();
            held.Clear();
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            internal uint Attributes;
            internal uint CreatedLow, CreatedHigh, AccessedLow, AccessedHigh, WrittenLow, WrittenHigh;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        [StructLayout(LayoutKind.Sequential)] private struct AccessMapping { internal uint Read, Write, Execute, All; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TrustFile
        {
            internal uint Size;
            [MarshalAs(UnmanagedType.LPWStr)] internal string Path;
            internal IntPtr Handle, Subject;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct TrustData
        {
            internal uint Size;
            internal IntPtr Policy, Sip;
            internal uint UI, Revocation, Choice;
            internal IntPtr File;
            internal uint StateAction;
            internal IntPtr State, Url;
            internal uint Flags, Context;
            internal IntPtr Signature;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct ProviderCertificate { internal uint Size; internal IntPtr Context; }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint sharing, IntPtr security,
            uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder path, uint capacity, uint options);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DuplicateToken(SafeAccessTokenHandle token, int level, out SafeAccessTokenHandle duplicate);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AccessCheck(byte[] descriptor, SafeAccessTokenHandle token, uint desired, ref AccessMapping map,
            [Out] byte[] privileges, ref uint size, out uint granted, out bool status);
        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);
        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, uint signer, bool counter, uint index);
        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);
    }
}
