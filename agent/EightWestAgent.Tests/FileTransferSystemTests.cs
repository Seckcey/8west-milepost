using System;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using static EightWest.Agent.ProtectedRuntimeStaging;

namespace EightWest.Agent.Tests
{
    internal static class FileTransferSystemTests
    {
        internal static int Run()
        {
            string step = "guard";
            try
            {
                var root = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
                using (var user = WindowsIdentity.GetCurrent())
                    if (!user.IsSystem || RootDirectoryOverrideForTests != null || AgentState.StorageDirectoryOverrideForTests != null
                        || !Regex.IsMatch(Path.GetFileName(root), @"\Awesty-storage-ci-[a-f0-9]{32}\z")
                        || Environment.GetEnvironmentVariable("MILEPOST_DISPOSABLE_TRANSFER_CI") != Path.GetFileName(root)
                        || !FileTransferFolder.IsStandardRoot(Path.GetDirectoryName(root))
                        || !FileTransferFolder.IsStandardRoot(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)))
                        return 2;
                Log.SinkForTests = (level, message) => { };
                step = "fixture security";
                using (var directory = EightWest.Endpoint.ModuleImage.OpenEntry(root, true, 0xe0081, 3))
                {
                    if ((EightWest.Endpoint.ModuleImage.Inspect(directory).Attributes &
                        (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory) return 2;
                    // Fixture setup only. Production never changes an existing directory ACL.
                    var acl = new DirectorySecurity();
                    acl.SetAccessRuleProtection(true, false);
                    acl.SetOwner(new SecurityIdentifier(LocalSystemSid));
                    foreach (var sid in new[] { LocalSystemSid, AdministratorsSid })
                        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl,
                            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                    if (!SetKernelObjectSecurity(directory, 0x80000005, acl.GetSecurityDescriptorBinaryForm()))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    step = "machine directory policy";
                    using (var held = SecureManagedDirectoryChain(new[] { root })) held.Verify();
                    var unmanaged = Directory.CreateDirectory(Path.Combine(root, "unmanaged"));
                    bool refused = false;
                    try { SecureManagedDirectoryChain(new[] { root, unmanaged.FullName }).Dispose(); }
                    catch (InvalidOperationException e) when (e.Message == "managed_directory_untrusted") { refused = true; }
                    if (!refused) return 1;

                    step = "existing file replacement";
                    var parent = Path.Combine(root, "Milepost");
                    using (var stage = SecureManagedDirectoryChain(new[] { root, Path.Combine(root, "incoming") }))
                    using (var send = SecureManagedDirectoryChain(new[] { root, parent, Path.Combine(parent, "Transfers") }))
                    {
                        var path = Path.Combine(send.Path, "sample.bin");
                        File.WriteAllText(path, "prior");
                        send.RequireManagedFiles();
                        using (var part = FileTransferFolder.CreatePart(stage.Path, 1))
                        {
                            part.WriteByte(42);
                            part.Flush(true);
                            FileTransferFolder.MarkFromInternet(part.SafeFileHandle);
                            FileTransferFolder.Publish(part, send, "sample.bin");
                        }
                        var bytes = File.ReadAllBytes(path);
                        if (bytes.Length != 1 || bytes[0] != 42) return 1;
                    }
                    step = "blocked open";
                    BlockedOpen(Path.Combine(root, "blocked.bin"));
                    step = "blocked read";
                    BlockedRead();
                }
                Console.WriteLine("ALL SYSTEM FILE TRANSFER CHECKS PASSED");
                return 0;
            }
            catch (Exception e)
            {
                int code = e is Win32Exception native ? native.NativeErrorCode : e.HResult;
                Console.WriteLine($"SYSTEM file transfer check failed step={step} code={code}");
                return 1;
            }
        }

        private static void RequireAborted(Action action)
        {
            try { action(); }
            catch (FileTransferRefused e) when (e.Reason == "timed_out")
            {
                if (e.Code == 995) return;
                throw new Win32Exception(e.Code);
            }
            throw new InvalidOperationException();
        }

        private static void BlockedRead()
        {
            using (var pipe = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None))
            using (var read = new SafeFileHandle(pipe.ClientSafePipeHandle.DangerousGetHandle(), false))
            {
                var probe = new FileTransferTests.Probe();
                probe.Facts.Length = 1;
                using (var source = new OpenedSource(read, probe.Facts.FinalPath, 1, probe, default))
                    RequireAborted(() => source.Read(new byte[1], 1, 1500));
            }
        }

        private static void BlockedOpen(string path)
        {
            // Leave the level-one oplock break unacknowledged until the conflicting CreateFile aborts.
            using (var file = WindowsFileProbe.OpenFile(path, 0xc0000000, FileShare.ReadWrite | FileShare.Delete,
                FileMode.CreateNew, 0x40000000))
            using (var signal = new ManualResetEvent(false))
            {
                var block = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeOverlapped)));
                try
                {
                    Marshal.StructureToPtr(new NativeOverlapped { EventHandle = signal.SafeWaitHandle.DangerousGetHandle() }, block, false);
                    if (DeviceIoControl(file, 0x90000, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, block))
                        throw new InvalidOperationException();
                    int error = Marshal.GetLastWin32Error();
                    if (error != 997) throw new Win32Exception(error);
                    try
                    {
                        RequireAborted(() => FileTransferSource.Open(path, 1, new WindowsFileProbe(),
                            TimeSpan.FromSeconds(2)).Dispose());
                        if (!signal.WaitOne(0)) throw new InvalidOperationException();
                    }
                    finally
                    {
                        int cancel = CancelIoEx(file, block) ? 0 : Marshal.GetLastWin32Error();
                        // Drain the request before freeing OVERLAPPED, even if cancellation failed.
                        if (!GetOverlappedResult(file, block, out _, true))
                            throw new Win32Exception(Marshal.GetLastWin32Error());
                        if (cancel != 0 && cancel != 1168) throw new Win32Exception(cancel);
                    }
                }
                finally { Marshal.FreeHGlobal(block); }
            }
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetKernelObjectSecurity(SafeFileHandle handle, uint sections, byte[] descriptor);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle file, uint control, IntPtr input, int inputSize,
            IntPtr output, int outputSize, out int returned, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CancelIoEx(SafeFileHandle file, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetOverlappedResult(SafeFileHandle file, IntPtr overlapped, out int returned, bool wait);
    }
}
