using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace EightWest.Agent
{
    // The Windows calls behind one launch of the media peer, see FronteraPeerLaunch. The peer is a service of its own that runs as
    // LocalService in session 0, which gives up its privileges and goes down to low integrity before it says Ready. Windows gives no
    // TLS to a restricted service identity. Nothing is trusted because of its name: the image, the account, the identity of exactly
    // this service and the end of exactly this launch's pipe all have to fit.
    internal class FronteraPeerWindows : IFronteraPeerSystem
    {
        private const uint OverlappedFirstDuplex = 0x40080003, RejectRemoteClients = 8, ClientAccess = 0x00100183;
        private const uint LookOnly = 0x00100000 | 0x1000; // synchronize, query limited
        private const uint Control = LookOnly | 0x0400 | 0x0001 | 0x0100; // plus query, terminate, set quota
        private readonly string _service, _image;
        private readonly Func<Stream, bool> _reviewed;
        private FileStream _pinned;
        private NamedPipeServerStream _pipe;
        private SafeProcessHandle _watched; // For looking only. Full control of the same process comes later, see Own.
        private SafeFileHandle _job;
        private int _disconnected;

        protected readonly string LaunchText, PipeName;
        protected readonly SecurityIdentifier ServiceSid;
        protected SafeProcessHandle Owned { get; private set; }
        internal uint ProcessId { get; private set; }

        /// <param name="pipePrefix">The whole name of the pipe, up to the launch ID.</param>
        /// <param name="reviewed">Says whether the open image is the reviewed one. It stays open, so it cannot change afterwards.</param>
        internal FronteraPeerWindows(string service, string image, string pipePrefix, byte[] launch, Func<Stream, bool> reviewed)
        {
            _service = service;
            _image = image;
            _reviewed = reviewed;
            LaunchText = BitConverter.ToString(launch).Replace("-", "").ToLowerInvariant();
            PipeName = pipePrefix + LaunchText;
            ServiceSid = (SecurityIdentifier)new NTAccount("NT SERVICE", service).Translate(typeof(SecurityIdentifier));
        }

        protected virtual string[] Arguments => new[] { LaunchText };

        public bool Prepare()
        {
            if (!PinImage()) return false;
            var handle = CreatePipe(PipeName, ServiceSid);
            if (handle.IsInvalid) { handle.Dispose(); return false; }
            _pipe = new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
            return true;
        }

        public async Task<Stream> ConnectedAsync()
        {
            await _pipe.WaitForConnectionAsync().ConfigureAwait(false);
            return _pipe;
        }

        public FronteraServiceStart Start()
        {
            using (var service = new ServiceController(_service))
                try
                {
                    service.Start(Arguments);
                    return FronteraServiceStart.Accepted;
                }
                catch (Exception error)
                {
                    var code = ((error as Win32Exception) ?? (error.InnerException as Win32Exception))?.NativeErrorCode ?? 0;
                    return Refusals.Contains(code) ? FronteraServiceStart.Refused : FronteraServiceStart.Uncertain;
                }
        }

        // Answers after which Windows has started nothing: file or access problems, already running, disabled, missing, stopping,
        // failed dependencies, failed sign-in and marked for deletion. A request timeout (1053) is not one of them.
        private static readonly int[] Refusals = { 2, 3, 5, 193, 577, 1055, 1056, 1058, 1059, 1060, 1061, 1068, 1069, 1072, 1075 };

        public FronteraServiceState Query(out uint process)
        {
            process = 0;
            using (var service = new ServiceController(_service))
            using (var handle = service.ServiceHandle)
            {
                if (!QueryServiceStatusEx(handle, 0, out var status, Marshal.SizeOf(typeof(ServiceStatus)), out _) || status.Type != 0x10) return FronteraServiceState.Unknown;
                if (status.State == 1) return FronteraServiceState.Stopped;
                if (status.State != 4) return FronteraServiceState.Changing; // Its process number may be wrong.
                process = status.ProcessId;
                return FronteraServiceState.Running;
            }
        }

        public bool Watch(uint process)
        {
            _watched = OpenProcess(LookOnly, false, process);
            ProcessId = process;
            return !_watched.IsInvalid && IsPeer(_watched);
        }

        public uint PipeClient() => GetNamedPipeClientProcessId(_pipe.SafePipeHandle, out var process) ? process : 0;
        public bool Own() => !(Owned = OpenProcess(Control, false, ProcessId)).IsInvalid;
        public virtual bool Contain() => AssignJob();
        public bool IsPeer() => GetNamedPipeClientSessionId(_pipe.SafePipeHandle, out var session) && session == 0 && IsPeer(Owned);
        public bool AnyLeft() => (_watched != null && !_watched.IsInvalid && WaitForSingleObject(_watched, 0) != 0) || PeerProcesses() != 0;

        private bool IsPeer(SafeProcessHandle process)
        {
            if (WaitForSingleObject(process, 0) != 0x102 || !string.Equals(ImageOf(process), _image, StringComparison.OrdinalIgnoreCase)
                || !OpenProcessToken(process, 0x000A, out var token)) return false;
            using (token)
            using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                return identity.User.Value == "S-1-5-19" && TokenNumber(token, 12) == 0 && TokenNumber(token, 26) == 0
                    && identity.Groups.Cast<SecurityIdentifier>().Contains(ServiceSid);
        }

        public bool IsConfined()
        {
            if (!OpenProcessToken(Owned, 0x0008, out var token)) return false;
            using (token)
                return TokenValue(token, 3, privileges => Marshal.ReadInt32(privileges)) == 0
                    && TokenValue(token, 25, label => IntegrityOf(new SecurityIdentifier(Marshal.ReadIntPtr(label)))) is int level && level >= 0 && level <= 0x1000;
        }

        private static int IntegrityOf(SecurityIdentifier label)
            => label.Value.StartsWith("S-1-16-", StringComparison.Ordinal) && int.TryParse(label.Value.Substring(7), out var level) ? level : -1;

        public void Disconnect() { if (_pipe != null && Interlocked.Exchange(ref _disconnected, 1) == 0) _pipe.Dispose(); }
        public void Terminate() { if (!Owned.IsClosed) TerminateProcess(Owned, 99); }

        public void Dispose()
        {
            Disconnect();
            _job?.Dispose(); // The job ends its process when this last handle closes.
            Owned?.Dispose();
            _watched?.Dispose();
            _pinned?.Dispose();
        }

        private bool PinImage() => (_pinned = PinReviewed(_image, _reviewed)) != null;

        // Keeps the exact image open without write or delete sharing while it runs. Null when it is not the reviewed one, or when
        // anybody but an administrator could have put it there.
        internal static FileStream PinReviewed(string image, Func<Stream, bool> reviewed)
        {
            for (var path = new DirectoryInfo(Path.GetDirectoryName(image)); path != null; path = path.Parent)
                if ((path.Attributes & FileAttributes.ReparsePoint) != 0) return null;
            if ((File.GetAttributes(image) & FileAttributes.ReparsePoint) != 0 || !OnlyAdministratorsWrite(new DirectoryInfo(Path.GetDirectoryName(image)).GetAccessControl())
                || !OnlyAdministratorsWrite(new FileInfo(image).GetAccessControl())) return null;
            var pinned = new FileStream(image, FileMode.Open, FileAccess.Read, FileShare.Read);
            var right = false;
            try { right = reviewed(pinned); }
            finally { if (!right) pinned.Dispose(); }
            return right ? pinned : null;
        }

        private static bool OnlyAdministratorsWrite(FileSystemSecurity security)
        {
            var trusted = new[] { "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" };
            const FileSystemRights writes = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes
                | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            return trusted.Contains(security.GetOwner(typeof(SecurityIdentifier)).Value)
                && security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().All(rule =>
                    rule.AccessControlType == AccessControlType.Deny || (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0
                    || trusted.Contains(rule.IdentityReference.Value) || ((uint)rule.FileSystemRights & ((uint)writes | 0x50000000)) == 0);
        }

        protected static SafePipeHandle CreatePipe(string name, SecurityIdentifier peer) => CreateLocalPipe(name, $"D:P(A;;GA;;;SY)(A;;0x{ClientAccess:x8};;;{peer.Value})");

        // One instance, for this computer only, and only for those named here.
        internal static SafePipeHandle CreateLocalPipe(string name, string sddl)
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out var descriptor, IntPtr.Zero)) throw new Win32Exception();
            try
            {
                var security = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = descriptor };
                return CreateNamedPipe(name, OverlappedFirstDuplex, RejectRemoteClients, 1, 4096, 4096, 0, ref security);
            }
            finally { LocalFree(descriptor); }
        }

        private bool AssignJob()
        {
            _job = CreateJobObject(IntPtr.Zero, null);
            var limits = new JobLimits { Flags = 0x2000 | 0x0008, ActiveProcesses = 1 }; // kill on close, one process
            return !_job.IsInvalid && SetInformationJobObject(_job, 9, ref limits, Marshal.SizeOf(typeof(JobLimits))) && AssignProcessToJobObject(_job, Owned);
        }

        // Session 0 only. Somebody's own copy elsewhere is not the service.
        private int PeerProcesses()
        {
            var count = 0;
            foreach (var process in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(_image)))
                using (process)
                    try { if (process.SessionId == 0) count++; }
                    catch (InvalidOperationException) { /* It has just ended. */ }
            return count;
        }

        internal static string ImageOf(SafeProcessHandle process)
        {
            var name = new StringBuilder(32768);
            var size = (uint)name.Capacity;
            return QueryFullProcessImageName(process, 0, name, ref size) ? name.ToString() : null;
        }

        private static int TokenNumber(SafeFileHandle token, int field)
            => GetTokenInformation(token, field, out var value, 4, out _) ? value : -1;

        // Something of the token that has no fixed size. -1 when Windows does not say it.
        private static int TokenValue(SafeFileHandle token, int field, Func<IntPtr, int> read)
        {
            GetTokenInformation(token, field, IntPtr.Zero, 0, out var bytes);
            if (bytes <= 0 || bytes > 65536) return -1;
            var storage = Marshal.AllocHGlobal(bytes);
            try { return GetTokenInformation(token, field, storage, bytes, out bytes) ? read(storage) : -1; }
            finally { Marshal.FreeHGlobal(storage); }
        }

        [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { internal int Length; internal IntPtr Descriptor; internal int Inherit; }
        [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus { internal uint Type, State, Accepted, ExitCode, SpecificExitCode, CheckPoint, WaitHint, ProcessId, Flags; }
        [StructLayout(LayoutKind.Sequential)]
        private struct JobLimits // JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            internal long ProcessTime, JobTime;
            internal uint Flags;
            internal UIntPtr MinimumSet, MaximumSet;
            internal uint ActiveProcesses;
            internal UIntPtr Affinity;
            internal uint Priority, Scheduling;
            internal ulong Io1, Io2, Io3, Io4, Io5, Io6;
            internal UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text, uint revision, out IntPtr descriptor, IntPtr size);
        [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafePipeHandle CreateNamedPipe(string name, uint open, uint mode, uint instances, uint output, uint input, uint timeout, ref SecurityAttributes security);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint process);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint session);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint process);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder name, ref uint size);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(SafeProcessHandle process, uint code);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafeFileHandle CreateJobObject(IntPtr security, string name);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref JobLimits limits, int size);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeFileHandle token);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatusEx(SafeHandle service, int level, out ServiceStatus status, int size, out int needed);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(SafeFileHandle token, int field, out int value, int size, out int needed);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(SafeFileHandle token, int field, IntPtr value, int size, out int needed);
    }
}
