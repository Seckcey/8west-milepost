using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;
using Microsoft.Win32.SafeHandles;

namespace EightWest.Agent
{
    // Starts a helper inside the console session and proves that it is the one. For the lock and sign-in screens it runs as
    // LocalSystem, because Windows shows those to nobody else, with every privilege taken away that can be. For the ordinary desktop
    // it is a program of the person who has signed in, with that person's own rights and no more. It cannot start other programs,
    // and it ends when the Agent does.
    internal sealed class FronteraHelperWindows : IFronteraHelperLauncher
    {
        internal const uint SectionBytes = 4096 + 16_777_216 * 4; // One picture of the largest size, and its header.
        private const int ConnectMs = 5000;
        private const string SystemOnly = "D:P(A;;GA;;;SY)";
        private const uint HelperAccess = 0x00100183; // Reading and writing, and not making another pipe of that name.
        private readonly string _image, _pipePrefix;
        private readonly Func<Stream, bool> _reviewed;

        /// <param name="pipePrefix">The whole name of the pipe, up to the link's number.</param>
        /// <param name="reviewed">Says whether the open image is the reviewed one. It stays open, so it cannot change afterwards.</param>
        internal FronteraHelperWindows(string image, string pipePrefix, Func<Stream, bool> reviewed)
        {
            _image = image;
            _pipePrefix = pipePrefix;
            _reviewed = reviewed;
        }

        public async Task<IFronteraHelperProcess> StartAsync(FronteraHelperLaunch launch)
        {
            var running = new Running(_pipePrefix, launch.Session, launch.Logon);
            try
            {
                if (launch.Session != 0 && launch.Session <= int.MaxValue && running.Launch(_image, launch.Link, _reviewed) && await running.ConnectedAsync().ConfigureAwait(false)) return running;
            }
            catch (Exception) { /* Whatever did not work, nothing of it stays. */ }
            // Ending a process only begins with asking for it. Nobody gets another one before this one has gone for certain.
            do running.Terminate(); while (!await running.WaitForExitAsync(1000).ConfigureAwait(false));
            running.Dispose();
            return null;
        }

        private sealed class Running : IFronteraHelperProcess
        {
            private readonly string _pipePrefix;
            private FileStream _pinned;
            private NamedPipeServerStream _pipe;
            private SafeProcessHandle _process;
            private SafeFileHandle _job, _peerSection, _peerChannel; // The last two wait for the peer.
            private EventWaitHandle _cancel, _inputCancel;
            private readonly uint _session;
            private readonly FronteraLogonIdentity _logon; // Null for a helper that runs as LocalSystem.
            private string _image;
            private int _shared, _disposed;

            internal Running(string pipePrefix, uint session, FronteraLogonIdentity logon)
            {
                _pipePrefix = pipePrefix;
                _session = session;
                _logon = logon;
            }

            public uint ProcessId { get; private set; }
            public bool SupportsPanelPosition { get; private set; }
            public Stream Pipe => _pipe;

            internal bool Launch(string image, byte[] link, Func<Stream, bool> reviewed)
            {
                _image = image;
                if (_logon != null && (_logon.Session != _session || !_logon.IsComplete || !FronteraTunnelWindows.ApprovalsAreSeparate() || !FronteraTunnelWindows.OwnsOpenConsole(_logon))) return false;
                _pinned = FronteraPeerWindows.PinReviewed(image, reviewed);
                if (_pinned == null || (_logon != null && !FronteraPanelMarker.MatchesConsoleHelper(_pinned))) return false; // An older one knows nothing of a Stop panel.
                SupportsPanelPosition = _logon != null && FronteraPanelMarker.SupportsPanelPosition(_pinned);
                var number = BitConverter.ToString(link).Replace("-", "").ToLowerInvariant();
                // Only this one sign-in can open the pipe of an ordinary helper. Which of its programs did is checked afterwards.
                var pipe = FronteraPeerWindows.CreateLocalPipe(_pipePrefix + number, _logon == null ? SystemOnly : SystemOnly + $"(A;;0x{HelperAccess:x8};;;{_logon.LogonSid})");
                if (pipe.IsInvalid) { pipe.Dispose(); return false; }
                _pipe = new NamedPipeServerStream(PipeDirection.InOut, true, false, pipe);

                _job = CreateJobObject(IntPtr.Zero, null);
                var limits = new JobLimits { Flags = 0x2000 | 0x0008, ActiveProcesses = 1 }; // kill on close, one process
                if (_job.IsInvalid || !SetInformationJobObject(_job, 9, ref limits, Marshal.SizeOf(typeof(JobLimits)))) return false;
                using (var token = _logon == null ? (SafeHandle)SessionToken(_session) : FronteraTunnelWindows.OpenOrdinaryToken(_logon))
                {
                    if (token == null) return false;
                    var startup = new Startup { Size = Marshal.SizeOf(typeof(Startup)), Desktop = _logon == null ? @"WinSta0\Winlogon" : @"WinSta0\Default" };
                    const uint suspended = 0x4, unicodeEnvironment = 0x400, noWindow = 0x08000000;
                    var environment = IntPtr.Zero; // Somebody's own program gets that person's, not the service's.
                    if (_logon != null && !CreateEnvironmentBlock(out environment, token, false)) return false;
                    Started started;
                    try
                    {
                        if (!CreateProcessAsUser(token, image, new StringBuilder("\"" + image + "\" " + number), IntPtr.Zero, IntPtr.Zero, false, suspended | noWindow | (_logon == null ? 0 : unicodeEnvironment), environment,
                            Path.GetDirectoryName(image), ref startup, out started)) return false;
                    }
                    finally { if (environment != IntPtr.Zero) DestroyEnvironmentBlock(environment); }
                    _process = new SafeProcessHandle(started.Process, true);
                    ProcessId = started.ProcessId;
                    using (var thread = new SafeFileHandle(started.Thread, true))
                    {
                        // Still suspended, so nothing of it has run when all of this is checked.
                        if (!AssignProcessToJobObject(_job, _process) || !IsHelper()) return false;
                        return ResumeThread(thread) == 1;
                    }
                }
            }

            // The Agent's own identity in that session, without its privileges. Windows does not share handles across sessions, so
            // nothing is inherited.
            private static SafeFileHandle SessionToken(uint session)
            {
                using (var self = Process.GetCurrentProcess())
                {
                    if (!OpenProcessToken(self.Handle, 0xF01FF, out var own)) return null;
                    using (own)
                    {
                        const uint disableMaxPrivilege = 1;
                        if (!CreateRestrictedToken(own, disableMaxPrivilege, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out var limited)) return null;
                        using (limited)
                        {
                            if (!DuplicateTokenEx(limited, 0xF01FF, IntPtr.Zero, 2, 1, out var token)) return null;
                            if (SetTokenInformation(token, 12, ref session, sizeof(uint))) return token;
                            token.Dispose();
                            return null;
                        }
                    }
                }
            }

            internal async Task<bool> ConnectedAsync()
            {
                var connected = _pipe.WaitForConnectionAsync();
                var limit = Stopwatch.StartNew();
                while (!connected.IsCompleted)
                {
                    if (limit.ElapsedMilliseconds >= ConnectMs || HasExited)
                    {
                        _ = connected.ContinueWith(it => it.Exception, TaskScheduler.Default);
                        return false;
                    }
                    await Task.WhenAny(connected, Task.Delay(20)).ConfigureAwait(false);
                }
                await connected.ConfigureAwait(false);
                return GetNamedPipeClientProcessId(_pipe.SafePipeHandle, out var client) && client == ProcessId && MayServe();
            }

            private bool IsHelper()
            {
                if (HasExited || !string.Equals(FronteraPeerWindows.ImageOf(_process), _image, StringComparison.OrdinalIgnoreCase)
                    || !ProcessIdToSessionId(ProcessId, out var session) || session != _session || !OpenProcessToken(_process.DangerousGetHandle(), 0x8, out var token)) return false;
                using (token)
                using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                    if (_logon != null) return FronteraTunnelWindows.IsOrdinaryLogon(identity.Token, _logon);
                    else return identity.IsSystem && OnlyOnePrivilege(token) && GetTokenInformation(token, 12, out var own, sizeof(int), out _) && own == _session
                        && GetTokenInformation(token, 26, out var uiAccess, sizeof(int), out _) && uiAccess == 0;
            }

            // Still this helper, and for an ordinary one its person still has the open console.
            private bool MayServe() => IsHelper() && (_logon == null || (FronteraTunnelWindows.ApprovalsAreSeparate() && FronteraTunnelWindows.OwnsOpenConsole(_logon)));

            // A question that Windows did not answer is no exit.
            private bool HasExited => _process == null || _process.IsInvalid || WaitForSingleObject(_process, 0) == 0;

            // The one that every program has, for walking through folders.
            private static bool OnlyOnePrivilege(SafeFileHandle token)
            {
                const int size = 1024, privileges = 3, changeNotify = 23;
                var storage = Marshal.AllocHGlobal(size);
                try
                {
                    return ReadToken(token, privileges, storage, size, out _) && Marshal.ReadInt32(storage) == 1 && Marshal.ReadInt32(storage, 4) == changeNotify && Marshal.ReadInt32(storage, 8) == 0;
                }
                finally { Marshal.FreeHGlobal(storage); }
            }

            public bool Share(out ulong section, out ulong channel, out ulong cancel, out ulong inputCancel, out uint bytes)
            {
                section = channel = cancel = inputCancel = 0;
                bytes = SectionBytes;
                if (Interlocked.Exchange(ref _shared, 1) != 0 || !MayServe()) return false;
                _cancel = new EventWaitHandle(false, EventResetMode.ManualReset); // Without a name.
                _inputCancel = new EventWaitHandle(true, EventResetMode.ManualReset); // Nothing is typed until that is allowed.
                _peerSection = CreateSection();
                if (_peerSection == null || _peerSection.IsInvalid) return false;
                var name = _pipePrefix + "link." + Guid.NewGuid().ToString("N");
                using (var server = FronteraPeerWindows.CreateLocalPipe(name, SystemOnly))
                {
                    if (server.IsInvalid) return false;
                    _peerChannel = CreateFile(name, 0xC0000000, 0, IntPtr.Zero, 3, 0x40000000, IntPtr.Zero);
                    const uint mapBoth = 0x6, sameAccess = 0x2, waitOnly = 0x00100000;
                    // Whatever the helper was given ends with it.
                    return !_peerChannel.IsInvalid && Copy(_peerSection, _process, mapBoth, 0, out section) && Copy(server, _process, 0, sameAccess, out channel)
                        && Copy(_cancel.SafeWaitHandle, _process, waitOnly, 0, out cancel) // It can hear it and never take it back.
                        && Copy(_inputCancel.SafeWaitHandle, _process, waitOnly, 0, out inputCancel);
                }
            }

            public bool Give(uint peer, out ulong section, out ulong channel)
            {
                const uint mapRead = 0x4, sameAccess = 0x2, closeSource = 0x1, duplicate = 0x40 | 0x1000 | 0x00100000;
                section = channel = 0;
                if (_peerSection == null || _peerChannel == null || _peerSection.IsClosed || _peerChannel.IsClosed || !MayServe()) return false;
                try
                {
                    using (var other = OpenProcess(duplicate, false, peer))
                    {
                        if (other.IsInvalid || !Copy(_peerSection, other, mapRead, 0, out section)) return false;
                        if (Copy(_peerChannel, other, 0, sameAccess, out channel)) return true;
                        TakeBack(other, new IntPtr((long)section), IntPtr.Zero, IntPtr.Zero, 0, false, closeSource); // Nobody would ever tell the peer about this one.
                        return false;
                    }
                }
                finally { Withhold(); }
            }

            public void CancelWake() => _cancel?.Set();
            public void CancelInput() => _inputCancel?.Set();
            public void AllowInput() => _inputCancel?.Reset();

            public void Withhold()
            {
                _peerSection?.Dispose();
                _peerChannel?.Dispose();
            }

            private static bool Copy(SafeHandle handle, SafeProcessHandle to, uint access, uint options, out ulong given)
            {
                var done = DuplicateHandle(new IntPtr(-1), handle, to, out var there, access, false, options);
                given = done ? (ulong)there.ToInt64() : 0;
                return done;
            }

            // Without a name and for nobody else, and new memory is always zero.
            private static SafeFileHandle CreateSection()
            {
                if (!ConvertStringSecurityDescriptorToSecurityDescriptor(SystemOnly, 1, out var descriptor, IntPtr.Zero)) return null;
                try
                {
                    var security = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = descriptor };
                    return CreateFileMapping(new IntPtr(-1), ref security, 0x04, 0, SectionBytes, null); // read and write, never execute
                }
                finally { LocalFree(descriptor); }
            }

            public async Task<bool> WaitForExitAsync(int milliseconds)
            {
                var clock = Stopwatch.StartNew();
                while (!HasExited)
                {
                    if (clock.ElapsedMilliseconds >= milliseconds) return false;
                    await Task.Delay(10).ConfigureAwait(false);
                }
                return true;
            }

            public void Terminate() { if (_process != null && !_process.IsClosed && !_process.IsInvalid) TerminateProcess(_process, 99); }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
                Withhold();
                _pipe?.Dispose();
                _cancel?.Dispose();
                _inputCancel?.Dispose();
                _job?.Dispose(); // The job ends its process when this last handle closes.
                _process?.Dispose();
                _pinned?.Dispose();
            }
        }

        [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { internal int Length; internal IntPtr Descriptor; internal int Inherit; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Startup
        {
            internal int Size;
            internal string Reserved, Desktop, Title;
            internal uint X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
            internal ushort Show, ReservedSize;
            internal IntPtr ReservedBytes, Input, Output, Error;
        }
        [StructLayout(LayoutKind.Sequential)] private struct Started { internal IntPtr Process, Thread; internal uint ProcessId, ThreadId; }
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

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CreateProcessAsUser(SafeHandle token, string application, StringBuilder command, IntPtr process, IntPtr thread, bool inherit, uint flags, IntPtr environment, string directory,
            ref Startup startup, out Started started);
        [DllImport("userenv.dll", SetLastError = true)] private static extern bool CreateEnvironmentBlock(out IntPtr environment, SafeHandle token, bool inherit);
        [DllImport("userenv.dll", SetLastError = true)] private static extern bool DestroyEnvironmentBlock(IntPtr environment);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CreateRestrictedToken(SafeFileHandle token, uint flags, uint disabled, IntPtr disable, uint deleted, IntPtr delete, uint restricted, IntPtr restrict, out SafeFileHandle made);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool DuplicateTokenEx(SafeFileHandle token, uint access, IntPtr security, int level, int type, out SafeFileHandle made);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool SetTokenInformation(SafeFileHandle token, int field, ref uint value, int size);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(SafeFileHandle token, int field, out int value, int size, out int needed);
        [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)] private static extern bool ReadToken(SafeFileHandle token, int field, IntPtr value, int size, out int needed);
        [DllImport("kernel32.dll", EntryPoint = "DuplicateHandle", SetLastError = true)] private static extern bool TakeBack(SafeProcessHandle from, IntPtr handle, IntPtr to, IntPtr made, uint access, bool inherit, uint options);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text, uint revision, out IntPtr descriptor, IntPtr size);
        [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(SafeFileHandle thread);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ProcessIdToSessionId(uint process, out uint session);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint process);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(SafeProcessHandle process, uint code);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint process);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool DuplicateHandle(IntPtr from, SafeHandle handle, SafeProcessHandle to, out IntPtr made, uint access, bool inherit, uint options);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafeFileHandle CreateFileMapping(IntPtr file, ref SecurityAttributes security, uint protection, uint high, uint low, string name);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern SafeFileHandle CreateJobObject(IntPtr security, string name);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref JobLimits limits, int size);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);
    }
}
