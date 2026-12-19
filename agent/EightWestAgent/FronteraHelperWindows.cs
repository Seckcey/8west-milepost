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
using Microsoft.Win32.SafeHandles;

namespace EightWest.Agent
{
    // Starts a helper inside the console session and proves that it is the one. It runs as LocalSystem, because Windows shows its
    // lock and sign-in screens to nobody else, with every privilege taken away that can be. It cannot start other programs, and it
    // ends when the Agent does.
    internal sealed class FronteraHelperWindows : IFronteraHelperLauncher
    {
        internal const uint SectionBytes = 4096 + 16_777_216 * 4; // One picture of the largest size, and its header.
        private const int ConnectMs = 5000;
        private const string SystemOnly = "D:P(A;;GA;;;SY)";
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

        public async Task<IFronteraHelperProcess> StartAsync(uint session, byte[] link)
        {
            var running = new Running(_pipePrefix);
            try
            {
                if (session != 0 && session <= int.MaxValue && running.Launch(_image, session, link, _reviewed) && await running.ConnectedAsync().ConfigureAwait(false)) return running;
            }
            catch (Exception) { /* Whatever did not work, nothing of it stays. */ }
            running.Terminate();
            running.Dispose();
            return null;
        }

        private sealed class Running : IFronteraHelperProcess
        {
            private readonly string _pipePrefix;
            private FileStream _pinned;
            private NamedPipeServerStream _pipe;
            private SafeProcessHandle _process;
            private SafeFileHandle _job;
            private string _image;
            private uint _session;
            private int _shared, _disposed;

            internal Running(string pipePrefix) { _pipePrefix = pipePrefix; }

            public uint ProcessId { get; private set; }
            public Stream Pipe => _pipe;

            internal bool Launch(string image, uint session, byte[] link, Func<Stream, bool> reviewed)
            {
                _image = image;
                _session = session;
                _pinned = FronteraPeerWindows.PinReviewed(image, reviewed);
                if (_pinned == null) return false;
                var number = BitConverter.ToString(link).Replace("-", "").ToLowerInvariant();
                var pipe = FronteraPeerWindows.CreateLocalPipe(_pipePrefix + number, SystemOnly);
                if (pipe.IsInvalid) { pipe.Dispose(); return false; }
                _pipe = new NamedPipeServerStream(PipeDirection.InOut, true, false, pipe);

                _job = CreateJobObject(IntPtr.Zero, null);
                var limits = new JobLimits { Flags = 0x2000 | 0x0008, ActiveProcesses = 1 }; // kill on close, one process
                if (_job.IsInvalid || !SetInformationJobObject(_job, 9, ref limits, Marshal.SizeOf(typeof(JobLimits)))) return false;
                using (var token = SessionToken(session))
                {
                    if (token == null) return false;
                    var startup = new Startup { Size = Marshal.SizeOf(typeof(Startup)), Desktop = @"WinSta0\Winlogon" };
                    const uint suspended = 0x4, noWindow = 0x08000000;
                    if (!CreateProcessAsUser(token, image, new StringBuilder("\"" + image + "\" " + number), IntPtr.Zero, IntPtr.Zero, false, suspended | noWindow, IntPtr.Zero,
                        Path.GetDirectoryName(image), ref startup, out var started)) return false;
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
                return GetNamedPipeClientProcessId(_pipe.SafePipeHandle, out var client) && client == ProcessId && IsHelper();
            }

            private bool IsHelper()
            {
                if (HasExited || !string.Equals(FronteraPeerWindows.ImageOf(_process), _image, StringComparison.OrdinalIgnoreCase)
                    || !ProcessIdToSessionId(ProcessId, out var session) || session != _session || !OpenProcessToken(_process.DangerousGetHandle(), 0x8, out var token)) return false;
                using (token)
                using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                    return identity.IsSystem && GetTokenInformation(token, 12, out var own, sizeof(int), out _) && own == _session
                        && GetTokenInformation(token, 26, out var uiAccess, sizeof(int), out _) && uiAccess == 0;
            }

            private bool HasExited => WaitForSingleObject(_process, 0) != 0x102;

            public bool Share(uint peer, out FronteraHelperShare share)
            {
                share = null;
                if (Interlocked.Exchange(ref _shared, 1) != 0 || !IsHelper()) return false;
                const uint mapRead = 0x4, mapBoth = 0x6, sameAccess = 0x2, duplicate = 0x40 | 0x1000 | 0x00100000;
                using (var other = OpenProcess(duplicate, false, peer))
                using (var section = CreateSection())
                {
                    if (other.IsInvalid || section == null || section.IsInvalid) return false;
                    var name = _pipePrefix + "link." + Guid.NewGuid().ToString("N");
                    using (var server = FronteraPeerWindows.CreateLocalPipe(name, SystemOnly))
                    {
                        if (server.IsInvalid) return false;
                        using (var client = CreateFile(name, 0xC0000000, 0, IntPtr.Zero, 3, 0x40000000, IntPtr.Zero))
                        {
                            var made = new FronteraHelperShare { Bytes = SectionBytes };
                            if (client.IsInvalid || !Give(section, _process, mapBoth, 0, out made.HelperSection) || !Give(server, _process, 0, sameAccess, out made.HelperChannel)
                                || !Give(section, other, mapRead, 0, out made.PeerSection) || !Give(client, other, 0, sameAccess, out made.PeerChannel)) return false; // Whatever was given ends with its process.
                            share = made;
                            return true;
                        }
                    }
                }
            }

            private static bool Give(SafeHandle handle, SafeProcessHandle to, uint access, uint options, out ulong given)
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
                _pipe?.Dispose();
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
        private static extern bool CreateProcessAsUser(SafeFileHandle token, string application, StringBuilder command, IntPtr process, IntPtr thread, bool inherit, uint flags, IntPtr environment, string directory,
            ref Startup startup, out Started started);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CreateRestrictedToken(SafeFileHandle token, uint flags, uint disabled, IntPtr disable, uint deleted, IntPtr delete, uint restricted, IntPtr restrict, out SafeFileHandle made);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool DuplicateTokenEx(SafeFileHandle token, uint access, IntPtr security, int level, int type, out SafeFileHandle made);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool SetTokenInformation(SafeFileHandle token, int field, ref uint value, int size);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(SafeFileHandle token, int field, out int value, int size, out int needed);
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
