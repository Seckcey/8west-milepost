using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.DesktopSecurity;
using EightWest.FronteraLocal;
using Microsoft.Win32.SafeHandles;

namespace EightWest.Agent
{
    internal sealed partial class FronteraTunnelWindows
    {
        private const uint LocalClientAccess = 0x00100183, OverlappedFirstDuplex = 0x40080003, RejectRemoteClients = 8;
        private const uint SynchronizeQueryProcess = 0x00101000, TokenQueryDuplicate = 0x000a;
        private const int WtsClientProtocolType = 16, WtsSessionInfoEx = 25;
        private const int TokenSession = 12, TokenElevation = 20, TokenIntegrity = 25, TokenUiAccess = 26, TokenAppContainer = 29;
        internal static bool IsInstalledService()
        {
            using (var own = WindowsIdentity.GetCurrent())
            using (var process = Process.GetCurrentProcess())
                return own.IsSystem && process.SessionId == 0
                    && FronteraInstalledImages.Match(OwnImageName(), FronteraInstalledImages.Agent);
        }

        internal static Listener Listen(string name, ConsoleLogon expected = null)
        {
            var console = ReadConsole();
            if (console == null || (expected != null && !expected.Matches(console))) return null;
            // Only this logon can open the one local pipe. Omit FILE_CREATE_PIPE_INSTANCE (and GENERIC_WRITE).
            var sddl = $"D:P(A;;GA;;;SY)(A;;0x{LocalClientAccess:x8};;;{console.Logon})";
            if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out var descriptor, IntPtr.Zero))
                return null;

            try
            {
                var security = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = descriptor };
                var handle = CreateNamedPipe(name,
                    OverlappedFirstDuplex, RejectRemoteClients, 1, 4096, 4096, 0, ref security);
                if (handle.IsInvalid)
                {
                    handle.Dispose();
                    return null;
                }

                try { return new Listener(console, new NamedPipeServerStream(PipeDirection.InOut, true, false, handle)); }
                catch { handle.Dispose(); throw; }
            }
            finally { LocalFree(descriptor); }
        }

        private static ConsoleLogon ReadConsole()
        {
            var session = WTSGetActiveConsoleSessionId();
            if (session == 0 || session > int.MaxValue || !IsActiveUnlockedConsole(session)
                || !WTSQueryUserToken(session, out var token)) return null;
            using (token)
            using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                return ReadLogon(identity, (int)session, requireOrdinaryToken: false);
        }

        internal enum ConsoleState { Unknown, Locked, Unlocked }

        // Diagnostic only. Reading the console state never opens a user token or a desktop.
        internal static ConsoleState ReadConsoleState() => ReadConsoleState(WTSGetActiveConsoleSessionId());

        private static bool IsActiveUnlockedConsole(uint session)
            => ReadConsoleState(session) == ConsoleState.Unlocked;

        private static ConsoleState ReadConsoleState(uint session)
        {
            if (session == 0 || session > int.MaxValue || WTSGetActiveConsoleSessionId() != session
                || !WTSQuerySessionInformation(IntPtr.Zero, session, WtsClientProtocolType, out var protocol, out var bytes))
                return ConsoleState.Unknown;
            try { if (protocol == IntPtr.Zero || bytes != sizeof(short) || Marshal.ReadInt16(protocol) != 0) return ConsoleState.Unknown; }
            finally { WTSFreeMemory(protocol); }

            if (!WTSQuerySessionInformation(IntPtr.Zero, session, WtsSessionInfoEx, out var info, out bytes))
                return ConsoleState.Unknown;
            try
            {
                // WTSINFOEXW has an 8-byte-aligned union; read the leading level-1 fields.
                var data = Marshal.OffsetOf(typeof(SessionInfoPrefix), nameof(SessionInfoPrefix.Data)).ToInt32();
                if (info == IntPtr.Zero || bytes < data + 3 * sizeof(int) || Marshal.ReadInt32(info) != 1)
                    return ConsoleState.Unknown;
                return ClassifyConsole(session, Marshal.ReadInt32(info, data),
                    Marshal.ReadInt32(info, data + sizeof(int)), Marshal.ReadInt32(info, data + 2 * sizeof(int)),
                    WTSGetActiveConsoleSessionId());
            }
            finally { WTSFreeMemory(info); }
        }

        internal static ConsoleState ClassifyConsole(uint expected, int actual, int state, int flag, uint current)
        {
            if (expected == 0 || expected > int.MaxValue || actual != expected || current != expected || state != 0)
                return ConsoleState.Unknown;
            return flag == 0 ? ConsoleState.Locked : flag == 1 ? ConsoleState.Unlocked : ConsoleState.Unknown;
        }

        private static ConsoleLogon ReadLogon(WindowsIdentity identity, int session, bool requireOrdinaryToken)
        {
            if (identity == null || identity.IsSystem || identity.IsAnonymous || identity.User == null
                || !TokenValue(identity.Token, TokenSession, out var tokenSession) || tokenSession != session
                || (requireOrdinaryToken && !IsOrdinary(identity.Token))) return null;
            var logon = DesktopPairingIdentity.ReadLogonSid(identity);
            return string.IsNullOrEmpty(logon) ? null : new ConsoleLogon(session, identity.User.Value, logon);
        }

        private static bool IsOrdinary(IntPtr token)
        {
            if (!TokenValue(token, TokenElevation, out var elevated) || elevated != 0
                || !TokenValue(token, TokenUiAccess, out var uiAccess) || uiAccess != 0
                || !TokenValue(token, TokenAppContainer, out var container) || container != 0) return false;

            const int bufferSize = 96;
            var storage = Marshal.AllocHGlobal(bufferSize);
            try
            {
                if (!GetTokenInformation(token, TokenIntegrity, storage, bufferSize, out var bytes)
                    || bytes < IntPtr.Size + sizeof(uint) || bytes > bufferSize) return false;
                var sid = Marshal.ReadIntPtr(storage);
                var offset = sid.ToInt64() - storage.ToInt64();
                return offset >= IntPtr.Size + sizeof(uint) && offset <= bytes - 12
                    && Marshal.ReadByte(sid, 1) == 1 && new SecurityIdentifier(sid).Value == "S-1-16-8192";
            }
            finally { Marshal.FreeHGlobal(storage); }
        }

        private static bool TokenValue(IntPtr token, int field, out int value)
            => GetTokenInformation(token, field, out value, sizeof(int), out var bytes) && bytes == sizeof(int);

        internal sealed class ConsoleLogon
        {
            internal readonly int Session;
            internal readonly string User, Logon;

            internal ConsoleLogon(int session, string user, string logon)
            {
                Session = session;
                User = user;
                Logon = logon;
            }

            internal bool Matches(ConsoleLogon other)
                => other != null && Session == other.Session && User == other.User && Logon == other.Logon;
        }


        internal sealed class Listener : IDisposable
        {
            private readonly NamedPipeServerStream _pipe;
            internal ConsoleLogon Console { get; }

            internal Listener(ConsoleLogon console, NamedPipeServerStream pipe) { Console = console; _pipe = pipe; }

            internal Stream Stream => _pipe;
            internal bool ConsoleCurrent => Console.Matches(ReadConsole());
            internal Task AcceptAsync(CancellationToken cancellation) => _pipe.WaitForConnectionAsync(cancellation);

            // Verify the kernel's exact process before reading from the connection. The security
            // context of the most recent message can be checked only after that message is read.
            internal Peer Authenticate(string path, CancellationToken cancellation, uint expectedPid = 0)
            {
                if (cancellation.IsCancellationRequested || !ConsoleCurrent || !PipeClient(out var pid)
                    || (expectedPid != 0 && expectedPid != pid)) return null;
                var process = OpenProcess(SynchronizeQueryProcess, false, pid);
                FronteraInstalledImages images = null;
                try
                {
                    if (process.IsInvalid || WaitForSingleObject(process, 0) != 0x102
                        || !FronteraInstalledImages.Match(ImageName(process), path)
                        || !ProcessIdToSessionId(pid, out var session) || session != Console.Session
                        || !OpenProcessToken(process, TokenQueryDuplicate, out var token)) return null;
                    using (token)
                    using (var primary = new WindowsIdentity(token.DangerousGetHandle()))
                    {
                        if (!Console.Matches(ReadLogon(primary, Console.Session, requireOrdinaryToken: true))) return null;
                        images = FronteraInstalledImages.Pin(token);
                    }
                    var peer = new Peer(this, pid, process, images, path);
                    if (cancellation.IsCancellationRequested || !peer.IsCurrent) return null;
                    process = null;
                    images = null;
                    return peer;
                }
                finally { images?.Dispose(); process?.Dispose(); }
            }

            internal bool VerifyMessage(uint process)
            {
                return ConsoleCurrent && VerifyOriginalSender(process) && ConsoleCurrent;
            }

            // Identity check only. Live messages still require the unlocked console
            // on both sides of the check. A locked peer can only finish teardown.
            internal bool VerifyOriginalSender(uint process)
            {
                if (!PipeClient(out var pid) || pid != process) return false;
                var verified = false;
                _pipe.RunAsClient(() =>
                {
                    using (var identity = WindowsIdentity.GetCurrent(true))
                        verified = identity?.ImpersonationLevel == TokenImpersonationLevel.Identification
                            && Console.Matches(ReadLogon(identity, Console.Session, requireOrdinaryToken: true));
                });
                return verified && PipeClient(out pid) && pid == process;
            }

            internal bool PipeClient(out uint pid)
                => GetNamedPipeClientProcessId(_pipe.SafePipeHandle, out pid) && pid != 0
                    && GetNamedPipeClientSessionId(_pipe.SafePipeHandle, out var session) && session == Console.Session;

            public void Dispose() => _pipe.Dispose();
        }

        internal sealed class Peer : IDisposable
        {
            private readonly Listener _listener;
            private readonly SafeProcessHandle _process;
            private readonly FronteraInstalledImages _images;
            internal bool StaffMedia => _images.StaffMedia;
            private readonly string _path;
            internal readonly uint ProcessId;

            internal Peer(Listener listener, uint processId, SafeProcessHandle process, FronteraInstalledImages images, string path)
            {
                _listener = listener;
                _process = process;
                _images = images;
                _path = path;
                ProcessId = processId;
            }

            // WAIT_OBJECT_0 means the owned process has terminated. Failed handle checks are uncertainty.
            internal bool HasExited => WaitForSingleObject(_process, 0) == 0;
            internal bool IsCurrent => _listener.ConsoleCurrent && OriginalProcess();

            // This does not open a console user token, start a process or read the desktop.
            // Only the already authenticated ordinary helper on the same locked console
            // may deliver its final, attempt-bound cleanup messages.
            internal bool OriginalConsoleLocked => ReadConsoleState(Session) == ConsoleState.Locked
                && OriginalProcess() && ReadConsoleState(Session) == ConsoleState.Locked;
            internal bool VerifyLockedReceipt() => OriginalConsoleLocked
                && _listener.VerifyOriginalSender(ProcessId) && OriginalConsoleLocked;
            internal bool VerifyMessage() => IsCurrent && _listener.VerifyMessage(ProcessId);
            internal uint Session => (uint)_listener.Console.Session;

            private bool OriginalProcess()
            {
                var console = _listener.Console;
                if (WaitForSingleObject(_process, 0) != 0x102
                    || !_listener.PipeClient(out var pid) || pid != ProcessId
                    || !FronteraInstalledImages.Match(ImageName(_process), _path)
                    || !OpenProcessToken(_process, TokenQueryDuplicate, out var token)) return false;
                using (token)
                using (var current = new WindowsIdentity(token.DangerousGetHandle()))
                    return console.Matches(ReadLogon(current, console.Session, requireOrdinaryToken: true));
            }

            public void Dispose() { _images.Dispose(); _process.Dispose(); }
        }

        private static string ImageName(SafeProcessHandle process)
        {
            var name = new StringBuilder(32768);
            uint size = (uint)name.Capacity;
            return QueryFullProcessImageName(process, 0, name, ref size) ? name.ToString() : null;
        }

        private static string OwnImageName()
        {
            var name = new StringBuilder(1024);
            var size = GetModuleFileName(IntPtr.Zero, name, name.Capacity);
            return size > 0 && size < name.Capacity ? name.ToString() : null;
        }
    }
}
