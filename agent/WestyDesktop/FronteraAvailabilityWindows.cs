using Microsoft.Win32.SafeHandles;
using EightWest.FronteraLocal;
using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Desktop
{
    internal sealed class FronteraAvailabilityWindows
    {
        private const int ConsoleProtocol = 16, SessionInfoEx = 25;
        private readonly uint pid = GetCurrentProcessId();
        private readonly uint session;

        internal FronteraAvailabilityWindows()
        {
            if (!ProcessIdToSessionId(pid, out session)) session = 0;
        }

        // The Stop panel of a session that follows the Windows screen, see console_panel_class in Frontera's secure_console_panel.hpp. The
        // Agent opens that one without Companion. This only chooses the words in the menu.
        internal static bool ConsolePanelVisible()
        {
            for (var window = IntPtr.Zero; (window = FindWindowEx(IntPtr.Zero, window, "Frontera.ConsolePanel", null)) != IntPtr.Zero;)
                if (IsWindowVisible(window)) return true;
            return false;
        }

        internal static long Now() => unchecked((long)GetTickCount64());

        internal bool Healthy() => Environment.UserInteractive && ActiveConsole()
            && DesktopEnvironment.IsOrdinaryProcess(unchecked((int)pid)) && DesktopEnvironment.IsDefaultDesktop() && ResponsiveShell();

        private bool ActiveConsole()
        {
            if (session == 0 || session > int.MaxValue || WTSGetActiveConsoleSessionId() != session
                || !WTSQuerySessionInformation(IntPtr.Zero, session, ConsoleProtocol, out var protocol, out int bytes))
                return false;
            short reportedProtocol;
            try
            {
                if (protocol == IntPtr.Zero || bytes != sizeof(short)) return false;
                reportedProtocol = Marshal.ReadInt16(protocol);
                if (reportedProtocol != 0) return false;
            }
            finally { if (protocol != IntPtr.Zero) WTSFreeMemory(protocol); }

            if (!WTSQuerySessionInformation(IntPtr.Zero, session, SessionInfoEx, out var state, out bytes)) return false;
            try
            {
                // WTSINFOEXW's first union member is 8-byte aligned.
                int data = Marshal.OffsetOf(typeof(SessionInfoPrefix), nameof(SessionInfoPrefix.Data)).ToInt32();
                return state != IntPtr.Zero && bytes >= data + 3 * sizeof(int) && Marshal.ReadInt32(state) == 1
                    && WTSGetActiveConsoleSessionId() == session && Marshal.ReadInt32(state, data) == session
                    && Marshal.ReadInt32(state, data + sizeof(int)) == 0
                    && Marshal.ReadInt32(state, data + 2 * sizeof(int)) == 1;
            }
            finally { if (state != IntPtr.Zero) WTSFreeMemory(state); }
        }

        private bool ResponsiveShell()
        {
            var window = GetShellWindow();
            var thread = GetWindowThreadProcessId(window, out var shell);
            return thread != 0 && shell != 0 && ProcessIdToSessionId(shell, out var shellSession) && shellSession == session
                // WM_NULL, SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT. Tray evidence comes from the Companion UI pulse.
                && SendMessageTimeout(window, 0, UIntPtr.Zero, IntPtr.Zero, 0x22, 250, out _) != IntPtr.Zero
                && GetShellWindow() == window && GetWindowThreadProcessId(window, out var current) == thread && current == shell;
        }

        internal sealed class Peer : IDisposable
        {
            internal readonly NamedPipeClientStream Stream;
            private readonly ServicePeerIdentity identity;
            private readonly uint pid, session;

            internal Peer(string pipe = FronteraCompanionProtocol.AvailabilityPipe)
            {
                // OPEN_EXISTING, the existing individual rights, overlapped I/O and identification-only SQOS.
                var handle = CreateFile(pipe, 0x00100183, 0, IntPtr.Zero, 3, 0x40110000, IntPtr.Zero);
                try
                {
                    if (handle.IsInvalid || !GetNamedPipeServerProcessId(handle, out pid)
                        || !GetNamedPipeServerSessionId(handle, out session) || pid == 0 || session != 0)
                        throw new InvalidOperationException("Frontera availability service is unavailable.");
                    Stream = new NamedPipeClientStream(PipeDirection.InOut, true, true, handle);
                    identity = ServicePeerIdentity.Open(Stream.SafePipeHandle);
                }
                catch { Stream?.Dispose(); handle.Dispose(); throw; }
            }

            internal void Verify()
            {
                identity.Recheck();
                var handle = Stream.SafePipeHandle;
                if (!GetNamedPipeServerProcessId(handle, out var nowPid) || nowPid != pid
                    || !GetNamedPipeServerSessionId(handle, out var nowSession) || nowSession != session)
                    throw new InvalidOperationException("Frontera availability service changed.");
            }

            public void Dispose() { try { Stream.Dispose(); } finally { identity.Dispose(); } }
        }

        internal static Child Launch(FronteraInstalledImages images, string attempt, string rendezvous, Func<bool> admitted)
        {
            if (!FronteraCompanionProtocol.IsNonce(attempt) || !FronteraCompanionProtocol.IsNonce(rendezvous)
                || attempt == rendezvous) return null;
            var path = FronteraInstalledImages.Helper;
            var command = new StringBuilder("\"" + path + "\" " + FronteraCompanionProtocol.LaunchArgument + " " + attempt + " " + rendezvous);
            var startup = new Startup
            {
                Size = (uint)Marshal.SizeOf(typeof(Startup)), Desktop = @"WinSta0\Default",
                Flags = 1, Show = 1, // STARTF_USESHOWWINDOW and SW_SHOWNORMAL
            };
            if (!admitted()) return null;
            if (!CreateProcess(path, command, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero,
                Path.GetDirectoryName(path), ref startup, out var started)) return null;
            NativeMethods.CloseHandle(started.Thread);
            GC.KeepAlive(images);
            return new Child(new SafeProcessHandle(started.Process, true), started.Pid);
        }

        internal sealed class Child : IDisposable
        {
            private sealed class ProcessWait : WaitHandle
            {
                internal ProcessWait(SafeProcessHandle process)
                { SafeWaitHandle = new SafeWaitHandle(process.DangerousGetHandle(), false); }
            }

            private readonly SafeProcessHandle process;
            private readonly long retainUntil = Now() + FronteraCompanionProtocol.Startup;
            internal readonly uint Pid;
            internal Child(SafeProcessHandle process, uint pid) { this.process = process; Pid = pid; }
            internal bool Ordinary =>
                Pid > 0 && Pid <= int.MaxValue && DesktopEnvironment.IsOrdinaryProcess((int)Pid);

            internal async Task WaitForExitAsync(CancellationToken shutdown)
            {
                using (var wait = new ProcessWait(process))
                    WaitHandle.WaitAny(new[] { wait, shutdown.WaitHandle });
                // Pin even a rapidly exiting child through the entire admission window so its PID
                // cannot identify a replacement while Agent handles SPAWNED.
                var remaining = retainUntil - Now();
                if (remaining > 0 && !shutdown.IsCancellationRequested)
                    await Task.Delay((int)remaining, shutdown).ConfigureAwait(false);
                GC.KeepAlive(process);
            }

            public void Dispose() { process.Dispose(); }
        }

        [StructLayout(LayoutKind.Sequential)] private struct SessionInfoPrefix { internal int Level; internal long Data; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Startup
        {
            internal uint Size;
            internal string Reserved, Desktop, Title;
            internal uint X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
            internal ushort Show, ReservedSize;
            internal IntPtr ReservedBytes, Input, Output, Error;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct Started { internal IntPtr Process, Thread; internal uint Pid, ThreadId; }

        [DllImport("kernel32.dll")] private static extern uint GetCurrentProcessId();
        [DllImport("kernel32.dll")] private static extern ulong GetTickCount64();
        [DllImport("kernel32.dll")] private static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(uint process, out uint session);
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, uint session, int info, out IntPtr buffer, out int bytes);
        [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr buffer);
        [DllImport("user32.dll")] private static extern IntPtr GetShellWindow();
        [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string type, string title);
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessageTimeout(IntPtr window, uint message, UIntPtr wParam, IntPtr lParam,
            uint flags, uint timeout, out UIntPtr result);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafePipeHandle CreateFile(string path, uint access, uint sharing, IntPtr security,
            uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out uint process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerSessionId(SafePipeHandle handle, out uint session);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcess(string application, StringBuilder command, IntPtr processSecurity,
            IntPtr threadSecurity, bool inherit, uint flags, IntPtr environment, string directory, ref Startup startup, out Started result);
    }
}
