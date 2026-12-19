using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace EightWest.Agent
{
    internal sealed partial class FronteraTunnelWindows
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes { internal int Length; internal IntPtr Descriptor; internal int Inherit; }

        [StructLayout(LayoutKind.Sequential)]
        private struct SessionInfoPrefix { internal int Level; internal long Data; }

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint session, out SafeAccessTokenHandle token);

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, uint session, int field, out IntPtr result, out int bytes);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr value);

        [StructLayout(LayoutKind.Sequential)]
        private struct SessionInfo1
        {
            internal uint Environment;
            internal int State;
            internal uint Session;
            internal IntPtr SessionName, HostName, UserName, DomainName, FarmName;
        }

        [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsExW", SetLastError = true)]
        private static extern bool WTSEnumerateSessionsEx(IntPtr server, ref uint level, uint filter, out IntPtr sessions, out uint count);

        [DllImport("wtsapi32.dll", EntryPoint = "WTSFreeMemoryExW", SetLastError = true)]
        private static extern bool WTSFreeMemoryEx(int type, IntPtr memory, uint count);

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl, int revision,
            out IntPtr descriptor, IntPtr length);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafePipeHandle CreateNamedPipe(string path, uint open, uint mode, uint instances, uint outputSize,
            uint inputSize, uint timeout, ref SecurityAttributes attributes);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint session);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(uint pid, out uint session);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder name, ref uint size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetModuleFileName(IntPtr module, StringBuilder name, int size);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int field, IntPtr value, int bytes, out int required);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int field, out int value, int bytes, out int required);
    }
}
