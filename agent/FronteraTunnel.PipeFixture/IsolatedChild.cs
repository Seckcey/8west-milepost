using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using EightWest.Agent;
using Microsoft.Win32.SafeHandles;

internal sealed class IsolatedChild : IDisposable
{
    private const uint ExtendedStartupInfo = 0x00080000;
    private const uint Suspended = 0x00000004;
    private const uint NoWindow = 0x08000000;
    private const uint UseStdHandles = 0x00000100;
    private const uint KillOnClose = 0x00002000;
    private const uint FailureCode = 71;
    private const uint Timeout = 258;
    private SafeFileHandle _job, _child;
    private IntPtr _desktop;
    private bool _disposed;
    internal FileStream FromChild { get; private set; }
    internal FileStream ToChild { get; private set; }
    internal string Desktop { get; } = "FronteraPipe-" + Guid.NewGuid().ToString("N");
    internal uint Process { get; private set; }
    internal uint Session { get; private set; }
    internal long DispatchedAt { get; private set; }

    internal IsolatedChild(string path)
    {
        try
        {
            _desktop = CreateDesktop(Desktop, IntPtr.Zero, IntPtr.Zero, 0, 0x0083, IntPtr.Zero);
            Require(_desktop != IntPtr.Zero);
            _job = CreateJobObject(IntPtr.Zero, null);
            Require(!_job.IsInvalid);
            var limits = new ExtendedLimits { Basic = new BasicLimits { Flags = KillOnClose } };
            Require(SetInformationJobObject(_job, 9, ref limits, Marshal.SizeOf<ExtendedLimits>()));

            LanDeployPromptHandles.CreatePipe(out var parentRead, out var childWrite);
            using (var read = new SafeFileHandle(parentRead, true))
            using (var writer = new SafeFileHandle(childWrite, true))
            {
                LanDeployPromptHandles.CreatePipe(out var childRead, out var parentWrite);
                using (var reader = new SafeFileHandle(childRead, true))
                using (var write = new SafeFileHandle(parentWrite, true))
                using (var list = new LanDeployPromptHandles(childRead, childWrite))
                {
                    var startup = new StartupInfoEx
                    {
                        Basic = new StartupInfo
                        {
                            Size = Marshal.SizeOf<StartupInfoEx>(), Desktop = Desktop, Flags = UseStdHandles,
                            Input = childRead, Output = childWrite, Error = childWrite,
                        },
                        Attributes = list.AttributeList,
                    };
                    list.EnableInheritance();
                    Require(CreateProcess(path, new StringBuilder("\"" + path + "\""), IntPtr.Zero, IntPtr.Zero, true,
                        ExtendedStartupInfo | Suspended | NoWindow, IntPtr.Zero, Path.GetDirectoryName(path), ref startup, out var child));
                    _child = new SafeFileHandle(child.Handle, true);
                    using (var thread = new SafeFileHandle(child.Thread, true))
                    {
                        if (!AssignProcessToJobObject(_job, _child))
                        {
                            TerminateProcess(_child, FailureCode);
                            WaitForSingleObject(_child, 3000);
                            throw new InvalidOperationException("child job assignment");
                        }
                        writer.Dispose();
                        reader.Dispose();
                        FromChild = new FileStream(Duplicate(read), FileAccess.Read, 4096, false);
                        ToChild = new FileStream(Duplicate(write), FileAccess.Write, 4096, false);
                        Require(ProcessIdToSessionId(child.Pid, out var session) && session != 0 && session != uint.MaxValue
                            && ProcessIdToSessionId(GetCurrentProcessId(), out var ours) && session == ours);
                        Process = child.Pid;
                        Session = session;
                        DispatchedAt = PipeClock.Read().Elapsed;
                        Require(ResumeThread(thread) == 1);
                    }
                }
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    // Duplicate only the noninheritable parent end. FileStream owns the duplicate.
    private static SafeFileHandle Duplicate(SafeFileHandle original)
    {
        var self = GetCurrentProcess();
        Require(DuplicateHandle(self, original, self, out var copy, 0, false, 2));
        return copy;
    }

    internal uint WaitForExit()
    {
        Require(WaitForSingleObject(_child, 3000) == 0 && GetExitCodeProcess(_child, out _));
        var until = checked(PipeClock.Read().Elapsed + 1000);
        do
        {
            Require(QueryInformationJobObject(_job, 1, out var accounting, Marshal.SizeOf<Accounting>(), IntPtr.Zero));
            if (accounting.ActiveProcesses == 0)
            {
                Require(GetExitCodeProcess(_child, out var code));
                return code;
            }
            Thread.Sleep(10);
        } while (PipeClock.Read().Elapsed < until);
        throw new InvalidOperationException("private job cleanup");
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_job != null && !_job.IsInvalid && _child != null &&
            WaitForSingleObject(_child, 0) == Timeout)
        {
            TerminateJobObject(_job, FailureCode);
            WaitForSingleObject(_child, 3000);
        }
        _job?.Dispose();
        _child?.Dispose();
        ToChild?.Dispose();
        FromChild?.Dispose();
        if (_desktop != IntPtr.Zero && !CloseDesktop(_desktop))
            throw new InvalidOperationException("private desktop cleanup");
    }

    private static void Require(bool result)
    {
        if (!result) throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        internal int Size;
        internal string Reserved, Desktop, Title;
        internal int X, Y, Width, Height, XChars, YChars, Color;
        internal uint Flags;
        internal short Show, ReservedBytes;
        internal IntPtr ReservedPointer, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfoEx
    {
        internal StartupInfo Basic;
        internal IntPtr Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        internal IntPtr Handle, Thread;
        internal uint Pid, ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits
    {
        internal long ProcessUserTime, JobUserTime;
        internal uint Flags;
        internal UIntPtr MinimumWorkingSet, MaximumWorkingSet;
        internal uint ActiveLimit;
        internal UIntPtr Affinity;
        internal uint Priority, Scheduling;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimits
    {
        internal BasicLimits Basic;
        internal ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        internal UIntPtr ProcessLimit, JobLimit, PeakProcess, PeakJob;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Accounting
    {
        internal long User, Kernel, PeriodUser, PeriodKernel;
        internal uint Faults, Processes, ActiveProcesses, TerminatedProcesses;
    }

    [DllImport("user32.dll", EntryPoint = "CreateDesktopW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateDesktop(string name, IntPtr device, IntPtr mode, uint flags, uint access, IntPtr security);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcess(string application, StringBuilder command, IntPtr processAttributes,
        IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory,
        ref StartupInfoEx startup, out ProcessInfo process);
    [DllImport("kernel32.dll", EntryPoint = "CreateJobObjectW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref ExtendedLimits limits, int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(SafeFileHandle job, int kind, out Accounting accounting, int size, IntPtr returned);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeFileHandle process);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateJobObject(SafeFileHandle job, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(SafeFileHandle process, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(SafeFileHandle thread);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(SafeFileHandle handle, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(SafeFileHandle handle, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ProcessIdToSessionId(uint process, out uint session);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentProcessId();
    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool DuplicateHandle(IntPtr source,
        SafeFileHandle handle, IntPtr target, out SafeFileHandle copy, uint access, bool inheritable, uint options);
}
