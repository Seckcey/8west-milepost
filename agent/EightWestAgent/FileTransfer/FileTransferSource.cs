using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace EightWest.Agent
{
    internal sealed class FileTransferRefused : Exception
    {
        internal readonly string Reason;
        internal readonly int Code;
        internal FileTransferRefused(string reason, int code = 0) : base(reason + " " + code) { Reason = reason; Code = code; }
    }

    internal struct FileFacts
    {
        internal bool Disk;
        internal uint Attributes, Links, Volume;
        internal long Length, FileId, LastWrite;
        internal string FinalPath;
    }

    internal interface IFileProbe
    {
        bool IsFixed(string root);
        SafeFileHandle Open(string path);
        FileFacts Inspect(SafeFileHandle file);
    }

    internal sealed class WindowsFileProbe : IFileProbe
    {
        internal const uint OpenReparsePoint = 0x00200000, OpenNoRecall = 0x00100000;
        public bool IsFixed(string root) => GetDriveType(root) == 3;

        public SafeFileHandle Open(string path)
        {
            try
            {
                return OpenFile(path, 0x100081, FileShare.ReadWrite | FileShare.Delete, FileMode.Open,
                    OpenReparsePoint | OpenNoRecall | 0x08000000);
            }
            catch (Win32Exception e) when (e.NativeErrorCode == 5)
            {
                // Classification only. Never retry the open with broader access.
                uint attributes = GetFileAttributes(@"\\?\" + path);
                if (attributes != uint.MaxValue && (attributes & 0x10) != 0)
                    throw new FileTransferRefused("not_a_file", 5);
                throw;
            }
        }

        internal static SafeFileHandle OpenFile(string path, uint access, FileShare share, FileMode mode, uint flags)
        {
            var handle = CreateFile(@"\\?\" + path, access, share, IntPtr.Zero, mode, flags, IntPtr.Zero);
            if (!handle.IsInvalid) return handle;
            int code = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(code);
        }

        public FileFacts Inspect(SafeFileHandle file)
        {
            if (GetFileType(file) != 1) return default;
            if (!GetFileInformationByHandle(file, out var info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var path = new StringBuilder(1024);
            var length = GetFinalPathNameByHandle(file, path, (uint)path.Capacity, 0);
            var final = length > 0 && length < path.Capacity ? path.ToString() : "";
            return new FileFacts {
                Disk = true, Attributes = info.Attributes, Links = info.Links, Volume = info.Volume,
                Length = ((long)info.SizeHigh << 32) | info.SizeLow,
                LastWrite = ((long)info.Written.dwHighDateTime << 32) | (uint)info.Written.dwLowDateTime,
                FileId = ((long)info.IndexHigh << 32) | info.IndexLow,
                FinalPath = final.StartsWith(@"\\?\", StringComparison.Ordinal) && final.Length > 6
                    && final[5] == ':' && final[6] == '\\' ? final.Substring(4) : null
            };
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Information
        {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetDriveType(string root);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributes(string path);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, FileShare share, IntPtr security,
            FileMode mode, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetFileType(SafeFileHandle file);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out Information info);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);
    }

    internal static class FileTransferSource
    {
        private static SafeWaitHandle CurrentThread()
        {
            var id = GetCurrentThreadId();
            if (id == 0) throw new FileTransferRefused("access_denied");
            var thread = OpenThread(1, false, id);
            if (!thread.IsInvalid) return thread;
            int error = Marshal.GetLastWin32Error();
            thread.Dispose();
            throw new FileTransferRefused("access_denied", error);
        }

        // The job thread owns the push through close. Only the watchdog runs elsewhere.
        internal sealed class PushWatchdog : IDisposable
        {
            private readonly SafeWaitHandle _thread = CurrentThread();
            private readonly Timer _timer;
            private readonly CancellationTokenRegistration _registration;
            private bool _enabled;
            private bool _reported;

            internal PushWatchdog(CancellationToken token, Action interruptForTests = null)
            {
                _timer = new Timer(_ => {
                    lock (_thread)
                    {
                        if (!_enabled) return;
                        if (interruptForTests != null) interruptForTests();
                        else if (!CancelSynchronousIo(_thread))
                        {
                            int error = Marshal.GetLastWin32Error();
                            if (error != 1168 && !_reported)
                            {
                                _reported = true;
                                Log.Warn($"File transfer cancel failed code={error}");
                            }
                        }
                    }
                }, null, Timeout.Infinite, Timeout.Infinite);
                _registration = token.Register(() => _timer.Change(0, 100));
            }

            internal void Enable(bool enabled) { lock (_thread) _enabled = enabled; }

            public void Dispose()
            {
                Enable(false);
                _registration.Dispose();
                _timer.Dispose();
                _thread.Dispose();
            }
        }

        internal static OpenedSource Open(string path, long maxBytes, IFileProbe probe, TimeSpan limit,
            CancellationToken stop = default)
        {
            if (!FileTransferRules.IsPullPath(path) || FileTransferRules.IsCredentialStore(path))
                throw new FileTransferRefused("protected_path");
            return Bounded(() => {
                try
                {
                    if (!probe.IsFixed(path.Substring(0, 3))) throw new FileTransferRefused("not_a_file");
                    var handle = probe.Open(path);
                    try { return new OpenedSource(handle, path, maxBytes, probe, stop); }
                    catch { handle.Dispose(); throw; }
                }
                catch (Win32Exception e) { throw OpenError(e.NativeErrorCode); }
            }, limit, stop, source => source.Dispose());
        }

        internal static T Bounded<T>(Func<T> work, TimeSpan limit, CancellationToken stop, Action<T> late = null)
        {
            stop.ThrowIfCancellationRequested();
            var gate = new object();
            SafeWaitHandle thread = null;
            bool abandoned = false;
            var task = Task.Factory.StartNew(() =>
            {
                using (var current = CurrentThread())
                {
                    lock (gate)
                    {
                        if (abandoned) throw new FileTransferRefused("timed_out");
                        thread = current;
                    }
                    try { return work(); }
                    finally { lock (gate) thread = null; }
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

            try
            {
                if (Task.WaitAny(new Task[] { task }, (int)limit.TotalMilliseconds, stop) == 0)
                    return task.GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) { }
            // A filter can ignore cancellation. Dispose any handle returned after the caller has left.
            task.ContinueWith(t => {
                if (t.Status == TaskStatus.RanToCompletion) late?.Invoke(t.Result);
                else _ = t.Exception;
            }, TaskScheduler.Default);
            int error = 0;
            lock (gate)
            {
                abandoned = true;
                if (thread != null && !CancelSynchronousIo(thread))
                    error = Marshal.GetLastWin32Error();
            }
            throw TimeoutError(task, error);
        }

        internal static FileTransferRefused TimeoutError(Task task, int error)
        {
            // Allow cancellation to unwind, but never wait indefinitely for a filter driver.
            if (Task.WaitAny(new[] { task }, 500) == 0 && task.Exception?.GetBaseException() is FileTransferRefused refusal)
                error = refusal.Code;
            return new FileTransferRefused("timed_out", error);
        }

        private static FileTransferRefused OpenError(int code)
        {
            switch (code)
            {
                case 2: case 3: case 15: case 21: case 53: case 67: case 123:
                    return new FileTransferRefused("not_found", code);
                case 995: return new FileTransferRefused("timed_out", code);
                default: return new FileTransferRefused("access_denied", code);
            }
        }

        [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeWaitHandle OpenThread(uint access, bool inherit, uint id);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CancelSynchronousIo(SafeWaitHandle thread);
    }

    internal sealed class OpenedSource : IDisposable
    {
        private readonly SafeFileHandle _file;
        private readonly IFileProbe _probe;
        private readonly FileFacts _opened;
        private readonly CancellationToken _stop;
        private long _read;
        internal long Length => _opened.Length;

        internal OpenedSource(SafeFileHandle file, string path, long maxBytes, IFileProbe probe, CancellationToken stop)
        {
            _file = file;
            _probe = probe;
            _stop = stop;
            _opened = probe.Inspect(file);
            if (!_opened.Disk || (_opened.Attributes & 0x50) != 0) throw new FileTransferRefused("not_a_file");
            if ((_opened.Attributes & 0x400) != 0 || _opened.Links != 1) throw new FileTransferRefused("is_a_link");
            if ((_opened.Attributes & 0x441000) != 0) throw new FileTransferRefused("not_a_file");
            if (!FileTransferRules.IsPullPath(_opened.FinalPath)) throw new FileTransferRefused("is_a_link");
            if (FileTransferRules.IsCredentialStore(_opened.FinalPath))
                throw new FileTransferRefused("protected_path");
            if (!string.Equals(path, _opened.FinalPath, StringComparison.OrdinalIgnoreCase))
                throw new FileTransferRefused("is_a_link");
            if (Length < 0 || Length > maxBytes) throw new FileTransferRefused("too_large");
        }

        internal int Read(byte[] buffer, int count, int limitMilliseconds = 60000)
        {
            if (count < 0 || count > buffer.Length) throw new ArgumentOutOfRangeException(nameof(count));
            count = (int)Math.Min(count, Length - _read);
            if (count == 0) return 0;
            _stop.ThrowIfCancellationRequested();
            var task = Task.Run(() => {
                if (!ReadFile(_file, buffer, count, out var n, IntPtr.Zero))
                {
                    int code = Marshal.GetLastWin32Error();
                    throw new FileTransferRefused(code == 995 ? "timed_out" : "upload_failed", code);
                }
                if (n <= 0 || n > count) throw new FileTransferRefused("upload_failed");
                return n;
            });
            try
            {
                if (Task.WaitAny(new Task[] { task }, limitMilliseconds, _stop) == 0)
                {
                    var n = task.GetAwaiter().GetResult();
                    _read += n;
                    return n;
                }
            }
            catch (OperationCanceledException) { }
            task.ContinueWith(t => { _ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
            int error = CancelIoEx(_file, IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error();
            throw FileTransferSource.TimeoutError(task, error);
        }

        internal void RecheckIdentity() => RecheckIdentity(TimeSpan.FromSeconds(60));

        internal void RecheckIdentity(TimeSpan limit)
        {
            var current = FileTransferSource.Bounded(() => _probe.Inspect(_file), limit, _stop);
            if (!current.Disk || current.Links != 1 || current.Attributes != _opened.Attributes
                || current.Volume != _opened.Volume || current.FileId != _opened.FileId || current.FinalPath != _opened.FinalPath)
                throw new FileTransferRefused("is_a_link");
        }

        public void Dispose() => _file.Dispose();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(SafeFileHandle file, [Out] byte[] buffer, int count, out int read, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CancelIoEx(SafeFileHandle file, IntPtr overlapped);
    }
}
