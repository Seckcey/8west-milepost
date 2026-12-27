using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Desktop
{
    public sealed class ShellExecutor
    {
        private readonly ShellPolicy policy;
        public ShellExecutor(ShellPolicy policy) { this.policy = policy; }
        public async Task<ShellResult> Execute(ShellCommand command, CancellationToken cancellation)
        {
            policy.Validate(command, DesktopContract.Now);
            var watch = Stopwatch.StartNew(); var stdout = new StringBuilder(); var stderr = new StringBuilder();
            bool truncated = false; var outputLock = new object();Task drains=Task.CompletedTask;
            Action<StringBuilder, char[], int> append = (target, data, count) =>
            {
                lock (outputLock)
                {
                    // Keep draining after truncation, so child pipes cannot deadlock.
                    var available = ShellPolicy.OutputLimit - target.Length;
                    if (count > available) truncated = true;
                    if (available > 0) target.Append(data, 0, Math.Min(available, count));
                }
            };
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            using (var job = new ShellProcessJob())
            using (var process = new Process())
            {
                var pipeName="8West-Westy-Shell-"+Guid.NewGuid().ToString("N");
                var pipeSecurity=new PipeSecurity();
                pipeSecurity.SetAccessRuleProtection(true,false);
                pipeSecurity.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User,PipeAccessRights.FullControl,AccessControlType.Allow));
                using(var scriptPipe=new NamedPipeServerStream(pipeName,PipeDirection.Out,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,4096,pipeSecurity))
                {
                timeout.CancelAfter(command.Deadline==null?command.timeout_seconds*1000
                    :Math.Min(command.timeout_seconds*1000,command.Deadline.RemainingMilliseconds));
                var executable = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
                // The child waits before parsing/executing the approved script. Assign it to a kill-on-close
                // Windows job first, then release it. Descendants cannot escape the job or outlive Stop.
                process.StartInfo = new ProcessStartInfo(executable, Arguments(pipeName))
                {
                    UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
                    WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
                };
                // Do not resolve auto-loaded diagnostic modules from the user's writable module search path.
                process.StartInfo.EnvironmentVariables["PSModulePath"] = Path.Combine(Path.GetDirectoryName(executable), "Modules");
                try
                {
                    timeout.Token.ThrowIfCancellationRequested();
                    if (!process.Start()) throw new InvalidOperationException("shell_start_failed");
                    job.Assign(process);
                    var output = Drain(process.StandardOutput, stdout, append);
                    var error = Drain(process.StandardError, stderr, append);
                    drains=Task.WhenAll(output,error);
                    using (timeout.Token.Register(job.Stop))
                    {
                        timeout.Token.ThrowIfCancellationRequested();
                        await scriptPipe.WaitForConnectionAsync(timeout.Token);
                        using(var writer=new StreamWriter(scriptPipe,new UTF8Encoding(false),4096,true))
                            await WriteScript(writer, command.script);
                        await Task.Run(() => process.WaitForExit());
                        // Kill child processes even when the parent exits normally; close inherited stdout handles.
                        job.Stop(); await drains;
                    }
                    return new ShellResult { state = timeout.IsCancellationRequested ? "unknown" : "completed",
                        exit_code = timeout.IsCancellationRequested ? (int?)null : process.ExitCode,
                        stdout = ShellPolicy.Scrub(stdout.ToString()), stderr = ShellPolicy.Scrub(stderr.ToString()),
                        duration_ms = (int)watch.ElapsedMilliseconds, truncated = truncated
                            || Encoding.UTF8.GetByteCount(stdout.ToString())>ShellPolicy.OutputLimit
                            || Encoding.UTF8.GetByteCount(stderr.ToString())>ShellPolicy.OutputLimit };
                }
                catch (Exception error) when (error is OperationCanceledException || error is InvalidOperationException || error is System.ComponentModel.Win32Exception || error is IOException)
                {
                    job.Stop();
                    try { if(await Task.WhenAny(drains,Task.Delay(2000))==drains)await drains; } catch { }
                    lock(outputLock) return new ShellResult { state = "unknown", stdout = ShellPolicy.Scrub(stdout.ToString()),
                        stderr = timeout.IsCancellationRequested ? "Execution stopped or timed out. Effects before Stop may remain." : "Execution could not be confirmed ("+error.GetType().Name+(error is System.ComponentModel.Win32Exception native?":"+native.NativeErrorCode:"")+").",
                        duration_ms = (int)Math.Min(180000, watch.ElapsedMilliseconds), truncated = truncated };
                }
                }
            }
        }
        internal static string Arguments(string pipeName)
        {
            var wrapper = "$pipe=[IO.Pipes.NamedPipeClientStream]::new('.','"+pipeName+"',[IO.Pipes.PipeDirection]::In); $pipe.Connect(30000); $reader=[IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8); "
                + "if ($reader.ReadLine() -ne 'go') { exit 125 }; try { $westyScriptLength=0; "
                + "if (-not [int]::TryParse($reader.ReadLine(),[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$westyScriptLength)) { throw }; "
                + "$westyScriptChars=[char[]]::new($westyScriptLength); if ($reader.ReadBlock($westyScriptChars,0,$westyScriptLength) -ne $westyScriptLength) { throw } "
                + "} catch { [Console]::Error.WriteLine('The script could not be read in full.'); exit 125 } finally { $reader.Dispose(); $pipe.Dispose() }; $ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
                + "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); try { $westyScriptText=-join $westyScriptChars; "
                + "& ([ScriptBlock]::Create($westyScriptText)); if (-not $?) { exit 1 } } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }";
            return "-NoLogo -NoProfile -NonInteractive -Command \"" + wrapper + "\"";
        }

        internal static async Task WriteScript(StreamWriter writer, string script)
        {
            await writer.WriteLineAsync("go");
            await writer.WriteLineAsync(script.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
            await writer.WriteAsync(script);
            await writer.FlushAsync();
        }

        private static async Task Drain(StreamReader reader, StringBuilder target, Action<StringBuilder, char[], int> append)
        { var buffer = new char[2048]; int count; while ((count = await reader.ReadAsync(buffer, 0, buffer.Length)) > 0) append(target, buffer, count); }
    }
    internal sealed class ShellProcessJob : IDisposable
    {
        private IntPtr handle; private readonly object sync = new object();
        public ShellProcessJob()
        {
            handle = CreateJobObject(IntPtr.Zero, null);
            if (handle == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"shell_job_unavailable");
            var limits = new ExtendedLimit { BasicLimitInformation = new BasicLimit { LimitFlags = 0x2000 } };
            if (!SetInformationJobObject(handle, 9, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedLimit))))
            { var code=Marshal.GetLastWin32Error();Dispose(); throw new System.ComponentModel.Win32Exception(code,"shell_job_unavailable"); }
        }
        public void Assign(Process process)
        {
            lock (sync) if (handle == IntPtr.Zero || !AssignProcessToJobObject(handle, process.Handle))
            { var code=Marshal.GetLastWin32Error();try { process.Kill(); } catch { } throw new System.ComponentModel.Win32Exception(code,"shell_job_unavailable"); }
        }
        public void Stop() { lock (sync) if (handle != IntPtr.Zero) TerminateJobObject(handle, 125); }
        public void Dispose() { lock (sync) { if (handle != IntPtr.Zero) CloseHandle(handle); handle = IntPtr.Zero; } }
        [StructLayout(LayoutKind.Sequential)] private struct BasicLimit { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
        [StructLayout(LayoutKind.Sequential)] private struct IoCounters { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }
        [StructLayout(LayoutKind.Sequential)] private struct ExtendedLimit { public BasicLimit BasicLimitInformation; public IoCounters IoInfo; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(IntPtr job, int type, ref ExtendedLimit info, uint length);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll")] private static extern bool TerminateJobObject(IntPtr job, uint code);
        [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    }
}
