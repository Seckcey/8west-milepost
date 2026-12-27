using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace EightWest.Endpoint
{
    // One server-owned action is one persistent process. Follow-up stdin has its
    // own durable sequence and write identity; a transport failure destroys the
    // process and produces an unknown outcome, never an implicit rerun.
    public sealed class TerminalExecution
    {
        public const int OutputLimit = 65536;
        public const string Contract = "westy-terminal-v2";
        public const string Runtime = "codex-exec-server-0.160.1-windows-x64";
        private readonly string executable;
        private readonly string home;
        private readonly TerminalTrace trace;
        private readonly Func<string, string, CancellationToken, Task<CodexExecutionRuntime>> startRuntime;
        public TerminalExecution(string executable, string privateRuntimeHome)
            : this(executable, privateRuntimeHome, null) { }
        internal TerminalExecution(string executable, string privateRuntimeHome, TerminalTrace trace,
            Func<string, string, CancellationToken, Task<CodexExecutionRuntime>> startRuntime = null)
        {
            this.executable = executable; home = privateRuntimeHome; this.trace = trace;
            // Instance-only initialization seam for the assertion harness. Production
            // always uses the same verified executor; no setting or global override.
            this.startRuntime = startRuntime ?? CodexExecutionRuntime.Start;
        }

        public async Task<TerminalProgress> Execute(TerminalGrant grant,
            Func<TerminalProgress, CancellationToken, Task<TerminalControl>> exchange, CancellationToken cancellation)
        {
            grant.Validate();
            using (var identity = WindowsIdentity.GetCurrent())
                if ((grant.execution_context == "system") != identity.IsSystem) throw new InvalidOperationException("terminal_context_mismatch");
            var watch = Stopwatch.StartNew();
            var output = new StreamOutput(); var error = new StreamOutput();
            var progress = new TerminalProgress { action_id = grant.action_id, fingerprint = grant.fingerprint, state = "running" };
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                timeout.CancelAfter(grant.ExecutionTimeoutMilliseconds);
                CodexExecutionRuntime runtime = null;
                try
                {
                    trace?.Record(TerminalStage.ExecutorInit, TerminalOutcome.Started);
                    runtime = await startRuntime(executable, home, timeout.Token);
                    trace?.Record(TerminalStage.ExecutorReady, TerminalOutcome.Succeeded);
                    // Confirm current authority before the first process/start, after runtime startup.
                    trace?.Record(TerminalStage.InitialAuthority, TerminalOutcome.Started);
                    var initial = await exchange(progress, timeout.Token);
                    RequireLease(initial);
                    if (initial.input != null) throw new InvalidOperationException("terminal_input_before_start");
                    trace?.Record(TerminalStage.InitialAuthority, TerminalOutcome.Succeeded);
                    var powershell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
                    var cwd = grant.working_directory ?? (grant.execution_context == "system" ? Environment.GetFolderPath(Environment.SpecialFolder.System) : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
                    // Script bytes stay out of the process command line and disk. A private pipe
                    // also avoids the Windows command-line length limit while keeping stdin usable.
                    var pipeName = "8West-Westy-Terminal-" + Guid.NewGuid().ToString("N");
                    var security = new PipeSecurity(); security.SetAccessRuleProtection(true, false);
                    security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl, AccessControlType.Allow));
                    using (var pipe = new NamedPipeServerStream(pipeName, PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security))
                    {
                        var argv = Arguments(powershell, pipeName);
                        trace?.Record(TerminalStage.ProcessStart, TerminalOutcome.Started);
                        await runtime.StartProcess(grant.action_id, argv, cwd, grant.tty, true, timeout.Token);
                        trace?.Record(TerminalStage.ProcessStart, TerminalOutcome.Succeeded);
                        trace?.Executing(); // Later pipe/read/control failures are not process/start failures.
                        await pipe.WaitForConnectionAsync(timeout.Token);
                        using (var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, true))
                            await WriteScript(writer, grant.command);
                    }
                    long? cursor = null;
                    while (true)
                    {
                        var chunk = await runtime.Read(grant.action_id, cursor, 16384, 500, timeout.Token);
                        foreach (var item in chunk.Chunks)
                        {
                            if (cursor != null && item.Sequence <= cursor) throw new InvalidOperationException("terminal_output_repeated");
                            if (cursor != null && item.Sequence != cursor + 1) progress.truncated = true;
                            (item.Stream == "stderr" ? error : output).Append(item.Bytes);
                            cursor = item.Sequence;
                        }
                        progress.sequence++;
                        progress.stdout = output.Text;
                        progress.stderr = error.Text;
                        progress.truncated |= output.Truncated || error.Truncated;
                        progress.duration_ms = watch.ElapsedMilliseconds;
                        if (chunk.Closed)
                        {
                            progress.state = chunk.Exited && chunk.ExitCode.HasValue && chunk.Failure == null ? "completed" : "unknown";
                            progress.exit_code = progress.state == "completed" ? chunk.ExitCode : null;
                            return progress;
                        }
                        var control = await exchange(progress, timeout.Token);
                        RequireLease(control);
                        if (control.input != null)
                        {
                            var input = control.input;
                            if (input.sequence != progress.input_sequence + 1 || !TerminalGrant.IsId(input.write_id)
                                || input.chars == null || Encoding.UTF8.GetByteCount(input.chars) > 16384)
                                throw new InvalidOperationException("terminal_input_contract");
                            // The caller releases only authorized inputs. The runtime deduplicates write_id.
                            if (await runtime.Write(grant.action_id, input.write_id, Encoding.UTF8.GetBytes(input.chars), timeout.Token) != "accepted")
                                throw new IOException("terminal_input_outcome_unknown");
                            progress.input_sequence = input.sequence;
                        }
                    }
                }
                catch (Exception e) when (e is OperationCanceledException || e is IOException || e is InvalidOperationException || e is ObjectDisposedException)
                {
                    trace?.Failure(e);
                    progress.sequence++;
                    progress.state = "unknown"; progress.exit_code = null;
                    progress.stdout = output.Text; progress.stderr = error.Text;
                    progress.duration_ms = watch.ElapsedMilliseconds;
                    progress.truncated |= output.Truncated || error.Truncated;
                    return progress;
                }
                catch (Exception failure) when (!(failure is OutOfMemoryException) && !(failure is StackOverflowException))
                {
                    trace?.Failure(failure);
                    throw; // Preserve the peer's existing treatment of other initialization failures.
                }
                finally { runtime?.Dispose(); }
            }
        }
        private static void RequireLease(TerminalControl control)
        { if (control == null || control.state != "running") throw new OperationCanceledException("terminal_authority_lost"); }
        internal static string[] Arguments(string powershell, string pipeName)
        {
            var wrapper = "$westyScriptPipe=[IO.Pipes.NamedPipeClientStream]::new('.','" + pipeName + "',[IO.Pipes.PipeDirection]::In); $westyScriptPipe.Connect(15000); "
                + "$westyScriptReader=[IO.StreamReader]::new($westyScriptPipe,[Text.Encoding]::UTF8); try { $westyScriptLength=0; "
                + "if (-not [int]::TryParse($westyScriptReader.ReadLine(),[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$westyScriptLength)) { throw }; "
                + "$westyScriptChars=[char[]]::new($westyScriptLength); if ($westyScriptReader.ReadBlock($westyScriptChars,0,$westyScriptLength) -ne $westyScriptLength) { throw } "
                + "} catch { [Console]::Error.WriteLine('The script could not be read in full.'); exit 125 } finally { $westyScriptReader.Dispose(); $westyScriptPipe.Dispose() }; "
                + "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
                // Resolve the standard utility module directly before ordinary
                // commands trigger a potentially large module-discovery scan.
                // Keep PSModulePath and normal autoload available to the script.
                + "try { Import-Module ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1')); "
                + "$westyScriptText=-join $westyScriptChars; "
                + "& ([ScriptBlock]::Create($westyScriptText)); if (-not $?) { exit 1 } } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }";
            return new[] { powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", wrapper };
        }

        internal static async Task WriteScript(StreamWriter writer, string script)
        {
            await writer.WriteLineAsync(script.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
            await writer.WriteAsync(script);
            await writer.FlushAsync();
        }

        private sealed class StreamOutput
        {
            private readonly Decoder decoder = new UTF8Encoding(false, false).GetDecoder();
            private readonly StringBuilder text = new StringBuilder();
            public bool Truncated { get; private set; }
            public string Text => text.ToString();
            public void Append(byte[] bytes)
            {
                var characters = new char[bytes.Length + 2];
                var count = decoder.GetChars(bytes, 0, bytes.Length, characters, 0, false);
                text.Append(characters, 0, count);
                while (Encoding.UTF8.GetByteCount(text.ToString()) > OutputLimit)
                {
                    var remove = Math.Max(1, text.Length / 8);
                    if (remove < text.Length && char.IsLowSurrogate(text[remove])) remove++;
                    text.Remove(0, remove); Truncated = true;
                }
            }
        }
    }

    public sealed class TerminalGrant
    {
        public string action_id, run_id, session_id, command, working_directory, execution_context, runtime, fingerprint;
        public bool tty;
        public int timeout_seconds;
        public int lease_version;
        public long expires_at;
        private readonly Stopwatch age = Stopwatch.StartNew();
        private int initialMilliseconds;
        private string boundFields, boundFingerprint;
        public int RemainingMilliseconds => (int)Math.Max(0L, initialMilliseconds - age.ElapsedMilliseconds);
        public int ExecutionTimeoutMilliseconds => lease_version == 1
            ? (timeout_seconds == 0 ? Timeout.Infinite : checked(timeout_seconds * 1000)) : RemainingMilliseconds;
        public static bool IsId(string value) => value != null && value.Length == 32 && value.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        public static TerminalGrant Parse(string payload, string expectedFingerprint, long serverUnixMilliseconds, int roundTripMilliseconds)
        {
            if (payload == null || payload.Length > 131072 || roundTripMilliseconds < 0 || roundTripMilliseconds > 15000) throw new InvalidOperationException("terminal_grant_invalid");
            if (serverUnixMilliseconds <= 0 || serverUnixMilliseconds > 253402300799999L) throw new InvalidOperationException("terminal_clock_invalid");
            string hash;
            using (var sha = SHA256.Create()) hash = BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(TerminalExecution.Contract + "\n" + payload))).Replace("-", "").ToLowerInvariant();
            if (hash != expectedFingerprint) throw new InvalidOperationException("terminal_fingerprint_changed");
            var json = new JavaScriptSerializer { MaxJsonLength = 131072, RecursionLimit = 8 };
            var value = json.Deserialize<Dictionary<string, object>>(payload);
            var keys = new[] { "action_id", "run_id", "session_id", "command", "working_directory", "execution_context", "runtime", "tty", "timeout_seconds", "expires_at" };
            if (value.TryGetValue("lease_version", out var lease))
            {
                if (!(lease is int) || (int)lease != 1) throw new InvalidOperationException("terminal_grant_invalid");
                keys = keys.Concat(new[] { "lease_version" }).ToArray();
            }
            if (value.Count != keys.Length || keys.Any(k => !value.ContainsKey(k))) throw new InvalidOperationException("terminal_grant_invalid");
            foreach (var key in new[] { "action_id", "run_id", "session_id", "command", "execution_context", "runtime" })
                if (!(value[key] is string)) throw new InvalidOperationException("terminal_grant_invalid");
            if (!(value["tty"] is bool) || !(value["timeout_seconds"] is int) || !(value["expires_at"] is int || value["expires_at"] is long)
                || (value["working_directory"] != null && !(value["working_directory"] is string))) throw new InvalidOperationException("terminal_grant_invalid");
            var grant = json.Deserialize<TerminalGrant>(payload);
            grant.fingerprint = expectedFingerprint;
            if (grant.expires_at <= 0 || grant.expires_at > 253402300799L) throw new InvalidOperationException("terminal_clock_invalid");
            var lifetime = grant.expires_at * 1000 - serverUnixMilliseconds;
            if (lifetime <= 0 || lifetime > 900000) throw new InvalidOperationException("terminal_clock_invalid");
            grant.initialMilliseconds = checked((int)(grant.lease_version == 1 ? lifetime - roundTripMilliseconds
                : Math.Min((long)grant.timeout_seconds * 1000, lifetime - roundTripMilliseconds)));
            grant.boundFields = grant.BoundFields(); grant.boundFingerprint = expectedFingerprint;
            grant.Validate();
            return grant;
        }
        public void Validate()
        {
            if (boundFields == null || boundFields != BoundFields() || boundFingerprint != fingerprint
                || !IsId(action_id) || !IsId(run_id) || !IsId(session_id) || runtime != TerminalExecution.Runtime
                || command == null || string.IsNullOrWhiteSpace(command) || command.Length > 16000 || command.IndexOf('\0') >= 0
                || (working_directory != null && (!Path.IsPathRooted(working_directory) || working_directory.IndexOf('\0') >= 0))
                || (execution_context != "user" && execution_context != "system")
                || (lease_version == 1 ? timeout_seconds < 0 || timeout_seconds > 2147483 : lease_version != 0 || timeout_seconds < 1 || timeout_seconds > 900)
                || RemainingMilliseconds <= 0 || RemainingMilliseconds > 900000) throw new InvalidOperationException("terminal_grant_invalid");
        }
        private string BoundFields() => new JavaScriptSerializer().Serialize(new { action_id, run_id, session_id, command, working_directory, execution_context, runtime, tty, timeout_seconds, expires_at, lease_version });
    }
    public sealed class TerminalProgress
    {
        public string action_id, fingerprint, state;
        public long sequence, input_sequence;
        public int? exit_code;
        public string stdout = "", stderr = "";
        public long duration_ms;
        public bool truncated;
    }
    public sealed class TerminalControl { public string state; public TerminalInput input; }
    public sealed class TerminalInput { public long sequence; public string write_id, chars; }
}
