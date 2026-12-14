using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Endpoint;

namespace EightWest.Desktop
{
    // One private direct MCP process per Westy task. No shared daemon, local
    // listener, browser shim, UIA client, synthetic-input hook or model runtime.
    internal sealed class CuaPreferenceRefusal : InvalidOperationException
    { internal CuaPreferenceRefusal() : base("tool_restriction") { } }
    internal sealed class CuaMcpClient : IDisposable
    {
        internal const string BinarySha256 = ModulePins.ComputerUseSha256;
        internal const long BinarySize = ModulePins.ComputerUseSize;
        internal const int MaxResponse = 3800000;
        private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = MaxResponse, RecursionLimit = 64 };
        private readonly SemaphoreSlim serial = new SemaphoreSlim(1, 1);
        private readonly EndpointRuntimeProcess process;
        private readonly string session;
        private readonly StreamWriter input;
        private readonly char[] outputBuffer = new char[4096];
        private int outputOffset, outputLength;
        private readonly HashSet<string> sessionTools = new HashSet<string>(StringComparer.Ordinal);
        private readonly CancellationTokenSource stopped = new CancellationTokenSource();
        private long sequence;
        private int inFlight;
        private int aborted;
        private bool disposed;
        private Task<bool> ending;
        private readonly object lifecycle = new object();
        internal bool Alive { get { try { return !stopped.IsCancellationRequested && !process.HasExited; } catch (InvalidOperationException) { return false; } } }
        internal int ProcessId => process.Id;
        internal static string InstalledPath => Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "Cua", "cua-driver.exe"));

        internal static void VerifyBinary(string path)
        {
            using (LockBinary(path)) { }
        }
        internal static IDisposable LockBinary(string path, ModuleDirectories checkedDirectories = null) =>
            ModuleImage.OpenVerified(path, BinarySize, BinarySha256, checkedDirectories: checkedDirectories);

        private CuaMcpClient(EndpointRuntimeProcess process, string session)
        {
            this.process = process; this.session = session;
            input = process.StandardInput;
        }
        internal static CuaMcpClient Start(DesktopGrant grant)
        {
            var install = Directory.GetParent(Path.GetDirectoryName(InstalledPath)).FullName;
            return Start(grant, new ModuleStore(install));
        }
        internal static ProcessStartInfo StartInfo(ModuleStore store)
        {
            var bundled = ModulePins.ComputerUse.BundledPath(store.Install);
            var path = store.Resolve(ModulePins.ComputerUse, bundled);
            // StartRoot owns hidden-process flags and byte-exact stdio pipes.
            var bundleDirectory = Path.GetDirectoryName(bundled);
            var info = new ProcessStartInfo(path, "mcp --direct --grant existing-profile") {
                WorkingDirectory = string.Equals(path, bundled, StringComparison.OrdinalIgnoreCase) && Directory.Exists(bundleDirectory)
                    ? bundleDirectory : store.Install
            };
            // Keep existing upstream managed/user policy. The explicit direct
            // flag isolates process ownership; the unqualified envelope extension
            // is excluded because Westy uses the standard MCP wire contract.
            info.EnvironmentVariables.Remove("CUA_DRIVER_MCP_ENVELOPES");
            return info;
        }
        internal static CuaMcpClient Start(DesktopGrant grant, ModuleStore store)
        {
            var info = StartInfo(store);
            var path = info.FileName;
            IDisposable lease = null;
            EndpointRuntimeProcess child = null;
            try
            {
                lease = LockBinary(path, store.HoldLaunch(ModulePins.ComputerUse, path));
                child = EndpointRuntimeProcess.StartRoot(info);
                child.RetainUntilExit(lease);
                lease = null;
            }
            catch
            {
                if (child != null)
                {
                    try { if (!child.HasExited) child.Kill(); }
                    finally { child.WaitForExit(-1); child.Dispose(); }
                }
                throw;
            }
            finally { lease?.Dispose(); }
            var client = new CuaMcpClient(child, "westy-" + grant.task_id + "-" + grant.epoch);
            // Drain diagnostics without persisting screen content or typed text.
            _ = Task.Run(async () => { var buffer = new char[2048]; try { while (await child.StandardError.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false) != 0) { } } catch (Exception) { } });
            return client;
        }

        // A stream-backed entry point keeps lifecycle/wire tests off the desktop.
        internal static CuaMcpClient ForTest(EndpointRuntimeProcess child, string session) => new CuaMcpClient(child, session);
        internal async Task DiscoverTools(CancellationToken cancellation)
        {
            var reply = await Request("initialize", new { protocolVersion = "2025-06-18", capabilities = new { },
                clientInfo = new { name = "Westy Companion", version = "1" } }, cancellation).ConfigureAwait(false);
            if (!(reply is IDictionary<string, object> initialized) || !initialized.TryGetValue("protocolVersion", out var protocol)
                || protocol as string != "2025-06-18") throw new IOException("cua_protocol_invalid");
            var catalog = await Request("tools/list", new { }, cancellation).ConfigureAwait(false);
            if (!(catalog is IDictionary<string, object> list) || !list.TryGetValue("tools", out var raw) || !(raw is object[] tools))
                throw new IOException("cua_catalog_invalid");
            foreach (var tool in tools.OfType<IDictionary<string, object>>())
                if (tool.TryGetValue("name", out var name) && name is string && tool.TryGetValue("inputSchema", out var schema)
                    && schema is IDictionary<string, object> input && input.TryGetValue("properties", out var properties)
                    && properties is IDictionary<string, object> props && props.ContainsKey("session")) sessionTools.Add((string)name);
        }
        internal async Task Initialize(CancellationToken cancellation)
        {
            await DiscoverTools(cancellation).ConfigureAwait(false);
            var started = await Request("tools/call", new { name = "start_session", arguments = new { session } }, cancellation).ConfigureAwait(false);
            if (IsError(started)) throw new IOException("cua_session_unavailable");
        }

        internal async Task<object> Call(CuaCommand command, CancellationToken cancellation)
        {
            var parameters = json.DeserializeObject(command.params_json) as Dictionary<string, object>;
            if (parameters == null) throw new InvalidOperationException("cua_parameters_invalid");
            if (command.method == "tools/call")
            {
                if (!parameters.TryGetValue("name", out var name) || !(name is string)
                    || !parameters.TryGetValue("arguments", out var raw) || !(raw is Dictionary<string, object> arguments)
                    || parameters.Count != 2 || arguments.Keys.Any(k => k.StartsWith("_", StringComparison.Ordinal)))
                    throw new InvalidOperationException("cua_parameters_invalid");
                EnforcePreferences((string)name, arguments, command.permissions);
                // Session labels are never accepted as authority from the model.
                arguments.Remove("session");
                if (sessionTools.Contains((string)name)) arguments["session"] = session;
            }
            return await Request(command.method, parameters, cancellation).ConfigureAwait(false);
        }

        internal static void EnforcePreferences(string tool, IDictionary<string, object> args, CuaPermissions permissions)
        {
            if (permissions == null) throw new CuaPreferenceRefusal();
            // These are the user's existing Westy category choices, never a new
            // default-deny guard. Full Allow adds no target restrictions.
            if (tool == "start_session" || tool == "end_session") return;
            if (tool.StartsWith("browser_", StringComparison.Ordinal) || tool == "get_browser_state")
            { if (!permissions.browser) throw new CuaPreferenceRefusal(); return; }
            if (tool == "launch_app" && !permissions.launch) throw new CuaPreferenceRefusal();
            if (permissions.browser && permissions.desktop) return;
            if (!permissions.browser && !permissions.desktop) throw new CuaPreferenceRefusal();
            if (tool == "list_apps") return; // same discovery metadata as the existing inventory
            if (args.TryGetValue("pid", out var raw) && (raw is int || raw is long))
            {
                try {
                    using (var target = Process.GetProcessById(checked((int)Convert.ToInt64(raw))))
                        if (BrowserApplication(target.ProcessName) ? permissions.browser : permissions.desktop) return;
                } catch (Exception error) when (error is ArgumentException || error is InvalidOperationException || error is OverflowException || error is System.ComponentModel.Win32Exception) { }
                throw new CuaPreferenceRefusal();
            }
            if (tool == "launch_app")
            {
                var application = args.TryGetValue("path", out var path) ? path as string : args.TryGetValue("name", out var name) ? name as string : null;
                if (!string.IsNullOrEmpty(application) && !args.ContainsKey("urls")
                    && (BrowserApplication(Path.GetFileNameWithoutExtension(application)) ? permissions.browser : permissions.desktop)) return;
            }
            // An unscoped whole-display/default-app operation spans both categories.
            // Respect an explicit Deny; use a supported exact-PID tool instead.
            throw new CuaPreferenceRefusal();
        }
        private static bool BrowserApplication(string name) => string.Equals(name, "chrome", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "msedge", StringComparison.OrdinalIgnoreCase);

        internal static bool IsError(object result)
            => result is IDictionary<string, object> fields && fields.TryGetValue("isError", out var error) && error is bool && (bool)error;

        private async Task<object> Request(string method, object parameters, CancellationToken cancellation)
        {
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellation, stopped.Token))
            {
                await serial.WaitAsync(linked.Token).ConfigureAwait(false);
                try
                {
                    using (linked.Token.Register(Abort))
                    {
                        linked.Token.ThrowIfCancellationRequested();
                        var id = Interlocked.Increment(ref sequence);
                        var line = json.Serialize(new { jsonrpc = "2.0", id, method, @params = parameters });
                        Interlocked.Exchange(ref inFlight, 1);
                        await input.WriteLineAsync(line).ConfigureAwait(false);
                        await input.FlushAsync().ConfigureAwait(false);
                        var read = ReadReply(id);
                        var cancelled = Task.Delay(Timeout.Infinite, linked.Token);
                        if (await Task.WhenAny(read, cancelled).ConfigureAwait(false) != read) {
                            Abort(); throw new OperationCanceledException(linked.Token);
                        }
                        return await read.ConfigureAwait(false);
                    }
                }
                catch (Exception) when (linked.IsCancellationRequested) { Abort(); throw new OperationCanceledException(linked.Token); }
                catch { Abort(); throw; }
                finally { Interlocked.Exchange(ref inFlight, 0); serial.Release(); }
            }
        }

        private async Task<object> ReadReply(long expected)
        {
            // Read bounded chunks without allowing a screenshot-sized response to
            // schedule millions of one-character async operations.
            var line = new StringBuilder();
            while (true)
            {
                if (outputOffset == outputLength)
                {
                    outputLength = await process.StandardOutput.ReadAsync(outputBuffer, 0, outputBuffer.Length).ConfigureAwait(false);
                    outputOffset = 0;
                    if (outputLength == 0) throw new IOException("cua_disconnected");
                }
                var newline = Array.IndexOf(outputBuffer, '\n', outputOffset, outputLength - outputOffset);
                var count = (newline < 0 ? outputLength : newline) - outputOffset;
                if (line.Length + count > MaxResponse) throw new IOException("cua_response_too_large");
                line.Append(outputBuffer, outputOffset, count);
                outputOffset += count;
                if (newline < 0) continue;
                outputOffset++;
                var reply = json.DeserializeObject(line.ToString()) as Dictionary<string, object>; line.Clear();
                if (reply == null || !reply.TryGetValue("jsonrpc", out var version) || version as string != "2.0") throw new IOException("cua_protocol_invalid");
                if (!reply.TryGetValue("id", out var id)) continue; // driver notifications carry no receipt
                if (!(id is int || id is long) || Convert.ToInt64(id) != expected) throw new IOException("cua_response_mismatch");
                if (reply.TryGetValue("result", out var result)) return result;
                if (reply.TryGetValue("error", out var error)) return new Dictionary<string, object> { ["isError"] = true, ["rpcError"] = error };
                throw new IOException("cua_protocol_invalid");
            }
        }

        internal void Abort()
        {
            if (Interlocked.Exchange(ref aborted, 1) != 0) return;
            if (!stopped.IsCancellationRequested) stopped.Cancel();
            // Stop only this owned driver, never a shared service, browser or
            // launched application. Kill before closing stdin so a blocked pipe
            // write cannot hold Stop. Interrupted OS effects remain unknown.
            KillRoot();
            try { input.Close(); } catch { }
        }

        internal void KillRoot()
        { try { if (!process.HasExited) process.Kill(); } catch { } }

        internal async Task EndForExit(bool ready, CancellationToken deadline)
        {
            using (deadline.Register(Abort))
                try { if (ready && !deadline.IsCancellationRequested) await End().ConfigureAwait(false); }
                finally { Dispose(); }
        }

        internal Task<bool> End()
        { lock (lifecycle) return ending ?? (ending = EndCore()); }
        private async Task<bool> EndCore()
        {
            if (!Alive || Volatile.Read(ref inFlight) != 0) { Abort(); return false; }
            var clean = false;
            using (var deadline = new CancellationTokenSource(2500))
                try { clean = !IsError(await Request("tools/call", new { name = "end_session", arguments = new { session } }, deadline.Token).ConfigureAwait(false)); }
                catch (Exception) { }
            try { input.Close(); } catch { }
            try { await Task.Run(() => process.WaitForExit(1000)).ConfigureAwait(false); } catch { }
            Abort(); return clean;
        }
        public void Dispose()
        {
            lock (lifecycle)
            {
                if (disposed) return;
                disposed = true;
                try
                {
                    Abort();
                    if (!process.WaitForExit(5000)) throw new IOException("cua_driver_exit_timeout");
                }
                finally { process.Dispose(); }
            }
        }
    }
}
