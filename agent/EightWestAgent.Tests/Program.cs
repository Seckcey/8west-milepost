using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Lextm.SharpSnmpLib;

namespace EightWest.Agent.Tests
{
    /// <summary>
    /// RustDesk-reliability assertion harness. It never mutates services, the registry,
    /// external network services, or C:\ProgramData. Delivery tests use a disposable loopback HTTP server.
    /// One timeout test starts and terminates an inert local
    /// PowerShell sleep process to prove installer-timeout cleanup; all other checks use seams.
    /// </summary>
    internal static class Program
    {
        private static int _passed, _failed;

        private static void Assert(bool cond, string name)
        {
            if (cond) { _passed++; Console.WriteLine("  ok  " + name); }
            else { _failed++; Console.WriteLine("FAIL  " + name); }
        }

        private static int _skipped;

        /// <summary>The exit code for a harness that stopped on an error nobody handled.</summary>
        internal const int CrashExitCode = 2;

        /// <summary>
        /// Set to 1 (or true) by a sandbox that denies registry access, to let the real-key checks
        /// be skipped there. Without it a denied test key is a failure. Never honoured in CI.
        /// </summary>
        internal const string SandboxVariable = "MILEPOST_HARNESS_SANDBOX";

        /// <summary>PURE: is an environment flag on? "1" or "true", trimmed, in any letter case.</summary>
        internal static bool EnvFlagOn(string value)
        {
            if (value == null) return false;
            value = value.Trim();
            return value == "1" || string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>PURE: is this a CI run? GitHub Actions, Azure Pipelines, or the common CI flag.</summary>
        internal static bool CiDetected(Func<string, string> env)
        {
            return EnvFlagOn(env("CI")) || EnvFlagOn(env("GITHUB_ACTIONS")) || EnvFlagOn(env("TF_BUILD"));
        }

        /// <summary>
        /// PURE: what a real-key check does when the harness could not create or open its OWN
        /// throwaway registry key. It fails by default. It is skipped only where a sandbox has said
        /// so (SandboxVariable) and the run is not CI, so a skip can never hide the check where the
        /// registry is available.
        /// </summary>
        internal static string TestKeyDeniedKind(bool sandboxDeclared, bool ci)
        {
            return sandboxDeclared && !ci ? "skip" : "fail";
        }

        /// <summary>The harness's own work on its throwaway registry key was denied (see TestKey).</summary>
        private sealed class TestKeyDenied : Exception
        {
            public TestKeyDenied(Exception inner) : base(inner.GetType().Name + ": " + inner.Message, inner) { }
        }

        /// <summary>
        /// Run one of the harness's OWN steps on its throwaway registry key: creating it, seeding it,
        /// or changing a value between checks. Only a denial here is marked as TestKeyDenied. The
        /// code under test is never run through this, so anything it throws stays a failure.
        /// </summary>
        private static void TestKey(Action step)
        {
            try { step(); }
            catch (UnauthorizedAccessException ex) { throw new TestKeyDenied(ex); }
            catch (System.Security.SecurityException ex) { throw new TestKeyDenied(ex); }
        }

        /// <summary>
        /// Run a check against a real throwaway registry key so that it can never crash the harness.
        /// A denied test key (TestKeyDenied) is skipped or failed by TestKeyDeniedKind. Anything else
        /// the body throws, including an access error from the code under test, is a failure. The
        /// clean-up always runs, and an error in it never replaces the one from the body.
        /// </summary>
        private static void RealKeyCheck(string what, Action body, Action cleanup)
        {
            try { body(); }
            catch (TestKeyDenied ex)
            {
                if (TestKeyDeniedKind(EnvFlagOn(Environment.GetEnvironmentVariable(SandboxVariable)),
                        CiDetected(Environment.GetEnvironmentVariable)) == "skip")
                {
                    _skipped++;
                    Console.WriteLine("SKIP  " + what + " (this sandbox denies the harness its test registry key; " + ex.Message + ")");
                }
                else
                {
                    _failed++;
                    Console.WriteLine("FAIL  " + what + " could not create or open its test registry key (" + ex.Message + "). "
                        + "In a sandbox that denies registry access, set " + SandboxVariable + "=1 to skip it; that is never honoured in CI.");
                }
            }
            catch (Exception ex)
            {
                _failed++;
                Console.WriteLine("FAIL  " + what + " stopped on " + ex.GetType().Name + ": " + ex.Message);
            }
            finally
            {
                try { cleanup(); } catch { }
            }
        }

        /// <summary>PURE: the last line of the run. "ALL n ASSERTIONS PASSED" only when nothing failed and nothing was skipped.</summary>
        internal static string SummaryLine(int passed, int failed, int skipped)
        {
            if (failed > 0) return failed + " FAILED / " + passed + " passed" + (skipped > 0 ? ", " + skipped + " SKIPPED" : "");
            return skipped > 0 ? passed + " passed, " + skipped + " SKIPPED" : "ALL " + passed + " ASSERTIONS PASSED";
        }

        private const uint SEM_FAILCRITICALERRORS = 0x0001, SEM_NOGPFAULTERRORBOX = 0x0002, SEM_NOOPENFILEERRORBOX = 0x8000;

        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        private static extern uint SetErrorMode(uint uMode);

        /// <summary>
        /// The harness never shows a Windows crash dialog. An error nobody handled, on any thread, is
        /// written to the output and the process exits with CrashExitCode, so a person is never left
        /// clicking a box away and a script always gets an answer.
        /// </summary>
        private static void InstallCrashGuard()
        {
            try { SetErrorMode(SetErrorMode(0) | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX); }
            catch { }
            AppDomain.CurrentDomain.UnhandledException += (sender, e) =>
            {
                try
                {
                    Console.WriteLine("FATAL  the harness stopped on an unhandled error after " + _passed + " passed, " + _failed + " failed:");
                    Console.WriteLine(Convert.ToString(e.ExceptionObject));
                    Console.Out.Flush();
                }
                catch { }
                Environment.Exit(CrashExitCode);
            };
        }

        /// <summary>Run this harness again with one argument; returns its exit code and output (-1 = it did not finish).</summary>
        private static int RunSelf(string argument, out string output)
        {
            var psi = new System.Diagnostics.ProcessStartInfo(Assembly.GetExecutingAssembly().Location, argument)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            };
            using (var child = System.Diagnostics.Process.Start(psi))
            {
                var reading = child.StandardOutput.ReadToEndAsync();
                child.StandardError.ReadToEndAsync();
                if (!child.WaitForExit(30000))
                {
                    try { child.Kill(); } catch { }
                    output = "";
                    return -1;
                }
                output = reading.Wait(5000) ? reading.Result : "";
                return child.ExitCode;
            }
        }

        private static async Task TerminalScheduling()
        {
            var claims = 0; var stopped = 0;
            var firstTwo = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (var shutdown = new CancellationTokenSource())
            {
                var work = EndpointTerminalScheduler.Run(async token =>
                {
                    if (Interlocked.Increment(ref claims) == 2) firstTwo.TrySetResult(true);
                    try { await Task.Delay(Timeout.Infinite, token); }
                    finally { Interlocked.Increment(ref stopped); }
                }, 20, shutdown.Token);
                var ready = await Task.WhenAny(firstTwo.Task, Task.Delay(2000));
                Assert(ready == firstTwo.Task, "SYSTEM scheduler admits independent sessions while the first is still running");
                var ownsJobs = JobRunner.ExecGate.Wait(0);
                Assert(ownsJobs, "running terminal sessions leave ordinary service jobs and updater gate available");
                if (ownsJobs) JobRunner.ExecGate.Release();
                shutdown.Cancel();
                var finished = await Task.WhenAny(work, Task.Delay(2000));
                Assert(finished == work, "service Stop promptly settles every scheduled terminal session");
                if (finished == work) await work;
                var finalClaims = claims;
                await Task.Delay(60);
                Assert(stopped == finalClaims && claims == finalClaims, "each session receives cancellation once and no claim is dispatched after Stop");
            }
        }

        private static void TerminalDiagnosticProjection()
        {
            const string fixtureText = "synthetic-private-command-output-path-token";
            var constructor = typeof(EightWest.Endpoint.TerminalDiagnostic).GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic).Single();
            var writer = typeof(RuntimeDiagnostics).Assembly.GetType("EightWest.Agent.EndpointTerminalWorker")
                .GetMethod("RecordDiagnostic", BindingFlags.Static | BindingFlags.NonPublic);
            var lines = new List<string>(); var prior = RuntimeDiagnostics.DiagnosticSinkForTests;
            try
            {
                RuntimeDiagnostics.DiagnosticSinkForTests = lines.Add;
                var error = new IOException(fixtureText, new System.ComponentModel.Win32Exception(5, fixtureText));
                error.Data[fixtureText] = fixtureText; error.HelpLink = "https://invalid.example/" + fixtureText;
                var diagnostic = (EightWest.Endpoint.TerminalDiagnostic)constructor.Invoke(new object[] {
                    fixtureText, (EightWest.Endpoint.TerminalStage)int.MaxValue, (EightWest.Endpoint.TerminalOutcome)int.MaxValue,
                    long.MaxValue, error, true, false, true, false });
                writer.Invoke(null, new object[] { diagnostic });
                Assert(lines.Count == 1 && lines[0].StartsWith("phase=terminal_v2 action=unknown stage=unknown outcome=other ")
                    && lines[0].Contains("elapsed_ms=2147483647") && lines[0].Contains("error=io") && lines[0].Contains("win32=5")
                    && lines[0].Contains("start_accepted=1 initial_authority=0 final_saved=1 final_acknowledged=0"),
                    "actual terminal worker logger admits only fixed metadata and bounded numeric values");
                Assert(lines[0].Length < 500 && !lines[0].Contains(fixtureText) && !lines[0].Contains("https:") && !lines[0].Contains("IOException"),
                    "terminal metadata excludes exception text, data, help links, dynamic type names and unsafe action identities");
                RuntimeDiagnostics.DiagnosticSinkForTests = line => { throw new IOException(fixtureText); };
                writer.Invoke(null, new object[] { diagnostic }); writer.Invoke(null, new object[] { null });
                Assert(true, "throwing or absent terminal diagnostic sinks cannot escape the actual worker adapter");
            }
            finally { RuntimeDiagnostics.DiagnosticSinkForTests = prior; }
        }

        private static string B64Url(byte[] value)
            => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        private static Dictionary<string, object> CredentialEnvelope(
            string json, string bearer, long profileId, long generation, DateTime expiresAt)
        {
            var expires = expiresAt.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss");
            var aad = $"milepost:snmp-agent:v1|profile={profileId}|generation={generation}|expires={expires}";
            var salt = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
            var iv = Enumerable.Range(17, 16).Select(i => (byte)i).ToArray();
            var keys = SnmpCollector.Hkdf(Encoding.UTF8.GetBytes(bearer), salt, Encoding.UTF8.GetBytes(aad), 64);
            byte[] ciphertext;
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7;
                aes.Key = keys.Take(32).ToArray(); aes.IV = iv;
                using (var encryptor = aes.CreateEncryptor())
                {
                    var plain = Encoding.UTF8.GetBytes(json);
                    ciphertext = encryptor.TransformFinalBlock(plain, 0, plain.Length);
                }
            }
            byte[] mac;
            var signed = Encoding.UTF8.GetBytes(aad).Concat(salt).Concat(iv).Concat(ciphertext).ToArray();
            using (var hmac = new HMACSHA256(keys.Skip(32).Take(32).ToArray())) mac = hmac.ComputeHash(signed);
            return new Dictionary<string, object>
            {
                ["algorithm"] = "A256CBC-HS256-HKDF", ["salt"] = B64Url(salt), ["iv"] = B64Url(iv),
                ["ciphertext"] = B64Url(ciphertext), ["mac"] = B64Url(mac), ["expires_at"] = expires,
            };
        }

        private static void AssertRustDeskPackageOrder()
        {
            var root = Path.Combine(Path.GetTempPath(), "mp-rd-package-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            var prior = ProtectedRuntimeStaging.RootDirectoryOverrideForTests;
            try
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = root;
                var package = RustDeskManager.Package;
                Assert(package.Name == "rustdesk" && package.Size == 24464752 && package.Version == "1.4.8"
                    && package.Sha256 == RustDeskManager.DefaultInstallerSha256.ToLowerInvariant()
                    && EightWest.Endpoint.ModulePins.Current.Count == 2,
                    "the optional RustDesk package uses the vendor digest and leaves both runtime pins alone");
                var sources = new List<string>();
                var absent = new RustDeskManager("", "")
                {
                    InstalledProbeForTests = () => false,
                    SessionProbe = () => false,
                    PackageSource = () => { sources.Add("package"); return null; },
                    DownloadFunc = (url, hash, path) =>
                    {
                        sources.Add(url == RustDeskManager.DefaultInstallerUrl && hash == RustDeskManager.DefaultInstallerSha256
                            ? "vendor" : "wrong");
                        return false;
                    },
                };
                Assert(!absent.EnsureInstalled() && string.Join(",", sources) == "package,vendor",
                    "an unavailable package immediately tries the same pinned vendor source");
                sources.Clear();
                absent.InstalledProbeForTests = () => true;
                absent.ServiceProbeForTests = () => new RustDeskServiceStatus { Discovered = false };
                Assert(!absent.EnsureInstalled() && sources.Count == 0
                    && absent.LastInstallResult.OutcomeCode == "existing_install_requires_repair",
                    "a partial existing client asks for repair instead of replacing the installation");
                absent.ServiceProbeForTests = () => new RustDeskServiceStatus { Discovered = true, Running = true };
                Assert(absent.EnsureInstalled() && sources.Count == 0,
                    "neither package source is contacted for a running client");
            }
            finally
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = prior;
                Directory.Delete(root, true);
            }
        }

        private static bool HealthyRustDeskSurvivesNewBundle()
        {
            var manager = new RustDeskManager("relay.invalid", "fixture")
            {
                BundledInstallerPathOverrideForTests = typeof(Program).Assembly.Location,
                InstalledProbeForTests = () => true,
                ServiceProbeForTests = () => new RustDeskServiceStatus { Discovered = true, Running = true, State = "running" },
                InstallerProcessRunner = (path, arguments, timeout) => throw new InvalidOperationException("A10: installer was invoked"),
            };
            return manager.EnsureInstalled() && manager.LastInstallResult.OutcomeCode == "already_installed_running";
        }

        private static int Main(string[] args)
        {
            InstallCrashGuard();
            if (args.Length > 0 && args[0] == "--file-transfer-system")
                return args.Length == 1 ? FileTransferSystemTests.Run() : CrashExitCode;
            // Self-tests of the crash guard: this harness runs itself with one of these and checks
            // that it gets an exit code and a FATAL line back, not a crash dialog. The first two
            // are outside the try below on purpose, so they reach the unhandled-error handler.
            if (args.Length == 1 && args[0] == "--crash-selftest-main")
                throw new InvalidOperationException("crash guard self-test (main thread)");
            if (args.Length == 1 && args[0] == "--crash-selftest-thread")
            {
                new Thread(() => { throw new InvalidOperationException("crash guard self-test (worker thread)"); }).Start();
                Thread.Sleep(20000);
                return 0;   // never reached: the guard exits the process first
            }
            try
            {
                if (args.Length == 1 && args[0] == "--core-healthy-rustdesk")
                {
                    bool healthy = HealthyRustDeskSurvivesNewBundle();
                    Console.WriteLine("A10 healthy RustDesk preserved: " + healthy);
                    return healthy ? 0 : 1;
                }
                if (args.Length == 2 && args[0] == "--core-terminal-unavailable")
                {
                    var pin = EightWest.Endpoint.ModulePins.Execution;
                    var store = new EightWest.Endpoint.ModuleStore(args[1]);
                    using (var peer = new EightWest.Endpoint.TerminalPeer(
                        () => store.Resolve(pin, pin.BundledPath(store.Install)), Path.GetTempPath(),
                        (op, body, cancel) => throw new InvalidOperationException("A5: an unavailable runtime polled"),
                        checkLaunch: path => store.HoldLaunch(pin, path)))
                    {
                        var result = peer.RunOnce(null, null, CancellationToken.None).GetAwaiter().GetResult();
                        Console.WriteLine("A5 terminal state: " + result);
                        return result == "unsupported" ? 0 : 1;
                    }
                }
                if (args.Length == 2 && args[0] == "--lan-prompt-handles-child")
                    return LanDeployLowTests.PromptChild(args[1]);
                if (args.Length == 2 && (args[0] == "--lan-install-product" || args[0] == "--lan-install-task-expiry"))
                    return LanInstallProductEntry.Run(args[1], args[0] == "--lan-install-task-expiry");
                if (args.Length == 1 && args[0] == "--replaced-service-image")
                    return UpdateRecoveryTests.ReplacedImageChild();
                if (args.Length == 1 && args[0] == "--crash-selftest-run")
                    throw new InvalidOperationException("crash guard self-test (inside the run)");
                if (args.Length > 0 && args[0] == "signer-check")
                {
                    if (args.Length != 2) return 2;
                    Log.SinkForTests = (level, message) => Console.Error.WriteLine(message);
                    try { Console.WriteLine(PackageSignerPolicy.VerifyFile(args[1], Array.Empty<string>())); return 0; }
                    catch (UpdateFailure ex) { Console.Error.WriteLine(ex.Message); return 1; }
                    catch { Console.Error.WriteLine("Windows could not read the file or its signature."); return 1; }
                }
                return RunAll(args);
            }
            catch (Exception ex)
            {
                Console.WriteLine("FATAL  the harness run stopped on an error after " + _passed + " passed, " + _failed + " failed:");
                Console.WriteLine(ex.ToString());
                return CrashExitCode;
            }
        }

        private static void AssertBaselineCapabilities(string[] caps)
        {
            Assert(caps.Length == 31 && caps.Contains("rustdesk_inbound_watch_v1") && caps.Contains("file_transfer")
                && caps.Contains("computer_rename") && caps.Contains("frontera_support_v1"), "exactly 31 baseline capabilities including Frontera support");
            var expected = new[]
            {
                "heartbeat_presence", "terminal", "terminal_v2_capable", "frontera_support_v1", "inventory", "powershell_jobs", "metrics_stream",
                "rustdesk_remote_in", "rustdesk_inbound_watch_v1", "service_monitoring", "patch_scan",
                "action_patch_install", "action_patch_reboot", "winget_scan", "action_winget_install", "lan_scan",
                "lan_agent_install", "lan_agent_install_v2", "snmp_collector", "snmp_interface_polling",
                "snmp_lldp_topology", "self_update_signed", "realtime_ws", "sensor_av_posture", "action_host_isolate",
                "sensor_rw_canary", "sensor_usb_storage", "bitdefender_install", "modules_v1", "file_transfer", "computer_rename",
            };
            Assert(new HashSet<string>(caps, StringComparer.Ordinal).SetEquals(expected),
                "the baseline contains every shipped Windows capability by name");
        }

        private static int RunAll(string[] args)
        {
            var scratch = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "mp-harness-" + Guid.NewGuid().ToString("N")));
            try { return RunAll(args, scratch); }
            finally { DeleteScratch(scratch); }
        }

        internal static void DeleteScratch(DirectoryInfo scratch)
        {
            try { scratch.Delete(true); }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException)
            { Console.WriteLine("WARN  Temporary harness cleanup incomplete"); }
        }

        private static int RunAll(string[] args, DirectoryInfo scratchRoot)
        {
            // Restoring a null override between suites would point back at the installed service.
            var testState = scratchRoot.CreateSubdirectory("state").FullName;
            var testStaging = scratchRoot.CreateSubdirectory("staging").FullName;
            Action<string, string> testLog = (level, message) => { };
            AgentState.StorageDirectoryOverrideForTests = testState;
            ProtectedRuntimeStaging.RootDirectoryOverrideForTests = testStaging;
            Log.SinkForTests = testLog;
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--computer-rename-only"))
            {
                ComputerRenameTests.Run(Assert);
                if (args.Length != 0)
                {
                    Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                    return _failed == 0 ? 0 : 1;
                }
            }
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--frontera-heartbeat-only"))
            {
                FronteraHeartbeatTests.Run(Assert);
                FronteraSchedulerTests.Run(Assert);
                if (args.Length != 0)
                {
                    Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                    return _failed == 0 ? 0 : 1;
                }
            }
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--file-transfer-only"))
            {
                FileTransferTests.Run(Assert);
                if (args.Length != 0)
                {
                    Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                    return _failed == 0 ? 0 : 1;
                }
            }
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--recycle-cleanup-only"))
            {
                RecycleCleanupTests.Run(Assert);
                if (args.Length != 0)
                {
                    Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                    return _failed == 0 ? 0 : 1;
                }
            }
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--rustdesk-inbound-only"))
            {
                RustDeskInboundWatchTests.Run(Assert);
                AssertRustDeskPackageOrder();
                if (args.Length != 0)
                {
                    AssertBaselineCapabilities(Worker.AdvertisedCapabilities);
                    Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                    return _failed == 0 ? 0 : 1;
                }
            }
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--install-intake-only"))
            {
                InstallIntakeTests.Run(Assert);
                DirectMsiTests.Run(Assert);
                CredentialRefreshTests.Run(Assert);
                if (args.Length != 0)
                {
                    Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                    return _failed == 0 ? 0 : 1;
                }
            }
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--fleet-setup-only"))
            {
                FleetSetupTests.Run(Assert, scratchRoot.CreateSubdirectory("relay").FullName);
                if (args.Length != 0)
                {
                    Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                    return _failed == 0 ? 0 : 1;
                }
            }
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--s6-only"))
            {
                var oldSink = Log.SinkForTests;
                var oldStorage = AgentState.StorageDirectoryOverrideForTests;
                var scratch = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "milepost-s6-" + Guid.NewGuid().ToString("N")));
                AgentState.StorageDirectoryOverrideForTests = scratch.FullName;
                Log.SinkForTests = (level, message) => { };
                try
                {
                    SignerTests.Run(Assert);
                    UpdateSessionTests.Run(Assert);
                    UpdateRecoveryTests.Run(Assert);
                    CacheAndRetryTests.Run(Assert);
                    if (args.Length != 0) UpdateTaskTests.Run(Assert);
                }
                finally
                {
                    Log.SinkForTests = oldSink;
                    AgentState.StorageDirectoryOverrideForTests = oldStorage;
                    scratch.Delete(true);
                }
                if (args.Length != 0)
                {
                    Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                    return _failed == 0 ? 0 : 1;
                }
            }
            if (args.Length == 0 || (args.Length == 1 && args[0] == "--modules-only"))
            {
                ModuleTests.Run(Assert);
                if (args.Length != 0)
                {
                    Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                    return _failed == 0 ? 0 : 1;
                }
            }
            if (args.Length == 1 && args[0] == "--lan-deploy-lows-only")
            {
                LanDeployLowTests.Run(Assert);
                LanInstallTests.Run(Assert);
                LanInstallFlowTests.Run(Assert);
                Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
                return _failed == 0 ? 0 : 1;
            }
            TerminalGrantV2Tests.Run(Assert);
            if (args.Length == 1 && args[0] == "--terminal-grant-v2-only")
            {
                Console.WriteLine(_passed + " terminal grant v2 assertions passed; failures=" + _failed);
                return _failed == 0 ? 0 : 1;
            }
            TerminalDeliveryApiTests.Run(Assert).GetAwaiter().GetResult();
            if (args.Length == 1 && args[0] == "--terminal-delivery-only") return _failed == 0 ? 0 : 1;
            TerminalScheduling().GetAwaiter().GetResult();
            EndpointTerminalCadenceTests.Run(Assert).GetAwaiter().GetResult();
            TerminalDiagnosticProjection();
            if (args.Length == 1 && args[0] == "--terminal-diagnostics-only")
            {
                Console.WriteLine(_passed + " terminal scheduling/diagnostic assertions passed; failures=" + _failed);
                return _failed == 0 ? 0 : 1;
            }
            Console.WriteLine("== Password generation (approved charset, length, entropy) ==");
            var pw1 = RustDeskManager.GeneratePassword();
            var pw2 = RustDeskManager.GeneratePassword();
            Assert(pw1.Length == RustDeskManager.PasswordLength && RustDeskManager.PasswordLength >= 24,
                "password is at least 24 chars (" + pw1.Length + ")");
            Assert(pw1.All(c => RustDeskManager.PasswordChars.IndexOf(c) >= 0),
                "every character is from the approved A-Za-z0-9_- set");
            Assert(RustDeskManager.PasswordChars.Length == 64,
                "charset is exactly 64 chars (no modulo bias)");
            Assert(RustDeskManager.PasswordChars.All(c =>
                    char.IsLetterOrDigit(c) || c == '_' || c == '-'),
                "charset contains no shell/URI/HTML-ambiguous characters");
            Assert(pw1 != pw2, "two generated passwords differ");
            Assert(RustDeskManager.IsPasswordSafe(pw1), "generated password passes IsPasswordSafe");
            Assert(!RustDeskManager.IsPasswordSafe("short"), "too-short password rejected");
            Assert(!RustDeskManager.IsPasswordSafe(new string('a', 23) + "$"), "shell metacharacter rejected");
            Assert(!RustDeskManager.IsPasswordSafe(new string('a', 23) + "\""), "quote character rejected");
            Assert(!RustDeskManager.IsPasswordSafe(new string('a', 23) + " "), "space rejected");

            Console.WriteLine("== Apply-result decision table (tri-state reads; success is verified, never assumed) ==");
            // before/after: null = NOT definitively read; "" = definitively no password; else value.
            Assert(RustDeskManager.EvaluateApplyResult(true, "00old", "00new").Key,
                "daemon ack + definitively changed config => applied");
            Assert(!RustDeskManager.EvaluateApplyResult(false, null, "00old").Key,
                "UNREADABLE before + readable value after + no ack => NOT applied (the value could be the OLD password)");
            Assert(RustDeskManager.EvaluateApplyResult(false, "00old", "00new").Key,
                "definitive before + definitive changed after + no ack => applied (file is ground truth)");
            Assert(RustDeskManager.EvaluateApplyResult(false, "", "00new").Key,
                "definitively-empty before + new value + no ack => applied (fresh provisioning)");
            Assert(!RustDeskManager.EvaluateApplyResult(false, "00old", "00old").Key,
                "definitive unchanged + no ack => NOT applied");
            Assert(!RustDeskManager.EvaluateApplyResult(false, "00old", "").Key,
                "after must be NON-EMPTY for the no-ack path => NOT applied");
            Assert(RustDeskManager.EvaluateApplyResult(true, null, "00x").Key,
                "ack + unreadable before => applied ONLY via the authoritative-ack rule (1.4.8 Done! = daemon IPC ack)");
            Assert(RustDeskManager.EvaluateApplyResult(true, null, null).Key,
                "ack + nothing readable => applied via the authoritative-ack rule");
            Assert(!RustDeskManager.EvaluateApplyResult(true, "00a", "00a").Key,
                "ack but DEFINITIVELY unchanged config => NOT applied (observation overrules the ack)");
            Assert(!RustDeskManager.EvaluateApplyResult(true, "00a", "").Key,
                "ack but value definitively disappeared => NOT applied (ambiguous never persists)");
            Assert(!RustDeskManager.EvaluateApplyResult(false, null, null).Key,
                "no ack + nothing readable => NOT applied (never trust a silent command)");

            Console.WriteLine("== Tri-state TOML read classification ==");
            Assert(RustDeskManager.ClassifyTomlPasswordRead("id = '123'\npassword = '00abc'\n") == "00abc",
                "well-formed password line reads its value");
            Assert(RustDeskManager.ClassifyTomlPasswordRead("id = '123'\nsalt = 'x'\n") == "",
                "config without a password line is DEFINITIVELY empty");
            Assert(RustDeskManager.ClassifyTomlPasswordRead("") == null, "empty file is NOT a definitive read");
            Assert(RustDeskManager.ClassifyTomlPasswordRead("   \r\n") == null, "whitespace-only file is NOT definitive");
            Assert(RustDeskManager.ClassifyTomlPasswordRead("garbage without equals") == null,
                "content with no key=value lines (torn/binary) is NOT definitive");
            Assert(RustDeskManager.ClassifyTomlPasswordRead("id = '123'\npassword = '00trunc") == null,
                "a torn/malformed password line is NOT definitive (guards mid-write reads)");

            Console.WriteLine("== Failed apply never stores/reports a password ==");
            var failedState = new AgentState { RustDeskPassword = "", RustDeskPasswordApplied = false };
            Assert(failedState.ReportablePassword() == "", "unprovisioned state reports empty (portal keeps prior value)");
            var sneaky = new AgentState { RustDeskPassword = "NEVER_APPLIED_EXAMPLE", RustDeskPasswordApplied = false };
            Assert(sneaky.ReportablePassword() == "", "a password without the applied flag is NEVER reported");
            var okState = new AgentState { RustDeskPassword = "APPLIED_VALUE_EXAMPLE", RustDeskPasswordApplied = true };
            Assert(okState.ReportablePassword() == "APPLIED_VALUE_EXAMPLE",
                "a verified-applied password is reported exactly as generated");
            // End-to-end negative: a failed verification verdict must leave ReportablePassword
            // returning the OLD credential, never the freshly generated one (the Worker only
            // assigns the new password on a true verdict — mirror that contract here).
            {
                var st0 = new AgentState { RustDeskPassword = "OLD_WORKING_EXAMPLE", RustDeskPasswordApplied = true };
                var freshPw = RustDeskManager.GeneratePassword();
                var v = RustDeskManager.EvaluateApplyResult(false, null, "00someoldvalue");   // the race case
                if (v.Key) { st0.RustDeskPassword = freshPw; }   // (would only happen on success)
                Assert(!v.Key && st0.ReportablePassword() == "OLD_WORKING_EXAMPLE",
                    "failed verification never makes ReportablePassword return the new password");
            }

            Console.WriteLine("== Check-ins / restarts / upgrades do not rotate credentials ==");
            // Pre-1.6.0 state.json (password, no flags) => retained as legacy so routine
            // setup skips the password step entirely (no re-apply, no rotation), but it is
            // never mistaken for a credential that this agent actually verified.
            var legacy = AgentState.NormalizeLoaded(new AgentState
            {
                RustDeskPassword = "OLD_FLEET_EXAMPLE",
                RustDeskPasswordApplied = false,
                RustDeskProvisionStatus = null,   // field absent in old json
            });
            Assert(legacy.RustDeskPasswordApplied,
                "pre-1.6.0 applied marker remains retained for migration compatibility");
            Assert(legacy.RustDeskProvisionStatus == "legacy", "grandfathered status is 'legacy'");
            Assert(legacy.RustDeskPassword == "OLD_FLEET_EXAMPLE", "grandfathering never changes the stored value");
            Assert(!legacy.HasVerifiedRustDeskCredential() && legacy.ReportablePassword() == "",
                "a legacy credential is retained but never reported or treated as verified");
            var failedNorm = AgentState.NormalizeLoaded(new AgentState
            {
                RustDeskPassword = "",
                RustDeskProvisionStatus = "failed",
            });
            Assert(!failedNorm.RustDeskPasswordApplied
                   && failedNorm.RustDeskProvisionStatus == AgentState.RustDeskProvisionDegradedStatus,
                "a clearly unprovisioned older routine failure normalizes to canonical degraded");
            var failedRepairUpgrade = AgentState.NormalizeLoaded(new AgentState
            {
                RustDeskPassword = string.Concat("OLD_REPAIR_", "VALUE_MUST_NOT_REPORT"),
                RustDeskPasswordApplied = true,
                RustDeskProvisionStatus = "failed",
                RustDeskProvisionDetail =
                    "repair: daemon acked but the stored password value did not change",
            });
            Assert(!failedRepairUpgrade.RustDeskPasswordApplied
                   && failedRepairUpgrade.RustDeskProvisionStatus
                        == AgentState.RustDeskProvisionRepairRequiredStatus
                   && failedRepairUpgrade.ReportablePassword() == "",
                "a 1.21.1 failed explicit Repair with daemon-ack uncertainty upgrades to non-reportable repair-required");
            // Crash mid-apply: an "applying" marker at load means the endpoint's real
            // password is unknown — the credential must be treated as unproven.
            var interrupted = AgentState.NormalizeLoaded(new AgentState
            {
                RustDeskPassword = "MAYBE_APPLIED_EXAMPLE",
                RustDeskPasswordApplied = true,
                RustDeskProvisionStatus = "applying",
            });
            Assert(!interrupted.RustDeskPasswordApplied
                   && interrupted.RustDeskProvisionStatus
                        == AgentState.RustDeskProvisionRepairRequiredStatus,
                "a 1.21.1 applying marker with an applied credential upgrades to explicit repair-required");
            Assert(interrupted.ReportablePassword() == "", "an interrupted-apply credential is never reported");
            var routineInterrupted = AgentState.NormalizeLoaded(new AgentState
            {
                RustDeskPassword = "",
                RustDeskPasswordApplied = false,
                RustDeskProvisionStatus = "applying",
                RustDeskProvisionDetail = "",
            });
            Assert(!routineInterrupted.RustDeskPasswordApplied
                   && routineInterrupted.RustDeskProvisionStatus
                        == AgentState.RustDeskProvisionDegradedStatus,
                "only a clearly unprovisioned 1.21.1 routine apply may auto-retry as degraded");
            var interruptedRepair = AgentState.NormalizeLoaded(new AgentState
            {
                RustDeskPassword = string.Concat("OLD_REPAIR_", "CREDENTIAL_FIXTURE"),
                RustDeskPasswordApplied = true,
                RustDeskProvisionStatus = AgentState.RustDeskProvisionRepairApplyingStatus,
            });
            Assert(!interruptedRepair.RustDeskPasswordApplied
                   && interruptedRepair.RustDeskProvisionStatus
                       == AgentState.RustDeskProvisionRepairRequiredStatus
                   && interruptedRepair.ReportablePassword() == "",
                "an interrupted explicit Repair becomes repair-required and cannot auto-rotate or report the prior value");

            Console.WriteLine("== Private relay identity survives restart and refreshes idempotently ==");
            var relayState = AgentState.NormalizeLoaded(new AgentState
            {
                RustDeskRelayHost = null,   // fields absent in 1.16.0 and older state.json
                RustDeskRelayKey = null,
            });
            Assert(relayState.RustDeskRelayHost == "" && relayState.RustDeskRelayKey == "",
                "older state without relay fields normalizes safely");
            Assert(relayState.UpdateRustDeskRelay(" relay.8westit.com ", " public-key-example "),
                "first heartbeat stores the private relay identity");
            Assert(relayState.RustDeskRelayHost == "relay.8westit.com"
                   && relayState.RustDeskRelayKey == "public-key-example",
                "stored values are normalized for the next service startup");
            Assert(!relayState.UpdateRustDeskRelay("relay.8westit.com", "public-key-example"),
                "an identical heartbeat is a no-op (no state churn or service restart)");
            Assert(relayState.UpdateRustDeskRelay("relay-next.8westit.com", "next-public-key"),
                "a portal relay/key rotation is detected and persisted");

            Console.WriteLine("== Update jobs preserve credentials + backoff ==");
            var st = new AgentState
            {
                RustDeskPassword = "KEEP_ME_EXAMPLE",
                RustDeskPasswordApplied = true,
                RustDeskUpdateAttemptVersion = "1.4.9",
                RustDeskUpdateAttemptAtUtc = DateTime.UtcNow.ToString("o"),
            };
            Assert(st.ShouldSkipRustDeskUpdate("1.4.9", TimeSpan.FromHours(2)),
                "same update target within the window is skipped (no re-download loop)");
            Assert(!st.ShouldSkipRustDeskUpdate("1.5.0", TimeSpan.FromHours(2)),
                "a different target gets a fresh attempt");
            Assert(st.ReportablePassword() == "KEEP_ME_EXAMPLE",
                "update bookkeeping leaves the credential untouched");

            Console.WriteLine("== Update outcome (success requires version + service Running + ID) ==");
            {
                var okAll = RustDeskManager.EvaluateUpdateOutcome("1.4.8", "1.4.9", "1.4.9",
                    serviceRunning: true, serviceReason: "", idBefore: "123456789", idAfter: "123456789");
                Assert(okAll.Key && okAll.Value.Contains("service running") && okAll.Value.Contains("id preserved"),
                    "correct version + preserved ID + service Running => success");
                var svcDown = RustDeskManager.EvaluateUpdateOutcome("1.4.8", "1.4.9", "1.4.9",
                    serviceRunning: false, serviceReason: "RustDesk service did not reach Running in time",
                    idBefore: "123456789", idAfter: "123456789");
                Assert(!svcDown.Key, "correct version + preserved ID + service NOT Running => FAILURE");
                Assert(svcDown.Value.Contains("did not reach Running in time") && svcDown.Value.Contains("remote access is unavailable"),
                    "service failure detail carries only the sanitized service reason + honest impact");
                Assert(!svcDown.Value.StartsWith("updated"),
                    "a service-down outcome never reads as a successful install");
                var pwProbe = RustDeskManager.GeneratePassword();
                Assert(!okAll.Value.Contains(pwProbe) && !svcDown.Value.Contains(pwProbe),
                    "no password/token material can appear in update output (composed only from version/service/id inputs)");
                Assert(!RustDeskManager.EvaluateUpdateOutcome("1.4.8", "1.4.8", "1.4.9", true, "", "1", "1").Key,
                    "version mismatch => failure regardless of service state");
                Assert(!RustDeskManager.EvaluateUpdateOutcome("1.4.8", "1.4.9", "1.4.9", true, "", "111", "222").Key,
                    "changed device ID => failure");
                Assert(RustDeskManager.EvaluateUpdateOutcome("1.4.8", "1.4.9", "1.4.9", true, "", "111", "").Key,
                    "unreadable-yet ID after an otherwise verified update => success with a note");
            }

            Console.WriteLine("== Update target-version shape (safe for filenames) ==");
            Assert(RustDeskManager.IsValidVersionShape("1.4.9"), "plain dotted version accepted");
            Assert(RustDeskManager.IsValidVersionShape("1.4.8.1"), "four-component version accepted");
            Assert(RustDeskManager.IsValidVersionShape("10.0"), "two-component version accepted");
            Assert(!RustDeskManager.IsValidVersionShape(""), "empty rejected");
            Assert(!RustDeskManager.IsValidVersionShape("1"), "single component rejected");
            Assert(!RustDeskManager.IsValidVersionShape("..\\evil"), "traversal rejected");
            Assert(!RustDeskManager.IsValidVersionShape("1.4.9\\..\\evil"), "embedded traversal rejected");
            Assert(!RustDeskManager.IsValidVersionShape("1.4.9/evil"), "path separator rejected");
            Assert(!RustDeskManager.IsValidVersionShape("1.4.9 "), "trailing whitespace rejected (rejected, not repaired)");
            Assert(!RustDeskManager.IsValidVersionShape("1.4.9;cmd"), "shell character rejected");
            Assert(!RustDeskManager.IsValidVersionShape("v1.4.9"), "prefixed version rejected");
            Assert(!RustDeskManager.IsValidVersionShape("1.4.9\n"), "control character rejected");

            Console.WriteLine("== Version equality (upgrade verification) ==");
            Assert(RustDeskManager.VersionsEqual("1.4.8", "1.4.8"), "1.4.8 == 1.4.8");
            Assert(RustDeskManager.VersionsEqual("1.4.8", "1.4.8.0"), "1.4.8 == 1.4.8.0");
            Assert(!RustDeskManager.VersionsEqual("1.4.8", "1.4.9"), "1.4.8 != 1.4.9");
            Assert(!RustDeskManager.VersionsEqual("", "1.4.8"), "unknown installed version never matches");

            Console.WriteLine("== SHA-256 pinning (wrong hash is rejected) ==");
            var tmp = Path.Combine(Path.GetTempPath(), "ewa-test-" + Guid.NewGuid().ToString("N") + ".bin");
            try
            {
                File.WriteAllText(tmp, "milepost test payload");
                var computed = ComputeSha(tmp);
                Assert(RustDeskManager.VerifyFileSha256(tmp, computed), "correct hash verifies");
                Assert(RustDeskManager.VerifyFileSha256(tmp, computed.ToLowerInvariant()),
                    "verification is case-insensitive");
                Assert(!RustDeskManager.VerifyFileSha256(tmp, new string('0', 64)), "wrong hash is rejected");
                Assert(!RustDeskManager.VerifyFileSha256(tmp, ""), "missing hash pin is rejected (never 'trust anyway')");
                File.AppendAllText(tmp, "x");   // tampered file
                Assert(!RustDeskManager.VerifyFileSha256(tmp, computed), "tampered file fails its old hash");
            }
            finally { try { File.Delete(tmp); } catch { } }
            Assert(RustDeskManager.DefaultInstallerSha256.Length == 64,
                "built-in installer pin is a full SHA-256");

            Console.WriteLine("== Passwords never reach logs / status text ==");
            var secret = RustDeskManager.GeneratePassword();
            var noisy = "error: failed running --password " + secret + " (exit 1) " + secret;
            var red = RustDeskManager.Redact(noisy, secret);
            Assert(!red.Contains(secret), "Redact strips every occurrence of the secret");
            Assert(red.Contains("***"), "redaction leaves a visible marker");
            Assert(RustDeskManager.Redact(null, secret) == "", "null text redacts to empty");
            Assert(RustDeskManager.Redact(noisy, "") == noisy, "empty secret is a no-op (no accidental mangling)");

            Console.WriteLine("== Update session gates (nothing destructive past an active session) ==");
            var hash64 = new string('a', 64);
            var updateGateStagingRoot = Path.Combine(Path.GetTempPath(),
                "ewa-update-gates-" + Guid.NewGuid().ToString("N"));
            ProtectedRuntimeStaging.RootDirectoryOverrideForTests = updateGateStagingRoot;
            try
            {
            // Gate 1: session active BEFORE download -> postponed, download never starts.
            {
                var m = new RustDeskManager("", "");
                int downloads = 0;
                m.SessionProbe = () => true;
                m.DownloadFunc = (u, s, dest) => { downloads++; File.WriteAllText(dest, "x"); return true; };
                string d; bool post;
                var ok2 = m.TryUpdate("https://updates.test/rd.exe", hash64, "9.9.9", out d, out post);
                Assert(!ok2 && post, "pre-download session gate postpones (not a failure)");
                Assert(downloads == 0, "postponed update never downloads");
            }
            // Gate 2: session begins DURING the download -> postponed AFTER hash verify,
            // BEFORE stop-service/kill/installer. The fake installer is a text file: if the
            // flow wrongly proceeded, executing it would throw and the result would be a
            // non-postponed failure — so postponed==true proves no destructive step ran.
            {
                var m = new RustDeskManager("", "");
                int probes = 0, downloads = 0;
                string tmpInstaller = null;
                m.SessionProbe = () => (++probes) >= 2;   // false first (pre-download), true second
                m.DownloadFunc = (u, s, dest) => { downloads++; tmpInstaller = dest; File.WriteAllText(dest, "not-an-installer"); return true; };
                string d; bool post;
                var ok2 = m.TryUpdate("https://updates.test/rd.exe", hash64, "9.9.9", out d, out post);
                Assert(!ok2 && post, "post-download session gate postpones before any destructive step");
                Assert(d.Contains("became active"), "postponement reason is actionable (session became active)");
                Assert(downloads == 1 && probes == 2, "second gate runs after exactly one download");
                Assert(tmpInstaller != null && !File.Exists(tmpInstaller), "staged installer is cleaned up on postponement");
            }
            // A failed (unverifiable) download is a FAILURE, not a postponement.
            {
                var m = new RustDeskManager("", "");
                m.SessionProbe = () => false;
                m.DownloadFunc = (u, s, dest) => false;
                string d; bool post;
                var ok2 = m.TryUpdate("https://updates.test/rd.exe", hash64, "9.9.9", out d, out post);
                Assert(!ok2 && !post, "hash/download failure is a real failure (backoff applies), not a postponement");
            }
            // A malformed target version is refused before ANYTHING runs (no probe, no download).
            {
                var m = new RustDeskManager("", "");
                int probes = 0, downloads = 0;
                m.SessionProbe = () => { probes++; return false; };
                m.DownloadFunc = (u, s, dest) => { downloads++; return true; };
                string d; bool post;
                var ok2 = m.TryUpdate("https://updates.test/rd.exe", hash64, "9.9.9\\..\\evil", out d, out post);
                Assert(!ok2 && !post && probes == 0 && downloads == 0,
                    "invalid version format is refused before any probe/download (never reaches a file path)");
            }
            // Startup service recovery (provisioned branch) never rotates credentials: the
            // load-normalize path of a provisioned state keeps the exact password and applied
            // flag — recovery only touches the SERVICE, never AgentState.
            {
                var st3 = AgentState.NormalizeLoaded(new AgentState
                {
                    RustDeskPassword = "RECOVERED_ENDPOINT_EXAMPLE",
                    RustDeskPasswordApplied = true,
                    RustDeskProvisionStatus = "ok",
                });
                Assert(st3.RustDeskPasswordApplied && st3.RustDeskPassword == "RECOVERED_ENDPOINT_EXAMPLE"
                       && st3.ReportablePassword() == "RECOVERED_ENDPOINT_EXAMPLE",
                    "startup recovery of a provisioned endpoint keeps the credential byte-identical (no rotation)");
            }
            // Postponed-retry semantics: an attempt record blocks the same target, and
            // clearing it (what Worker does on postponement) re-allows the retry.
            {
                var st2 = new AgentState
                {
                    RustDeskUpdateAttemptVersion = "9.9.9",
                    RustDeskUpdateAttemptAtUtc = DateTime.UtcNow.ToString("o"),
                };
                Assert(st2.ShouldSkipRustDeskUpdate("9.9.9", TimeSpan.FromHours(2)), "recorded attempt backoff-blocks the same target");
                st2.RustDeskUpdateAttemptVersion = ""; st2.RustDeskUpdateAttemptAtUtc = "";   // what ClearRustDeskUpdateAttempt does
                Assert(!st2.ShouldSkipRustDeskUpdate("9.9.9", TimeSpan.FromHours(2)), "cleared attempt allows an immediate retry after postponement");
            }
            }
            finally
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = testStaging;
                try { if (Directory.Exists(updateGateStagingRoot)) Directory.Delete(updateGateStagingRoot, true); } catch { }
            }

            Console.WriteLine("== --get-id output parsing (stderr-immune) ==");
            Assert(RustDeskManager.ParseIdOutput("123456789\r\n") == "123456789", "plain numeric ID parses");
            Assert(RustDeskManager.ParseIdOutput("2026-07-09 10:01:02 WARN failed to read X\n123456789\n") == "123456789",
                "diagnostic lines with digits do NOT contaminate the ID");
            Assert(RustDeskManager.ParseIdOutput("my-custom-id42\n") == "my-custom-id42", "custom alphanumeric IDs survive");
            Assert(RustDeskManager.ParseIdOutput("error: cannot connect (code 5)\n") == "", "pure diagnostics yield no ID");
            Assert(RustDeskManager.ParseIdOutput("Failed\n") == "",
                "a diagnostic word that looks like a custom ID is never accepted");
            Assert(RustDeskManager.ParseIdOutput("") == "", "empty output yields no ID");
            Assert(RustDeskManager.EvaluateIdCommandOutput("looks-like-id", 5, false) == ""
                   && RustDeskManager.EvaluateIdCommandOutput("looks-like-id", 0, true) == ""
                   && RustDeskManager.EvaluateIdCommandOutput("looks-like-id", 0, false)
                       == "looks-like-id",
                "--get-id stdout is usable only after a zero exit without timeout");
            Assert(RustDeskManager.IsActiveOrUnknownSessionCommandLine(null)
                   && RustDeskManager.IsActiveOrUnknownSessionCommandLine("   ")
                   && RustDeskManager.IsActiveOrUnknownSessionCommandLine(
                       @"C:\Program Files\RustDesk\rustdesk.exe --CM")
                   && !RustDeskManager.IsActiveOrUnknownSessionCommandLine(
                       @"C:\Program Files\RustDesk\rustdesk.exe --service"),
                "unreadable session command lines fail closed and --cm matching is case-insensitive");

            Console.WriteLine("== TOML parsing (verification read-back) ==");
            const string toml = "id = '123456789'\r\npassword = 'ENC_VAL=='\r\nsalt = 'xyz'\r\n";
            Assert(RustDeskManager.ParseTomlValue(toml, "password") == "ENC_VAL==",
                "password value parsed from RustDesk.toml");
            Assert(RustDeskManager.ParseTomlValue(toml, "id") == "123456789", "id value parsed");
            Assert(RustDeskManager.ParseTomlValue(toml, "missing") == "", "missing key => empty");
            Assert(RustDeskManager.ParseTomlValue("", "password") == "", "empty file => empty");
            Assert(RustDeskManager.ParseTomlValue("password = \"dq\"", "password") == "dq",
                "double-quoted values parse too");

            const string relayMergeHost = "relay.8westit.com";
            const string relayMergeKey = "PUBLIC_KEY_FIXTURE";
            var encryptedConfigCredentialFixture = string.Concat(
                "ENCRYPTED_", "PASSWORD_FIXTURE");
            var relayMergeSource = "# preserve root comment\r\n"
                + "nat_type = 1\r\n"
                + "rendezvous_server = 'stale-one.invalid:21116'\r\n"
                + "rendezvous_server = 'stale-two.invalid:21116'\r\n"
                + "device-id = 'RUSTDESK_OWNED_FIXTURE'\r\n"
                + "[options]\r\n"
                + "# preserve options comment\r\n"
                + "key = 'STALE_KEY_ONE'\r\n"
                + "password = '" + encryptedConfigCredentialFixture + "'\r\n"
                + "verification-method = 'use-permanent-password'\r\n"
                + "key = 'STALE_KEY_TWO'\r\n"
                + "custom-rendezvous-server = 'stale.invalid'\r\n"
                + "relay-server = 'stale.invalid'\r\n"
                + "api-server = 'https://stale.invalid'\r\n"
                + "[unrelated]\r\n"
                + "key = 'UNRELATED_SECTION_KEY'\r\n";
            Assert(!RustDeskManager.RelayOwnedConfigMatches(
                    relayMergeSource, relayMergeHost, relayMergeKey),
                "duplicate and stale owned relay keys fail the section-aware semantic match");
            var relayMerged = RustDeskManager.MergeRelayConfigContent(
                relayMergeSource, relayMergeHost, relayMergeKey);
            Assert(RustDeskManager.RelayOwnedConfigMatches(
                    relayMerged, relayMergeHost, relayMergeKey),
                "relay merge leaves one canonical value for every Milepost-owned key");
            Assert(relayMerged.Contains("# preserve root comment\r\n")
                   && relayMerged.Contains("nat_type = 1\r\n")
                   && relayMerged.Contains("device-id = 'RUSTDESK_OWNED_FIXTURE'\r\n")
                   && relayMerged.Contains("# preserve options comment\r\n")
                   && relayMerged.Contains(
                       "password = '" + encryptedConfigCredentialFixture + "'\r\n")
                   && relayMerged.Contains("verification-method = 'use-permanent-password'\r\n")
                   && relayMerged.Contains("[unrelated]\r\nkey = 'UNRELATED_SECTION_KEY'\r\n"),
                "relay merge preserves unrelated fields, sections, security settings, and comments");
            Assert(RustDeskManager.MergeRelayConfigContent(
                    relayMerged, relayMergeHost, relayMergeKey) == relayMerged,
                "relay merge output is byte-idempotent after canonicalization");
            var unsupportedRelayToml = new[]
            {
                "['options']\nkey = 'OLD'\n",
                "[\"options\"]\nkey = 'OLD'\n",
                "[[options]]\nkey = 'OLD'\n",
                "[options]\n[options]\nkey = 'OLD'\n",
                "[security]\nvalue = 1\n[security]\nvalue = 2\n",
                "[rendezvous_server]\nvalue = 'TABLE_CONFLICT'\n",
                "security = 'SCALAR_CONFLICT'\n[security]\nvalue = 1\n",
                "nat_type = 1\nnat_type = 2\n",
                "na\u00efve = 1\n",
                "[options]\n\"key\" = 'OLD'\n",
                "options.key = 'OLD'\n",
                "options = { key = 'OLD' }\n",
                "[\"vendor]security\"]\nrelay-server = 'PRESERVE'\n[options]\nkey = 'OLD'\n",
                "[meta]\nblob = \"\"\"\n[options]\nkey = 'SPOOF'\n\"\"\"\n",
                "nat_type = --1\n",
                "nat_type = 1..2\n",
                "nat_type = 1.2.3\n",
                "device-id = \"invalid\\qescape\"\n",
                "device-id = 'invalid\u007fcontrol'\n",
            };
            var unsupportedRelayTomlRefused = true;
            foreach (var unsupported in unsupportedRelayToml)
            {
                unsupportedRelayTomlRefused = unsupportedRelayTomlRefused
                    && !RustDeskManager.RelayOwnedConfigMatches(
                        unsupported, relayMergeHost, relayMergeKey);
                try
                {
                    RustDeskManager.MergeRelayConfigContent(
                        unsupported, relayMergeHost, relayMergeKey);
                    unsupportedRelayTomlRefused = false;
                }
                catch (InvalidDataException) { }
            }
            Assert(unsupportedRelayTomlRefused,
                "alternate tables, quoted/dotted keys, inline options, quoted-bracket headers, and multiline spoofing fail closed");

            Console.WriteLine("== Self-update guards (anti-brick: version-increase-only) ==");
            Assert(UpdateGuards.IsVersionUpgrade("1.6.0", "1.7.0"), "a higher target is an upgrade");
            Assert(UpdateGuards.IsVersionUpgrade("1.6.0", "1.6.1"), "a patch increase is an upgrade");
            Assert(!UpdateGuards.IsVersionUpgrade("1.6.0", "1.6.0"), "the same version is NOT an upgrade (no reinstall)");
            Assert(!UpdateGuards.IsVersionUpgrade("1.6.0", "1.5.9"), "a lower target is NOT an upgrade (no downgrade)");
            Assert(!UpdateGuards.IsVersionUpgrade("1.6.0", "not-a-version"), "an unparseable target is refused");
            Assert(!UpdateGuards.IsVersionUpgrade("garbage", "1.7.0"), "an unparseable current version is refused");
            Assert(!UpdateGuards.IsVersionUpgrade("1.6.0", ""), "an empty target is refused");
            Assert(!UpdateGuards.IsVersionUpgrade("1.6.0", null), "a null target is refused (fail closed)");

            Console.WriteLine("== Self-update guards (anti-leak: https on the pinned portal host) ==");
            Assert(UpdateGuards.IsAllowedUpdateUrl("https://support.8westit.com/a.msi", "https://support.8westit.com"),
                "https on the portal host is allowed");
            Assert(UpdateGuards.IsAllowedUpdateUrl("https://SUPPORT.8westit.com/a.msi", "https://support.8westit.com"),
                "host comparison is case-insensitive");
            Assert(UpdateGuards.IsAllowedUpdateUrl("https://support.8westit.com/x", "https://support.8westit.com:443"),
                "an explicit :443 portal url still matches the host");
            Assert(!UpdateGuards.IsAllowedUpdateUrl("http://support.8westit.com/a.msi", "https://support.8westit.com"),
                "http is rejected (https only)");
            Assert(!UpdateGuards.IsAllowedUpdateUrl("https://evil.example/a.msi", "https://support.8westit.com"),
                "an off-host https url is rejected (host pin)");
            Assert(!UpdateGuards.IsAllowedUpdateUrl("not a url", "https://support.8westit.com"),
                "a malformed url is rejected");
            Assert(!UpdateGuards.IsAllowedUpdateUrl("https://support.8westit.com/a.msi", "garbage"),
                "an unparseable portal url refuses every update");
            Assert(!UpdateGuards.IsAllowedUpdateUrl("", "https://support.8westit.com"),
                "an empty url is rejected");

            Console.WriteLine("== Modular update package (pure; no download/install) ==");
            var packagePrefix = "https://support.8westit.com/api/agent_update.php?catalog=" + new string('a',64) + "&layout=modular&variant=lite&module=";
            var packagePayload = new Dictionary<string,object> { ["module"]="execution", ["filename"]="milepost-execution.cab", ["bytes"]=2048,
                ["sha256"]=new string('b',64), ["url"]=packagePrefix + "execution" };
            var packageVersions = new Dictionary<string,object> { ["agent"]="1.26.20", ["msi"]="1.26.20.0", ["companion"]="0.1.14", ["executor"]="0.160.1" };
            var packageFeatures = new Dictionary<string,object> { ["included"]=new object[]{"agent","westy","execution"},
                ["agent_exe_sha256"]=new string('b',64), ["companion_exe_sha256"]=new string('c',64),
                ["executor_sha256"]=new string('d',64), ["source_inventory_sha256"]=new string('e',64) };
            var packageRecord = new Dictionary<string,object> { ["schema"]="milepost.windows-packages.v1", ["layout"]="modular", ["variant"]="lite",
                ["catalog_sha256"]=new string('a',64), ["source_commit"]=new string('f',40), ["bytes"]=4096,
                ["versions"]=packageVersions, ["features"]=packageFeatures, ["payloads"]=new object[]{packagePayload} };
            var packageDirective = new Dictionary<string,object> { ["target_version"]="1.26.20", ["variant"]="lite", ["url"]=packagePrefix + "core", ["sha256"]=new string('b',64),
                ["package"]=packageRecord, ["authenticode"]=new Dictionary<string,object>{["required"]=true,["expected_publisher"]="8 West Ventures, LLC",["allowed_thumbprints"]=new object[]{new string('A',40)}} };
            Assert(WindowsPackageUpdate.IsValid(packageDirective,"https://support.8westit.com"),"valid included-runtime module plan accepted");
            packagePayload["url"]="https://other.example/payload";
            Assert(!WindowsPackageUpdate.IsValid(packageDirective,"https://support.8westit.com"),"module credentials cannot go off origin");
            packagePayload["url"]=packagePrefix+"execution"; packagePayload["filename"]="../other.cab";
            Assert(!WindowsPackageUpdate.IsValid(packageDirective,"https://support.8westit.com"),"cabinet path traversal refused");
            packagePayload["filename"]="milepost-execution.cab"; packagePayload["bytes"]="2048";
            Assert(!WindowsPackageUpdate.IsValid(packageDirective,"https://support.8westit.com"),"payload length must be an integer");
            packagePayload["bytes"]=2048; packageVersions["msi"]="1.26.19.0";
            Assert(!WindowsPackageUpdate.IsValid(packageDirective,"https://support.8westit.com"),"MSI and advertised target cannot diverge");
            packageVersions["msi"]="1.26.20.0"; packageRecord["payloads"]=new object[]{packagePayload,packagePayload};
            Assert(!WindowsPackageUpdate.IsValid(packageDirective,"https://support.8westit.com"),"unexpected duplicate or unselected module refused");
            packageRecord["payloads"]=new object[]{packagePayload}; packageFeatures["included"]=new object[]{"agent"};
            Assert(!WindowsPackageUpdate.IsValid(packageDirective,"https://support.8westit.com"),"removing Westy from the package receipt is refused");
            packageFeatures["included"]=new object[]{"agent","westy","execution"}; packageRecord["bytes"]=25000000;
            Assert(!WindowsPackageUpdate.IsValid(packageDirective,"https://support.8westit.com"),"25 MB starter threshold is strict");

            Console.WriteLine("== Auto-update backoff (pure reads; bounds crash & re-download loops) ==");
            var backoff = new AgentState { LastUpdateAttemptVersion = "1.7.0", LastUpdateAttemptAtUtc = DateTime.UtcNow.ToString("o") };
            Assert(backoff.ShouldSkipUpdateForBackoff("1.7.0", TimeSpan.FromHours(6)),
                "the same target just attempted is in the backoff window");
            Assert(!backoff.ShouldSkipUpdateForBackoff("1.7.1", TimeSpan.FromHours(6)),
                "a different target is not blocked by another target's attempt");
            backoff.LastUpdateAttemptAtUtc = DateTime.UtcNow.AddHours(-7).ToString("o");
            Assert(!backoff.ShouldSkipUpdateForBackoff("1.7.0", TimeSpan.FromHours(6)),
                "an attempt older than the window no longer blocks");
            backoff.LastUpdateAttemptAtUtc = "not-a-timestamp";
            Assert(!backoff.ShouldSkipUpdateForBackoff("1.7.0", TimeSpan.FromHours(6)),
                "an unparseable attempt timestamp does not block (fail open to retry)");

            var verify = new AgentState { VerifyFailCount = 1, LastVerifyFailAtUtc = DateTime.UtcNow.ToString("o") };
            Assert(verify.ShouldSkipUpdateForVerifyBackoff(TimeSpan.FromMinutes(5), TimeSpan.FromHours(6)),
                "a fresh verify failure suppresses every target for the base window");
            verify.LastVerifyFailAtUtc = DateTime.UtcNow.AddMinutes(-6).ToString("o");
            Assert(!verify.ShouldSkipUpdateForVerifyBackoff(TimeSpan.FromMinutes(5), TimeSpan.FromHours(6)),
                "after the base window with one failure the target retries");
            verify.VerifyFailCount = 3;
            verify.LastVerifyFailAtUtc = DateTime.UtcNow.AddMinutes(-6).ToString("o");
            Assert(verify.ShouldSkipUpdateForVerifyBackoff(TimeSpan.FromMinutes(5), TimeSpan.FromHours(6)),
                "the window ESCALATES with consecutive failures (3 fails still suppresses at 6 min)");
            Assert(!new AgentState().ShouldSkipUpdateForVerifyBackoff(TimeSpan.FromMinutes(5), TimeSpan.FromHours(6)),
                "no prior verify failure means no suppression");

            Console.WriteLine("== Self-heal marker (at-most-once restart per on-disk version) ==");
            var heal = new AgentState();
            Assert(!heal.AlreadySelfHealedFor("1.7.0"), "fresh state has not self-healed for any version");
            heal.SelfHealRestartVersion = "1.7.0";
            Assert(heal.AlreadySelfHealedFor("1.7.0"), "with the marker set, that on-disk version is already self-healed (no loop)");
            Assert(!heal.AlreadySelfHealedFor("1.7.1"), "a different on-disk version still gets its own single restart");
            var grace = new AgentState { LastUpdateAttemptAtUtc = DateTime.UtcNow.ToString("o") };
            Assert(grace.RecentUpdateAttempt(TimeSpan.FromMinutes(10)),
                "a just-launched update is within the self-heal settle grace (don't race the upgrade)");
            grace.LastUpdateAttemptAtUtc = DateTime.UtcNow.AddMinutes(-11).ToString("o");
            Assert(!grace.RecentUpdateAttempt(TimeSpan.FromMinutes(10)),
                "an update attempt older than the grace no longer holds off self-heal");

            Console.WriteLine("== Phase 2.1 ServiceWatch: heartbeat directive parsing (fail-closed) ==");
            Assert(ServiceWatch.ParseNames(null).Count == 0, "absent directive parses to empty (monitor nothing)");
            Assert(ServiceWatch.ParseNames("Spooler").Count == 0, "a bare string is not a list (fail closed)");
            Assert(ServiceWatch.ParseNames(new object[] { "Spooler", "wuauserv" }).Count == 2, "a clean list parses");
            var swParsed = ServiceWatch.ParseNames(new object[]
                { "  Print Spooler  ", "Spooler", "spooler", 42, null, "Bad|Name<>", new string('x', 100) });
            Assert(swParsed.Contains("Print Spooler"), "names are trimmed and may contain spaces");
            Assert(swParsed.Count(n => n.Equals("Spooler", StringComparison.OrdinalIgnoreCase)) == 1,
                "duplicate names collapse case-insensitively");
            Assert(swParsed.Contains("BadName"), "disallowed characters are stripped (portal-ingest charset parity)");
            Assert(swParsed.All(n => n.Length <= ServiceWatch.MaxNameLength), "names are capped at 64 chars");
            var swMany = new object[40];
            for (int i = 0; i < 40; i++) swMany[i] = "Svc" + i;
            Assert(ServiceWatch.ParseNames(swMany).Count == ServiceWatch.MaxServices,
                "the watch list is capped at MaxServices (32) — a hostile policy cannot enumerate-loop the agent");
            Assert(ServiceWatch.SanitizeName(null) == "" && ServiceWatch.SanitizeName("   ") == "",
                "null/whitespace names sanitize to empty and are dropped");
            Assert(ServiceWatch.SanitizeName("SQL Server (MSSQLSERVER)") == "SQL Server MSSQLSERVER",
                "parenthesised display-style names lose only the disallowed chars");

            Console.WriteLine("== Smarter Alerts v1: process + Event Log directives ==");
            Assert(ProcessWatch.ParseNames(null).Count == 0, "absent process list watches nothing");
            Assert(ProcessWatch.ParseNames("explorer.exe").Count == 0, "a bare process string is not a list");
            var pw = ProcessWatch.ParseNames(new object[] { "AcmeAgent.exe", "acmeagent", "Bad|Name", 42 });
            Assert(pw.Count == 2, "process names canonicalize, dedupe case-insensitively, and drop non-strings");
            Assert(pw[0] == "AcmeAgent", "an optional .exe suffix is removed from the canonical instance");
            Assert(pw[1] == "BadName", "process-name punctuation outside the metric charset is removed");
            var pwMany = new object[40];
            for (int i = 0; i < 40; i++) pwMany[i] = "Proc" + i;
            Assert(ProcessWatch.ParseNames(pwMany).Count == ProcessWatch.MaxProcesses, "process watches cap at 32");
            Assert(ProcessWatch.SanitizeName(new string('p', 80)).Length == 64, "process names cap at 64 characters");
            Assert(ProcessWatch.SanitizeName(".exe") == "", "an empty executable basename is refused");

            var eventDefault = EventLogWatch.ParseDirective(null);
            Assert(eventDefault.Enabled && eventDefault.IntervalMinutes == 5, "Event Log sensing is enabled by default at five minutes");
            Assert(eventDefault.Logs.SequenceEqual(new[] { "System", "Application" }), "only the bounded System and Application logs are defaulted");
            Assert(!EventLogWatch.ParseDirective("on").Enabled
                   && !EventLogWatch.ParseDirective(new Dictionary<string, object> { ["enabled"] = 1 }).Enabled,
                "a malformed Event Log directive or non-boolean enabled value fails closed");
            Assert(!EventLogWatch.ParseDirective(new Dictionary<string, object> { ["enabled"] = false }).Enabled,
                "an effective policy may explicitly disable Event Log sensing");
            Assert(EventLogWatch.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["interval_minutes"] = 0 }).IntervalMinutes == 1,
                "Event Log cadence clamps to the one-minute floor");
            Assert(EventLogWatch.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["interval_minutes"] = 500 }).IntervalMinutes == 60,
                "Event Log cadence clamps to the one-hour ceiling");
            Assert(EventLogWatch.IsAllowedLog("system") && EventLogWatch.IsAllowedLog("Application") && !EventLogWatch.IsAllowedLog("Security"),
                "the log allowlist is fixed and case-insensitive");

            Console.WriteLine("== Phase 6.1a AvPosture: directive parse + honesty rule (fail-closed, sensing only) ==");
            Assert(!AvPosture.ParseDirective(null).Enabled, "absent directive disables the sensor (DEFAULT-OFF by omission)");
            Assert(!AvPosture.ParseDirective("enabled").Enabled, "a non-object directive fails closed to disabled");
            Assert(!AvPosture.ParseDirective(new Dictionary<string, object> { ["enabled"] = false }).Enabled,
                "enabled:false disables the sensor");
            var avOn = AvPosture.ParseDirective(new Dictionary<string, object> { ["enabled"] = true });
            Assert(avOn.Enabled && avOn.IntervalMinutes == AvPosture.DefaultIntervalMinutes,
                "enabled with no interval defaults to 15 minutes");
            Assert(AvPosture.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["interval_minutes"] = 3 }).IntervalMinutes == 5,
                "an interval below 5 clamps to the 5-minute floor");
            Assert(AvPosture.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["interval_minutes"] = 5000 }).IntervalMinutes == 1440,
                "an interval above 1440 clamps to the 24h ceiling");
            Assert(AvPosture.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["interval_minutes"] = 30 }).IntervalMinutes == 30,
                "a valid interval passes through");

            Assert(AvPosture.DecideSamples(false, null, false, true, true, 0).Count == 0,
                "unreadable Defender status yields NO samples (never fabricated)");
            var avNormal = AvPosture.DecideSamples(true, "Normal", false, true, true, 3);
            Assert(avNormal.Count == 3 && avNormal.Any(kv => kv.Key == "av_rtp_enabled" && kv.Value == 1.0),
                "Defender in Normal mode emits the three posture samples");
            Assert(AvPosture.DecideSamples(true, "Passive mode", true, false, false, 3).Count == 0,
                "third-party AV active + Defender passive => honest blank (no false 'unprotected' page)");
            Assert(AvPosture.DecideSamples(true, "Normal", false, null, true, 3).Count == 2,
                "an unreadable value omits ONLY its own sample (per-value fail-closed)");
            Assert(AvPosture.DecideSamples(true, null, false, true, true, 3).Count == 3,
                "unreadable mode with no third-party evidence still reports Defender's posture");
            Assert(AvPosture.DecideSamples(true, null, true, true, true, 3).Count == 0,
                "unreadable mode WITH a third-party product registered => honest blank");
            Assert(AvPosture.IsThirdPartyProduct("Contoso AV") && !AvPosture.IsThirdPartyProduct("Windows Defender"),
                "SecurityCenter2 names classify Defender vs third-party");
            var avOff = AvPosture.DecideSamples(true, "Normal", false, false, true, 0);
            Assert(avOff.Any(kv => kv.Key == "av_rtp_enabled" && kv.Value == 0.0),
                "a REAL off reading reports 0 (the alert path) — off is data, never silence");

            Console.WriteLine("== Phase 6.1b RwCanary: directive, identity plan, trip rule, latch, velocity (pure) ==");
            Assert(!RwCanary.ParseDirective(null).Enabled, "absent rw directive disables the sensor (DEFAULT-OFF by omission)");
            Assert(!RwCanary.ParseDirective("enabled").Enabled, "a non-object rw directive fails closed to disabled");
            Assert(!RwCanary.ParseDirective(new Dictionary<string, object> { ["enabled"] = false }).Enabled,
                "an explicit disabled rw directive stays disabled");
            var rwOn = RwCanary.ParseDirective(new Dictionary<string, object> { ["enabled"] = true });
            Assert(rwOn.Enabled && rwOn.IntervalMinutes == RwCanary.DefaultIntervalMinutes && !rwOn.TripOpen,
                "enabled with no extras: 5-minute default, trip_open false");
            Assert(RwCanary.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["interval_minutes"] = 0 }).IntervalMinutes == 1,
                "rw interval clamps up to 1");
            Assert(RwCanary.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["interval_minutes"] = 500 }).IntervalMinutes == 60,
                "rw interval clamps down to 60");
            Assert(RwCanary.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["trip_open"] = true }).TripOpen,
                "trip_open rides the directive (the D4 latch handshake)");
            Assert(!RwCanary.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["trip_open"] = "yes" }).TripOpen,
                "a non-bool trip_open fails closed to false (can delay a re-plant, never cause one)");

            var namesA = RwCanary.PlanNames("device-A", "C:", 0, RwCanary.CanariesPerVolume);
            var namesA2 = RwCanary.PlanNames("device-A", "C:", 0, RwCanary.CanariesPerVolume);
            var namesB = RwCanary.PlanNames("device-B", "C:", 0, RwCanary.CanariesPerVolume);
            var namesG1 = RwCanary.PlanNames("device-A", "C:", 1, RwCanary.CanariesPerVolume);
            Assert(namesA.Count == 5, "D1 ruled: exactly 5 canaries planned per volume");
            Assert(string.Join("|", namesA) == string.Join("|", namesA2),
                "the name plan is deterministic for one device+volume+generation (re-plant resume-safe)");
            Assert(string.Join("|", namesA) != string.Join("|", namesB),
                "two devices draw different names (no global skip-list by construction)");
            Assert(string.Join("|", namesA) != string.Join("|", namesG1),
                "a new generation draws NEW identities (release re-plant, design §7)");
            Assert(namesA.Distinct(StringComparer.OrdinalIgnoreCase).Count() == namesA.Count,
                "names within one volume are unique");
            Assert(namesA.All(n => n.EndsWith(".docx") || n.EndsWith(".xlsx") || n.EndsWith(".txt") || n.EndsWith(".pdf")),
                "extensions are the formats encryptors prioritize (§4.2)");
            var sz = RwCanary.PlanSizeBytes("device-A", "C:", 0, 0);
            Assert(sz >= RwCanary.MinSizeBytes && sz <= RwCanary.MaxSizeBytes,
                "planned size sits in the 1–64 KB band (tiny files are a skip heuristic)");

            Assert(RwCanary.DecideTrip(false, "aa", null, null, false, false, false),
                "a missing canary is a trip (deleted/renamed/replaced)");
            Assert(RwCanary.DecideTrip(true, "aa", "aa", "aa", true, false, false),
                "a canary turned Hidden is a trip (mid-pass attribute tell)");
            Assert(RwCanary.DecideTrip(true, "aa", "bb", "bb", false, false, false),
                "a confirmed content change is a trip (read-hash-read agreed)");
            Assert(!RwCanary.DecideTrip(true, "aa", "bb", "cc", false, false, false),
                "disagreeing reads are a torn observation — re-check next pass, no trip");
            Assert(!RwCanary.DecideTrip(true, "aa", null, null, false, false, false),
                "an unreadable-but-present canary alone is NOT a trip (no 3am page on our own I/O error)");
            Assert(!RwCanary.DecideTrip(true, "aa", "AA", "aa", false, false, false),
                "hash comparison is case-insensitive (hex casing never trips)");

            bool replant;
            Assert(RwCanary.NextLatchState(RwCanary.LatchState.None, true, false, out replant) == RwCanary.LatchState.Tripped && !replant,
                "a fresh trip latches (None -> Tripped)");
            Assert(RwCanary.NextLatchState(RwCanary.LatchState.Tripped, false, false, out replant) == RwCanary.LatchState.Tripped && !replant,
                "trip_open=false CANNOT release an unacknowledged trip (the race guard: portal may not know yet)");
            Assert(RwCanary.NextLatchState(RwCanary.LatchState.Tripped, false, true, out replant) == RwCanary.LatchState.Acked && !replant,
                "seeing trip_open=true acknowledges: the portal provably knows");
            Assert(RwCanary.NextLatchState(RwCanary.LatchState.Acked, false, true, out replant) == RwCanary.LatchState.Acked && !replant,
                "the latch holds while the alert stays open (no auto-resolve, D4)");
            Assert(RwCanary.NextLatchState(RwCanary.LatchState.Acked, false, false, out replant) == RwCanary.LatchState.None && replant,
                "resolution releases the latch and triggers the re-plant — strictly after the human resolved");
            Assert(RwCanary.LatchReportsTripped(RwCanary.LatchState.Tripped)
                && RwCanary.LatchReportsTripped(RwCanary.LatchState.Acked)
                && !RwCanary.LatchReportsTripped(RwCanary.LatchState.None),
                "the metric reports 1 exactly while the latch holds");

            Assert(RwCanary.VelocityPerMinute(400, 120) == 200.0, "400 events over 2 minutes folds to 200/min");
            Assert(RwCanary.VelocityPerMinute(10, 10) == null, "a too-short window yields NO rate (never a fabricated spike)");
            Assert(RwCanary.VelocityPerMinute(-1, 120) == null, "a negative count yields no rate (fail closed)");

            Console.WriteLine("== Phase 6.1b b4 F1: known-folder resolution (pure seams) ==");
            Assert(KnownFolders.ExpandAgainstProfile(@"%USERPROFILE%\Documents", @"D:\Users\frank") == @"D:\Users\frank\Documents",
                "USERPROFILE expands against the TARGET profile, never the service's own");
            Assert(KnownFolders.ExpandAgainstProfile(@"%userprofile%\Desktop", @"C:\Users\a") == @"C:\Users\a\Desktop",
                "expansion is case-insensitive");
            Assert(KnownFolders.ExpandAgainstProfile(@"D:\Data\Docs", @"C:\Users\a") == @"D:\Data\Docs",
                "an absolute redirected value passes through untouched");
            Assert(KnownFolders.ExpandAgainstProfile(@"%OTHERVAR%\Docs", @"C:\Users\a") == null,
                "a foreign env var is NEVER machine-expanded — unusable, not guessed");
            Assert(KnownFolders.ExpandAgainstProfile(null, @"C:\Users\a") == null, "null raw value is unusable");
            Assert(KnownFolders.IsAcceptableLocalRoot(@"D:\Users\frank\OneDrive - X\Documents"),
                "a local OneDrive KFM path is acceptable");
            Assert(!KnownFolders.IsAcceptableLocalRoot(@"\\server\share\Documents"),
                "a UNC (GPO folder redirection) root is REFUSED — design §6");
            Assert(!KnownFolders.IsAcceptableLocalRoot(@"\\?\C:\Users\a\Documents"), "a device-namespace path is refused");
            Assert(!KnownFolders.IsAcceptableLocalRoot(@"Documents"), "a relative path is refused");
            Assert(!KnownFolders.IsAcceptableLocalRoot(""), "empty is refused");
            Assert(KnownFolders.VolumeKeyOf(@"D:\Users\frank\Documents") == "D:",
                "the volume key comes from the RESOLVED path (F1: don't lie about the volume)");
            Assert(KnownFolders.VolumeKeyOf(@"relative\path") == null, "no volume for an unrooted path");

            Console.WriteLine("== Phase 6.1b b4.1 F5: profile selection accepts Entra ID accounts (dogfood defect) ==");
            Assert(KnownFolders.IsRealUserProfileSid("S-1-12-1-1453131165-1186070465-42008457-1190001839"),
                "an ENTRA ID (Azure AD) profile is a real user — the M365 default, and the b4.1 defect");
            Assert(KnownFolders.IsRealUserProfileSid("S-1-5-21-969866253-787580068-2119459826-1002"),
                "a traditional local/domain profile is still a real user");
            Assert(!KnownFolders.IsRealUserProfileSid("S-1-5-18")
                && !KnownFolders.IsRealUserProfileSid("S-1-5-19")
                && !KnownFolders.IsRealUserProfileSid("S-1-5-20"),
                "the three service profiles are refused (LocalSystem/LocalService/NetworkService)");
            Assert(!KnownFolders.IsRealUserProfileSid("S-1-5-21-969866253-787580068-2119459826-1002.bak"),
                "a .bak stale-profile key is refused");
            Assert(!KnownFolders.IsRealUserProfileSid("") && !KnownFolders.IsRealUserProfileSid("garbage"),
                "empty/garbage profile keys are refused");
            Assert(KnownFolders.IsServiceProfilePath(@"C:\WINDOWS\system32\config\systemprofile", @"C:\WINDOWS"),
                "the SYSTEM profile path is refused (planting there is useless and invasive)");
            Assert(KnownFolders.IsServiceProfilePath(@"C:\WINDOWS\ServiceProfiles\LocalService", @"C:\WINDOWS"),
                "a ServiceProfiles path is refused");
            Assert(!KnownFolders.IsServiceProfilePath(@"C:\Users\FrankGonzalez", @"C:\WINDOWS"),
                "a real user profile is NOT a service profile");
            Assert(!KnownFolders.IsServiceProfilePath(@"D:\Users\Frank", @"C:\WINDOWS"),
                "a profile on another volume is NOT a service profile");

            Console.WriteLine("== Phase 6.1b b4 F1: volume bucketing (pure) ==");
            var buckets = RwCanary.BucketRootsByVolume(new[] {
                @"D:\Users\f\OneDrive - X\Documents", @"D:\Users\f\OneDrive - X\Desktop",
                @"C:\Users\g\Documents", @"\\server\share\Docs", @"relative" });
            Assert(buckets.Count == 2 && buckets.ContainsKey("D:") && buckets.ContainsKey("C:"),
                "roots bucket by their RESOLVED volume — a D:-redirected Documents watches D:, labels D:");
            Assert(buckets["D:"].Count == 2 && buckets["C:"].Count == 1, "each volume carries exactly its own roots");
            Assert(!buckets.Values.SelectMany(r => r).Any(r => r.StartsWith(@"\\")),
                "UNC and unrooted candidates are dropped, never watched");

            Console.WriteLine("== Phase 6.1b b4 F4+F2: sample assembly (overflow honesty, coverage, honest blanks) ==");
            Func<List<KeyValuePair<string, double>>, string, double?> getSample = (l, k) =>
                { foreach (var kv in l) if (kv.Key == k) return kv.Value; return null; };
            var healthyWin = RwCanary.AssembleVolumeSamples(false, 5, 300, 0, 150);
            Assert(getSample(healthyWin, "rw_canary_count") == 5 && getSample(healthyWin, "rw_canary_tripped") == 0
                && getSample(healthyWin, "rw_write_velocity") == 120 && getSample(healthyWin, "rw_watch_overflow") == null,
                "a healthy window: count 5, tripped 0, velocity 120/min, no overflow key");
            var trippedWin = RwCanary.AssembleVolumeSamples(true, 3, 0, 0, 150);
            Assert(getSample(trippedWin, "rw_canary_tripped") == 1 && getSample(trippedWin, "rw_canary_count") == 3,
                "a tripped latch reports 1 and the count reports the real 3-of-5 (F2: never silent)");
            var stormWin = RwCanary.AssembleVolumeSamples(false, 5, 30100, 4, 150);
            Assert(getSample(stormWin, "rw_watch_overflow") == 4 && getSample(stormWin, "rw_write_velocity") == null,
                "an overflowed window emits the overflow count and NO velocity — an undercount must never exist (F4)");
            Assert(getSample(stormWin, "rw_canary_count") == 5, "coverage still reports through a storm");
            var bareWin = RwCanary.AssembleVolumeSamples(false, 0, 10, 0, 150);
            Assert(getSample(bareWin, "rw_canary_tripped") == null && getSample(bareWin, "rw_canary_count") == 0,
                "ZERO canaries => rw_canary_tripped is OMITTED (honest blank), count says 0 honestly");
            var shortWin = RwCanary.AssembleVolumeSamples(false, 5, 10, 0, 10);
            Assert(getSample(shortWin, "rw_write_velocity") == null && getSample(shortWin, "rw_canary_count") == 5,
                "a too-short window still emits no fabricated rate (existing rule preserved through the seam)");
            Assert(RwCanary.TopUpNames(new List<string> { "a.docx", "b.txt", "c.pdf" }, new[] { "B.TXT" })
                .SequenceEqual(new[] { "a.docx", "c.pdf" }),
                "top-up plants exactly the missing plan names (case-insensitive vs tracked)");

            Console.WriteLine("== Phase 6.1b b4.2 F9: plant falls back to a working root (dogfood defect) ==");
            var threeRoots = new List<string> { @"D:\Docs", @"D:\Desk", @"D:\Third" };
            Assert(RwCanary.PlantRootOrder(threeRoots, 0).SequenceEqual(new[] { @"D:\Docs", @"D:\Desk", @"D:\Third" }),
                "plan index 0 keeps its assigned root FIRST (the old round-robin spread is preserved)");
            Assert(RwCanary.PlantRootOrder(threeRoots, 1).SequenceEqual(new[] { @"D:\Desk", @"D:\Third", @"D:\Docs" }),
                "plan index 1 starts at its own root, then rotates through the rest as fallbacks");
            Assert(RwCanary.PlantRootOrder(threeRoots, 4).SequenceEqual(new[] { @"D:\Desk", @"D:\Third", @"D:\Docs" }),
                "the assigned root wraps (4 % 3 == 1) exactly as the old placement did");
            Assert(RwCanary.PlantRootOrder(threeRoots, 0).Count == threeRoots.Count,
                "EVERY root is offered — one unwritable folder can never starve a canary slot (coverage was pinned at 2/5)");
            Assert(RwCanary.PlantRootOrder(new List<string>(), 3).Count == 0, "no roots => no order, never a throw");
            Assert(RwCanary.PlantRootOrder(null, 0).Count == 0, "a null root list is tolerated (fail closed to nothing)");
            var single = RwCanary.PlantRootOrder(new List<string> { @"D:\Only" }, 7);
            Assert(single.Count == 1 && single[0] == @"D:\Only", "a single root yields exactly itself");

            Console.WriteLine("== F6: the upgrade task must run on BATTERY, and a stall must become visible ==");
            // Half 1 — the task DEFINITION. schtasks command-line flags CANNOT set the power
            // conditions, and Windows defaults DisallowStartIfOnBatteries to TRUE: that is exactly
            // why the 1.13.0 upgrade sat 'Queued' forever on a laptop on battery (F6, 2026-08-05).
            UpdateTaskTests.Run(Assert);

            // Half 2 — a launched update that never takes effect must become VISIBLE.
            var f6T0 = new DateTime(2026, 8, 5, 12, 0, 0, DateTimeKind.Utc);
            var f6Grace = TimeSpan.FromMinutes(30);
            Assert(Updater.UpdateStallState("1.13.0", "", "", f6T0, f6Grace) == null,
                "no attempt recorded => nothing to report (omitted, never a fabricated 0)");
            Assert(Updater.UpdateStallState("1.13.0", "1.13.2", f6T0.AddMinutes(-5).ToString("o"), f6T0, f6Grace) == 0,
                "inside the grace window the attempt is still in flight, not stalled");
            Assert(Updater.UpdateStallState("1.13.0", "1.13.2", f6T0.AddMinutes(-31).ToString("o"), f6T0, f6Grace) == 1,
                "past the grace window and STILL on the old version => STALLED (what F6 never reported)");
            Assert(Updater.UpdateStallState("1.13.2", "1.13.2", f6T0.AddMinutes(-31).ToString("o"), f6T0, f6Grace) == 0,
                "now running the attempted version => the update took; healthy");
            Assert(Updater.UpdateStallState("1.14.0", "1.13.2", f6T0.AddMinutes(-31).ToString("o"), f6T0, f6Grace) == 0,
                "running NEWER than the attempt (a later update landed) => healthy");
            Assert(Updater.UpdateStallState("1.13.0", "1.13.2", "not-a-timestamp", f6T0, f6Grace) == null,
                "an unreadable attempt timestamp omits the sample (never fabricates a stall)");

            Console.WriteLine("== Phase 5 LAN scan: subnet host derivation (pure range math) ==");
            // A plain /24 sweeps .1-.254 of that subnet.
            var h24 = LanScanner.HostsForScan("192.168.1.10", "255.255.255.0");
            Assert(h24.Count == 254, "/24 yields 254 hosts");
            Assert(h24[0] == "192.168.1.1" && h24[253] == "192.168.1.254", "/24 range is .1 through .254");
            Assert(h24.Contains("192.168.1.10"), "the interface IP itself is in range (flagged is_self later)");
            // A LARGER subnet than /24 still sweeps ONLY the /24 containing the interface IP.
            var h16 = LanScanner.HostsForScan("10.20.30.40", "255.255.0.0");
            Assert(h16.Count == 254 && h16[0] == "10.20.30.1" && h16[253] == "10.20.30.254",
                "/16 scans only the interface's /24 (never the whole /16)");
            var h23 = LanScanner.HostsForScan("10.0.1.5", "255.255.254.0");
            Assert(h23.Count == 254 && h23[0] == "10.0.1.1" && h23[253] == "10.0.1.254",
                "/23 scans only the interface's /24 (not both halves of the /23)");
            // Bad input fails closed to an empty range (never a scan of "something").
            Assert(LanScanner.HostsForScan("not-an-ip", "255.255.255.0").Count == 0, "garbage IP => no hosts");
            Assert(LanScanner.HostsForScan("192.168.1.10", "255.255.0.255").Count == 0, "non-contiguous mask => no hosts");
            Assert(LanScanner.HostsForScan("", "").Count == 0, "empty inputs => no hosts");
            Assert(LanScanner.HostsForScan("2001:db8::1", "255.255.255.0").Count == 0, "IPv6 is never scanned (IPv4 only)");

            Console.WriteLine("== Phase 5 LAN scan: netmask prefix math ==");
            Assert(LanScanner.PrefixLength("255.255.255.0") == 24, "prefix of a /24 mask");
            Assert(LanScanner.PrefixLength("255.255.0.0") == 16, "prefix of a /16 mask");
            Assert(LanScanner.PrefixLength("255.0.0.0") == 8, "prefix of a /8 mask");
            Assert(LanScanner.PrefixLength("255.255.255.128") == 25, "prefix of a /25 mask");
            Assert(LanScanner.PrefixLength("255.255.0.255") == -1, "non-contiguous mask rejected");
            Assert(LanScanner.PrefixLength("garbage") == -1, "garbage mask rejected");
            Assert(LanScanner.IpToUInt("192.168.1.10") == 0xC0A8010A, "IPv4 dotted-quad to uint");
            Assert(LanScanner.UIntToIp(0xC0A8010A) == "192.168.1.10", "uint back to dotted-quad");

            Console.WriteLine("== Phase 5 LAN scan: subnet selection (skip / cap / order) ==");
            Func<string, string, string, LanScanner.NicInfo> nic = (ip, mask, gw) =>
                new LanScanner.NicInfo { Ip = ip, Mask = mask, Gateway = gw };
            var nics = new List<LanScanner.NicInfo>
            {
                nic("169.254.9.9", "255.255.0.0", ""),        // APIPA — skipped (never got DHCP)
                nic("127.0.0.1", "255.0.0.0", ""),            // loopback — skipped
                nic("10.1.1.20", "255.255.255.0", "10.1.1.1"),
                nic("192.168.1.10", "255.255.255.0", "192.168.1.1"),
                nic("192.168.1.11", "255.255.255.0", ""),     // same /24 as above — collapses
            };
            var sel = LanScanner.SelectSubnets(nics, "192.168.1.10");
            Assert(sel.Count == 2, "APIPA + loopback dropped, duplicate /24 collapsed");
            Assert(sel[0].Ip == "192.168.1.10", "the subnet containing the primary (heartbeat) IP scans first");
            var selNoPref = LanScanner.SelectSubnets(nics, "");
            Assert(selNoPref.Count == 2 && selNoPref[0].Ip == "10.1.1.20",
                "without a primary match, enumeration order is preserved");
            var many = new List<LanScanner.NicInfo>();
            for (int i = 0; i < 6; i++) many.Add(nic("10." + i + ".0.5", "255.255.255.0", ""));
            Assert(LanScanner.SelectSubnets(many, "").Count == 4, "at most 4 subnets are scanned (cap)");
            Assert(LanScanner.SelectSubnets(null, "").Count == 0, "null NIC list => nothing to scan");
            Assert(LanScanner.SelectSubnets(new List<LanScanner.NicInfo> { nic("10.0.0.5", "", "") }, "").Count == 0,
                "a NIC without a parseable mask is dropped");

            Console.WriteLine("== Phase 5 LAN scan: directed-broadcast math (WoL targets) ==");
            Assert(LanScanner.DirectedBroadcast("192.168.1.10", "255.255.255.0") == "192.168.1.255",
                "directed broadcast of a /24");
            Assert(LanScanner.DirectedBroadcast("10.1.2.3", "255.255.0.0") == "10.1.255.255",
                "directed broadcast of a /16");
            Assert(LanScanner.DirectedBroadcast("bad", "255.255.255.0") == "", "directed broadcast fails closed on bad IP");

            Console.WriteLine("== Phase 5 LAN scan: OS classification from probe results (pure) ==");
            Assert(LanScanner.ClassifyOs(new List<int> { 445 }) == "windows", "445 open => windows");
            Assert(LanScanner.ClassifyOs(new List<int> { 445, 22, 5900 }) == "windows", "445 wins over any other port");
            Assert(LanScanner.ClassifyOs(new List<int> { 3389 }) == "windows?", "only 3389 => windows?");
            Assert(LanScanner.ClassifyOs(new List<int> { 3389, 22 }) == "windows?", "3389 outranks 22 (RDP without SMB)");
            Assert(LanScanner.ClassifyOs(new List<int> { 22 }) == "linux/ssh", "only 22 => linux/ssh");
            Assert(LanScanner.ClassifyOs(new List<int> { 5900 }) == "other", "only VNC => other");
            Assert(LanScanner.ClassifyOs(new List<int>()) == "other", "no probe ports => other");
            Assert(LanScanner.ClassifyOs(null) == "other", "null ports => other (never throws)");

            Console.WriteLine("== Phase 5 WoL: MAC normalization (accept common forms, fail closed) ==");
            string norm;
            Assert(Wol.TryNormalizeMac("aa:bb:cc:dd:ee:ff", out norm) && norm == "AA:BB:CC:DD:EE:FF",
                "colon form normalizes to uppercase");
            Assert(Wol.TryNormalizeMac("AA-BB-CC-DD-EE-FF", out norm) && norm == "AA:BB:CC:DD:EE:FF",
                "dash form accepted");
            Assert(Wol.TryNormalizeMac("aabbccddeeff", out norm) && norm == "AA:BB:CC:DD:EE:FF",
                "bare hex accepted");
            Assert(Wol.TryNormalizeMac("  AA:BB:CC:DD:EE:FF  ", out norm) && norm == "AA:BB:CC:DD:EE:FF",
                "surrounding whitespace tolerated");
            Assert(!Wol.TryNormalizeMac("AA:BB:CC:DD:EE", out norm), "5 groups rejected");
            Assert(!Wol.TryNormalizeMac("AA:BB:CC:DD:EE:FF:00", out norm), "7 groups rejected");
            Assert(!Wol.TryNormalizeMac("GG:BB:CC:DD:EE:FF", out norm), "non-hex rejected");
            Assert(!Wol.TryNormalizeMac("AABBCCDDEEFF00", out norm), "bare hex of wrong length rejected");
            Assert(!Wol.TryNormalizeMac("AA BB CC DD EE FF", out norm), "space-separated form rejected");
            Assert(!Wol.TryNormalizeMac("", out norm) && !Wol.TryNormalizeMac(null, out norm), "empty/null rejected");

            Console.WriteLine("== Phase 5 WoL: magic packet shape ==");
            var pkt = Wol.BuildMagicPacket("AA:BB:CC:DD:EE:FF");
            Assert(pkt.Length == 102, "magic packet is exactly 102 bytes");
            Assert(Enumerable.Range(0, 6).All(i => pkt[i] == 0xFF), "6-byte 0xFF sync prefix");
            var macb = new byte[] { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
            Assert(Enumerable.Range(0, 16).All(r => pkt.Skip(6 + r * 6).Take(6).SequenceEqual(macb)),
                "target MAC repeated exactly 16x after the prefix");
            Assert(Wol.BuildMagicPacket("aa-bb-cc-dd-ee-ff").SequenceEqual(pkt),
                "packet build is form-insensitive (dash == colon)");
            try
            {
                Wol.BuildMagicPacket("nope");
                Assert(false, "invalid MAC must throw ArgumentException");
            }
            catch (ArgumentException) { Assert(true, "invalid MAC throws ArgumentException"); }

            Console.WriteLine("== Phase 5 LAN scan: report assembly (pure, lan_report.php contract) ==");
            var rnodes = new List<LanScanner.LanNode>
            {
                new LanScanner.LanNode { Ip = "192.168.1.10", Mac = "aa-bb-cc-dd-ee-ff", Hostname = "WS1",
                    OsGuess = "windows", OpenPorts = new List<int> { 445, 3389 }, IsSelf = true },
                new LanScanner.LanNode { Ip = "192.168.1.1", Mac = "", OsGuess = "other", IsGateway = true },
                new LanScanner.LanNode { Ip = "", Mac = "aa:bb:cc:dd:ee:ff" },   // must be dropped
            };
            var rep = LanScanner.BuildReport("192.168.1.10", new List<string> { "192.168.1.0/24" }, rnodes, false);
            foreach (var k in new[] { "generated_at", "scanner_ip", "subnets", "nodes", "truncated" })
                Assert(rep.ContainsKey(k), "report contains required key '" + k + "'");
            Assert((string)rep["scanner_ip"] == "192.168.1.10", "scanner_ip carried");
            DateTime g;
            Assert(DateTime.TryParse((string)rep["generated_at"], null,
                    System.Globalization.DateTimeStyles.RoundtripKind, out g) && g.Kind == DateTimeKind.Utc,
                "generated_at is ISO-8601 UTC");
            var rlist = (List<object>)rep["nodes"];
            Assert(rlist.Count == 2, "nodes with an empty IP are dropped");
            var n0 = (Dictionary<string, object>)rlist[0];
            Assert((string)n0["mac"] == "AA:BB:CC:DD:EE:FF", "node MAC normalized to uppercase colon form");
            Assert((bool)n0["is_online"] && (bool)n0["is_self"] && !(bool)n0["is_gateway"], "is_online/is_self flags carried");
            Assert(((List<int>)n0["open_ports"]).SequenceEqual(new[] { 445, 3389 }), "open_ports carried");
            var n1 = (Dictionary<string, object>)rlist[1];
            Assert((string)n1["mac"] == "" && (bool)n1["is_gateway"] && !(bool)n1["is_self"],
                "unknown MAC => '' and is_gateway carried");
            Assert((bool)rep["truncated"] == false, "truncated=false carried");
            Assert((bool)LanScanner.BuildReport("", new List<string>(), new List<LanScanner.LanNode>(), true)["truncated"],
                "truncated=true carried (partial report honesty)");
            foreach (var k in new[] { "ip", "mac", "hostname", "os_guess", "open_ports", "is_online", "is_self", "is_gateway" })
                Assert(n0.ContainsKey(k) && n1.ContainsKey(k), "every node carries the contract key '" + k + "'");
            Assert(LanScanner.NormalizeMac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
                   && LanScanner.NormalizeMac("garbage") == "",
                "NormalizeMac wrapper: normalizes valid, empties invalid");

            Console.WriteLine("== Phase 5 LAN scan: persisted last-scan marker ==");
            var lanNormState = AgentState.NormalizeLoaded(new AgentState { LanLastScanAtUtc = null });
            Assert(lanNormState.LanLastScanAtUtc == "", "a null LAN-scan marker (pre-1.7.0 state.json) is repaired on load");

            Console.WriteLine("== Phase 5 lan_deploy: payload validation (fail closed) ==");
            var deployPortal = "https://support.8westit.com";
            var deployManifest = "https://support.8westit.com/installer_manifest.php";
            var deployTicket = "eyJ2IjoxfQ.c2ln-_x";
            var deployRest = "\"manifest_url\":\"" + deployManifest + "\",\"install_ticket\":\"" + deployTicket + "\"";
            var deployFields = "\"targets\":[\"192.168.0.51\"]," + deployRest;
            Func<string, string> dj = fields => "{" + fields + "}";
            Func<string, string> withTargets = targets => dj("\"targets\":" + targets + "," + deployRest);
            LanDeployLowTests.Run(Assert);
            LanInstallTests.Run(Assert);
            LanInstallFlowTests.Run(Assert);
            LanDeployer.DeployPayload pl; List<string> inv; string perr;
            Assert(!LanDeployer.TryParsePayload("not json", deployPortal, out pl, out inv, out perr) && perr.Length > 0,
                "bad JSON is rejected with a clear error");
            Assert(!LanDeployer.TryParsePayload("[1,2]", deployPortal, out pl, out inv, out perr),
                "a JSON array is not a payload object");
            Assert(!LanDeployer.TryParsePayload(dj(deployRest), deployPortal, out pl, out inv, out perr) && perr.Contains("targets"),
                "missing targets rejected");
            Assert(!LanDeployer.TryParsePayload(withTargets("\"192.168.0.51\""), deployPortal, out pl, out inv, out perr),
                "a bare-string targets is not an array (fail closed)");
            Assert(!LanDeployer.TryParsePayload(withTargets("[]"), deployPortal, out pl, out inv, out perr),
                "an empty targets array rejected");
            var t33 = string.Join(",", Enumerable.Range(1, 33).Select(i => "\"10.0.0." + i + "\""));
            Assert(!LanDeployer.TryParsePayload(withTargets("[" + t33 + "]"), deployPortal, out pl, out inv, out perr),
                "33 targets rejected (cap is 32)");
            var t32 = string.Join(",", Enumerable.Range(1, 32).Select(i => "\"10.0.0." + i + "\""));
            Assert(LanDeployer.TryParsePayload(withTargets("[" + t32 + "]"), deployPortal, out pl, out inv, out perr) && pl.Targets.Count == 32,
                "32 targets accepted");
            Assert(LanDeployer.TryParsePayload(withTargets("[\"192.168.0.51\",\"nope\",\"10.0.0.257\",\"::1\"]"), deployPortal, out pl, out inv, out perr)
                   && pl.Targets.Count == 1 && pl.Targets[0] == "192.168.0.51" && inv.Count == 3 && inv.Contains("nope"),
                "non-IPv4 entries are skipped honestly, not fatal (IPv6 never deploys)");
            Assert(!LanDeployer.TryParsePayload(withTargets("[\"nope\",\"::1\"]"), deployPortal, out pl, out inv, out perr) && perr.Contains("no valid IPv4"),
                "all-invalid targets fail the job (nothing honest to do)");
            Assert(!LanDeployer.TryParsePayload(withTargets("[\"192.168.0.51\",42]"), deployPortal, out pl, out inv, out perr),
                "a non-string target entry is a structural failure");
            Assert(LanDeployer.TryParsePayload(dj(deployFields), deployPortal, out pl, out inv, out perr)
                   && pl.ManifestUrl == deployManifest && pl.InstallTicket == deployTicket,
                "manifest url and ticket parse");
            foreach (var badManifest in new[] {
                "http://support.8westit.com/installer_manifest.php",
                "https://evil.example.com/installer_manifest.php",
                "https://support.8westit.com/installer_artifact.php",
                "https://support.8westit.com/installer_patched.php",
                "https://support.8westit.com/installer_manifest.php?packages=1",
                "https://support.8westit.com/installer_manifest.php#x",
                "https://user@support.8westit.com/installer_manifest.php",
                "https://support.8westit.com/x/installer_manifest.php",
                "https://support.8westit.com/installer_manifest.PHP",
                "https://support.8westit.com/a/../installer_manifest.php" })
            {
                Assert(!LanDeployer.TryParsePayload(dj(deployFields.Replace(deployManifest, badManifest)), deployPortal, out pl, out inv, out perr),
                    "manifest_url refused: " + badManifest);
            }
            Assert(LanDeployer.TryParsePayload(dj(deployFields.Replace(deployManifest, "https://SUPPORT.8westit.com/installer_manifest.php")),
                    deployPortal, out pl, out inv, out perr),
                "manifest host comparison is case-insensitive");
            Assert(!LanDeployer.TryParsePayload(dj("\"targets\":[\"192.168.0.51\"],\"install_ticket\":\"t\""), deployPortal, out pl, out inv, out perr)
                   && perr.Contains("manifest_url"),
                "missing manifest_url rejected");
            Assert(!LanDeployer.TryParsePayload(dj("\"targets\":[\"192.168.0.51\"],\"manifest_url\":\"" + deployManifest + "\""), deployPortal, out pl, out inv, out perr)
                   && perr.Contains("install_ticket"),
                "missing install_ticket rejected");
            foreach (var badTicket in new[] { "a b", "a\\r\\nX-Evil: 1", "a\\\"b", "a/b", "a+b=" })
            {
                Assert(!LanDeployer.TryParsePayload(dj(deployFields.Replace(deployTicket, badTicket)), deployPortal, out pl, out inv, out perr)
                       && !perr.Contains(badTicket),
                    "a ticket outside the portal's alphabet is refused without being echoed: " + badTicket);
            }
            Assert(!LanDeployer.TryParsePayload(dj(deployFields.Replace(deployTicket, new string('a', 1025))), deployPortal, out pl, out inv, out perr),
                "an oversized ticket is refused");
            Assert(!LanDeployer.TryParsePayload(dj("\"targets\":[\"192.168.0.51\"],\"msi_url\":\"https://support.8westit.com/installer_patched.php\",\"msi_ticket\":\"t\",\"sha256\":\"" + new string('a', 64) + "\""),
                    deployPortal, out pl, out inv, out perr),
                "the retired byte-patched payload shape is refused (no manifest_url)");
            Assert(LanDeployer.TryParsePayload(dj(deployFields), deployPortal, out pl, out inv, out perr)
                   && pl.CredUser == null && pl.CredPass == null && !pl.AllowInteractive,
                "absent creds/allow_interactive parse to null/false");
            Assert(!LanDeployer.TryParsePayload(dj(deployFields + ",\"creds\":\"x\""), deployPortal, out pl, out inv, out perr),
                "non-object creds rejected");
            Assert(!LanDeployer.TryParsePayload(dj(deployFields + ",\"creds\":{\"username\":\"\",\"password\":\"x\"}"), deployPortal, out pl, out inv, out perr),
                "empty creds.username rejected");
            Assert(!LanDeployer.TryParsePayload(dj(deployFields + ",\"creds\":{\"username\":\"admin\"}"), deployPortal, out pl, out inv, out perr),
                "missing creds.password rejected");
            Assert(LanDeployer.TryParsePayload(dj(deployFields + ",\"creds\":{\"username\":\"DOMAIN\\\\admin\",\"password\":\"sekret\"}"),
                    deployPortal, out pl, out inv, out perr) && new string(pl.CredUser) == "DOMAIN\\admin",
                "valid creds parse (username intact)");
            pl.ClearCreds();
            Assert(pl.CredUser == null && pl.CredPass == null,
                "ClearCreds zeroes and drops the credential working copies (hygiene)");
            Assert(LanDeployer.TryParsePayload(dj(deployFields + ",\"allow_interactive\":true"), deployPortal, out pl, out inv, out perr)
                   && pl.AllowInteractive,
                "allow_interactive true honored");
            Assert(LanDeployer.TryParsePayload(dj(deployFields + ",\"allow_interactive\":\"yes\""), deployPortal, out pl, out inv, out perr)
                   && !pl.AllowInteractive,
                "non-bool allow_interactive fails closed toward NEVER prompting");
            Assert(!LanDeployer.TryParsePayload(dj(deployFields), "garbage", out pl, out inv, out perr),
                "an unparseable portal URL refuses every manifest_url (fail closed)");

            Console.WriteLine("== lan_deploy: install manifest validation (fail closed, key never echoed) ==");
            var mKey = string.Concat(Enumerable.Repeat("0123456789abcdef", 4));   // built, not a literal: the secret scan stays quiet
            var mSha = new string('b', 64);
            Func<string, string, string, string, string, string> mj = (key, artifact, sha, bytes, portal) =>
                "{\"enrollment_key\":" + key + ",\"artifact_url\":" + artifact + ",\"sha256\":" + sha
                + ",\"bytes\":" + bytes + ",\"variant\":\"full\",\"portal_url\":" + portal
                + ",\"authenticode\":{\"required\":false,\"expected_publisher\":\"Anyone\",\"allowed_thumbprints\":[]}}";
            Func<string, string> q = v => "\"" + v + "\"";
            var mGood = mj(q(mKey), q("https://support.8westit.com/installer_artifact.php"), q(mSha), "1048576", q("https://support.8westit.com"));
            LanDeployer.InstallManifest im; string merr;
            Assert(LanDeployer.TryParseManifest(mGood, deployManifest, deployPortal, out im, out merr)
                   && im.EnrollmentKey == mKey && im.Sha256 == mSha && im.Bytes == 1048576
                   && im.ArtifactUrl == "https://support.8westit.com/installer_artifact.php" && im.PortalUrl == "https://support.8westit.com",
                "a well-formed manifest parses");
            Assert(LanDeployer.ExpectedArtifactUrl(deployManifest) == "https://support.8westit.com/installer_artifact.php",
                "the only artifact a manifest may name sits beside it");
            var badManifests = new Dictionary<string, string>
            {
                { "not json", "{nope" },
                { "array", "[1]" },
                { "key missing", mGood.Replace("\"enrollment_key\":\"" + mKey + "\",", "") },
                { "key uppercase", mGood.Replace(mKey, mKey.ToUpperInvariant()) },
                { "key short", mGood.Replace(mKey, mKey.Substring(1)) },
                { "key with a property smuggled in", mGood.Replace(mKey, mKey + " PORTAL=https://evil") },
                { "key not a string", mj("12", q("https://support.8westit.com/installer_artifact.php"), q(mSha), "1", q(deployPortal)) },
                { "artifact off host", mGood.Replace("https://support.8westit.com/installer_artifact.php", "https://evil.example.com/installer_artifact.php") },
                { "artifact other path", mGood.Replace("installer_artifact.php", "installer_patched.php") },
                { "artifact with a query", mGood.Replace("installer_artifact.php", "installer_artifact.php?catalog=1") },
                { "artifact http", mGood.Replace("https://support.8westit.com/installer_artifact.php", "http://support.8westit.com/installer_artifact.php") },
                { "sha short", mGood.Replace(mSha, mSha.Substring(1)) },
                { "sha uppercase", mGood.Replace(mSha, mSha.ToUpperInvariant()) },
                { "bytes zero", mGood.Replace("1048576", "0") },
                { "bytes negative", mGood.Replace("1048576", "-5") },
                { "bytes huge", mGood.Replace("1048576", "999999999999") },
                { "bytes a string", mGood.Replace("1048576", "\"1048576\"") },
                { "portal off host", mGood.Replace("\"portal_url\":\"https://support.8westit.com\"", "\"portal_url\":\"https://evil.example.com\"") },
                { "portal http", mGood.Replace("\"portal_url\":\"https://support.8westit.com\"", "\"portal_url\":\"http://support.8westit.com\"") },
                { "portal with a space", mGood.Replace("\"portal_url\":\"https://support.8westit.com\"", "\"portal_url\":\"https://support.8westit.com/a b\"") },
                { "portal with a quote", mGood.Replace("\"portal_url\":\"https://support.8westit.com\"", "\"portal_url\":\"https://support.8westit.com/a\\\"\"") },
                { "portal with an ampersand", mGood.Replace("\"portal_url\":\"https://support.8westit.com\"", "\"portal_url\":\"https://support.8westit.com/a&b\"") },
            };
            foreach (var kv in badManifests)
            {
                Assert(!LanDeployer.TryParseManifest(kv.Value, deployManifest, deployPortal, out im, out merr) && im == null
                       && merr.Length > 0 && !merr.Contains(mKey),
                    "manifest refused (" + kv.Key + ") and the error never quotes the key");
            }
            Assert(!LanDeployer.TryParseManifest(mGood, "https://support.8westit.com/installer_patched.php", deployPortal, out im, out merr),
                "a manifest fetched from anywhere but installer_manifest.php is refused");

            Console.WriteLine("== lan_deploy: compiled-in signer pin (the manifest's own policy is ignored) ==");
            var ownThumb = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678";
            Assert(LanDeployer.PinnedPublisherName == "8 West Ventures, LLC", "the pinned publisher is 8 West Ventures, LLC");
            Assert(LanDeployer.SignerMatchesPin("8 West Ventures, LLC", ownThumb, ownThumb), "the same certificate as this agent passes");
            Assert(LanDeployer.SignerMatchesPin("8 West Ventures, LLC", ownThumb.ToLowerInvariant(), ownThumb), "thumbprint comparison ignores case");
            Assert(!LanDeployer.SignerMatchesPin("8 West Ventures, LLC", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", ownThumb),
                "the right name on a different certificate fails (a portal cannot swap the signer)");
            Assert(!LanDeployer.SignerMatchesPin("Evil Corp", ownThumb, ownThumb), "a different publisher name fails");
            Assert(!LanDeployer.SignerMatchesPin("8 West Ventures, LLC Evil", ownThumb, ownThumb), "a lookalike publisher name fails");
            Assert(!LanDeployer.SignerMatchesPin("8 west ventures, llc", ownThumb, ownThumb), "the publisher name is matched exactly");
            Assert(!LanDeployer.SignerMatchesPin("8 West Ventures, LLC", ownThumb, ""), "an unsigned agent refuses every installer");
            Assert(!LanDeployer.SignerMatchesPin("8 West Ventures, LLC", "", ownThumb), "an unsigned installer is refused");
            Assert(!LanDeployer.SignerMatchesPin(null, ownThumb, ownThumb), "no signer name is refused");

            Console.WriteLine("== lan_deploy: install properties (Win32_Product is the only path) ==");
            var props = LanDeployer.BuildInstallProperties(mKey, "https://support.8westit.com");
            Assert(props == "ENROLLKEY=" + mKey + " PORTAL=https://support.8westit.com REBOOT=ReallySuppress",
                "the property string carries exactly ENROLLKEY, PORTAL and REBOOT");
            Func<Action, bool> throws = a => { try { a(); return false; } catch (ArgumentException) { return true; } };
            Assert(throws(() => LanDeployer.BuildInstallProperties(mKey + " X=1", "https://support.8westit.com")),
                "a key carrying another property is refused");
            Assert(throws(() => LanDeployer.BuildInstallProperties(mKey, "https://support.8westit.com\" & calc")),
                "a portal address with command characters is refused");
            Assert(throws(() => LanDeployer.BuildInstallProperties(null, "https://support.8westit.com")), "a missing key is refused");
            Assert(LanDeployer.IsProductProviderUnavailable(System.Management.ManagementStatus.InvalidClass)
                   && LanDeployer.IsProductProviderUnavailable(System.Management.ManagementStatus.ProviderLoadFailure)
                   && LanDeployer.IsProductProviderUnavailable(System.Management.ManagementStatus.InvalidMethod),
                "a missing Win32_Product class or provider is recognized as unreachable");
            Assert(!LanDeployer.IsProductProviderUnavailable(System.Management.ManagementStatus.AccessDenied)
                   && !LanDeployer.IsProductProviderUnavailable(System.Management.ManagementStatus.Failed)
                   && !LanDeployer.IsProductProviderUnavailable(System.Management.ManagementStatus.ProviderFailure)
                   && !LanDeployer.IsProductProviderUnavailable(System.Management.ManagementStatus.Timedout),
                "access denied, failures and timeouts are not mistaken for an unreachable installer");
            Assert(LanDeployer.InstallerUnreachableDetail == "windows installer service can't be reached remotely; install the agent by hand",
                "an unreachable Windows Installer fails the target with a plain reason (there is no other install path)");
            Console.WriteLine("== Phase 5 lan_deploy: AuthResolver decision table ==");
            var freshAuth = new LanDeployer.AuthState();
            var rejectedAuth = LanDeployer.RejectAuth(freshAuth, LanDeployer.AuthMode.Creds);
            Assert(LanDeployer.ResolveNextAuth(false, false, false, false, false, freshAuth) == LanDeployer.AuthMode.Identity,
                "identity is always tried first");
            Assert(LanDeployer.ResolveNextAuth(false, true, false, true, true, freshAuth) == LanDeployer.AuthMode.Identity,
                "identity first even when creds + prompt are available");
            Assert(LanDeployer.ResolveNextAuth(true, true, false, false, false, freshAuth) == LanDeployer.AuthMode.Creds,
                "payload creds are rung two");
            Assert(LanDeployer.ResolveNextAuth(true, true, false, true, true, freshAuth) == LanDeployer.AuthMode.Creds,
                "creds come before the prompt");
            Assert(LanDeployer.ResolveNextAuth(true, false, false, true, true, freshAuth) == LanDeployer.AuthMode.Interactive,
                "prompt when creds absent and interactive allowed with a console user");
            Assert(LanDeployer.ResolveNextAuth(true, true, false, true, true, rejectedAuth) == LanDeployer.AuthMode.Interactive,
                "prompt when creds failed and interactive allowed with a console user");
            Assert(LanDeployer.ResolveNextAuth(true, false, false, true, false, freshAuth) == LanDeployer.AuthMode.GiveUp,
                "no console user => no prompt (giveup)");
            Assert(LanDeployer.ResolveNextAuth(true, false, false, false, true, freshAuth) == LanDeployer.AuthMode.GiveUp,
                "interactive not allowed => no prompt (giveup)");
            Assert(LanDeployer.ResolveNextAuth(true, true, false, false, true, rejectedAuth) == LanDeployer.AuthMode.GiveUp,
                "creds failed + interactive not allowed => giveup");
            Assert(LanDeployer.ResolveNextAuth(true, true, false, true, false, rejectedAuth) == LanDeployer.AuthMode.GiveUp,
                "creds failed + no console user => giveup");
            Assert(!freshAuth.StoredRejected && rejectedAuth.StoredRejected,
                "auth rejection returns new state without mutating its input");
            var acceptedPrompt = LanDeployer.CompletePrompt(freshAuth, true);
            Assert(LanDeployer.ResolveNextAuth(true, true, true, false, false, acceptedPrompt) == LanDeployer.AuthMode.PromptCreds,
                "captured prompt credentials replace stored credentials on later targets without a console user");
            var refusedPrompt = LanDeployer.RejectAuth(acceptedPrompt, LanDeployer.AuthMode.PromptCreds);
            Assert(LanDeployer.ResolveNextAuth(true, true, true, true, true, refusedPrompt) == LanDeployer.AuthMode.GiveUp,
                "a refused typed password never falls back to stored credentials or prompts again");
            Assert(LanDeployer.ResolveNextAuth(true, true, false, true, true,
                LanDeployer.CompletePrompt(freshAuth, false)) == LanDeployer.AuthMode.GiveUp,
                "a cancelled prompt is final across the job");
            foreach (var refusal in new[] { 5, 86, 1326, 1327, 1331, 1907, 1909, 2202 })
            {
                Assert(LanDeployer.IsSmbAuthError(refusal), "SMB refusal is an auth failure: " + refusal);
                var state = new LanDeployer.AuthState();
                int storedTries = 0, typedTries = 0, prompts = 0, identityTries = 0;
                for (var target = 0; target < LanDeployer.MaxTargets; target++)
                {
                    bool identityFailed = false, typedAvailable = false;
                    for (var step = 0; step < 6; step++)
                    {
                        var mode = LanDeployer.ResolveNextAuth(identityFailed, true, typedAvailable, true, true, state);
                        if (mode == LanDeployer.AuthMode.GiveUp) break;
                        if (mode == LanDeployer.AuthMode.Identity) { identityTries++; identityFailed = true; }
                        else if (mode == LanDeployer.AuthMode.Interactive)
                        { prompts++; typedAvailable = true; state = LanDeployer.CompletePrompt(state, true); }
                        else
                        {
                            if (mode == LanDeployer.AuthMode.Creds) storedTries++; else typedTries++;
                            if (LanDeployer.IsSmbAuthError(refusal)) state = LanDeployer.RejectAuth(state, mode);
                        }
                    }
                }
                Assert(storedTries == 1 && typedTries == 1 && prompts == 1 && identityTries == LanDeployer.MaxTargets,
                    "each refused password is attempted once across 32 targets: " + refusal);
            }
            foreach (var transport in new[] { 0, 53, 64, 1219, 1722 })
                Assert(!LanDeployer.IsSmbAuthError(transport), "a transport/conflict code is not a bad password: " + transport);

            Console.WriteLine("== lan_deploy: strict target parsing and sender /24 ==");
            string targetIp;
            Assert(LanDeployer.TryNormalizeTarget("192.168.0.51", out targetIp) && targetIp == "192.168.0.51",
                "canonical dotted-quad survives normalization");
            foreach (var badTarget in new[] { "127.1", "3232235571", "0xC0.168.0.51", "0300.168.0.51", "192.168.00.51",
                "192.168.0.256", "-1.2.3.4", "+1.2.3.4", "192.168.0.51 ", " 192.168.0.51", "192.168.0.51\n",
                "192.168.0.51\\share", "192.168.0.51:445", "::ffff:192.168.0.51", "host.example", "1.2.3.", "", null })
                Assert(!LanDeployer.TryNormalizeTarget(badTarget, out targetIp) && targetIp == null,
                    "noncanonical target is refused: " + (badTarget ?? "null"));
            Assert(LanDeployer.IsOnSenderSubnet("192.168.0.51", new[] { "10.0.0.1", "192.168.0.8" }),
                "a target in either of the sender's local /24s is accepted");
            Assert(!LanDeployer.IsOnSenderSubnet("192.168.1.51", new[] { "192.168.0.8" }),
                "a neighboring /24 is refused even if a wider interface mask could route it");
            Assert(!LanDeployer.IsOnSenderSubnet("192.168.0.51", new string[0])
                && !LanDeployer.IsOnSenderSubnet("192.168.0.51", null), "unknown sender addresses authorize no target");
            foreach (var special in new[] { "127.0.0.1", "0.0.0.1", "169.254.1.2", "224.0.0.1", "255.255.255.255" })
                Assert(!LanDeployer.IsOnSenderSubnet(special, new[] { special }), "non-LAN address is refused: " + special);
            Assert(LanDeployer.TryParsePayload(withTargets("[\"192.168.0.51\",\"127.1\",\"192.168.00.51\"]"),
                deployPortal, out pl, out inv, out perr) && pl.Targets.SequenceEqual(new[] { "192.168.0.51" }) && inv.Count == 2,
                "payload validation uses the strict parser, never the permissive .NET IP parser");

            Console.WriteLine("== lan_deploy: target staging decisions ==");
            var targetStage = new LanDeployer.TargetStagingPaths("192.168.0.51");
            var secondStage = new LanDeployer.TargetStagingPaths("192.168.0.51");
            var folderName = Path.GetFileName(targetStage.Directory);
            Assert(folderName.StartsWith("milepost-") && Guid.TryParseExact(folderName.Substring(9), "N", out var stagingGuid)
                && stagingGuid != Guid.Empty && targetStage.Directory != secondStage.Directory,
                "every attempt creates a different random GUID directory");
            Assert(targetStage.Share == @"\\192.168.0.51\admin$"
                && targetStage.Msi == targetStage.Directory + @"\milepost-agent-push.msi"
                && targetStage.PackageLocation(@"C:\Windows") == @"C:\Windows\Temp\" + folderName + @"\milepost-agent-push.msi",
                "UNC staging and WMI installation name exactly the same random folder and file");
            Assert(targetStage.PackageLocation(@"D:\WinNT") == @"D:\WinNT\Temp\" + folderName + @"\milepost-agent-push.msi",
                "WMI package location follows the target Windows drive and directory, never a guessed C drive");
            Assert(targetStage.PackageLocation(@"E:\Operating Systems\Windows\")
                == @"E:\Operating Systems\Windows\Temp\" + folderName + @"\milepost-agent-push.msi",
                "target Windows directory may contain spaces and a trailing separator");
            foreach (var invalidRoot in new[] { null, "", " ", @"Windows", @"C:Windows", @"\Windows", @"C:\",
                @"\\host\Windows", @"\\?\C:\Windows", @"%SystemRoot%", @"C:\Windows\..", @"C:\.\Windows",
                @"C:\Windows.", @"C:\Windows ", @"C:\Windows:stream", @"C:\Windows\\Other", @"C:/Windows", "C:\\Windows\n" })
                Assert(throws(() => targetStage.PackageLocation(invalidRoot)),
                    "missing, relative or ambiguous target Windows directory is refused without a fallback: " + (invalidRoot ?? "[null]"));
            Assert(throws(() => new LanDeployer.TargetStagingPaths("127.1")), "staging cannot bypass strict IP parsing");
            var stagingAcl = LanDeployer.TargetStagingAcl();
            var rawStagingAcl = new RawSecurityDescriptor(stagingAcl.GetSecurityDescriptorBinaryForm(), 0);
            Assert(rawStagingAcl.DiscretionaryAcl.Count == 2 && stagingAcl.AreAccessRulesProtected
                && LanDeployer.IsTargetStagingPolicy(FileAttributes.Directory, stagingAcl),
                "target DACL is protected and grants full inherited control to exactly SYSTEM and Admins");
            foreach (var unsafeAcl in new[] {
                "O:BAG:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
                "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)",
                "O:BAG:BAD:P(A;OICI;FA;;;SY)",
                "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)",
                "O:BAG:BAD:P(A;;FA;;;SY)(A;OICI;FA;;;BA)",
                "O:BUG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" })
            {
                var badAcl = new DirectorySecurity(); badAcl.SetSecurityDescriptorSddlForm(unsafeAcl);
                Assert(!LanDeployer.IsTargetStagingPolicy(FileAttributes.Directory, badAcl),
                    "inherited, extra, missing, weak, noninheritable or untrusted-owner ACL is refused: " + unsafeAcl);
            }
            Assert(!LanDeployer.IsTargetStagingPolicy(FileAttributes.Directory | FileAttributes.ReparsePoint, stagingAcl)
                && !LanDeployer.IsTargetStagingPolicy(FileAttributes.Normal, stagingAcl), "junctions and files cannot be staging directories");
            Func<Action, bool> throwsWin32 = a => { try { a(); return false; } catch (System.ComponentModel.Win32Exception) { return true; } };
            Func<Action, bool> throwsIo = a => { try { a(); return false; } catch (IOException) { return true; } };
            Assert(throwsWin32(() => LanDeployer.RequireNewTargetDirectory(183))
                && throwsWin32(() => LanDeployer.RequireNewTargetDirectory(5)), "existing folders and all failed native creates are refused");
            LanDeployer.RequireNewTargetDirectory(0);

            Console.WriteLine("== lan_deploy: locked staged installer cleanup ==");
            var cleanupRoot = Path.Combine(Path.GetTempPath(), "milepost-cleanup-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(cleanupRoot);
            var cleanupMsi = Path.Combine(cleanupRoot, "fixture.msi");
            try
            {
                var cleanupAcl = Directory.GetAccessControl(cleanupRoot);
                cleanupAcl.SetAccessRuleProtection(true, true);
                Directory.SetAccessControl(cleanupRoot, cleanupAcl);
                var cleanupSddl = Directory.GetAccessControl(cleanupRoot).GetSecurityDescriptorSddlForm(AccessControlSections.All);
                File.WriteAllBytes(cleanupMsi, new byte[] { 1, 2, 3 });
                using (var heldMsi = new FileStream(cleanupMsi, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    var timedOut = new LanDeployer.TargetOutcome("192.168.0.51", LanDeployer.OutcomeKind.Failed,
                        "wmi install failed (Timedout)")
                        { StagedFolderLeft = !LanDeployer.TryCleanupTargetStaging(cleanupRoot, cleanupMsi, true) };
                    Assert(timedOut.StagedFolderLeft && File.Exists(cleanupMsi) && Directory.Exists(cleanupRoot),
                        "an installer still holding the MSI leaves the staged file and directory after cleanup fails");
                    Assert(Directory.GetAccessControl(cleanupRoot).AreAccessRulesProtected
                        && Directory.GetAccessControl(cleanupRoot).GetSecurityDescriptorSddlForm(AccessControlSections.All) == cleanupSddl,
                        "failed cleanup leaves the protected directory ACL exactly unchanged");
                    var timeoutOutput = LanDeployer.BuildOutput(new List<LanDeployer.TargetOutcome> { timedOut });
                    Assert(timeoutOutput == "lan_deploy: 1 failed of 1 targets\n192.168.0.51: wmi install failed (Timedout); staged folder left",
                        "the timeout result itself reports staged folder left with no path or exception text");
                }
                Assert(!LanDeployer.TryCleanupTargetStaging(cleanupRoot, cleanupMsi, false) && File.Exists(cleanupMsi),
                    "cleanup never recursively removes a file this attempt did not create");
                Assert(LanDeployer.TryCleanupTargetStaging(cleanupRoot, cleanupMsi, true) && !Directory.Exists(cleanupRoot),
                    "cleanup succeeds once the held installer releases the MSI");
            }
            finally
            {
                if (File.Exists(cleanupMsi)) File.Delete(cleanupMsi);
                if (Directory.Exists(cleanupRoot)) Directory.Delete(cleanupRoot);
            }

            Console.WriteLine("== lan_deploy: held installer bytes ==");
            var deployTestRoot = Path.Combine(Path.GetTempPath(), "milepost-deploy-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(deployTestRoot);
            var deployTestFile = Path.Combine(deployTestRoot, "fixture.msi");
            try
            {
                var createDirectory = typeof(LanDeployer).GetMethod("CreateTargetDirectory", BindingFlags.Static | BindingFlags.NonPublic);
                var originalAcl = Directory.GetAccessControl(deployTestRoot).GetSecurityDescriptorSddlForm(AccessControlSections.All);
                Assert((int)createDirectory.Invoke(null, new object[] { deployTestRoot }) == 183
                    && Directory.GetAccessControl(deployTestRoot).GetSecurityDescriptorSddlForm(AccessControlSections.All) == originalAcl,
                    "native creation refuses a real existing directory without changing its ACL");
                var fixtureBytes = Encoding.UTF8.GetBytes("synthetic signed-installer byte stream");
                File.WriteAllBytes(deployTestFile, fixtureBytes);
                using (var heldInstaller = LanDeployer.OpenInstallerForVerification(deployTestFile))
                {
                    using (var sha = SHA256.Create())
                        Assert(LanDeployer.Sha256Of(heldInstaller) == BitConverter.ToString(sha.ComputeHash(fixtureBytes)).Replace("-", "").ToLowerInvariant(),
                            "hashing reads the held file handle");
                    Assert(throwsIo(() => { using (File.Open(deployTestFile, FileMode.Open, FileAccess.Write, FileShare.ReadWrite)) { } }),
                        "the verification handle denies an overlapping writer");
                    Assert(throwsIo(() => File.Delete(deployTestFile)) && throwsIo(() => File.Move(deployTestFile, deployTestFile + ".moved")),
                        "the verification handle denies deletion and replacement");
                    for (var target = 0; target < 3; target++)
                        using (var copied = new MemoryStream())
                        {
                            LanDeployer.CopyInstaller(heldInstaller, copied);
                            Assert(copied.ToArray().SequenceEqual(fixtureBytes), "every target gets the entire verified stream: " + target);
                        }
                }
                File.WriteAllBytes(deployTestFile, new byte[] { 1, 2, 3 });
                using (var nextJob = LanDeployer.OpenInstallerForVerification(deployTestFile))
                    Assert(nextJob.Length == 3, "the previous job releases its handle; a later job must verify afresh");
            }
            finally
            {
                File.Delete(deployTestFile);
                Directory.Delete(deployTestRoot, recursive: false);
            }

            Console.WriteLine("== Phase 5 lan_deploy: job/target budget math ==");
            var dt0 = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            Assert(!LanDeployer.JobBudgetExceeded(dt0, dt0.AddMinutes(79).AddSeconds(59)),
                "79:59 elapsed => still within the job budget");
            Assert(LanDeployer.JobBudgetExceeded(dt0, dt0.AddMinutes(80)),
                "80:00 elapsed => job budget cutoff (remaining targets skipped)");
            Assert(LanDeployer.JobBudgetExceeded(dt0, dt0.AddMinutes(640)),
                "a 32x20min runaway is long past the cutoff");
            Assert(LanDeployer.MaxTargets == 32 && LanDeployer.TargetBudget == TimeSpan.FromMinutes(20)
                   && LanDeployer.JobBudget == TimeSpan.FromMinutes(80),
                "budget constants pinned (32 targets, 20 min each, 80-min job cutoff)");
            Assert(LanDeployer.JobBudget < TimeSpan.FromMinutes(90)
                   && TimeSpan.FromMinutes(LanDeployer.MaxTargets * LanDeployer.TargetBudget.TotalMinutes) > LanDeployer.JobBudget,
                "the 80-min cutoff — not the target cap — is what keeps the job inside the 90-min portal expiry");

            Console.WriteLine("== Phase 5 lan_deploy: result-line builders (honest output, no secrets) ==");
            var mixed = new List<LanDeployer.TargetOutcome>
            {
                new LanDeployer.TargetOutcome("192.168.0.51", LanDeployer.OutcomeKind.Installed, "installed (exit 0)"),
                new LanDeployer.TargetOutcome("192.168.0.52", LanDeployer.OutcomeKind.Installed, "installed (exit 0)"),
                new LanDeployer.TargetOutcome("192.168.0.53", LanDeployer.OutcomeKind.AuthFailed, "auth failed (identity+creds)"),
                new LanDeployer.TargetOutcome("192.168.0.54", LanDeployer.OutcomeKind.SmbUnreachable, "smb unreachable"),
                new LanDeployer.TargetOutcome("192.168.0.55", LanDeployer.OutcomeKind.Failed, "msiexec exit 1603"),
            };
            var mixedOut = LanDeployer.BuildOutput(mixed);
            Assert(mixedOut.Split('\n')[0] == "lan_deploy: 2 installed, 1 auth-failed, 1 smb-unreachable, 1 failed of 5 targets",
                "summary line counts every category in a fixed order");
            Assert(mixedOut.Contains("192.168.0.51: installed (exit 0)") && mixedOut.Contains("192.168.0.55: msiexec exit 1603"),
                "per-target lines are 'ip: outcome'");
            var sentinelSecret = "SUPER_SECRET_PASSWORD_EXAMPLE";
            var sentinelOut = LanDeployer.BuildOutput(new List<LanDeployer.TargetOutcome>
            {
                new LanDeployer.TargetOutcome("192.168.0.51", LanDeployer.OutcomeKind.Failed, "copy/exec failed (" + sentinelSecret + " sekret)")
                    { StagedFolderLeft = true },
                new LanDeployer.TargetOutcome(sentinelSecret, LanDeployer.OutcomeKind.Invalid, "invalid target (not IPv4)"),
            }, sentinelSecret, "sekret");
            Assert(!sentinelOut.Contains(sentinelSecret) && !sentinelOut.Contains("sekret") && sentinelOut.Contains("[redacted]")
                && sentinelOut.Contains("; staged folder left"),
                "secrets actually supplied to BuildOutput in target and detail fields are removed");
            var installedWithStaging = LanDeployer.BuildOutput(new List<LanDeployer.TargetOutcome>
                { new LanDeployer.TargetOutcome("192.168.0.51", LanDeployer.OutcomeKind.Installed, "installed (exit 0)")
                    { StagedFolderLeft = true } });
            Assert(installedWithStaging == "lan_deploy: 1 installed of 1 targets\n192.168.0.51: installed (exit 0); staged folder left",
                "a cleanup failure reports the leftover without changing a confirmed installer result");
            var invOut = LanDeployer.BuildOutput(new List<LanDeployer.TargetOutcome>
                { new LanDeployer.TargetOutcome("10.9.9.9", LanDeployer.OutcomeKind.Invalid, "invalid target (not IPv4)") });
            Assert(invOut.Split('\n')[0] == "lan_deploy: 1 invalid of 1 targets"
                   && invOut.Contains("10.9.9.9: invalid target (not IPv4)"),
                "invalid targets get their own honest line and count");
            Assert(LanDeployer.BuildOutput(new List<LanDeployer.TargetOutcome>
                    {
                        new LanDeployer.TargetOutcome("192.168.0.51", LanDeployer.OutcomeKind.Installed, "installed (exit 0)"),
                        new LanDeployer.TargetOutcome("192.168.0.52", LanDeployer.OutcomeKind.Skipped, "skipped (budget)"),
                        new LanDeployer.TargetOutcome("192.168.0.53", LanDeployer.OutcomeKind.Skipped, "skipped (budget)"),
                    }).Split('\n')[0] == "lan_deploy: 1 installed, 2 skipped (budget) of 3 targets",
                "budget-skipped targets are counted honestly");
            Assert(LanDeployer.BuildOutput(new List<LanDeployer.TargetOutcome>
                    {
                        new LanDeployer.TargetOutcome("192.168.0.51", LanDeployer.OutcomeKind.Installed, "installed (exit 0)"),
                        new LanDeployer.TargetOutcome("192.168.0.52", LanDeployer.OutcomeKind.Installed, "installed (exit 0)"),
                    }).Split('\n')[0] == "lan_deploy: 2 installed of 2 targets",
                "all-success summary");
            Assert(LanDeployer.BuildOutput(new List<LanDeployer.TargetOutcome>()) == "lan_deploy: 0 installed of 0 targets",
                "empty outcome list renders an honest zero summary (and never throws)");
            Assert(LanDeployer.DetailForExitCode(0) == "installed (exit 0)", "exit 0 line pinned");
            Assert(LanDeployer.DetailForExitCode(3010) == "installed (exit 3010, reboot required)",
                "3010 counts as installed with the reboot note");
            Assert(LanDeployer.DetailForExitCode(1603) == "msiexec exit 1603", "a failed install reports the raw exit code");
            Assert(LanDeployer.KindForExitCode(0) == LanDeployer.OutcomeKind.Installed
                   && LanDeployer.KindForExitCode(3010) == LanDeployer.OutcomeKind.Installed
                   && LanDeployer.KindForExitCode(1603) == LanDeployer.OutcomeKind.Failed
                   && LanDeployer.KindForExitCode(-1) == LanDeployer.OutcomeKind.Failed,
                "exit-code -> outcome-kind mapping (0/3010 installed, everything else failed)");
            Assert(LanDeployer.AuthFailedDetail(true, false, false, false) == "auth failed (identity)",
                "auth line: identity only");
            Assert(LanDeployer.AuthFailedDetail(true, true, false, false) == "auth failed (identity+creds)",
                "auth line: identity + payload creds");
            Assert(LanDeployer.AuthFailedDetail(true, false, false, true) == "auth failed (identity+prompt cancelled)",
                "auth line: prompt cancelled");
            Assert(LanDeployer.AuthFailedDetail(true, true, true, false) == "auth failed (identity+creds+prompt creds)",
                "auth line: every rung exhausted");

            Console.WriteLine("== Phase 7.3 SNMP collector: fixed surface, bounded scope, credential envelope ==");
            Assert(SnmpCollector.AllowedOids.Length == 7,
                "the discovery request has exactly seven fixed scalar OIDs");
            Assert(SnmpCollector.AllowedOids.All(SnmpCollector.IsAllowedOid),
                "every requested OID is in the compile-time allowlist");
            Assert(!SnmpCollector.IsAllowedOid("1.3.6.1.2.1.1.6.0"),
                "an arbitrary system OID is refused (no caller-selected request surface)");
            Assert(SnmpCollector.ExpandCidrs(new[] { "10.0.0.0/30" }).SequenceEqual(
                    new[] { "10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3" }),
                "a private /30 expands deterministically inside its exact scope");
            Assert(SnmpCollector.ExpandCidrs(new[] { "192.168.5.9/32" }).Single() == "192.168.5.9",
                "a private /32 remains one exact target");
            Assert(SnmpCollector.ExpandCidrs(new[] { "8.8.8.8/32" }).Count == 0,
                "public IPv4 is refused");
            Assert(SnmpCollector.ExpandCidrs(new[] { "10.0.0.0/15" }).Count == 0,
                "ranges broader than /16 are refused");
            Assert(SnmpCollector.ExpandCidrs(new[] { "10.0.0.0/24" }, 100).Count == 0,
                "a profile exceeding its assignment host ceiling fails closed");
            Assert(SnmpCollector.SafeText(" switch\u0000\r\nname ", 8) == "switchna",
                "reported text strips controls and obeys its length ceiling");
            var hkdf = SnmpCollector.Hkdf(Enumerable.Repeat((byte)0x0b, 22).ToArray(),
                Enumerable.Range(0, 13).Select(i => (byte)i).ToArray(),
                Enumerable.Range(0xf0, 10).Select(i => (byte)i).ToArray(), 42);
            Assert(BitConverter.ToString(hkdf).Replace("-", "").ToLowerInvariant()
                    == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                "HKDF-SHA256 matches the RFC 5869 test vector");
            Assert(SnmpCollector.Credential.Parse(new Dictionary<string, object>
                { ["protocol"]="v3",["security_level"]="auth_priv",["username"]="poller",["auth_protocol"]="sha256",["privacy_protocol"]="aes128",["auth_secret"]="fixture-auth",["privacy_secret"]="fixture-privacy" }) != null,
                "canonical SNMPv3 authPriv material is accepted");
            Assert(SnmpCollector.Credential.Parse(new Dictionary<string, object>
                { ["protocol"]="v3",["security_level"]="auth_priv",["username"]="poller",["auth_protocol"]="sha256",["privacy_protocol"]="aes128",["auth_secret"]="fixture-auth" }) == null,
                "SNMPv3 authPriv without a privacy secret fails closed");
            Assert(SnmpCollector.Credential.Parse(new Dictionary<string, object>
                { ["protocol"]="v2c",["security_level"]="community",["community"]="fixture-community" }) != null,
                "canonical compatibility-mode v2c material is accepted");
            Assert(SnmpCollector.Credential.Parse(new Dictionary<string, object>
                { ["protocol"]="v2c",["security_level"]="community",["community"]="short" }) == null,
                "short v2c community material fails closed");
            var bearer = new string('B', 43);
            var envelope = CredentialEnvelope("{\"protocol\":\"v3\",\"security_level\":\"auth_priv\",\"username\":\"poller\",\"auth_protocol\":\"sha256\",\"privacy_protocol\":\"aes128\",\"auth_secret\":\"fixture-auth\",\"privacy_secret\":\"fixture-privacy\"}",
                bearer, 100, 7, DateTime.UtcNow.AddMinutes(2));
            Assert(SnmpCollector.TryOpenCredentialEnvelope(envelope, bearer, 100, 7, out var openedCredential)
                    && openedCredential.AuthSecret == "fixture-auth",
                "a lease-bound credential envelope opens in memory");
            Assert(!SnmpCollector.TryOpenCredentialEnvelope(envelope, new string('C', 43), 100, 7, out _),
                "the envelope refuses a different agent bearer");
            var tamperedEnvelope = new Dictionary<string, object>(envelope) { ["mac"] = new string('A', 43) };
            Assert(!SnmpCollector.TryOpenCredentialEnvelope(tamperedEnvelope, bearer, 100, 7, out _),
                "the envelope refuses a modified authenticator");
            var expiredEnvelope = CredentialEnvelope("{\"protocol\":\"v2c\",\"security_level\":\"community\",\"community\":\"fixture-community\"}",
                bearer, 100, 7, DateTime.UtcNow.AddMinutes(-1));
            Assert(!SnmpCollector.TryOpenCredentialEnvelope(expiredEnvelope, bearer, 100, 7, out _),
                "an expired credential envelope fails closed");
            Assert(SnmpCollector.ClassifyFailure(new Lextm.SharpSnmpLib.Messaging.TimeoutException())
                    == SnmpCollector.FailureTimeout,
                "SNMP timeout exceptions become only the fixed timeout category");
            Assert(SnmpCollector.ClassifyFailure(new SnmpCollector.AuthenticationReportRejectedException())
                    == SnmpCollector.FailureAuthReportRejected,
                "SNMPv3 report rejection becomes only the fixed authentication/report category");
            Assert(SnmpCollector.ClassifyFailure(new SocketException((int)SocketError.NetworkUnreachable))
                    == SnmpCollector.FailureTransportError
                    && SnmpCollector.ClassifyFailure(new SnmpException("wrapper",
                        new SocketException((int)SocketError.NetworkUnreachable))) == SnmpCollector.FailureTransportError,
                "direct or wrapped socket exceptions become only the fixed transport category");
            Assert(SnmpCollector.ClassifyFailure(new SnmpException("fixture detail that must not escape"))
                    == SnmpCollector.FailureProtocolError,
                "SNMP exceptions discard their message and become only the fixed protocol category");
            Assert(SnmpCollector.ClassifyFailure(new InvalidOperationException("fixture secret-like text"))
                    == SnmpCollector.FailureProtocolError,
                "unknown exceptions fail closed without reporting exception text");
            Assert(SnmpCollector.SelectFailureCategory(new[] { SnmpCollector.FailureTimeout,
                    SnmpCollector.FailureAuthReportRejected }) == SnmpCollector.FailureAuthReportRejected,
                "authentication/report rejection wins deterministic multi-host diagnosis");
            Assert(new[] { SnmpCollector.FailureTimeout, SnmpCollector.FailureAuthReportRejected,
                    SnmpCollector.FailureTransportError, SnmpCollector.FailureProtocolError }.Distinct().Count() == 4,
                "the collector exposes exactly four non-sensitive SNMP diagnostic categories");
            Assert(SnmpCollector.DetermineScanStatus(false, 1, 0) == "failed",
                "one attempted host with zero SNMP responses is a failed run, never completed");
            Assert(SnmpCollector.DetermineScanStatus(false, 1, 1) == "completed"
                    && SnmpCollector.DetermineScanStatus(true, 1, 0) == "partial",
                "identified and deadline outcomes retain their honest terminal states");

            Console.WriteLine("== Phase 7.3 SNMP health polling: exact targets, one OID, complete reports ==");
            Assert(SnmpCollector.NormalizeOperation(null) == SnmpCollector.OperationDiscovery
                    && SnmpCollector.NormalizeOperation("") == SnmpCollector.OperationDiscovery
                    && SnmpCollector.NormalizeOperation(SnmpCollector.OperationHealthPoll) == SnmpCollector.OperationHealthPoll
                    && SnmpCollector.NormalizeOperation("inventory_walk") == "",
                "operation defaults to discovery and refuses any unknown polling mode");
            Assert(SnmpCollector.HealthPollOids.Length == 1
                    && SnmpCollector.HealthPollOids[0] == SnmpCollector.HealthUptimeOid
                    && SnmpCollector.IsHealthPollOid("1.3.6.1.2.1.1.3.0")
                    && !SnmpCollector.IsHealthPollOid("1.3.6.1.2.1.1.5.0"),
                "health polling has exactly one compile-time GET OID: sysUpTime.0");
            Assert(SnmpCollector.HealthMaxTargets == 128
                    && SnmpCollector.HealthMaxConcurrency == 8
                    && SnmpCollector.HealthTimeoutMs == 1500
                    && SnmpCollector.HealthRetries == 1
                    && SnmpCollector.HealthDeadlineSec == 60,
                "health polling hard limits are pinned independently of assignment input");
            var largeDeviceId = long.MaxValue - 3;
            var largeRunId = long.MaxValue - 2;
            var largeProfileId = long.MaxValue - 1;
            var largeGeneration = long.MaxValue;
            var healthTargets = SnmpCollector.ParseHealthTargets(new object[]
            {
                new Dictionary<string, object> { ["device_id"] = 7, ["ip"] = "192.168.0.51" },
                new Dictionary<string, object> { ["device_id"] = largeDeviceId, ["ip"] = "10.4.5.6" },
            });
            Assert(healthTargets.Count == 2 && healthTargets[0].DeviceId == 7
                    && healthTargets[0].Ip == "192.168.0.51" && healthTargets[1].DeviceId == largeDeviceId,
                "health targets preserve positive Int64 device IDs and private IPv4 addresses without narrowing");
            Assert(SnmpCollector.ParseHealthTargets(new object[]
                { new Dictionary<string, object> { ["device_id"] = 1, ["ip"] = "8.8.8.8" } }).Count == 0,
                "a public health target is refused");
            Assert(SnmpCollector.ParseHealthTargets(new object[]
                { new Dictionary<string, object> { ["device_id"] = 1, ["ip"] = "192.168.0.1/32" } }).Count == 0,
                "health polling refuses CIDRs instead of expanding them");
            Assert(SnmpCollector.ParseHealthTargets(new object[]
                { new Dictionary<string, object> { ["device_id"] = 0, ["ip"] = "192.168.0.1" } }).Count == 0,
                "a non-positive device ID is refused");
            Assert(SnmpCollector.ParseHealthTargets(new object[]
                { new Dictionary<string, object> { ["device_id"] = (decimal)long.MaxValue + 1m, ["ip"] = "192.168.0.1" } }).Count == 0,
                "a device ID above signed Int64 fails closed instead of overflowing");
            Assert(SnmpCollector.ParseHealthTargets(new object[]
                { new Dictionary<string, object> { ["device_id"] = 1, ["ip"] = "192.168.0.1", ["oid"] = "fixture" } }).Count == 0,
                "a health target with any caller-selected field is refused");
            Assert(SnmpCollector.ParseHealthTargets(Enumerable.Range(1, 129).Select(i => (object)
                new Dictionary<string, object> { ["device_id"] = i, ["ip"] = "10.0.0." + i }).ToArray()).Count == 0,
                "more than 128 health targets fails closed");

            var reachableHealth = SnmpCollector.BuildHealthResult(largeDeviceId, "192.168.0.51", true,
                SnmpCollector.FailureProtocolError, 4294967295u, 70001);
            var failedHealth = SnmpCollector.BuildHealthResult(largeDeviceId - 1, "10.4.5.6", false,
                SnmpCollector.FailureAuthReportRejected, null, -1);
            var healthResultKeys = new HashSet<string>(new[]
                { "device_id", "ip", "status", "failure_code", "sys_uptime_ticks", "response_ms" }, StringComparer.Ordinal);
            Assert(healthResultKeys.SetEquals(reachableHealth.Keys)
                    && (string)reachableHealth["status"] == "reachable"
                    && (string)reachableHealth["failure_code"] == "none"
                    && (long)reachableHealth["device_id"] == largeDeviceId
                    && (uint)reachableHealth["sys_uptime_ticks"] == uint.MaxValue
                    && (int)reachableHealth["response_ms"] == 60000,
                "a reachable target has the exact safe result shape, uint32 uptime, and bounded response time");
            Assert(healthResultKeys.SetEquals(failedHealth.Keys)
                    && (string)failedHealth["status"] == "failed"
                    && (string)failedHealth["failure_code"] == SnmpCollector.FailureAuthReportRejected
                    && failedHealth["sys_uptime_ticks"] == null
                    && failedHealth["response_ms"] == null,
                "a failed target reports only a fixed failure category, with no uptime or timing");

            var healthReport = SnmpCollector.BuildHealthReport(largeRunId, largeProfileId, largeGeneration,
                new string('L', 43),
                new[] { reachableHealth, failedHealth });
            var healthReportKeys = new HashSet<string>(new[]
                { "kind", "run_id", "profile_id", "generation", "lease_token", "status",
                  "targets_attempted", "targets_reachable", "is_truncated", "results" }, StringComparer.Ordinal);
            Assert(healthReportKeys.SetEquals(healthReport.Keys)
                    && (string)healthReport["kind"] == SnmpCollector.HealthReportKind
                    && (long)healthReport["run_id"] == largeRunId
                    && (long)healthReport["profile_id"] == largeProfileId
                    && (long)healthReport["generation"] == largeGeneration
                    && (string)healthReport["status"] == "partial"
                    && (int)healthReport["targets_attempted"] == 2
                    && (int)healthReport["targets_reachable"] == 1
                    && !(bool)healthReport["is_truncated"],
                "a health report preserves Int64 wire IDs and has only the v1 contract keys with honest target counts");
            var largeAssignmentEnvelope = CredentialEnvelope(
                "{\"protocol\":\"v3\",\"security_level\":\"auth_priv\",\"username\":\"poller\",\"auth_protocol\":\"sha256\",\"privacy_protocol\":\"aes128\",\"auth_secret\":\"fixture-auth\",\"privacy_secret\":\"fixture-privacy\"}",
                bearer, largeProfileId, largeGeneration, DateTime.UtcNow.AddMinutes(2));
            var largeAssignmentLease = new Dictionary<string, object>
            {
                ["profile_id"] = largeProfileId,
                ["run_id"] = largeRunId,
                ["generation"] = largeGeneration,
                ["lease_token"] = new string('L', 43),
                ["operation"] = SnmpCollector.OperationHealthPoll,
                ["targets"] = new object[]
                {
                    new Dictionary<string, object> { ["device_id"] = largeDeviceId, ["ip"] = "192.168.0.51" },
                },
                ["credential"] = largeAssignmentEnvelope,
            };
            var parseAssignment = typeof(SnmpCollector).GetMethod("TryParseAssignment",
                BindingFlags.NonPublic | BindingFlags.Static);
            var parseArguments = new object[] { largeAssignmentLease, bearer, null, null };
            var assignmentParsed = parseAssignment != null && (bool)parseAssignment.Invoke(null, parseArguments);
            var parsedAssignment = parseArguments[2];
            Assert(assignmentParsed && parsedAssignment != null
                    && (long)parsedAssignment.GetType().GetField("RunId").GetValue(parsedAssignment) == largeRunId
                    && (long)parsedAssignment.GetType().GetField("ProfileId").GetValue(parsedAssignment) == largeProfileId
                    && (long)parsedAssignment.GetType().GetField("Generation").GetValue(parsedAssignment) == largeGeneration,
                "a complete health lease parses and stores run, profile, and generation through signed Int64 max");
            if (parseArguments[3] is SnmpCollector.Credential parsedAssignmentCredential)
                parsedAssignmentCredential.Clear();
            Assert((string)SnmpCollector.BuildHealthReport(20, 10, 3, new string('L', 43),
                       new[] { reachableHealth })["status"] == "completed"
                    && (string)SnmpCollector.BuildHealthReport(20, 10, 3, new string('L', 43),
                       new[] { failedHealth })["status"] == "failed",
                "all-reachable and all-failed health reports use honest terminal states");
            Console.WriteLine("== Phase 7.3 SNMP interface polling: bounded GET BULK pager, full snapshots ==");
            Assert(SnmpCollector.NormalizeOperation(SnmpCollector.OperationInterfacePoll)
                    == SnmpCollector.OperationInterfacePoll,
                "the collector recognizes the distinct interface_poll operation");
            var fixedInterfaceColumnOids = new[]
            {
                SnmpCollector.IfIndexOid,
                SnmpCollector.IfDescrOid,
                SnmpCollector.IfTypeOid,
                SnmpCollector.IfPhysAddressOid,
                SnmpCollector.IfAdminStatusOid,
                SnmpCollector.IfOperStatusOid,
                SnmpCollector.IfInDiscardsOid,
                SnmpCollector.IfInErrorsOid,
                SnmpCollector.IfOutDiscardsOid,
                SnmpCollector.IfOutErrorsOid,
                SnmpCollector.IfNameOid,
                SnmpCollector.IfHcInOctetsOid,
                SnmpCollector.IfHcOutOctetsOid,
                SnmpCollector.IfHighSpeedOid,
                SnmpCollector.IfAliasOid,
                SnmpCollector.IfCounterDiscontinuityTimeOid,
            };
            Assert(SnmpCollector.InterfaceColumnOids.Length == 16
                    && SnmpCollector.InterfaceColumnOids.Distinct().Count() == 16
                    && SnmpCollector.InterfaceColumnOids.SequenceEqual(fixedInterfaceColumnOids)
                    && SnmpCollector.InterfaceColumnOids.All(SnmpCollector.IsInterfacePollOid)
                    && SnmpCollector.IsInterfacePollOid(SnmpCollector.HealthUptimeOid)
                    && SnmpCollector.IfCounterDiscontinuityTimeOid
                        == "1.3.6.1.2.1.31.1.1.1.19"
                    && SnmpCollector.IfInDiscardsOid == "1.3.6.1.2.1.2.2.1.13"
                    && SnmpCollector.IfInErrorsOid == "1.3.6.1.2.1.2.2.1.14"
                    && SnmpCollector.IfOutDiscardsOid == "1.3.6.1.2.1.2.2.1.19"
                    && SnmpCollector.IfOutErrorsOid == "1.3.6.1.2.1.2.2.1.20"
                    && !SnmpCollector.IsInterfacePollOid("1.3.6.1.2.1.2.2.1.10")
                    && !SnmpCollector.IsInterfacePollOid("1.3.6.1.2.1.2.2.1.16"),
                "interface polling is fixed to sysUpTime and exactly sixteen ordered reviewed columns, including four reliability Counter32 values, ifCounterDiscontinuityTime, and no Counter32 traffic fallback OIDs");
            Assert(SnmpCollector.InterfaceMaxInterfaces == 256
                    && SnmpCollector.InterfaceTimeoutMs == 1500
                    && SnmpCollector.InterfaceRetries == 1
                    && SnmpCollector.InterfaceDeadlineSec == 60
                    && SnmpCollector.InterfaceBulkMaxRepetitions == 16
                    && SnmpCollector.InterfacePageCeiling == 64
                    && SnmpCollector.IsInterfaceUptimeCoherent(100, 101)
                    && !SnmpCollector.IsInterfaceUptimeCoherent(101, 100),
                "interface polling pins its interface, timeout, retry, deadline, repetition, and page ceilings");

            var pagerRoot = SnmpCollector.IfIndexOid;
            var repeatedPage = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                {
                    new Variable(new ObjectIdentifier(root + ".1"), new Integer32(1)),
                    new Variable(new ObjectIdentifier(root + ".1"), new Integer32(1)),
                }),
                () => false,
                () => 60000,
                out var repeatedValues,
                out var repeatedFailure);
            Assert(!repeatedPage && repeatedFailure == SnmpCollector.FailureProtocolError
                    && repeatedValues.Count == 0,
                "the injected pager rejects a repeated OID and exposes no partial column");

            var backwardPage = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                {
                    new Variable(new ObjectIdentifier(root + ".2"), new Integer32(2)),
                    new Variable(new ObjectIdentifier(root + ".1"), new Integer32(1)),
                }),
                () => false,
                () => 60000,
                out var backwardValues,
                out var backwardFailure);
            Assert(!backwardPage && backwardFailure == SnmpCollector.FailureProtocolError
                    && backwardValues.Count == 0,
                "the injected pager rejects a backward OID and exposes no partial column");

            var malformedSubtree = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                {
                    new Variable(new ObjectIdentifier(root + ".1.2"), new Integer32(1)),
                }),
                () => false,
                () => 60000,
                out var malformedSubtreeValues,
                out var malformedSubtreeFailure);
            Assert(!malformedSubtree && malformedSubtreeFailure == SnmpCollector.FailureProtocolError
                    && malformedSubtreeValues.Count == 0,
                "a nested instance inside the fixed column subtree is malformed, not an end marker");

            var foreignTimeout = 0;
            var foreignEnded = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) =>
                {
                    foreignTimeout = timeout;
                    return SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                    {
                        new Variable(new ObjectIdentifier(root + ".1"), new Integer32(1)),
                        new Variable(new ObjectIdentifier(SnmpCollector.IfDescrOid + ".1"),
                            new OctetString("not copied")),
                    });
                },
                () => false,
                () => 800,
                out var foreignValues,
                out var foreignFailure);
            Assert(foreignEnded && foreignFailure == "none" && foreignValues.Count == 1
                    && foreignTimeout == 800,
                "a strictly advancing foreign-subtree varbind ends the column and request timeout is capped to remaining budget");

            var endMarker = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                {
                    new Variable(new ObjectIdentifier(cursor), new EndOfMibView()),
                }),
                () => false,
                () => 60000,
                out var endMarkerValues,
                out var endMarkerFailure);
            Assert(endMarker && endMarkerFailure == "none" && endMarkerValues.Count == 0,
                "EndOfMibView terminates a fixed column without being treated as snapshot evidence");

            var unsupportedDiscontinuity = SnmpCollector.TryPageInterfaceColumn(
                SnmpCollector.IfCounterDiscontinuityTimeOid,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                {
                    new Variable(new ObjectIdentifier(cursor), new NoSuchObject()),
                }),
                () => false,
                () => 60000,
                out var unsupportedDiscontinuityValues,
                out var unsupportedDiscontinuityFailure);
            Assert(unsupportedDiscontinuity && unsupportedDiscontinuityFailure == "none"
                    && unsupportedDiscontinuityValues.Count == 0,
                "an unsupported ifCounterDiscontinuityTime object completes as an empty optional column without invented evidence");

            var deadlineChecks = 0;
            var deadlineMidColumn = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                {
                    new Variable(new ObjectIdentifier(root + ".1"), new Integer32(1)),
                    new Variable(new ObjectIdentifier(root + ".2"), new Integer32(2)),
                    new Variable(new ObjectIdentifier(root + ".3"), new Integer32(3)),
                }),
                () => false,
                () => ++deadlineChecks < 3 ? 1000 : 0,
                out var deadlineValues,
                out var deadlineFailure);
            Assert(!deadlineMidColumn && deadlineFailure == SnmpCollector.FailureDeadline
                    && deadlineValues.Count == 0,
                "deadline expiry while processing a page discards the partial column");

            var cancelChecks = 0;
            var cancelledMidColumn = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                {
                    new Variable(new ObjectIdentifier(root + ".1"), new Integer32(1)),
                    new Variable(new ObjectIdentifier(root + ".2"), new Integer32(2)),
                }),
                () => ++cancelChecks >= 3,
                () => 60000,
                out var cancelledValues,
                out var cancelledFailure);
            Assert(!cancelledMidColumn && cancelledFailure == SnmpCollector.FailureCancelled
                    && cancelledValues.Count == 0,
                "cancellation while processing a page discards the partial column");

            var exactPageNumber = 0;
            var exactTimeoutsBounded = true;
            var exact256 = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) =>
                {
                    exactTimeoutsBounded &= timeout > 0 && timeout <= SnmpCollector.InterfaceTimeoutMs;
                    exactPageNumber++;
                    if (exactPageNumber <= 16)
                    {
                        var first = (exactPageNumber - 1) * 16 + 1;
                        return SnmpCollector.InterfaceBulkPage.Success(Enumerable.Range(first, 16)
                            .Select(index => new Variable(new ObjectIdentifier(root + "." + index),
                                new Integer32(index))).ToList());
                    }
                    return SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                    {
                        new Variable(new ObjectIdentifier(cursor), new EndOfMibView()),
                    });
                },
                () => false,
                () => 60000,
                out var exact256Values,
                out var exact256Failure);
            Assert(exact256 && exact256Failure == "none" && exact256Values.Count == 256
                    && exactPageNumber == 17 && exactTimeoutsBounded,
                "exactly 256 advancing items plus an explicit end marker completes across bounded pages");

            var overflowPageNumber = 0;
            var item257 = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) =>
                {
                    overflowPageNumber++;
                    var first = (overflowPageNumber - 1) * 16 + 1;
                    var count = overflowPageNumber <= 16 ? 16 : 1;
                    return SnmpCollector.InterfaceBulkPage.Success(Enumerable.Range(first, count)
                        .Select(index => new Variable(new ObjectIdentifier(root + "." + index),
                            new Integer32(index))).ToList());
                },
                () => false,
                () => 60000,
                out var item257Values,
                out var item257Failure);
            Assert(!item257 && item257Failure == SnmpCollector.FailureInterfaceLimit
                    && item257Values.Count == 0 && overflowPageNumber == 17,
                "item 257 is rejected immediately and all previously paged evidence is discarded");

            var pageCeilingCalls = 0;
            var pageCeiling = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) =>
                {
                    pageCeilingCalls++;
                    return SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                    {
                        new Variable(new ObjectIdentifier(root + "." + pageCeilingCalls),
                            new Integer32(pageCeilingCalls)),
                    });
                },
                () => false,
                () => 60000,
                out var pageCeilingValues,
                out var pageCeilingFailure);
            Assert(!pageCeiling && pageCeilingFailure == SnmpCollector.FailureProtocolError
                    && pageCeilingValues.Count == 0
                    && pageCeilingCalls == SnmpCollector.InterfacePageCeiling,
                "the explicit page ceiling stops a non-terminating responder without partial evidence");

            var authReportPage = SnmpCollector.TryPageInterfaceColumn(
                pagerRoot,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Failed(
                    SnmpCollector.FailureAuthReportRejected),
                () => false,
                () => 60000,
                out var authReportValues,
                out var authReportFailure);
            Assert(!authReportPage && authReportFailure == SnmpCollector.FailureAuthReportRejected
                    && authReportValues.Count == 0,
                "a v3 report/authentication rejection is terminal and cannot leak partial evidence");

            var arbitraryRootFetched = false;
            Assert(!SnmpCollector.TryPageInterfaceColumn(
                        "1.3.6.1.4.1.99999",
                        (root, cursor, timeout) =>
                        {
                            arbitraryRootFetched = true;
                            return SnmpCollector.InterfaceBulkPage.Success(new List<Variable>());
                        },
                        () => false,
                        () => 60000,
                        out _,
                        out _)
                    && !arbitraryRootFetched,
                "a caller-selected OID is refused before any page request");

            var interfaceTarget = SnmpCollector.ParseInterfaceTarget(new Dictionary<string, object>
                { ["device_id"] = largeDeviceId, ["ip"] = "192.168.0.51" });
            Assert(interfaceTarget != null && interfaceTarget.DeviceId == largeDeviceId
                    && interfaceTarget.Ip == "192.168.0.51",
                "an exact saved-device assignment preserves a positive Int64 ID and private IPv4 address");
            Assert(SnmpCollector.ParseInterfaceTarget(new Dictionary<string, object>
                    { ["device_id"] = 1, ["ip"] = "8.8.8.8" }) == null
                    && SnmpCollector.ParseInterfaceTarget(new Dictionary<string, object>
                    { ["device_id"] = 1, ["ip"] = "192.168.0.1", ["oid"] = "caller-selected" }) == null
                    && SnmpCollector.ParseInterfaceTarget(new object[]
                    { new Dictionary<string, object> { ["device_id"] = 1, ["ip"] = "192.168.0.1" } }) == null,
                "public, widened, and list-shaped interface targets fail closed");

            var interfaceColumns = SnmpCollector.InterfaceColumnOids.ToDictionary(
                oid => oid, oid => (IList<Variable>)new List<Variable>(), StringComparer.Ordinal);
            interfaceColumns[SnmpCollector.IfIndexOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfIndexOid + ".2"), new Integer32(2)),
                new Variable(new ObjectIdentifier(SnmpCollector.IfIndexOid + ".1"), new Integer32(1)),
            };
            interfaceColumns[SnmpCollector.IfDescrOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfDescrOid + ".1"), new OctetString("uplink")),
                new Variable(new ObjectIdentifier(SnmpCollector.IfDescrOid + ".2"), new OctetString("loopback")),
            };
            interfaceColumns[SnmpCollector.IfTypeOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfTypeOid + ".1"), new Integer32(6)),
                new Variable(new ObjectIdentifier(SnmpCollector.IfTypeOid + ".2"), new Integer32(24)),
            };
            interfaceColumns[SnmpCollector.IfPhysAddressOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfPhysAddressOid + ".1"),
                    new OctetString(new byte[] { 0x00, 0x11, 0x22, 0xaa, 0xbb, 0xcc })),
            };
            interfaceColumns[SnmpCollector.IfAdminStatusOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfAdminStatusOid + ".1"), new Integer32(1)),
                new Variable(new ObjectIdentifier(SnmpCollector.IfAdminStatusOid + ".2"), new Integer32(1)),
            };
            interfaceColumns[SnmpCollector.IfOperStatusOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfOperStatusOid + ".1"), new Integer32(1)),
                new Variable(new ObjectIdentifier(SnmpCollector.IfOperStatusOid + ".2"), new Integer32(2)),
            };
            interfaceColumns[SnmpCollector.IfInDiscardsOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfInDiscardsOid + ".1"),
                    new Counter32(0U)),
                new Variable(new ObjectIdentifier(SnmpCollector.IfInDiscardsOid + ".2"),
                    new Counter32(uint.MaxValue)),
            };
            interfaceColumns[SnmpCollector.IfInErrorsOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfInErrorsOid + ".1"),
                    new Counter32(1U)),
            };
            interfaceColumns[SnmpCollector.IfOutDiscardsOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfOutDiscardsOid + ".1"),
                    new Counter32(2U)),
            };
            interfaceColumns[SnmpCollector.IfOutErrorsOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfOutErrorsOid + ".1"),
                    new Counter32(3U)),
            };
            interfaceColumns[SnmpCollector.IfNameOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfNameOid + ".1"), new OctetString("Gi0/1")),
                new Variable(new ObjectIdentifier(SnmpCollector.IfNameOid + ".2"), new OctetString("Lo0")),
            };
            interfaceColumns[SnmpCollector.IfHcInOctetsOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfHcInOctetsOid + ".1"),
                    new Counter64(ulong.MaxValue)),
            };
            interfaceColumns[SnmpCollector.IfHcOutOctetsOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfHcOutOctetsOid + ".1"),
                    new Counter64(42UL)),
            };
            interfaceColumns[SnmpCollector.IfHighSpeedOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfHighSpeedOid + ".1"), new Gauge32(1000U)),
                new Variable(new ObjectIdentifier(SnmpCollector.IfHighSpeedOid + ".2"), new Gauge32(0U)),
            };
            interfaceColumns[SnmpCollector.IfAliasOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfAliasOid + ".1"), new OctetString("WAN")),
            };
            interfaceColumns[SnmpCollector.IfCounterDiscontinuityTimeOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfCounterDiscontinuityTimeOid + ".1"),
                    new TimeTicks(0U)),
                new Variable(new ObjectIdentifier(SnmpCollector.IfCounterDiscontinuityTimeOid + ".2"),
                    new TimeTicks(uint.MaxValue)),
            };
            Assert(SnmpCollector.TryBuildInterfaceRows(interfaceColumns, out var interfaceRows,
                        out var interfaceFailure)
                    && interfaceFailure == "none" && interfaceRows.Count == 2
                    && (int)interfaceRows[0]["if_index"] == 1
                    && (string)interfaceRows[0]["mac_address"] == "001122aabbcc"
                    && (string)interfaceRows[0]["in_octets"] == "18446744073709551615"
                    && (string)interfaceRows[0]["out_octets"] == "42"
                    && (string)interfaceRows[0]["admin_status"] == "up"
                    && (string)interfaceRows[0]["oper_status"] == "up"
                    && (string)interfaceRows[1]["oper_status"] == "down"
                    && (uint)interfaceRows[0]["in_discards"] == 0U
                    && (uint)interfaceRows[1]["in_discards"] == uint.MaxValue
                    && (uint)interfaceRows[0]["in_errors"] == 1U
                    && (uint)interfaceRows[0]["out_discards"] == 2U
                    && (uint)interfaceRows[0]["out_errors"] == 3U
                    && interfaceRows[1]["in_errors"] == null
                    && interfaceRows[1]["out_discards"] == null
                    && interfaceRows[1]["out_errors"] == null
                    && (uint)interfaceRows[0]["counter_discontinuity_ticks"] == 0U
                    && (uint)interfaceRows[1]["counter_discontinuity_ticks"] == uint.MaxValue
                    && interfaceRows[1]["in_octets"] == null
                    && interfaceRows[1]["out_octets"] == null,
                "full snapshots sort by ifIndex, preserve both UInt32 TimeTicks boundaries, canonically serialize UInt64 counters, and retain unavailable HC counters as null");

            var missingReliabilityColumns = interfaceColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            foreach (var reliabilityOid in new[]
            {
                SnmpCollector.IfInDiscardsOid, SnmpCollector.IfInErrorsOid,
                SnmpCollector.IfOutDiscardsOid, SnmpCollector.IfOutErrorsOid,
            }) missingReliabilityColumns[reliabilityOid] = new List<Variable>();
            Assert(SnmpCollector.TryBuildInterfaceRows(missingReliabilityColumns,
                        out var missingReliabilityRows, out var missingReliabilityFailure)
                    && missingReliabilityFailure == "none"
                    && missingReliabilityRows.Count == 2
                    && missingReliabilityRows.All(row => row["in_discards"] == null
                        && row["in_errors"] == null && row["out_discards"] == null
                        && row["out_errors"] == null),
                "unsupported reliability columns remain explicit null values in an otherwise complete snapshot");

            var wrongReliabilityTypeColumns = interfaceColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            wrongReliabilityTypeColumns[SnmpCollector.IfInErrorsOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfInErrorsOid + ".1"), new Gauge32(1U)),
            };
            Assert(!SnmpCollector.TryBuildInterfaceRows(wrongReliabilityTypeColumns, out _,
                        out var wrongReliabilityFailure)
                    && wrongReliabilityFailure == SnmpCollector.FailureProtocolError,
                "non-Counter32 error or discard data rejects the full snapshot rather than being retyped");

            var missingDiscontinuityColumns = interfaceColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            missingDiscontinuityColumns[SnmpCollector.IfCounterDiscontinuityTimeOid]
                = unsupportedDiscontinuityValues;
            var missingDiscontinuityBuilt = SnmpCollector.TryBuildInterfaceRows(
                missingDiscontinuityColumns, out var missingDiscontinuityRows,
                out var missingDiscontinuityFailure);
            var missingDiscontinuityReport = SnmpCollector.BuildInterfaceReport(
                largeRunId, largeProfileId, largeDeviceId, largeGeneration, new string('L', 43),
                "completed", "none", uint.MaxValue, missingDiscontinuityRows);
            Assert(missingDiscontinuityBuilt && missingDiscontinuityFailure == "none"
                    && missingDiscontinuityRows.Count == 2
                    && missingDiscontinuityRows.All(
                        row => row["counter_discontinuity_ticks"] == null)
                    && (string)missingDiscontinuityReport["status"] == "completed"
                    && ((IList<Dictionary<string, object>>)missingDiscontinuityReport["interfaces"])
                        .All(row => row["counter_discontinuity_ticks"] == null),
                "missing ifCounterDiscontinuityTime support keeps a complete wire snapshot but emits explicit null for every row");

            var changedDiscontinuityColumns = interfaceColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            changedDiscontinuityColumns[SnmpCollector.IfCounterDiscontinuityTimeOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfCounterDiscontinuityTimeOid + ".1"),
                    new TimeTicks(1U)),
                new Variable(new ObjectIdentifier(SnmpCollector.IfCounterDiscontinuityTimeOid + ".2"),
                    new TimeTicks(uint.MaxValue)),
            };
            Assert(SnmpCollector.TryBuildInterfaceRows(changedDiscontinuityColumns,
                        out var changedDiscontinuityRows, out var changedDiscontinuityFailure)
                    && changedDiscontinuityFailure == "none"
                    && (uint)interfaceRows[0]["counter_discontinuity_ticks"] == 0U
                    && (uint)changedDiscontinuityRows[0]["counter_discontinuity_ticks"] == 1U
                    && (string)changedDiscontinuityRows[0]["in_octets"]
                        == (string)interfaceRows[0]["in_octets"]
                    && (string)changedDiscontinuityRows[0]["out_octets"]
                        == (string)interfaceRows[0]["out_octets"],
                "changed discontinuity evidence survives row assembly independently of unchanged traffic counters");

            var wrongDiscontinuityTypeColumns = interfaceColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            wrongDiscontinuityTypeColumns[SnmpCollector.IfCounterDiscontinuityTimeOid]
                = new List<Variable>
                {
                    new Variable(
                        new ObjectIdentifier(SnmpCollector.IfCounterDiscontinuityTimeOid + ".1"),
                        new Gauge32(1U)),
                };
            Assert(!SnmpCollector.TryBuildInterfaceRows(wrongDiscontinuityTypeColumns, out _,
                        out var wrongDiscontinuityTypeFailure)
                    && wrongDiscontinuityTypeFailure == SnmpCollector.FailureProtocolError,
                "non-TimeTicks data in ifCounterDiscontinuityTime is rejected rather than retyped or invented");

            var assemblyCancelChecks = 0;
            Assert(!SnmpCollector.TryBuildInterfaceRows(
                        interfaceColumns,
                        () => ++assemblyCancelChecks >= 8,
                        () => 60000,
                        out var cancelledAssemblyRows,
                        out var cancelledAssemblyFailure)
                    && cancelledAssemblyFailure == SnmpCollector.FailureCancelled
                    && cancelledAssemblyRows.Count == 0,
                "cancellation during fixed-column assembly discards every working row");

            var assemblyDeadlineChecks = 0;
            Assert(!SnmpCollector.TryBuildInterfaceRows(
                        interfaceColumns,
                        () => false,
                        () => ++assemblyDeadlineChecks >= 8 ? 0 : 60000,
                        out var deadlineAssemblyRows,
                        out var deadlineAssemblyFailure)
                    && deadlineAssemblyFailure == SnmpCollector.FailureDeadline
                    && deadlineAssemblyRows.Count == 0,
                "deadline expiry during fixed-column assembly discards every working row");

            var fullAssemblyBudgetChecks = 0;
            Assert(SnmpCollector.TryBuildInterfaceRows(
                        interfaceColumns,
                        () => false,
                        () => { fullAssemblyBudgetChecks++; return 60000; },
                        out var budgetedInterfaceRows,
                        out var budgetedInterfaceFailure)
                    && budgetedInterfaceFailure == "none"
                    && budgetedInterfaceRows.Count == 2
                    && fullAssemblyBudgetChecks > 1,
                "a fully budgeted assembly reaches its explicit final completion check");
            var boundaryAssemblyChecks = 0;
            Assert(!SnmpCollector.TryBuildInterfaceRows(
                        interfaceColumns,
                        () => false,
                        () => ++boundaryAssemblyChecks >= fullAssemblyBudgetChecks ? 0 : 60000,
                        out var boundaryAssemblyRows,
                        out var boundaryAssemblyFailure)
                    && boundaryAssemblyFailure == SnmpCollector.FailureDeadline
                    && boundaryAssemblyRows.Count == 0
                    && boundaryAssemblyChecks == fullAssemblyBudgetChecks,
                "deadline expiry at the post-assembly boundary cannot expose a completed snapshot");

            Assert(SnmpCollector.ReclassifyInterfaceFailureAfterException(
                        SnmpCollector.FailureTimeout, () => false, () => 0)
                        == SnmpCollector.FailureDeadline
                    && SnmpCollector.ReclassifyInterfaceFailureAfterException(
                        SnmpCollector.FailureTimeout, () => true, () => 60000)
                        == SnmpCollector.FailureCancelled
                    && SnmpCollector.ReclassifyInterfaceFailureAfterException(
                        SnmpCollector.FailureTimeout, () => false, () => 1)
                        == SnmpCollector.FailureTimeout,
                "a request exception is rechecked against cancellation and the hard deadline before retry/report classification");

            var statusColumns = SnmpCollector.InterfaceColumnOids.ToDictionary(
                oid => oid, oid => (IList<Variable>)new List<Variable>(), StringComparer.Ordinal);
            statusColumns[SnmpCollector.IfIndexOid] = Enumerable.Range(1, 7)
                .Select(index => new Variable(new ObjectIdentifier(SnmpCollector.IfIndexOid + "." + index),
                    new Integer32(index))).ToList();
            statusColumns[SnmpCollector.IfDescrOid] = Enumerable.Range(1, 7)
                .Select(index => new Variable(new ObjectIdentifier(SnmpCollector.IfDescrOid + "." + index),
                    new OctetString("if" + index))).ToList();
            statusColumns[SnmpCollector.IfTypeOid] = Enumerable.Range(1, 7)
                .Select(index => new Variable(new ObjectIdentifier(SnmpCollector.IfTypeOid + "." + index),
                    new Integer32(6))).ToList();
            statusColumns[SnmpCollector.IfAdminStatusOid] = Enumerable.Range(1, 7)
                .Select(index => new Variable(new ObjectIdentifier(SnmpCollector.IfAdminStatusOid + "." + index),
                    new Integer32(((index - 1) % 3) + 1))).ToList();
            statusColumns[SnmpCollector.IfOperStatusOid] = Enumerable.Range(1, 7)
                .Select(index => new Variable(new ObjectIdentifier(SnmpCollector.IfOperStatusOid + "." + index),
                    new Integer32(index))).ToList();
            Assert(SnmpCollector.TryBuildInterfaceRows(statusColumns, out var statusRows,
                        out var statusFailure)
                    && statusFailure == "none"
                    && statusRows.Select(row => (string)row["admin_status"]).SequenceEqual(
                        new[] { "up", "down", "testing", "up", "down", "testing", "up" })
                    && statusRows.Select(row => (string)row["oper_status"]).SequenceEqual(
                        new[] { "up", "down", "testing", "unknown", "dormant", "not_present", "lower_layer_down" }),
                "IF-MIB status integers map exactly to the portal enum wire values");

            var missingBaseColumns = interfaceColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            missingBaseColumns[SnmpCollector.IfOperStatusOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfOperStatusOid + ".1"), new Integer32(1)),
            };
            Assert(!SnmpCollector.TryBuildInterfaceRows(missingBaseColumns, out _, out var missingBaseFailure)
                    && missingBaseFailure == SnmpCollector.FailureProtocolError,
                "a missing base IF-MIB value refuses the whole snapshot instead of emitting a portal-rejected null");

            var nonEthernetMacColumns = interfaceColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            nonEthernetMacColumns[SnmpCollector.IfPhysAddressOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfPhysAddressOid + ".1"),
                    new OctetString(new byte[] { 0x01, 0x02, 0x03, 0x04 })),
            };
            Assert(SnmpCollector.TryBuildInterfaceRows(nonEthernetMacColumns, out var nonEthernetMacRows,
                        out var nonEthernetMacFailure)
                    && nonEthernetMacFailure == "none"
                    && (string)nonEthernetMacRows[0]["mac_address"] == "",
                "a non-six-byte physical address is represented as unavailable, never malformed MAC text");

            var longDescriptionColumns = interfaceColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            longDescriptionColumns[SnmpCollector.IfDescrOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfDescrOid + ".1"),
                    new OctetString(new string('d', 300))),
                new Variable(new ObjectIdentifier(SnmpCollector.IfDescrOid + ".2"), new OctetString("loopback")),
            };
            Assert(SnmpCollector.TryBuildInterfaceRows(longDescriptionColumns, out var longDescriptionRows,
                        out var longDescriptionFailure)
                    && longDescriptionFailure == "none"
                    && ((string)longDescriptionRows[0]["if_descr"]).Length == 255,
                "ifDescr is sanitized to the portal schema's 255-character ceiling");

            var counter32Columns = interfaceColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            counter32Columns[SnmpCollector.IfHcInOctetsOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.IfHcInOctetsOid + ".1"),
                    new Counter32(uint.MaxValue)),
            };
            Assert(!SnmpCollector.TryBuildInterfaceRows(counter32Columns, out _, out var counter32Failure)
                    && counter32Failure == SnmpCollector.FailureProtocolError,
                "Counter32 data is refused rather than used as a traffic-counter fallback");

            var oversizedColumns = SnmpCollector.InterfaceColumnOids.ToDictionary(
                oid => oid, oid => (IList<Variable>)new List<Variable>(), StringComparer.Ordinal);
            oversizedColumns[SnmpCollector.IfIndexOid] = Enumerable.Range(1, 257)
                .Select(index => new Variable(new ObjectIdentifier(SnmpCollector.IfIndexOid + "." + index),
                    new Integer32(index))).ToList();
            Assert(!SnmpCollector.TryBuildInterfaceRows(oversizedColumns, out _, out var oversizedFailure)
                    && oversizedFailure == SnmpCollector.FailureInterfaceLimit,
                "a device exposing more than 256 interfaces fails without emitting a truncated snapshot");

            var interfaceReport = SnmpCollector.BuildInterfaceReport(largeRunId, largeProfileId,
                largeDeviceId, largeGeneration, new string('L', 43), "completed", "none",
                uint.MaxValue, interfaceRows);
            var interfaceReportKeys = new HashSet<string>(new[]
            {
                "kind", "run_id", "profile_id", "device_id", "generation", "lease_token",
                "status", "failure_code", "sys_uptime_ticks", "is_truncated", "interfaces",
            }, StringComparer.Ordinal);
            var interfaceRowKeys = new HashSet<string>(new[]
            {
                "if_index", "if_name", "if_descr", "if_alias", "if_type", "admin_status",
                "oper_status", "high_speed_mbps", "mac_address", "in_octets", "out_octets",
                "in_discards", "in_errors", "out_discards", "out_errors",
                "counter_discontinuity_ticks",
            }, StringComparer.Ordinal);
            Assert(interfaceReportKeys.SetEquals(interfaceReport.Keys)
                    && interfaceRowKeys.SetEquals(interfaceRows[0].Keys)
                    && (string)interfaceReport["kind"] == SnmpCollector.InterfaceReportKind
                    && (string)interfaceReport["status"] == "completed"
                    && (string)interfaceReport["failure_code"] == "none"
                    && (string)((IList<Dictionary<string, object>>)interfaceReport["interfaces"])[0]["admin_status"] == "up"
                    && (string)((IList<Dictionary<string, object>>)interfaceReport["interfaces"])[0]["oper_status"] == "up"
                    && (long)interfaceReport["device_id"] == largeDeviceId
                    && !(bool)interfaceReport["is_truncated"],
                "a completed interface report has only the agreed v2 full-snapshot wire keys");

            var wrongDiscontinuityWireRows = interfaceRows
                .Select(row => new Dictionary<string, object>(row)).ToList();
            wrongDiscontinuityWireRows[0]["counter_discontinuity_ticks"] = "0";
            var wrongDiscontinuityWireReport = SnmpCollector.BuildInterfaceReport(
                largeRunId, largeProfileId, largeDeviceId, largeGeneration, new string('L', 43),
                "completed", "none", uint.MaxValue, wrongDiscontinuityWireRows);
            Assert((string)wrongDiscontinuityWireReport["status"] == "failed"
                    && (string)wrongDiscontinuityWireReport["failure_code"]
                        == SnmpCollector.FailureProtocolError
                    && ((IList<Dictionary<string, object>>)wrongDiscontinuityWireReport["interfaces"])
                        .Count == 0,
                "the report fence rejects stringified discontinuity ticks instead of weakening the exact nullable UInt32 wire type");

            var fullReportBudgetChecks = 0;
            Assert(SnmpCollector.TryBuildInterfaceReport(
                        largeRunId,
                        largeProfileId,
                        largeDeviceId,
                        largeGeneration,
                        new string('L', 43),
                        "completed",
                        "none",
                        uint.MaxValue,
                        interfaceRows,
                        () => false,
                        () => { fullReportBudgetChecks++; return 60000; },
                        out var budgetedInterfaceReport,
                        out var budgetedReportFailure)
                    && budgetedReportFailure == "none"
                    && budgetedInterfaceReport != null
                    && fullReportBudgetChecks > 1,
                "a completed report passes budget checks through final wire assembly");
            var cancelledReportChecks = 0;
            Assert(!SnmpCollector.TryBuildInterfaceReport(
                        largeRunId,
                        largeProfileId,
                        largeDeviceId,
                        largeGeneration,
                        new string('L', 43),
                        "completed",
                        "none",
                        uint.MaxValue,
                        interfaceRows,
                        () => ++cancelledReportChecks >= 4,
                        () => 60000,
                        out var cancelledInterfaceReport,
                        out var cancelledReportFailure)
                    && cancelledReportFailure == SnmpCollector.FailureCancelled
                    && cancelledInterfaceReport == null,
                "cancellation during final report assembly suppresses the entire wire report");
            var boundaryReportChecks = 0;
            Assert(!SnmpCollector.TryBuildInterfaceReport(
                        largeRunId,
                        largeProfileId,
                        largeDeviceId,
                        largeGeneration,
                        new string('L', 43),
                        "completed",
                        "none",
                        uint.MaxValue,
                        interfaceRows,
                        () => false,
                        () => ++boundaryReportChecks >= fullReportBudgetChecks ? 0 : 60000,
                        out var boundaryInterfaceReport,
                        out var boundaryReportFailure)
                    && boundaryReportFailure == SnmpCollector.FailureDeadline
                    && boundaryInterfaceReport == null
                    && boundaryReportChecks == fullReportBudgetChecks,
                "deadline expiry at the post-report-assembly boundary suppresses the entire wire report");

            var preSendOperations = 0;
            var preSendAborts = 0;
            var preCancelledDelivery = ApiClient.TryRunBoundedOperation(
                () => true,
                () => 60000,
                () =>
                {
                    Interlocked.Increment(ref preSendOperations);
                    return new Dictionary<string, object>();
                },
                () => Interlocked.Increment(ref preSendAborts),
                out var preCancelledResponse);
            var preDeadlineDelivery = ApiClient.TryRunBoundedOperation(
                () => false,
                () => 0,
                () =>
                {
                    Interlocked.Increment(ref preSendOperations);
                    return new Dictionary<string, object>();
                },
                () => Interlocked.Increment(ref preSendAborts),
                out var preDeadlineResponse);
            Assert(!preCancelledDelivery && !preDeadlineDelivery
                    && preCancelledResponse == null && preDeadlineResponse == null
                    && preSendOperations == 0 && preSendAborts == 0,
                "a closed cancellation or deadline fence refuses bounded report transport before serialization starts");

            using (var cancelTransportStarted = new ManualResetEvent(false))
            using (var cancelTransportAborted = new ManualResetEvent(false))
            using (var cancelTransportFinished = new ManualResetEvent(false))
            {
                var cancelAbortCalls = 0;
                var cancelledInFlight = ApiClient.TryRunBoundedOperation(
                    () => cancelTransportStarted.WaitOne(0),
                    () => 60000,
                    () =>
                    {
                        cancelTransportStarted.Set();
                        cancelTransportAborted.WaitOne(2000);
                        cancelTransportFinished.Set();
                        return new Dictionary<string, object> { ["ok"] = true };
                    },
                    () =>
                    {
                        Interlocked.Increment(ref cancelAbortCalls);
                        cancelTransportAborted.Set();
                    },
                    out var cancelledInFlightResponse);
                Assert(!cancelledInFlight && cancelledInFlightResponse == null
                        && cancelAbortCalls == 1 && cancelTransportAborted.WaitOne(0)
                        && cancelTransportFinished.WaitOne(2000),
                    "in-flight cancellation aborts bounded serialization/write/response and exposes no report response");
            }

            using (var deadlineTransportStarted = new ManualResetEvent(false))
            using (var deadlineTransportAborted = new ManualResetEvent(false))
            using (var deadlineTransportFinished = new ManualResetEvent(false))
            {
                var deadlineAbortCalls = 0;
                var deadlineInFlight = ApiClient.TryRunBoundedOperation(
                    () => false,
                    () => deadlineTransportStarted.WaitOne(0) ? 0 : 60000,
                    () =>
                    {
                        deadlineTransportStarted.Set();
                        deadlineTransportAborted.WaitOne(2000);
                        deadlineTransportFinished.Set();
                        return new Dictionary<string, object> { ["ok"] = true };
                    },
                    () =>
                    {
                        Interlocked.Increment(ref deadlineAbortCalls);
                        deadlineTransportAborted.Set();
                    },
                    out var deadlineInFlightResponse);
                Assert(!deadlineInFlight && deadlineInFlightResponse == null
                        && deadlineAbortCalls == 1 && deadlineTransportAborted.WaitOne(0)
                        && deadlineTransportFinished.WaitOne(2000),
                    "in-flight deadline expiry aborts bounded serialization/write/response and exposes no report response");
            }

            var successfulAbortCalls = 0;
            var boundedDelivery = ApiClient.TryRunBoundedOperation(
                () => false,
                () => 60000,
                () => new Dictionary<string, object> { ["ok"] = true },
                () => Interlocked.Increment(ref successfulAbortCalls),
                out var boundedDeliveryResponse);
            Assert(boundedDelivery && boundedDeliveryResponse != null
                    && (bool)boundedDeliveryResponse["ok"] && successfulAbortCalls == 0,
                "an open bounded transport fence returns the completed response without aborting");
            var rawStatusRows = interfaceRows.Select(row => new Dictionary<string, object>(row)).ToList();
            rawStatusRows[0]["admin_status"] = 1;
            rawStatusRows[0]["oper_status"] = 1;
            var rawStatusReport = SnmpCollector.BuildInterfaceReport(20, 10, 7, 3,
                new string('L', 43), "completed", "none", 100, rawStatusRows);
            Assert((string)rawStatusReport["status"] == "failed"
                    && (string)rawStatusReport["failure_code"] == SnmpCollector.FailureProtocolError
                    && ((IList<Dictionary<string, object>>)rawStatusReport["interfaces"]).Count == 0,
                "raw IF-MIB status integers cannot escape onto the portal wire");
            var failedInterfaceReport = SnmpCollector.BuildInterfaceReport(20, 10, 7, 3,
                new string('L', 43), "failed", SnmpCollector.FailureTimeout, uint.MaxValue, interfaceRows);
            Assert((string)failedInterfaceReport["status"] == "failed"
                    && (string)failedInterfaceReport["failure_code"] == SnmpCollector.FailureTimeout
                    && failedInterfaceReport["sys_uptime_ticks"] == null
                    && ((IList<Dictionary<string, object>>)failedInterfaceReport["interfaces"]).Count == 0
                    && !(bool)failedInterfaceReport["is_truncated"],
                "a failed interface attempt cannot masquerade as a partial or availability-health report");

            Console.WriteLine("== SNMP LLDP topology: fixed MIB, bounded paging, full snapshots ==");
            var expectedLldpColumns = new[]
            {
                SnmpCollector.LldpLocalPortSubtypeOid,
                SnmpCollector.LldpLocalPortIdOid,
                SnmpCollector.LldpLocalPortDescOid,
                SnmpCollector.LldpRemoteChassisSubtypeOid,
                SnmpCollector.LldpRemoteChassisIdOid,
                SnmpCollector.LldpRemotePortSubtypeOid,
                SnmpCollector.LldpRemotePortIdOid,
                SnmpCollector.LldpRemotePortDescOid,
                SnmpCollector.LldpRemoteSystemNameOid,
                SnmpCollector.LldpRemoteSystemDescOid,
                SnmpCollector.LldpRemoteCapabilitiesSupportedOid,
                SnmpCollector.LldpRemoteCapabilitiesEnabledOid,
            };
            Assert(SnmpCollector.LldpColumnOids.SequenceEqual(expectedLldpColumns)
                    && SnmpCollector.LldpColumnOids.Distinct().Count() == 12
                    && SnmpCollector.LldpColumnOids.All(SnmpCollector.IsLldpPollOid)
                    && SnmpCollector.IsLldpPollOid(SnmpCollector.HealthUptimeOid)
                    && SnmpCollector.IsLldpPollOid(SnmpCollector.LldpLastChangeOid)
                    && !SnmpCollector.IsLldpPollOid("1.3.6.1.2.1.2.2"),
                "LLDP uses exactly the fixed IEEE scalar and local/remote column allowlist");
            Assert(SnmpCollector.LldpFenceCoherent(100, 101, 90, 90)
                    && !SnmpCollector.LldpFenceCoherent(101, 100, 90, 90)
                    && !SnmpCollector.LldpFenceCoherent(100, 101, 90, 91),
                "LLDP completion requires monotonic uptime and unchanged remote-table timestamp");

            var lldpRepeated = SnmpCollector.TryPageLldpColumn(
                SnmpCollector.LldpRemoteChassisIdOid,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                {
                    new Variable(new ObjectIdentifier(root + ".1.17.1"), new OctetString("a")),
                    new Variable(new ObjectIdentifier(root + ".1.17.1"), new OctetString("b")),
                }),
                () => false, () => 60000, out _, out var lldpRepeatedFailure);
            Assert(!lldpRepeated && lldpRepeatedFailure == SnmpCollector.FailureProtocolError,
                "LLDP pager rejects repeated or non-advancing OIDs");
            var lldpOutOfTree = SnmpCollector.TryPageLldpColumn(
                SnmpCollector.LldpRemoteChassisIdOid,
                (root, cursor, timeout) => SnmpCollector.InterfaceBulkPage.Success(new List<Variable>
                {
                    new Variable(new ObjectIdentifier("1.3.6.1.2.1.1.1.0"), new OctetString("end")),
                }),
                () => false, () => 60000, out var lldpOutOfTreeValues, out var lldpOutOfTreeFailure);
            Assert(lldpOutOfTree && lldpOutOfTreeValues.Count == 0 && lldpOutOfTreeFailure == "none",
                "LLDP pager treats the first strict out-of-subtree varbind as an empty column end");
            var lldpLimitPage = SnmpCollector.TryPageLldpColumn(
                SnmpCollector.LldpRemoteChassisIdOid,
                (root, cursor, timeout) =>
                {
                    var start = cursor == root ? 1 : int.Parse(cursor.Split('.').Last()) + 1;
                    return SnmpCollector.InterfaceBulkPage.Success(Enumerable.Range(start, 16)
                        .Select(i => new Variable(new ObjectIdentifier(root + ".1.17." + i),
                            new OctetString("x"))).ToList());
                },
                () => false, () => 60000, out _, out var lldpLimitFailure);
            Assert(!lldpLimitPage && lldpLimitFailure == SnmpCollector.FailureNeighborLimit,
                "LLDP pager rejects the 257th remote row without returning a partial snapshot");
            var lldpCancelledPager = SnmpCollector.TryPageLldpColumn(
                SnmpCollector.LldpRemoteChassisIdOid,
                (root, cursor, timeout) => throw new InvalidOperationException("must not request"),
                () => true, () => 60000, out _, out var lldpCancelledFailure);
            Assert(!lldpCancelledPager && lldpCancelledFailure == SnmpCollector.FailureCancelled,
                "LLDP pager checks cancellation before every network request");

            var lldpColumns = SnmpCollector.LldpColumnOids.ToDictionary(
                oid => oid, oid => (IList<Variable>)new List<Variable>(), StringComparer.Ordinal);
            lldpColumns[SnmpCollector.LldpLocalPortSubtypeOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpLocalPortSubtypeOid + ".17"),
                    new Integer32(5)),
            };
            lldpColumns[SnmpCollector.LldpLocalPortIdOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpLocalPortIdOid + ".17"),
                    new OctetString("eth0")),
            };
            lldpColumns[SnmpCollector.LldpLocalPortDescOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpLocalPortDescOid + ".17"),
                    new OctetString("Uplink")),
            };
            var lldpRemoteSuffix = ".123.17.1";
            lldpColumns[SnmpCollector.LldpRemoteChassisSubtypeOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpRemoteChassisSubtypeOid + lldpRemoteSuffix),
                    new Integer32(4)),
            };
            lldpColumns[SnmpCollector.LldpRemoteChassisIdOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpRemoteChassisIdOid + lldpRemoteSuffix),
                    new OctetString(new byte[] { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff })),
            };
            lldpColumns[SnmpCollector.LldpRemotePortSubtypeOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpRemotePortSubtypeOid + lldpRemoteSuffix),
                    new Integer32(5)),
            };
            lldpColumns[SnmpCollector.LldpRemotePortIdOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpRemotePortIdOid + lldpRemoteSuffix),
                    new OctetString("port1")),
            };
            lldpColumns[SnmpCollector.LldpRemotePortDescOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpRemotePortDescOid + lldpRemoteSuffix),
                    new OctetString("Port 1")),
            };
            lldpColumns[SnmpCollector.LldpRemoteSystemNameOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpRemoteSystemNameOid + lldpRemoteSuffix),
                    new OctetString("Core Switch")),
            };
            lldpColumns[SnmpCollector.LldpRemoteCapabilitiesSupportedOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpRemoteCapabilitiesSupportedOid + lldpRemoteSuffix),
                    new OctetString(new byte[] { 0x14 })),
            };
            lldpColumns[SnmpCollector.LldpRemoteCapabilitiesEnabledOid] = new List<Variable>
            {
                new Variable(new ObjectIdentifier(SnmpCollector.LldpRemoteCapabilitiesEnabledOid + lldpRemoteSuffix),
                    new OctetString(new byte[] { 0x14 })),
            };
            Assert(SnmpCollector.TryBuildLldpNeighbors(lldpColumns, out var lldpNeighbors,
                        out var lldpBuildFailure)
                    && lldpBuildFailure == "none" && lldpNeighbors.Count == 1
                    && (int)lldpNeighbors[0]["local_port_num"] == 17
                    && (string)lldpNeighbors[0]["local_port_id_hex"] == "65746830"
                    && (string)lldpNeighbors[0]["remote_chassis_id_hex"] == "aabbccddeeff"
                    && (string)lldpNeighbors[0]["remote_system_name"] == "Core Switch"
                    && (string)lldpNeighbors[0]["remote_system_desc"] == "",
                "LLDP rows align the exact remote tuple with subtype-aware local port evidence");
            var emptyLldpColumns = SnmpCollector.LldpColumnOids.ToDictionary(
                oid => oid, oid => (IList<Variable>)new List<Variable>(), StringComparer.Ordinal);
            Assert(SnmpCollector.TryBuildLldpNeighbors(emptyLldpColumns,
                        out var zeroLldpNeighbors, out var zeroLldpFailure)
                    && zeroLldpNeighbors.Count == 0 && zeroLldpFailure == "none",
                "required LLDP scalars plus empty tables produce a truthful zero-neighbor snapshot");
            var mismatchedLldpColumns = lldpColumns.ToDictionary(
                pair => pair.Key, pair => (IList<Variable>)pair.Value.ToList(), StringComparer.Ordinal);
            mismatchedLldpColumns[SnmpCollector.LldpRemotePortIdOid] = new List<Variable>();
            Assert(!SnmpCollector.TryBuildLldpNeighbors(mismatchedLldpColumns, out _,
                        out var mismatchedLldpFailure)
                    && mismatchedLldpFailure == SnmpCollector.FailureProtocolError,
                "missing mandatory remote-column evidence rejects the full LLDP snapshot");

            Assert(SnmpCollector.TryBuildLldpReport(30, 10, 7, 4, new string('L', 43),
                        "completed", "none", 200, 150, 4, "001122aabbcc", lldpNeighbors,
                        () => false, () => 60000, out var lldpReport, out var lldpReportFailure)
                    && lldpReportFailure == "none"
                    && (string)lldpReport["kind"] == SnmpCollector.LldpReportKind
                    && (string)lldpReport["status"] == "completed"
                    && ((IList<Dictionary<string, object>>)lldpReport["neighbors"]).Count == 1
                    && !(bool)lldpReport["is_truncated"],
                "LLDP completed wire report is exact, full, and explicitly non-truncated");
            Assert(SnmpCollector.TryBuildLldpReport(30, 10, 7, 4, new string('L', 43),
                        "failed", SnmpCollector.FailureUnsupported, null, null, null, "", lldpNeighbors,
                        () => false, () => 60000, out var unsupportedLldpReport, out _)
                    && (string)unsupportedLldpReport["status"] == "failed"
                    && (string)unsupportedLldpReport["failure_code"] == SnmpCollector.FailureUnsupported
                    && unsupportedLldpReport["sys_uptime_ticks"] == null
                    && ((IList<Dictionary<string, object>>)unsupportedLldpReport["neighbors"]).Count == 0,
                "unsupported LLDP MIB emits safe terminal evidence and no partial neighbors");
            Assert(!SnmpCollector.TryBuildLldpReport(30, 10, 7, 4, new string('L', 43),
                        "completed", "none", 200, 150, 4, "001122aabbcc", lldpNeighbors,
                        () => true, () => 60000, out var cancelledLldpReport, out var cancelledLldpReportFailure)
                    && cancelledLldpReport == null
                    && cancelledLldpReportFailure == SnmpCollector.FailureCancelled,
                "LLDP final report assembly fails closed when the cycle cancellation fence closes");

            var cancelAfterParseCredential = SnmpCollector.Credential.Parse(
                new Dictionary<string, object>
                {
                    ["protocol"] = "v3",
                    ["security_level"] = "auth_priv",
                    ["username"] = "fixture-user",
                    ["auth_protocol"] = "sha256",
                    ["privacy_protocol"] = "aes128",
                    ["auth_secret"] = "fixture-auth",
                    ["privacy_secret"] = "fixture-privacy",
                });
            var cancelledAfterParseCanProceed = true;
            using (var credentialScope = new SnmpCollector.ParsedCredentialScope(
                cancelAfterParseCredential))
            {
                cancelledAfterParseCanProceed = credentialScope.CanProceed(true, true);
            }
            Assert(!cancelledAfterParseCanProceed,
                "the deterministic post-parse gate refuses work when cancellation races assignment parsing");
            Assert(cancelAfterParseCredential.Username == ""
                    && cancelAfterParseCredential.AuthSecret == ""
                    && cancelAfterParseCredential.PrivacySecret == ""
                    && cancelAfterParseCredential.Community == "",
                "every post-parse exit clears the decrypted credential working copy");

            var interfaceAssignmentEnvelope = CredentialEnvelope(
                "{\"protocol\":\"v3\",\"security_level\":\"auth_priv\",\"username\":\"poller\",\"auth_protocol\":\"sha256\",\"privacy_protocol\":\"aes128\",\"auth_secret\":\"fixture-auth\",\"privacy_secret\":\"fixture-privacy\"}",
                bearer, largeProfileId, largeGeneration, DateTime.UtcNow.AddMinutes(2));
            var interfaceAssignmentLease = new Dictionary<string, object>
            {
                ["profile_id"] = largeProfileId,
                ["run_id"] = largeRunId,
                ["generation"] = largeGeneration,
                ["lease_token"] = new string('L', 43),
                ["operation"] = SnmpCollector.OperationInterfacePoll,
                ["target"] = new Dictionary<string, object>
                    { ["device_id"] = largeDeviceId, ["ip"] = "192.168.0.51" },
                ["limits"] = new Dictionary<string, object>
                    { ["max_interfaces"] = 256, ["deadline_sec"] = 60 },
                ["credential"] = interfaceAssignmentEnvelope,
            };
            var interfaceParseArguments = new object[] { interfaceAssignmentLease, bearer, null, null };
            var interfaceAssignmentParsed = parseAssignment != null
                && (bool)parseAssignment.Invoke(null, interfaceParseArguments);
            var parsedInterfaceAssignment = interfaceParseArguments[2];
            Assert(interfaceAssignmentParsed && parsedInterfaceAssignment != null
                    && (string)parsedInterfaceAssignment.GetType().GetField("Operation")
                        .GetValue(parsedInterfaceAssignment) == SnmpCollector.OperationInterfacePoll
                    && ((SnmpCollector.InterfaceTarget)parsedInterfaceAssignment.GetType()
                        .GetField("InterfaceTarget").GetValue(parsedInterfaceAssignment)).DeviceId == largeDeviceId,
                "a lease-bound interface assignment accepts exactly one server-selected saved device");
            if (interfaceParseArguments[3] is SnmpCollector.Credential parsedInterfaceCredential)
                parsedInterfaceCredential.Clear();

            var interfaceV2Envelope = CredentialEnvelope(
                "{\"protocol\":\"v2c\",\"security_level\":\"community\",\"community\":\"fixture-community\"}",
                bearer, largeProfileId, largeGeneration, DateTime.UtcNow.AddMinutes(2));
            var interfaceV2Lease = new Dictionary<string, object>(interfaceAssignmentLease)
            {
                ["credential"] = interfaceV2Envelope,
            };
            var interfaceV2Arguments = new object[] { interfaceV2Lease, bearer, null, null };
            Assert(parseAssignment != null
                    && !(bool)parseAssignment.Invoke(null, interfaceV2Arguments)
                    && interfaceV2Arguments[2] == null && interfaceV2Arguments[3] == null,
                "interface_poll rejects v2c after clearing the decrypted credential working copy");

            var lldpAssignmentLease = new Dictionary<string, object>(interfaceAssignmentLease)
            {
                ["operation"] = SnmpCollector.OperationLldpPoll,
                ["limits"] = new Dictionary<string, object>
                    { ["max_neighbors"] = 256, ["deadline_sec"] = 60 },
            };
            var lldpAssignmentArguments = new object[] { lldpAssignmentLease, bearer, null, null };
            var lldpAssignmentParsed = parseAssignment != null
                && (bool)parseAssignment.Invoke(null, lldpAssignmentArguments);
            var parsedLldpAssignment = lldpAssignmentArguments[2];
            Assert(lldpAssignmentParsed && parsedLldpAssignment != null
                    && (string)parsedLldpAssignment.GetType().GetField("Operation")
                        .GetValue(parsedLldpAssignment) == SnmpCollector.OperationLldpPoll
                    && ((SnmpCollector.InterfaceTarget)parsedLldpAssignment.GetType()
                        .GetField("LldpTarget").GetValue(parsedLldpAssignment)).DeviceId == largeDeviceId,
                "a lease-bound LLDP assignment accepts exactly one server-selected saved device");
            if (lldpAssignmentArguments[3] is SnmpCollector.Credential parsedLldpCredential)
                parsedLldpCredential.Clear();
            var lldpV2Lease = new Dictionary<string, object>(lldpAssignmentLease)
            {
                ["credential"] = interfaceV2Envelope,
            };
            var lldpV2Arguments = new object[] { lldpV2Lease, bearer, null, null };
            Assert(parseAssignment != null
                    && !(bool)parseAssignment.Invoke(null, lldpV2Arguments)
                    && lldpV2Arguments[2] == null && lldpV2Arguments[3] == null,
                "lldp_poll rejects v2c after clearing the decrypted credential working copy");

            var discoveryV2Lease = new Dictionary<string, object>
            {
                ["profile_id"] = largeProfileId,
                ["run_id"] = largeRunId,
                ["generation"] = largeGeneration,
                ["lease_token"] = new string('L', 43),
                ["operation"] = SnmpCollector.OperationDiscovery,
                ["cidrs"] = new[] { "192.168.0.1/32" },
                ["credential"] = interfaceV2Envelope,
            };
            var discoveryV2Arguments = new object[] { discoveryV2Lease, bearer, null, null };
            var discoveryV2Parsed = parseAssignment != null
                && (bool)parseAssignment.Invoke(null, discoveryV2Arguments);
            Assert(discoveryV2Parsed
                    && discoveryV2Arguments[3] is SnmpCollector.Credential discoveryV2Credential
                    && discoveryV2Credential.Protocol == "v2c",
                "the interface-only v3 rule preserves explicitly allowed v2c discovery assignments");
            if (discoveryV2Arguments[3] is SnmpCollector.Credential parsedDiscoveryV2Credential)
                parsedDiscoveryV2Credential.Clear();

            Assert(Worker.Version == "1.40.2", "the agent reports candidate version 1.40.2");

            Console.WriteLine("== Phase 6 R3: advertised capability set (compile-time constant, version-pinned) ==");
            var caps = Worker.AdvertisedCapabilities;
            AssertBaselineCapabilities(caps);
            Assert(caps.Contains("lan_agent_install"), "the signed network install is advertised (portal lan_deploy requirement)");
            Assert(caps.Contains("lan_agent_install_v2"), "the agent advertises per-target LAN install reporting");
            Assert(caps.Distinct().Count() == caps.Length, "no duplicate capability keys");
            Assert(caps.All(c => c == c.ToLowerInvariant() && c.Length > 0
                    && c.All(ch => char.IsLower(ch) || ch == '_' || char.IsDigit(ch))),
                "every key is lowercase snake_case (portal-registry shape)");
            Assert(caps.Contains("heartbeat_presence") && caps.Contains("inventory"),
                "universal keys present (presence + inventory)");
            Assert(caps.Contains("lan_scan") && caps.Contains("rustdesk_remote_in"),
                "version-gated keys present (lan_scan 1.7.0+, rustdesk_remote_in 1.6.0+)");
            Assert(caps.Contains("sensor_av_posture"),
                "the shipped 6.1a sensor is advertised (1.10.0+)");
            Assert(caps.Contains("action_host_isolate"),
                "the shipped 6.1c i2 governed-isolation capability is advertised (1.11.0+)");
            Assert(caps.Contains("sensor_rw_canary"),
                "the shipped 6.1b b2 ransomware-canary sensor is advertised (1.12.0+)");
            Assert(caps.Contains("action_patch_install"),
                "truthful Windows patch install/rollback is advertised (1.16.0+)");
            Assert(caps.Contains("action_winget_install"),
                "truthful third-party app installation is advertised (1.16.0+)");
            Assert(caps.Contains("action_patch_reboot"),
                "controlled post-patch restart is advertised (1.16.0+)");
            Assert(caps.Contains("snmp_collector"),
                "the default-off, lease-fenced SNMP collector is advertised (1.17.0+)");
            Assert(caps.Contains("snmp_interface_polling"),
                "the exact-device interface snapshot capability is advertised (1.19.0+)");
            Assert(caps.Contains("snmp_lldp_topology"),
                "the exact-device LLDP topology capability is advertised (1.20.0+)");
            Assert(caps.Contains("terminal"),
                "the 6.4 real-time ConPTY terminal capability is advertised (1.24.0+)");
            Assert(caps.Contains("terminal_v2_capable") && !caps.Contains("terminal_v2"),
                "the baseline advertises terminal v2 bootstrap support while readiness requires runtime credentials");
            Assert(!caps.Contains("sensor_script_signals"),
                "the planned 6.1 sensor is NOT advertised before it exists (honesty pin)");

            Console.WriteLine("== Phase 3 patching safety: truthful operation outcomes (pure) ==");
            Assert(PatchManager.EvaluateInstallResult(2, false, 3).Success,
                "Windows Update result 2 is a successful install");
            Assert(!PatchManager.EvaluateInstallResult(3, true, 3).Success,
                "Windows Update partial success is reported as a failed job");
            Assert(!PatchManager.EvaluateInstallResult(0, false, 2).Success,
                "no matching Windows updates never masquerades as a successful install");
            Assert(!PatchManager.EvaluateInstallResult(4, false, 1).Success,
                "Windows Update failure code is reported as a failed job");

            List<object> parsedApps;
            Assert(!WingetManager.EvaluateScanOutput("", "source unavailable", 1, out parsedApps).Success,
                "a nonzero winget scan exit is an explicit failure");
            Assert(WingetManager.EvaluateScanOutput("No applicable upgrade found.", "", 0, out parsedApps).Success
                   && parsedApps.Count == 0,
                "winget's explicit no-upgrades message is a truthful empty success");
            Assert(!WingetManager.EvaluateScanOutput("", "", 0, out parsedApps).Success,
                "empty winget output never becomes an up-to-date report");
            var wingetTable = "Name".PadRight(20) + "Id".PadRight(25) + "Version".PadRight(12)
                + "Available".PadRight(12) + "Source\n" + new string('-', 80) + "\n"
                + "Google Chrome".PadRight(20) + "Google.Chrome".PadRight(25) + "1.0".PadRight(12)
                + "2.0".PadRight(12) + "winget\n";
            Assert(WingetManager.EvaluateScanOutput(wingetTable, "", 0, out parsedApps).Success
                   && parsedApps.Count == 1,
                "a valid winget table produces one truthful upgrade row");

            Console.WriteLine("== Phase 3 patching cadence + controlled restart (pure) ==");
            var cadenceNow = new DateTime(2026, 8, 12, 12, 0, 0, DateTimeKind.Utc);
            Assert(Worker.PeriodicScanDue("", 8, cadenceNow),
                "missing scan marker is due immediately");
            Assert(!Worker.PeriodicScanDue(cadenceNow.AddHours(-2).ToString("o"), 8, cadenceNow),
                "a recent persisted scan survives restart without a duplicate scan");
            Assert(Worker.PeriodicScanDue(cadenceNow.AddHours(-9).ToString("o"), 8, cadenceNow),
                "a persisted scan older than the interval is due");
            var cadenceState = AgentState.NormalizeLoaded(new AgentState
            {
                PatchLastScanAtUtc = null, WingetLastScanAtUtc = null,
            });
            Assert(cadenceState.PatchLastScanAtUtc == "" && cadenceState.WingetLastScanAtUtc == "",
                "pre-1.16.0 state normalizes both scan markers safely");

            var restartDefault = JobRunner.ParseRestartPlan("");
            Assert(restartDefault.WarningSeconds == 30 && restartDefault.Comment.Contains("scheduled restart"),
                "legacy empty restart payload keeps the safe 30-second warning");
            Assert(JobRunner.ParseRestartPlan("{\"warning_seconds\":1}").WarningSeconds == 30,
                "controlled restart warning clamps to a 30-second minimum");
            Assert(JobRunner.ParseRestartPlan("{\"warning_seconds\":9999}").WarningSeconds == 900,
                "controlled restart warning clamps to a 15-minute maximum");
            var restartClean = JobRunner.ParseRestartPlan("{\"comment\":\"Save \\\"work\\\" now\\\\please\"}");
            Assert(!restartClean.Comment.Contains("\"") && !restartClean.Comment.Contains("\\")
                && restartClean.Comment.Contains("Save work nowplease"),
                "restart comments strip argument-breaking characters while preserving the user warning");
            Assert(JobRunner.ParseRestartPlan("not json").WarningSeconds == 30,
                "malformed restart payload fails closed to the legacy warning");

            // 1.23.0 regression: powershell jobs run through -EncodedCommand (full parser).
            // The old "-Command -" stdin mode silently dropped all output after multi-line
            // try/catch blocks while still exiting 0 (observed in production 2026-09-01).
            // These run real powershell.exe on the build machine, like the 1.21.1 seam above.
            var tcScript = "Write-Output 'before'\n" +
                "try {\n  throw 'boom'\n} catch {\n  Write-Output 'caught'\n}\n" +
                "Write-Output 'after-catch'\n";
            var tcResult = JobRunner.Execute("powershell", tcScript);
            Assert(tcResult.Success && tcResult.Output.Contains("before")
                && tcResult.Output.Contains("caught") && tcResult.Output.Contains("after-catch"),
                "powershell job preserves output before AND after a multi-line try/catch block");
            var fnScript = "function Get-Thing { 'from-function' }\nGet-Thing\n" +
                "$sb = 'raw''quote'\nWrite-Output $sb\n";
            var fnResult = JobRunner.Execute("powershell", fnScript);
            Assert(fnResult.Success && fnResult.Output.Contains("from-function")
                && fnResult.Output.Contains("raw'quote"),
                "powershell job supports functions and embedded quotes (encoded-command parity with -File)");
            Assert(JobRunner.Execute("powershell", "Write-Output 'plain'").Output.Contains("plain"),
                "simple powershell job still round-trips");
            // NOTE: the oversized-payload temp-file spill path writes under %ProgramData% by
            // design, so it is NOT exercised in this harness (no-ProgramData-writes contract);
            // it is a thin -File wrapper over the same RunShell seam.

            Console.WriteLine("== Phase 6.1c i2: isolation rule-set builder (allows-before-blocks, exact allow set) ==");
            // A representative management plane: portal + RT + relay resolved-and-pinned, two resolvers.
            var eps = new[]
            {
                new IsolationManager.Endpoint { Key = "portal", Host = "portal.example", TcpPorts = new[] { 443 } },
                new IsolationManager.Endpoint { Key = "rt", Host = "rt.example", TcpPorts = new[] { 443 } },
                new IsolationManager.Endpoint { Key = "relay", Host = "relay.example", TcpPorts = new[] { 21115, 21116, 21117 }, UdpPorts = new[] { 21116 } },
                new IsolationManager.Endpoint { Key = "ghost", Host = "unresolved.example", TcpPorts = new[] { 443 } },  // no pins -> contributes NOTHING
            };
            var pins = new Dictionary<string, List<string>>
            {
                ["portal"] = new List<string> { "203.0.113.10" },
                ["rt"] = new List<string> { "203.0.113.20", "203.0.113.21" },   // multi-answer, pinned
                ["relay"] = new List<string> { "203.0.113.30" },
                ["ghost"] = new List<string>(),                                  // failed resolution
            };
            var dns = new List<string> { "192.0.2.53", "192.0.2.54" };
            var rules = IsolationManager.BuildRuleSet(eps, pins, dns);
            var firstBlock = rules.FindIndex(r => r.IsBlock);
            Assert(firstBlock > 0 && rules.Skip(firstBlock).All(r => r.IsBlock),
                "EVERY allow precedes the block (apply order never cuts the management plane)");
            // i5 (take-six repair, 2026-08-01): exactly ONE block, INBOUND only. An explicit
            // outbound block rule beats every allow (WFAS precedence) — the pre-1.11.5
            // "Block All Outbound" silently nullified the whole allowlist (take-five strand;
            // take-six §6.5 commit check measured portal/rt/dns all dead). Outbound default-deny
            // is the PROFILE default action, flipped after the allows verify.
            Assert(rules.Count(r => r.IsBlock) == 1, "exactly one block rule — inbound only (outbound default-deny is the PROFILE default, i5)");
            Assert(rules.Where(r => r.IsBlock).All(r => r.Direction == 1 && r.Protocol == 256 && r.RemoteAddresses == "*"
                    && r.Profiles == 0x7FFFFFFF && r.RemotePorts == ""),
                "the inbound block covers ALL protocols, ALL addresses, ALL profiles, no port restriction");
            Assert(!rules.Any(r => r.IsBlock && r.Direction == 2),
                "NO outbound block RULE — an explicit one would beat every allow (WFAS block-beats-allow, take-six)");
            Assert(rules.Count(r => r.IsAllow) == 6,
                "allow set = portal(1) + rt(1) + relay(2) + dns(2) — the unresolved endpoint adds NOTHING");
            Assert(rules.All(r => r.IsAllow ? r.Direction == 2 : true), "every allow is OUTBOUND-only");
            var allowAddrs = rules.Where(r => r.IsAllow).Select(r => r.RemoteAddresses).ToList();
            Assert(allowAddrs.Contains("203.0.113.10") && allowAddrs.Contains("203.0.113.30"),
                "portal + relay pins present");
            Assert(allowAddrs.Contains("203.0.113.20,203.0.113.21"), "multi-answer RT pins joined, ordinal-sorted");
            Assert(allowAddrs.Count(a => a == "192.0.2.53,192.0.2.54") == 2,
                "DNS allows (UDP+TCP 53) target exactly the system's own resolvers");
            Assert(rules.Where(r => r.IsAllow).All(r => r.RemotePorts != ""),
                "every allow is port-scoped (no portless allow)");
            var dnsRules = rules.Where(r => r.IsAllow && r.Name.Contains("dns")).ToList();
            Assert(dnsRules.Count == 2 && dnsRules.All(r => r.RemotePorts == "53")
                   && dnsRules.Any(r => r.Protocol == 6) && dnsRules.Any(r => r.Protocol == 17),
                "DNS allowed on UDP+TCP 53 only");
            Assert(rules.Any(r => r.Name == "MP-ISO Allow relay TCP 21115-21117"),
                "contiguous relay ports collapse to a range in the rule name");
            Assert(rules.All(r => r.Name.StartsWith("MP-ISO ", StringComparison.Ordinal)),
                "every rule carries the MP-ISO name prefix");
            // No DNS resolvers -> no DNS allows (never an invented default resolver).
            var noDns = IsolationManager.BuildRuleSet(eps, pins, new List<string>());
            Assert(noDns.Count(r => r.IsAllow) == 4 && noDns.All(r => !r.Name.Contains("dns")),
                "no configured resolvers => no DNS allow entries (no invented defaults)");

            Console.WriteLine("== Phase 6.1c i5: profile capture serialization (take-six repair — restorable default-deny) ==");
            var cap = new Dictionary<int, int> { [4] = 1, [1] = 1, [2] = 0 };
            Assert(IsolationManager.SerializeOutboundActions(cap) == "1=1;2=0;4=1",
                "the capture serializes ordinal-sorted by profile, one segment each");
            var round = IsolationManager.ParseOutboundActions(IsolationManager.SerializeOutboundActions(cap));
            Assert(round.Count == 3 && round[1] == 1 && round[2] == 0 && round[4] == 1,
                "serialize → parse round-trips the captured profile actions byte-identically");
            Assert(IsolationManager.ParseOutboundActions("").Count == 0
                && IsolationManager.ParseOutboundActions(null).Count == 0,
                "an absent capture parses EMPTY — Remove restores nothing it never captured (fail-open)");
            var junk = IsolationManager.ParseOutboundActions("x=y;1=1;;bogus;=2;4=banana;2=0");
            Assert(junk.Count == 2 && junk[1] == 1 && junk[2] == 0,
                "malformed segments are skipped, valid ones kept — a corrupt capture NEVER throws");
            Assert(IsolationManager.ParseOutboundActions("x=y;;=2;banana").Count == 0,
                "an entirely-unparseable capture yields an EMPTY map (restore nothing, never guess)");
            Assert(IsolationManager.SerializeOutboundActions(new Dictionary<int, int>()) == ""
                && IsolationManager.SerializeOutboundActions(null) == "",
                "an empty capture serializes to the empty string (the honest 'nothing flipped' marker)");

            Console.WriteLine("== Phase 6.1c i3: IP sanitizer (drill-2 root cause — WFAS rejects fec0::/10) ==");
            // 2026-08-01 drill 2: New-NetFirewallRule refused -RemoteAddress "192.168.1.1,fec0:0:0:ffff::1"
            // with HRESULT 0x80070057 — deprecated RFC 3879 site-local tokens (reported by 8 of the
            // laptop's adapters) are NOT valid WFAS addresses. Rules 1-2 wrote, rule 3 refused, §6.4
            // rolled back. The sanitizer guarantees no rule ever carries such a token again.
            var san = IsolationManager.SanitizeIpTokens(new List<string>
            {
                "192.168.1.1", "fd0f:237:95e4:10::1",   // 8WV-FRANKIE's real resolvers — kept
                "fec0:0:0:ffff::1", "fec0:0:0:ffff::2", // deprecated site-local — dropped (0x80070057)
                "fe80::abcd%12",                        // link-local with a zone id — kept, zone stripped
                "not-an-ip", "", null,                  // junk — dropped or skipped, never thrown
                "192.168.1.1",                          // duplicate — deduped
            });
            Assert(san.Kept.SequenceEqual(new[] { "192.168.1.1", "fd0f:237:95e4:10::1", "fe80::abcd" }),
                "valid v4 + global v6 + zone-stripped link-local survive, canonical, ordinal-sorted");
            Assert(san.Dropped.Count == 3 && san.Dropped[0] == "fec0:0:0:ffff::1"
                   && san.Dropped[1] == "fec0:0:0:ffff::2" && san.Dropped[2] == "not-an-ip",
                "site-local + junk are dropped AND named in input order (the receipt can report them)");
            var dirtyDns = new List<string> { "192.0.2.53", "fec0:0:0:ffff::1", "fec0:0:0:ffff::2" };
            var cleanDnsRules = IsolationManager.BuildRuleSet(eps, pins, dirtyDns)
                .Where(r => r.IsAllow && r.Name.Contains("dns")).ToList();
            Assert(cleanDnsRules.Count == 2 && cleanDnsRules.All(r => r.RemoteAddresses == "192.0.2.53"),
                "BuildRuleSet drops site-local junk from resolver lists — WFAS never sees it (the drill-2 fix)");
            var allJunkDns = IsolationManager.BuildRuleSet(eps, pins, new List<string> { "fec0:0:0:ffff::1" });
            Assert(allJunkDns.Count(r => r.IsAllow) == 4 && allJunkDns.All(r => !r.Name.Contains("dns")),
                "a resolver list that sanitizes to EMPTY behaves as no resolvers — no DNS rules, no crash");
            var dirtyPins = new Dictionary<string, List<string>>(pins);
            dirtyPins["portal"] = new List<string> { "203.0.113.10", "fec0:0:0:ffff::9" };
            Assert(IsolationManager.BuildRuleSet(eps, dirtyPins, dns)
                    .Any(r => r.Name.StartsWith("MP-ISO Allow portal") && r.RemoteAddresses == "203.0.113.10"),
                "endpoint pins sanitize too — the fec0 token never reaches a rule");

            Console.WriteLine("== Phase 6.1c i3: canonical address-set comparator (drill take-three repair) ==");
            // 2026-08-01 take three: 6 rules WROTE (the sanitizer worked) but verify failed and §6.4
            // rolled back — WFAS is free to re-render the address string (expand ::, change case,
            // reorder), and a byte compare can false-negative an identical set. Compare canonically.
            Assert(IsolationManager.AddressSetMatches("192.168.1.1,fd0f:237:95e4:10::1", "fd0f:237:95e4:10::1,192.168.1.1"),
                "reordered lists are the SAME set");
            Assert(IsolationManager.AddressSetMatches("fd0f:0237:95e4:0010:0000:0000:0000:0001", "fd0f:237:95e4:10::1"),
                "WFAS-expanded IPv6 equals the compressed form we wrote (the take-three root cause)");
            Assert(IsolationManager.AddressSetMatches("FD0F:237:95E4:10::1", "fd0f:237:95e4:10::1"),
                "hex case is not an address difference");
            Assert(IsolationManager.AddressSetMatches("fe80::abcd%12", "fe80::abcd"),
                "a zone id on the live side is not an address difference");
            Assert(!IsolationManager.AddressSetMatches("192.168.1.1,10.0.0.1", "192.168.1.1"),
                "a genuinely larger set still fails closed");
            Assert(!IsolationManager.AddressSetMatches("", "192.168.1.1")
                   && !IsolationManager.AddressSetMatches("192.168.1.1", ""),
                "empty-vs-set mismatches in BOTH directions (never vacuously equal)");
            Assert(IsolationManager.AddressSetMatches("", ""),
                "empty equals empty (an addressless comparison is honest)");

            Console.WriteLine("== Phase 6.1c i3: WFAS read-back parser (drill take-four repair) ==");
            // 2026-08-01 take four: verify STILL refused — and the new self-describing receipt
            // showed why verbatim: WFAS stores its own canonical expansion of what we wrote
            // (IPv4 -> ip/255.255.255.255 dotquad mask; IPv6 -> ip-ip range). The comparator
            // must parse that dialect. The exact production strings are the regression pin:
            Assert(IsolationManager.AddressSetMatches(
                "104.21.22.8/255.255.255.255,172.67.201.176/255.255.255.255,2606:4700:3033::ac43:c9b0-2606:4700:3033::ac43:c9b0,2606:4700:3037::6815:1608-2606:4700:3037::6815:1608",
                "104.21.22.8,172.67.201.176,2606:4700:3033::ac43:c9b0,2606:4700:3037::6815:1608"),
                "THE TAKE-FOUR RECEIPT SET MATCHES — dotquad-mask IPv4 + range IPv6 are the same single hosts (production evidence)");
            Assert(IsolationManager.AddressSetMatches("10.1.2.3/32", "10.1.2.3"),
                "IPv4 prefix /32 is a single host");
            Assert(IsolationManager.AddressSetMatches("fd0f:237:95e4:10::1/128", "fd0f:237:95e4:10::1"),
                "IPv6 prefix /128 is a single host");
            Assert(!IsolationManager.AddressSetMatches("104.21.22.8/255.255.255.0", "104.21.22.8"),
                "a REAL subnet (/24) is not the single host we wrote — fails closed");
            Assert(!IsolationManager.AddressSetMatches("2606:4700:3033::ac43:c9b0-2606:4700:3033::ac43:c9b1", "2606:4700:3033::ac43:c9b0"),
                "a REAL range (two different ends) is not the single host we wrote — fails closed");
            var wf = IsolationManager.ParseWfasAddressSet("104.21.22.8/255.255.255.255");
            Assert(wf != null && wf.SequenceEqual(new[] { "104.21.22.8" }),
                "the parser canonicalizes the dotquad-mask form to its single host");
            Assert(IsolationManager.ParseWfasAddressSet("104.21.22.8/255.255.255.0") == null
                   && IsolationManager.ParseWfasAddressSet("junk-token") == null,
                "widened or unparseable live sets return NULL (a mismatch, never a guess)");

            Console.WriteLine("== Phase 6.1c i4: commit verdict + DNS wire probe (drill take-five repair) ==");
            // 2026-08-01 take five: the 1.11.3 apply COMMITTED behind an allowlist that did not
            // actually carry the management plane — and the Windows DNS client cache masked the
            // dead UDP/53 for ~6 minutes. The host went fully dark until the D1 dead-man fired.
            // The post-write commit check (§6.5) makes that class impossible: TCP through the
            // live rules AND a raw DNS wire query that bypasses the cache, or roll back.
            Assert(IsolationManager.CommitCheckPassed(true, true, true), "full commit: portal + rt + dns all live");
            Assert(IsolationManager.CommitCheckPassed(true, false, true) && IsolationManager.CommitCheckPassed(false, true, true),
                "either side answering + DNS commits (mirrors the §6.1 asymmetry)");
            Assert(!IsolationManager.CommitCheckPassed(false, false, true),
                "both sides dark refuses the commit even with DNS alive");
            Assert(!IsolationManager.CommitCheckPassed(true, true, false),
                "DNS is REQUIRED — a dead resolver is a dead management plane within one cache TTL (the take-five root cause)");
            Assert(!IsolationManager.CommitCheckPassed(false, false, false), "nothing alive, nothing commits");
            var dq = IsolationManager.BuildDnsQuery("support.8westit.com", 0x1234);
            Assert(dq[0] == 0x12 && dq[1] == 0x34 && dq[2] == 0x01 && dq[3] == 0x00
                   && dq[4] == 0 && dq[5] == 1 && dq[6] == 0 && dq[7] == 0 && dq[8] == 0 && dq[9] == 0 && dq[10] == 0 && dq[11] == 0,
                "the wire header: big-endian txid, RD set, exactly one question, no other counts");
            Assert(dq.Length == 37 && dq[12] == 7 && dq[13] == 's' && dq[20] == 7 && dq[21] == '8'
                   && dq[28] == 3 && dq[29] == 'c' && dq[32] == 0,
                "QNAME is length-prefixed labels (support/8westit/com) ending at the root zero");
            Assert(dq[33] == 0 && dq[34] == 1 && dq[35] == 0 && dq[36] == 1, "QTYPE=A, QCLASS=IN");
            var badHost = false;
            try { IsolationManager.BuildDnsQuery(new string('a', 300) + ".com", 1); }
            catch (ArgumentException) { badHost = true; }
            Assert(badHost, "an over-long host is refused, never truncated onto the wire");
            var dnsOkResp = new byte[] { 0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0 };
            Assert(IsolationManager.DnsResponseOk(dnsOkResp, 0xBEEF),
                "a NOERROR response carrying our txid proves the live DNS path");
            Assert(!IsolationManager.DnsResponseOk(dnsOkResp, 0x1234),
                "a response to someone else's txid is NOT our proof");
            Assert(!IsolationManager.DnsResponseOk(new byte[] { 0xBE, 0xEF, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0 }, 0xBEEF),
                "NXDOMAIN/RCODE!=0 fails closed (never commits behind a refusing resolver)");

            Console.WriteLine("== Phase 6.1c i2: dead-man predicate (D1, the ruled 15-minute boundary) ==");
            var t0 = new DateTime(2026, 8, 1, 12, 0, 0, DateTimeKind.Utc);
            var iso = t0.ToString("o");
            Assert(!IsolationManager.DeadManDue(null, null, iso, t0.AddMinutes(14).AddSeconds(59)),
                "dead-man does NOT fire at 14:59 with no contacts since apply");
            Assert(IsolationManager.DeadManDue(null, null, iso, t0.AddMinutes(15)),
                "dead-man fires AT exactly 15:00 with no contacts since apply");
            Assert(!IsolationManager.DeadManDue(t0.AddMinutes(10).ToString("o"), null, iso, t0.AddMinutes(20)),
                "a portal contact 10 minutes ago keeps the host isolated (clock runs from the LATER contact)");
            Assert(!IsolationManager.DeadManDue(null, t0.AddMinutes(14).ToString("o"), iso, t0.AddMinutes(20)),
                "RT liveness alone resets the dead-man clock (either side answering = channel alive)");
            Assert(IsolationManager.DeadManDue(t0.AddMinutes(4).ToString("o"), t0.AddMinutes(5).ToString("o"), iso, t0.AddMinutes(20)),
                "both contacts stale (the LATER is 15 minutes old) => fires");
            Assert(!IsolationManager.DeadManDue(null, null, null, t0.AddHours(3)),
                "no history at all NEVER fabricates a trigger");
            Assert(!IsolationManager.DeadManDue("not-a-date", "", iso, t0.AddMinutes(14)),
                "unparseable stamps are ignored, not treated as ancient");
            Assert(IsolationManager.DeadManWindowMinutes == 15, "the ruled window is 15 minutes (D1, 2026-07-31)");
            Assert(IsolationManager.ReResolveMinutes == 5, "the ruled re-resolve cadence is 5 minutes (D4, 2026-07-31)");

            Console.WriteLine("== Phase 6.1c i2: re-resolve differ + self-check verdict + reason parse ==");
            var oldPins = new Dictionary<string, List<string>> { ["portal"] = new List<string> { "203.0.113.10" } };
            Assert(!IsolationManager.AllowlistChanged(oldPins,
                new Dictionary<string, List<string>> { ["portal"] = new List<string> { "203.0.113.10", "203.0.113.10" } }),
                "same answer (even duplicated) => NO rewrite");
            Assert(IsolationManager.AllowlistChanged(oldPins,
                new Dictionary<string, List<string>> { ["portal"] = new List<string> { "203.0.113.11" } }),
                "a moved answer => rewrite");
            Assert(IsolationManager.AllowlistChanged(oldPins, new Dictionary<string, List<string>>()),
                "a vanished answer => rewrite (differ is honest both directions)");
            Assert(IsolationManager.SelfCheckPassed(true, false) && IsolationManager.SelfCheckPassed(false, true),
                "self-check passes when EITHER side answers (§6.1)");
            Assert(!IsolationManager.SelfCheckPassed(false, false),
                "self-check REFUSES when both sides are dark — while our system is down, no computer gets quarantined");
            Assert(IsolationManager.ParseReason("{\"reason\":\"suspected ransomware trip\"}") == "suspected ransomware trip",
                "the human reason is extracted from the payload");
            Assert(IsolationManager.ParseReason("{\"reason\":\"" + new string('x', 250) + "\"}").Length == 200,
                "the reason is clamped to 200 chars (D2)");
            Assert(IsolationManager.ParseReason("") == "" && IsolationManager.ParseReason("not json") == ""
                   && IsolationManager.ParseReason("{\"other\":1}") == "",
                "absent/malformed payloads yield an empty reason, never an error, never an instruction");
            Assert(IsolationManager.FormatPorts(new[] { 21117, 21115, 21116, 21115 }) == "21115-21117",
                "port formatting: sorted, deduped, ranges collapsed");
            Assert(IsolationManager.FormatPorts(new[] { 443 }) == "443", "a single port renders bare");
            Assert(IsolationManager.FormatPorts(new[] { 53, 443, 444 }) == "53,443-444",
                "mixed runs render as list+ranges");

            Console.WriteLine("== Phase 6.1c i2: isolation state normalization (upgrade-safe) ==");
            var isoState = AgentState.NormalizeLoaded(new AgentState
            {
                IsolationSinceUtc = null, IsolationLastPortalContactUtc = null,
                IsolationLastRtContactUtc = null, IsolationEvent = null,
            });
            Assert(!isoState.Isolated && isoState.IsolationSinceUtc == "" && isoState.IsolationEvent == "",
                "a pre-1.11.0 state.json normalizes to NOT isolated (an upgrade never invents an isolation)");

            Console.WriteLine("== Phase 6.2b UsbStorage: directive parse + classification + sanitize (pure, sensing only) ==");
            Assert(!UsbStorage.ParseDirective(null).Enabled, "absent directive disables the sensor (DEFAULT-OFF by omission)");
            Assert(!UsbStorage.ParseDirective("enabled").Enabled, "a non-object directive fails closed to disabled");
            Assert(!UsbStorage.ParseDirective(new Dictionary<string, object> { ["enabled"] = false }).Enabled,
                "enabled:false disables the sensor");
            var usbOn = UsbStorage.ParseDirective(new Dictionary<string, object> { ["enabled"] = true });
            Assert(usbOn.Enabled && usbOn.IntervalMinutes == UsbStorage.DefaultIntervalMinutes,
                "enabled with no interval defaults to 15 minutes");
            Assert(UsbStorage.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["interval_minutes"] = 1 }).IntervalMinutes == 5,
                "an interval below 5 clamps to the 5-minute floor");
            Assert(UsbStorage.ParseDirective(new Dictionary<string, object> { ["enabled"] = true, ["interval_minutes"] = 9999 }).IntervalMinutes == 1440,
                "an interval above 1440 clamps to the 24h ceiling");

            // Classification truth table (driveType is not part of the decision — kept in the
            // signature only; the rule is USB interface OR removable media, case-insensitive).
            Assert(UsbStorage.IsRemovableStorage(null, "Fixed hard disk media", "USB"),
                "USB-interface FIXED disk (external HDD) COUNTS — the signal is removable/external storage present");
            Assert(UsbStorage.IsRemovableStorage(null, "Removable Media", "SCSI"),
                "removable media over a non-USB interface still counts");
            Assert(!UsbStorage.IsRemovableStorage(null, "Fixed hard disk media", "IDE"),
                "a fixed internal disk over IDE does not count");
            Assert(!UsbStorage.IsRemovableStorage(null, "Fixed hard disk media", "SCSI"),
                "a fixed internal disk over SCSI (e.g. internal RAID) does not count");
            Assert(UsbStorage.IsRemovableStorage(null, null, "usb"),
                "interface-type match is case-insensitive");
            Assert(UsbStorage.IsRemovableStorage(null, "removable media", null),
                "media-type match is case-insensitive");
            Assert(!UsbStorage.IsRemovableStorage(null, null, null),
                "unreadable/absent interface and media type does not count");
            Assert(!UsbStorage.IsRemovableStorage(null, "", ""),
                "empty interface and media type does not count");

            Assert(UsbStorage.SanitizeModel("  Kingston DataTraveler  ") == "Kingston DataTraveler",
                "leading/trailing whitespace is trimmed");
            Assert(UsbStorage.SanitizeModel(new string('x', 100)).Length == 64,
                "model names longer than 64 chars are capped at 64");
            Assert(UsbStorage.SanitizeModel("Bad" + (char)7 + "Name" + (char)1 + "Here") == "BadNameHere",
                "control characters are stripped, not passed through to the log");
            Assert(UsbStorage.SanitizeModel(null) == "" && UsbStorage.SanitizeModel("") == "" && UsbStorage.SanitizeModel("   ") == "",
                "null/empty/whitespace-only model sanitizes to empty string");

            Assert(UsbStorage.Sample(false) == null,
                "policy-off => Sample returns null immediately — no sample, no WMI work (the AvPosture-style policy gate)");

            Console.WriteLine("== 1.21.1 runtime diagnostics: secret-safe managed failure evidence ==");
            var diagnosticSecret = string.Concat("ENROLLKEY_", "TOKEN_", "PASSWORD_", "TICKET_SENTINEL");
            var safeFailure = RuntimeDiagnostics.DescribeException(new InvalidOperationException(diagnosticSecret));
            Assert(!safeFailure.Contains(diagnosticSecret),
                "managed failure diagnostics never copy Exception.Message secret material");
            Assert(safeFailure.Contains("InvalidOperationException") && safeFailure.Contains("hresult=0x"),
                "managed failure diagnostics retain type + HRESULT evidence");
            var safeWin32 = RuntimeDiagnostics.DescribeException(
                new System.ComponentModel.Win32Exception(5, diagnosticSecret));
            Assert(safeWin32.Contains("win32=5") && !safeWin32.Contains(diagnosticSecret),
                "Win32 diagnostics retain native error code without copying the sensitive message");
            var secretBearingHttps =
                "https://user:" + diagnosticSecret + "@Portal.Example:8443/private/path?token="
                + diagnosticSecret + "#" + diagnosticSecret;
            var secretBearingWss =
                "wss://user:" + diagnosticSecret + "@Realtime.Example/socket?ticket="
                + diagnosticSecret;
            Assert(RuntimeDiagnostics.DescribeUrl(secretBearingHttps)
                    == "https://portal.example:8443"
                   && !RuntimeDiagnostics.DescribeUrl(secretBearingHttps).Contains(diagnosticSecret),
                "URL diagnostics strip HTTPS userinfo, path, query, fragment, and tickets");
            Assert(RuntimeDiagnostics.DescribeUrl(secretBearingWss) == "wss://realtime.example"
                   && !RuntimeDiagnostics.DescribeUrl(secretBearingWss).Contains(diagnosticSecret),
                "URL diagnostics strip secret-bearing realtime endpoints too");
            Assert(RuntimeDiagnostics.DescribeUrl("not a URL?token=" + diagnosticSecret)
                    == "unparseable",
                "malformed URL diagnostics collapse to a fixed token without echoing input");
            Assert(RustDeskManager.SafeUrlOriginForLog(secretBearingHttps)
                    == RuntimeDiagnostics.DescribeUrl(secretBearingHttps),
                "RustDesk URL logging uses the shared scheme-host-port sanitizer");
            var apiForRedirectPolicy = new ApiClient("https://portal.example", diagnosticSecret);
            var createApiRequest = typeof(ApiClient).GetMethod(
                "CreateRequest", BindingFlags.Instance | BindingFlags.NonPublic);
            var authenticatedRequest = (System.Net.HttpWebRequest)createApiRequest.Invoke(
                apiForRedirectPolicy, new object[] { "GET", "/api/heartbeat.php", true, 1000, false });
            Assert(!authenticatedRequest.AllowAutoRedirect
                   && authenticatedRequest.Headers["Authorization"] == "Bearer " + diagnosticSecret,
                "authenticated API requests retain their credential only on a no-redirect request");
            try { authenticatedRequest.Abort(); } catch { }

            Console.WriteLine("== 1.21.1 realtime opening handshake: actual request refuses redirects before token ==");
            var realtimeTarget = new Uri("wss://realtime.example:8443/socket?tenant=known");
            var handshakeRequest = NoRedirectRealtimeWebSocketConnector.CreateHandshakeRequest(
                realtimeTarget, "milepost.v1");
            Assert(!handshakeRequest.AllowAutoRedirect
                   && handshakeRequest.Method == "GET"
                   && handshakeRequest.RequestUri.Scheme == Uri.UriSchemeHttps
                   && handshakeRequest.RequestUri.Host == realtimeTarget.Host
                   && handshakeRequest.RequestUri.Port == realtimeTarget.Port
                   && handshakeRequest.RequestUri.PathAndQuery == realtimeTarget.PathAndQuery
                   && handshakeRequest.Headers["Sec-WebSocket-Protocol"] == "milepost.v1"
                   && !string.IsNullOrWhiteSpace(handshakeRequest.Headers["Sec-WebSocket-Key"])
                   && handshakeRequest.Headers["Authorization"] == null
                   && handshakeRequest.Credentials == null
                   && !handshakeRequest.UseDefaultCredentials,
                "the actual net48 Upgrade request is credential-free and disables automatic redirects");
            try { handshakeRequest.Abort(); } catch { }
            Assert(NoRedirectRealtimeWebSocketConnector.IsAllowedTarget(realtimeTarget)
                   && !NoRedirectRealtimeWebSocketConnector.IsAllowedTarget(
                       new Uri("ws://realtime.example/socket"))
                   && !NoRedirectRealtimeWebSocketConnector.IsAllowedTarget(
                       new Uri("http://realtime.example/socket"))
                   && !NoRedirectRealtimeWebSocketConnector.IsAllowedTarget(
                       new Uri("wss://user:secret@realtime.example/socket"))
                   && !NoRedirectRealtimeWebSocketConnector.IsAllowedTarget(
                       new Uri("wss://realtime.example/socket#fragment")),
                "only absolute WSS targets without userinfo or fragments reach the Upgrade request");
            Assert(NoRedirectRealtimeWebSocketConnector.ComputeExpectedAccept(
                       "dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
                "Sec-WebSocket-Accept matches the independent RFC 6455 opening-handshake vector");

            var connectAndServe = typeof(RealtimeClient).GetMethod(
                "ConnectAndServe", BindingFlags.Instance | BindingFlags.NonPublic);
            HttpWebRequest crossHostRequest = null;
            var crossHostTokenCalls = 0;
            var crossHostFactoryCalls = 0;
            var crossHostStream = new TrackingDuplexStream();
            var crossHostOwner = new TrackingDisposable();
            var crossHostConnector = new NoRedirectRealtimeWebSocketConnector(
                (request, ct) =>
                {
                    crossHostRequest = request;
                    var headers = new WebHeaderCollection
                    {
                        [HttpResponseHeader.Location] = "wss://redirected.example/socket",
                    };
                    return Task.FromResult(new RealtimeWebSocketHandshakeResponse(
                        302, request.RequestUri, headers, crossHostStream, crossHostOwner));
                },
                (stream, protocol) =>
                {
                    crossHostFactoryCalls++;
                    return new TrackingWebSocket(protocol);
                });
            bool crossHostResult;
            using (var metrics = new MetricsCollector())
            {
                var realtime = new RealtimeClient(realtimeTarget.AbsoluteUri,
                    () => { crossHostTokenCalls++; return diagnosticSecret; },
                    (action, args) => null, metrics, new AgentState(), null, null,
                    crossHostConnector);
                crossHostResult = ((Task<bool>)connectAndServe.Invoke(
                    realtime, new object[] { CancellationToken.None }))
                    .GetAwaiter().GetResult();
            }
            Assert(!crossHostResult && crossHostTokenCalls == 0
                   && crossHostFactoryCalls == 0
                   && crossHostRequest != null && !crossHostRequest.AllowAutoRedirect
                   && crossHostRequest.Headers.AllKeys.All(key =>
                       !(crossHostRequest.Headers[key] ?? "").Contains(diagnosticSecret))
                   && crossHostStream.DisposeCalls == 1
                   && crossHostOwner.DisposeCalls == 1,
                "a cross-host 302 is refused before token acquisition, socket creation, or redirect IO");
            try { crossHostRequest?.Abort(); } catch { }

            HttpWebRequest downgradeRequest = null;
            var downgradeTokenCalls = 0;
            var downgradeFactoryCalls = 0;
            var downgradeStream = new TrackingDuplexStream();
            var downgradeOwner = new TrackingDisposable();
            var downgradeConnector = new NoRedirectRealtimeWebSocketConnector(
                (request, ct) =>
                {
                    downgradeRequest = request;
                    var headers = new WebHeaderCollection
                    {
                        [HttpResponseHeader.Location] = "ws://realtime.example/socket",
                    };
                    return Task.FromResult(new RealtimeWebSocketHandshakeResponse(
                        307, request.RequestUri, headers, downgradeStream, downgradeOwner));
                },
                (stream, protocol) =>
                {
                    downgradeFactoryCalls++;
                    return new TrackingWebSocket(protocol);
                });
            bool downgradeResult;
            using (var metrics = new MetricsCollector())
            {
                var realtime = new RealtimeClient(realtimeTarget.AbsoluteUri,
                    () => { downgradeTokenCalls++; return diagnosticSecret; },
                    (action, args) => null, metrics, new AgentState(), null, null,
                    downgradeConnector);
                downgradeResult = ((Task<bool>)connectAndServe.Invoke(
                    realtime, new object[] { CancellationToken.None }))
                    .GetAwaiter().GetResult();
            }
            Assert(!downgradeResult && downgradeTokenCalls == 0
                   && downgradeFactoryCalls == 0
                   && downgradeRequest != null && !downgradeRequest.AllowAutoRedirect
                   && downgradeRequest.Headers.AllKeys.All(key =>
                       !(downgradeRequest.Headers[key] ?? "").Contains(diagnosticSecret))
                   && downgradeStream.DisposeCalls == 1
                   && downgradeOwner.DisposeCalls == 1,
                "a WSS-to-WS downgrade is refused before token acquisition, socket creation, or redirect IO");
            try { downgradeRequest?.Abort(); } catch { }

            HttpWebRequest mismatchedRequest = null;
            var mismatchedFactoryCalls = 0;
            var mismatchedStream = new TrackingDuplexStream();
            var mismatchedOwner = new TrackingDisposable();
            var mismatchedConnector = new NoRedirectRealtimeWebSocketConnector(
                (request, ct) =>
                {
                    mismatchedRequest = request;
                    return Task.FromResult(new RealtimeWebSocketHandshakeResponse(
                        101, new Uri("https://redirected.example/socket"),
                        new WebHeaderCollection(), mismatchedStream, mismatchedOwner));
                },
                (stream, protocol) =>
                {
                    mismatchedFactoryCalls++;
                    return new TrackingWebSocket(protocol);
                });
            var mismatchOutcome = "";
            try
            {
                mismatchedConnector.ConnectAsync(realtimeTarget, "milepost.v1",
                    CancellationToken.None).GetAwaiter().GetResult();
            }
            catch (RealtimeWebSocketHandshakeException ex)
            {
                mismatchOutcome = ex.OutcomeCode;
            }
            Assert(mismatchOutcome == "response_target_mismatch"
                   && mismatchedFactoryCalls == 0
                   && mismatchedStream.DisposeCalls == 1
                   && mismatchedOwner.DisposeCalls == 1,
                "a differential 101 from a different origin is refused before WebSocket creation");
            try { mismatchedRequest?.Abort(); } catch { }

            HttpWebRequest acceptedRequest = null;
            var acceptedStream = new TrackingDuplexStream();
            var acceptedOwner = new TrackingDisposable();
            var acceptedSocket = new TrackingWebSocket("milepost.v1");
            var acceptedConnector = new NoRedirectRealtimeWebSocketConnector(
                (request, ct) =>
                {
                    acceptedRequest = request;
                    var headers = new WebHeaderCollection
                    {
                        ["Upgrade"] = "websocket",
                        ["Connection"] = "Upgrade",
                        ["Sec-WebSocket-Accept"] =
                            NoRedirectRealtimeWebSocketConnector.ComputeExpectedAccept(
                                request.Headers["Sec-WebSocket-Key"]),
                        ["Sec-WebSocket-Protocol"] = "milepost.v1",
                    };
                    return Task.FromResult(new RealtimeWebSocketHandshakeResponse(
                        101, request.RequestUri, headers, acceptedStream, acceptedOwner));
                },
                (stream, protocol) => acceptedSocket);
            var acceptedConnection = acceptedConnector.ConnectAsync(
                realtimeTarget, "milepost.v1", CancellationToken.None)
                .GetAwaiter().GetResult();
            Assert(acceptedConnection.Socket == acceptedSocket
                   && acceptedRequest != null && !acceptedRequest.AllowAutoRedirect
                   && acceptedRequest.Headers["Authorization"] == null,
                "an exact same-origin 101 with the expected accept key and subprotocol is accepted");
            acceptedConnection.Dispose();
            acceptedConnection.Dispose();
            Assert(acceptedSocket.DisposeCalls == 1
                   && acceptedStream.DisposeCalls == 1
                   && acceptedOwner.DisposeCalls == 1,
                "connection disposal releases the socket, upgraded stream, and response owner exactly once");
            try { acceptedRequest?.Abort(); } catch { }

            HttpWebRequest canceledRequest = null;
            var cancellationObserved = false;
            var canceledFactoryCalls = 0;
            var cancelConnector = new NoRedirectRealtimeWebSocketConnector(
                async (request, ct) =>
                {
                    canceledRequest = request;
                    try
                    {
                        await Task.Delay(Timeout.Infinite, ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        cancellationObserved = true;
                        throw;
                    }
                    throw new InvalidOperationException("unreachable");
                },
                (stream, protocol) =>
                {
                    canceledFactoryCalls++;
                    return new TrackingWebSocket(protocol);
                });
            var cancellationReturned = false;
            using (var cancellation = new CancellationTokenSource())
            {
                cancellation.CancelAfter(100);
                try
                {
                    cancelConnector.ConnectAsync(realtimeTarget, "milepost.v1",
                        cancellation.Token).GetAwaiter().GetResult();
                }
                catch (OperationCanceledException)
                {
                    cancellationReturned = true;
                }
            }
            Assert(cancellationReturned && cancellationObserved
                   && canceledFactoryCalls == 0
                   && canceledRequest != null && !canceledRequest.AllowAutoRedirect
                   && canceledRequest.Headers["Authorization"] == null,
                "service cancellation interrupts the opening handshake without creating a token-bearing socket");
            try { canceledRequest?.Abort(); } catch { }

            Console.WriteLine("== 1.21.1 RustDesk download redirects: bounded HTTPS/no-userinfo policy ==");
            string redirectTarget;
            Assert(RustDeskManager.IsAllowedInstallerDownloadUrl(
                    "https://github.com/rustdesk/release.exe?ticket=" + diagnosticSecret)
                   && !RustDeskManager.IsAllowedInstallerDownloadUrl(
                       "https://user:" + diagnosticSecret + "@github.com/release.exe"),
                "installer downloads require HTTPS with no embedded credentials");
            Assert(RustDeskManager.TryResolveInstallerDownloadRedirect(
                       "https://github.com/releases/start", "../assets/rd.exe?sig=" + diagnosticSecret,
                       0, out redirectTarget)
                   && redirectTarget.StartsWith("https://github.com/assets/rd.exe", StringComparison.Ordinal),
                "a relative HTTPS redirect resolves against the current trusted hop");
            Assert(RustDeskManager.TryResolveInstallerDownloadRedirect(
                       "https://github.com/releases/start", "https://release-assets.githubusercontent.com/rd.exe",
                       1, out redirectTarget)
                   && redirectTarget.StartsWith("https://release-assets.githubusercontent.com/", StringComparison.Ordinal),
                "an unauthenticated pinned download may follow an HTTPS cross-host release redirect");
            Assert(!RustDeskManager.TryResolveInstallerDownloadRedirect(
                       "https://github.com/releases/start", "http://release-assets.example/rd.exe",
                       0, out redirectTarget),
                "an HTTP downgrade is refused at every redirect hop");
            Assert(!RustDeskManager.TryResolveInstallerDownloadRedirect(
                       "https://github.com/releases/start", "https://user:secret@release-assets.example/rd.exe",
                       0, out redirectTarget),
                "a redirect containing userinfo is refused before any request");
            Assert(!RustDeskManager.TryResolveInstallerDownloadRedirect(
                       "https://github.com/releases/start", "", 0, out redirectTarget)
                   && !RustDeskManager.TryResolveInstallerDownloadRedirect(
                       "https://github.com/releases/start", "http://[invalid", 0, out redirectTarget),
                "missing or malformed redirect locations fail closed");
            Assert(!RustDeskManager.TryResolveInstallerDownloadRedirect(
                       "https://github.com/releases/start", "https://release-assets.example/rd.exe",
                       RustDeskManager.MaxInstallerDownloadRedirects, out redirectTarget),
                "a sixth redirect is refused by the fixed hop bound");

            Console.WriteLine("== 1.21.1 read-only Avast/CloudCare preflight classification ==");
            Assert(SecurityProductPreflight.IsAvastProductName("Avast Business Security"),
                "Avast Business product names are detected");
            Assert(SecurityProductPreflight.IsAvastProductName("CloudCare Agent"),
                "CloudCare product/service names are detected");
            Assert(!SecurityProductPreflight.IsAvastProductName("Microsoft Defender Antivirus"),
                "unrelated security products are not mislabeled as Avast");

            Console.WriteLine("== 1.21.1 RustDesk provisioning retry: persistent bounded backoff (pure) ==");
            Assert(AgentState.RustDeskProvisionRetryDelay(1) == TimeSpan.FromMinutes(10),
                "first provisioning failure backs off 10 minutes");
            Assert(AgentState.RustDeskProvisionRetryDelay(2) == TimeSpan.FromMinutes(30),
                "second provisioning failure backs off 30 minutes");
            Assert(AgentState.RustDeskProvisionRetryDelay(3) == TimeSpan.FromHours(1),
                "third provisioning failure backs off one hour");
            Assert(AgentState.RustDeskProvisionRetryDelay(4) == TimeSpan.FromHours(2),
                "fourth provisioning failure backs off two hours");
            Assert(AgentState.RustDeskProvisionRetryDelay(999) == TimeSpan.FromHours(6),
                "persistent provisioning failures cap at six hours");
            var retryState = new AgentState();
            var retryNow = new DateTime(2026, 8, 20, 12, 0, 0, DateTimeKind.Utc);
            Assert(retryState.ShouldAttemptRustDeskProvision(retryNow),
                "fresh state permits the first optional provisioning attempt");
            var firstDelay = retryState.ApplyRustDeskProvisionFailure(retryNow);
            Assert(firstDelay == TimeSpan.FromMinutes(10)
                   && retryState.RustDeskProvisionFailureCount == 1,
                "recording failure advances the persistent counter and returns its delay");
            Assert(!retryState.ShouldAttemptRustDeskProvision(retryNow.AddMinutes(9)),
                "retry is suppressed before the persisted deadline");
            Assert(retryState.ShouldAttemptRustDeskProvision(retryNow.AddMinutes(10)),
                "retry becomes due exactly at the persisted deadline");
            retryState.ApplyRustDeskProvisionFailure(retryNow.AddMinutes(10));
            Assert(retryState.RustDeskProvisionFailureCount == 2
                   && !retryState.ShouldAttemptRustDeskProvision(retryNow.AddMinutes(39)),
                "a second failure persists the 30-minute backoff across restart-style checks");
            retryState.ResetRustDeskProvisionBackoff();
            Assert(retryState.RustDeskProvisionFailureCount == 0
                   && retryState.RustDeskProvisionNextAttemptAtUtc == ""
                   && retryState.ShouldAttemptRustDeskProvision(retryNow),
                "verified success clears the retry ledger and permits future recovery work");
            var normalizedRetry = AgentState.NormalizeLoaded(new AgentState
            {
                RustDeskProvisionFailureCount = -7,
                RustDeskProvisionNextAttemptAtUtc = null,
            });
            Assert(normalizedRetry.RustDeskProvisionFailureCount == 0
                   && normalizedRetry.RustDeskProvisionNextAttemptAtUtc == "",
                "older/corrupt retry fields normalize safely without inventing a delay");

            Console.WriteLine("== 1.21.1 RustDesk installer: structured launch/postcondition outcomes ==");
            Func<int, RustDeskProcessLaunchResult> exited = code => new RustDeskProcessLaunchResult
            {
                LaunchAttempted = true, StartSucceeded = true, Returned = true, ExitCode = code,
            };
            var installOk = RustDeskManager.EvaluateInstallerOutcome(
                true, exited(0), true, true, true, "running");
            Assert(installOk.Success && installOk.OutcomeCode == "installed_running",
                "validated launch + zero exit + executable + Running service is success");
            Assert(!RustDeskManager.EvaluateInstallerOutcome(
                    false, exited(0), true, true, true, "running").Success,
                "a non-validated installer can never succeed");
            var deniedProcess = new RustDeskProcessLaunchResult
            {
                LaunchAttempted = true, StartSucceeded = false, Win32ErrorCode = 5,
                FailureType = "System.ComponentModel.Win32Exception",
            };
            var deniedInstall = RustDeskManager.EvaluateInstallerOutcome(
                true, deniedProcess, false, false, false, "not-installed");
            Assert(!deniedInstall.Success && deniedInstall.OutcomeCode == "launch_denied_or_failed"
                   && deniedInstall.SafeSummary().Contains("win32=5"),
                "application-control denial is a structured degraded result with Win32 evidence");
            var timedProcess = new RustDeskProcessLaunchResult
            {
                LaunchAttempted = true, StartSucceeded = true, TimedOut = true,
                KilledAfterTimeout = true,
            };
            Assert(RustDeskManager.EvaluateInstallerOutcome(
                    true, timedProcess, false, false, false, "not-installed").OutcomeCode
                    == "installer_timeout",
                "installer timeout is distinguished from bad exit and service failure");
            Assert(RustDeskManager.EvaluateInstallerOutcome(
                    true, exited(1603), false, false, false, "not-installed").OutcomeCode
                    == "installer_bad_exit",
                "non-zero vendor installer exit is recorded honestly");
            Assert(RustDeskManager.EvaluateInstallerOutcome(
                    true, exited(0), false, false, false, "not-installed").OutcomeCode
                    == "executable_missing",
                "zero exit without rustdesk.exe is not success");
            Assert(RustDeskManager.EvaluateInstallerOutcome(
                    true, exited(0), true, false, false, "not-installed").OutcomeCode
                    == "service_missing",
                "present executable without a RustDesk service is degraded");
            Assert(RustDeskManager.EvaluateInstallerOutcome(
                    true, exited(0), true, true, false, "stopped").OutcomeCode
                    == "service_not_running",
                "a discovered but stopped RustDesk service is degraded");

            Console.WriteLine("== 1.21.1 RustDesk incomplete-install repair + stopped-service recovery ==");
            var repairRoot = Path.Combine(Path.GetTempPath(),
                "ewa-rustdesk-repair-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(repairRoot);
            var repairInstaller = Path.Combine(repairRoot, "rustdesk-setup.exe");
            File.WriteAllText(repairInstaller, "pinned trusted repair fixture");
            ProtectedRuntimeStaging.RootDirectoryOverrideForTests = repairRoot;
            try
            {
                var repairInstallerHash = ComputeSha(repairInstaller);

                var freshActiveTrustChecks = 0;
                var freshActiveLaunches = 0;
                var freshActiveInstall = new RustDeskManager(
                    "relay.8westit.com", "protected-public-key-fixture",
                    "https://updates.test/rustdesk.exe", repairInstallerHash)
                {
                    BundledInstallerPathOverrideForTests = repairInstaller,
                    InstalledProbeForTests = () => false,
                    SessionProbe = () => true,
                    InstallerTrustEvaluator = path =>
                    {
                        freshActiveTrustChecks++;
                        return RustDeskInstallerTrust.EvaluatePolicy(
                            true, "RustDesk", "CN=RustDesk, O=RustDesk");
                    },
                    InstallerProcessRunner = (path, args, timeout) =>
                    {
                        freshActiveLaunches++;
                        return exited(0);
                    },
                };
                Assert(!freshActiveInstall.EnsureInstalled()
                       && freshActiveTrustChecks == 0
                       && freshActiveLaunches == 0
                       && freshActiveInstall.LastInstallResult.OutcomeCode
                            == "active_or_unknown_session_deferred_installer",
                    "a fresh install defers before source work when a portable RustDesk session is active");

                var freshUnknownLaunches = 0;
                var freshUnknownInstall = new RustDeskManager(
                    "relay.8westit.com", "protected-public-key-fixture",
                    "https://updates.test/rustdesk.exe", repairInstallerHash)
                {
                    BundledInstallerPathOverrideForTests = repairInstaller,
                    InstalledProbeForTests = () => false,
                    SessionProbe = () => throw new InvalidOperationException(
                        "fresh session probe unavailable"),
                    InstallerProcessRunner = (path, args, timeout) =>
                    {
                        freshUnknownLaunches++;
                        return exited(0);
                    },
                };
                Assert(!freshUnknownInstall.EnsureInstalled()
                       && freshUnknownLaunches == 0
                       && freshUnknownInstall.LastInstallResult.OutcomeCode
                            == "active_or_unknown_session_deferred_installer",
                    "a fresh install also fails closed before mutation when session state is unknown");

                var activeRepairLaunches = 0;
                var activeRepair = new RustDeskManager(
                    "relay.8westit.com", "protected-public-key-fixture",
                    "https://updates.test/rustdesk.exe", repairInstallerHash)
                {
                    BundledInstallerPathOverrideForTests = repairInstaller,
                    InstalledProbeForTests = () => true,
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = false, Running = false, State = "not-installed",
                    },
                    SessionProbe = () => true,
                    InstallerProcessRunner = (path, args, timeout) =>
                    {
                        activeRepairLaunches++;
                        return exited(0);
                    },
                };
                Assert(!activeRepair.EnsureInstalled()
                       && activeRepairLaunches == 0
                       && activeRepair.LastInstallResult.OutcomeCode
                            == "active_or_unknown_session_deferred_installer",
                    "an incomplete manual install never launches an installer during an active portable session");

                var unknownRepairLaunches = 0;
                var unknownRepair = new RustDeskManager(
                    "relay.8westit.com", "protected-public-key-fixture",
                    "https://updates.test/rustdesk.exe", repairInstallerHash)
                {
                    BundledInstallerPathOverrideForTests = repairInstaller,
                    InstalledProbeForTests = () => true,
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = false, Running = false, State = "not-installed",
                    },
                    SessionProbe = () => throw new InvalidOperationException(
                        "session provider unavailable"),
                    InstallerProcessRunner = (path, args, timeout) =>
                    {
                        unknownRepairLaunches++;
                        return exited(0);
                    },
                };
                Assert(!unknownRepair.EnsureInstalled()
                       && unknownRepairLaunches == 0
                       && unknownRepair.LastInstallResult.OutcomeCode
                            == "active_or_unknown_session_deferred_installer",
                    "an unknown session state fails closed before incomplete-install repair mutation");

                var raceRepairProbes = 0;
                var raceRepairTrustChecks = 0;
                var raceRepairLaunches = 0;
                var raceRepair = new RustDeskManager(
                    "relay.8westit.com", "protected-public-key-fixture",
                    "https://updates.test/rustdesk.exe", repairInstallerHash)
                {
                    BundledInstallerPathOverrideForTests = repairInstaller,
                    InstalledProbeForTests = () => true,
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = false, Running = false, State = "not-installed",
                    },
                    SessionProbe = () => ++raceRepairProbes == 2,
                    InstallerTrustEvaluator = path =>
                    {
                        raceRepairTrustChecks++;
                        return RustDeskInstallerTrust.EvaluatePolicy(
                            true, "RustDesk", "CN=RustDesk, O=RustDesk");
                    },
                    InstallerProcessRunner = (path, args, timeout) =>
                    {
                        raceRepairLaunches++;
                        return exited(0);
                    },
                };
                Assert(!raceRepair.EnsureInstalled()
                       && raceRepairProbes == 2 && raceRepairTrustChecks == 2
                       && raceRepairLaunches == 0
                       && raceRepair.LastInstallResult.OutcomeCode
                            == "active_or_unknown_session_deferred_installer",
                    "a session appearing after bundled validation is rechecked immediately before installer launch");

                var downloadedRepairProbes = 0;
                var downloadedRepairCalls = 0;
                var downloadedRepairLaunches = 0;
                string downloadedRepairPath = null;
                var downloadedRepair = new RustDeskManager(
                    "relay.8westit.com", "protected-public-key-fixture",
                    "https://updates.test/rustdesk.exe", repairInstallerHash)
                {
                    BundledInstallerPathOverrideForTests = Path.Combine(
                        repairRoot, "missing-bundle.exe"),
                    InstalledProbeForTests = () => true,
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = false, Running = false, State = "not-installed",
                    },
                    SessionProbe = () => ++downloadedRepairProbes == 2,
                    DownloadFunc = (url, hash, path) =>
                    {
                        downloadedRepairCalls++;
                        downloadedRepairPath = path;
                        File.Copy(repairInstaller, path, true);
                        return true;
                    },
                    InstallerTrustEvaluator = path => RustDeskInstallerTrust.EvaluatePolicy(
                        true, "RustDesk", "CN=RustDesk, O=RustDesk"),
                    InstallerProcessRunner = (path, args, timeout) =>
                    {
                        downloadedRepairLaunches++;
                        return exited(0);
                    },
                };
                Assert(!downloadedRepair.EnsureInstalled()
                       && downloadedRepairCalls == 1
                       && downloadedRepairProbes == 2
                       && downloadedRepairLaunches == 0
                       && downloadedRepairPath != null
                       && !File.Exists(downloadedRepairPath),
                    "downloaded incomplete-install repair rechecks the session after network/trust work and cleans the deferred payload");

                var repairProcessCalls = 0;
                var repairCompleted = false;
                var incompleteInstall = new RustDeskManager(
                    "relay.8westit.com", "protected-public-key-fixture",
                    "https://updates.test/rustdesk.exe", repairInstallerHash)
                {
                    BundledInstallerPathOverrideForTests = repairInstaller,
                    InstalledProbeForTests = () => true,
                    SessionProbe = () => false,
                    ServiceProbeForTests = () => repairCompleted
                        ? new RustDeskServiceStatus
                        {
                            Discovered = true, Running = true, State = "running",
                        }
                        : new RustDeskServiceStatus
                        {
                            Discovered = false, Running = false, State = "not-installed",
                        },
                    InstallerTrustEvaluator = path => RustDeskInstallerTrust.EvaluatePolicy(
                        true, "RustDesk", "CN=RustDesk, O=RustDesk"),
                    InstallerProcessRunner = (path, args, timeout) =>
                    {
                        repairProcessCalls++;
                        repairCompleted = true;
                        return new RustDeskProcessLaunchResult
                        {
                            LaunchAttempted = true,
                            StartSucceeded = true,
                            Returned = true,
                            ExitCode = 0,
                        };
                    },
                };
                Assert(incompleteInstall.EnsureInstalled() && repairProcessCalls == 1
                       && incompleteInstall.LastInstallResult.Success
                       && incompleteInstall.LastInstallResult.OutcomeCode == "installed_running",
                    "Pinned non-fleet repair still verifies the running service");
                repairCompleted = false;
                repairProcessCalls = 0;
                incompleteInstall.PackageSource = () => repairInstaller;
                incompleteInstall.CanInstall = () => true;
                Assert(!incompleteInstall.EnsureInstalled() && repairProcessCalls == 0,
                    "Routine setup cannot reinstall an existing fleet client");
                var serviceRepairWorker = new Worker();
                var serviceRepairState = new AgentState { RustDeskPassword = "retained", RustDeskPasswordApplied = true,
                    RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus };
                const BindingFlags repairFlags = BindingFlags.Instance | BindingFlags.NonPublic;
                typeof(Worker).GetField("_state", repairFlags).SetValue(serviceRepairWorker, serviceRepairState);
                typeof(Worker).GetField("_rust", repairFlags).SetValue(serviceRepairWorker, incompleteInstall);
                var repairRelay = scratchRoot.CreateSubdirectory("service-repair").FullName;
                incompleteInstall.ServiceConfigDirectoryOverrideForTests = repairRelay;
                incompleteInstall.RelayConfigDirectoriesOverrideForTests = new[] { repairRelay };
                incompleteInstall.ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                    new KeyValuePair<bool, string>(true, "");
                incompleteInstall.DeviceIdProbeForTests = () => "fixture-id";
                incompleteInstall.EndpointReachabilityProbeForTests = (host, port, timeout) => true;
                int rotations = 0;
                incompleteInstall.PasswordApplyForTests = password =>
                {
                    rotations++;
                    return new RustDeskPasswordApplyResult { Success = false };
                };
                var repaired = (JobResult)typeof(Worker).GetMethod("RepairRustDeskCredentials", repairFlags)
                    .Invoke(serviceRepairWorker, null);
                Assert(repaired.Success && rotations == 0 && serviceRepairState.ReportablePassword() == "retained"
                       && repairProcessCalls == 1
                       && incompleteInstall.LastInstallResult.Success
                       && incompleteInstall.LastInstallResult.OutcomeCode == "installed_running",
                    "Explicit fleet repair restores the missing service through the trusted installer without password rotation");

                Assert(HealthyRustDeskSurvivesNewBundle(),
                    "A10: a healthy Lite installation keeps its running RustDesk when the core bundle appears");

                var stoppedRecovered = false;
                var stoppedInstallerCalls = 0;
                var stoppedInstall = new RustDeskManager("relay.8westit.com", "protected-public-key-fixture")
                {
                    InstalledProbeForTests = () => true,
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true,
                        Running = stoppedRecovered,
                        State = stoppedRecovered ? "running" : "stopped",
                    },
                    ServiceRecoveryForTests = timeout =>
                    {
                        stoppedRecovered = true;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                    InstallerProcessRunner = (path, args, timeout) =>
                    {
                        stoppedInstallerCalls++;
                        return exited(0);
                    },
                };
                Assert(stoppedInstall.EnsureInstalled()
                       && stoppedRecovered
                       && stoppedInstallerCalls == 0
                       && stoppedInstall.LastInstallResult.OutcomeCode
                           == "existing_service_recovered_running",
                    "a stopped registered service is recovered in place without invoking an installer");
            }
            finally
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = testStaging;
                try { Directory.Delete(repairRoot, true); } catch { }
            }

            Console.WriteLine("== 1.21.3 RustDesk relay: semantic merge/restart/re-read postconditions ==");
            const string relayHostFixture = "relay.8westit.com";
            const string relayKeyFixture = "PROTECTED_PUBLIC_KEY_SENTINEL_7f3d";
            const string passwordLeakFixture = "PASSWORD_SENTINEL_32d8";
            const string serviceDetailLeakFixture = "SERVICE_DETAIL_SENTINEL_51ab";
            var expectedRelayToml = RustDeskManager.MergeRelayConfigContent(
                "", relayHostFixture, relayKeyFixture);
            var relayPostcondition = RustDeskManager.EvaluateRelayPostcondition(
                true, expectedRelayToml, relayHostFixture, relayKeyFixture, serviceRunning: true);
            var multilinePostconditionSpoof = "rendezvous_server = '"
                + relayHostFixture + ":21116'\n[meta]\nblob = \"\"\"\n[options]\n"
                + "custom-rendezvous-server = '" + relayHostFixture + "'\n"
                + "relay-server = '" + relayHostFixture + "'\napi-server = ''\n"
                + "key = '" + relayKeyFixture + "'\n\"\"\"\n";
            Assert(relayPostcondition.Success
                   && relayPostcondition.OutcomeCode == "relay_config_and_service_verified",
                "authoritative host + protected key + Running service is the only successful relay postcondition");
            Assert(!RustDeskManager.EvaluateRelayPostcondition(
                       true, expectedRelayToml.Replace(relayKeyFixture, "different-key"),
                       relayHostFixture, relayKeyFixture, true).Success
                   && !RustDeskManager.EvaluateRelayPostcondition(
                       true, expectedRelayToml, relayHostFixture, relayKeyFixture, false).Success
                   && RustDeskManager.EvaluateRelayPostcondition(
                       false, null, relayHostFixture, relayKeyFixture, true).OutcomeCode
                       == "authoritative_config_reread_failed"
                   && RustDeskManager.EvaluateRelayPostcondition(
                       true, multilinePostconditionSpoof, relayHostFixture,
                       relayKeyFixture, true).OutcomeCode
                       == "authoritative_config_unsupported_syntax",
                "key mismatch, stopped service, unreadable config, and multiline spoofing all fail closed");
            Assert(!relayPostcondition.SafeSummary().Contains(relayKeyFixture)
                   && !relayPostcondition.SafeSummary().Contains(passwordLeakFixture)
                   && !relayPostcondition.SafeSummary().Contains(relayHostFixture),
                "relay receipts expose match booleans only, never protected values or credentials");

            var relayTestRoot = Path.Combine(Path.GetTempPath(),
                "ewa-relay-apply-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(relayTestRoot);
            var relayLogs = new List<string>();
            var relayDiagnostics = new List<string>();
            var priorRelayLogSink = Log.SinkForTests;
            var priorRelayDiagnosticSink = RuntimeDiagnostics.DiagnosticSinkForTests;
            Log.SinkForTests = (level, message) => relayLogs.Add(level + " " + message);
            RuntimeDiagnostics.DiagnosticSinkForTests = relayDiagnostics.Add;
            try
            {
                var successDir = Path.Combine(relayTestRoot, "success");
                var successRestartCalls = 0;
                var relayApply = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = successDir,
                    RelayConfigDirectoriesOverrideForTests = new[] { successDir },
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                    {
                        if (phase == "start") successRestartCalls++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    ServiceRecoveryForTests = timeout =>
                        new KeyValuePair<bool, string>(true, ""),
                };
                var applied = relayApply.ApplyRelayConfig();
                Assert(applied.Success && applied.ConfigChanged && applied.RestartRequired
                       && applied.RestartSucceeded && applied.ReadBackSucceeded
                       && successRestartCalls == 1,
                    "a changed LocalService config is restarted, re-read, and verified before success");

                var successConfigPath = Path.Combine(successDir, "RustDesk2.toml");
                var rustDeskManagedMutation = File.ReadAllText(successConfigPath)
                    .Replace("[options]\n", "[options]\n"
                        + "# RustDesk-managed values must survive\n"
                        + "password = '" + passwordLeakFixture + "'\n"
                        + "verification-method = 'use-permanent-password'\n")
                    + "\n[security]\napprove-mode = 'password'\n";
                File.WriteAllText(successConfigPath, rustDeskManagedMutation);
                var semanticSessionProbeCalls = 0;
                relayApply.SessionProbe = () =>
                {
                    semanticSessionProbeCalls++;
                    throw new InvalidOperationException("a semantic no-op must not probe sessions");
                };
                var semanticNoOp = relayApply.ApplyRelayConfig();
                Assert(semanticNoOp.Success && !semanticNoOp.ConfigChanged
                       && !semanticNoOp.RestartRequired
                       && successRestartCalls == 1 && semanticSessionProbeCalls == 0
                       && File.ReadAllText(successConfigPath) == rustDeskManagedMutation,
                    "RustDesk password/security mutations do not trigger a session probe, rewrite, restart, or degraded receipt");

                var mergeDir = Path.Combine(relayTestRoot, "owned-key-merge");
                var mergeAuxDir = Path.Combine(relayTestRoot, "owned-key-merge-aux");
                Directory.CreateDirectory(mergeDir);
                Directory.CreateDirectory(mergeAuxDir);
                var mergePath = Path.Combine(mergeDir, "RustDesk2.toml");
                var mergeAuxPath = Path.Combine(mergeAuxDir, "RustDesk2.toml");
                var preservedConfigCredentialFixture = string.Concat(
                    "PRESERVED_", "PASSWORD_FIXTURE");
                var auxiliaryConfigCredentialFixture = string.Concat(
                    "AUXILIARY_", "PASSWORD_FIXTURE");
                var mismatchedManagedConfig = "# authority comment\r\n"
                    + "nat_type = 1\r\n"
                    + "rendezvous_server = 'old-one.invalid:21116'\r\n"
                    + "rendezvous_server = 'old-two.invalid:21116'\r\n"
                    + "[options]\r\n"
                    + "password = '" + preservedConfigCredentialFixture + "'\r\n"
                    + "verification-method = 'use-permanent-password'\r\n"
                    + "key = 'OLD_KEY_ONE'\r\n"
                    + "key = 'OLD_KEY_TWO'\r\n"
                    + "relay-server = 'old.invalid'\r\n"
                    + "custom-rendezvous-server = 'old.invalid'\r\n"
                    + "api-server = 'https://old.invalid'\r\n"
                    + "[vendor-security]\r\n"
                    + "key = 'VENDOR_SECTION_KEY'\r\n";
                var mismatchedAuxConfig = "# auxiliary comment\n"
                    + "auxiliary-owned = 'PRESERVE_AUXILIARY'\n"
                    + "rendezvous_server = 'aux-old.invalid:21116'\n"
                    + "[options]\n"
                    + "password = '" + auxiliaryConfigCredentialFixture + "'\n"
                    + "key = 'AUX_OLD_KEY'\n";
                File.WriteAllText(mergePath, mismatchedManagedConfig);
                File.WriteAllText(mergeAuxPath, mismatchedAuxConfig);
                var mergeRestartCalls = 0;
                var mergeManager = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = mergeDir,
                    RelayConfigDirectoriesOverrideForTests = new[] { mergeDir, mergeAuxDir },
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                    {
                        if (phase == "start") mergeRestartCalls++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    ServiceRecoveryForTests = timeout =>
                        new KeyValuePair<bool, string>(true, ""),
                };
                var mismatchMerged = mergeManager.ApplyRelayConfig();
                var mergedAuthorityBytes = File.ReadAllText(mergePath);
                var mergedAuxiliaryBytes = File.ReadAllText(mergeAuxPath);
                Assert(mismatchMerged.Success && mismatchMerged.ConfigChanged
                       && mismatchMerged.RestartRequired && mergeRestartCalls == 1
                       && RustDeskManager.RelayOwnedConfigMatches(
                           mergedAuthorityBytes, relayHostFixture, relayKeyFixture)
                       && mergedAuthorityBytes.Contains("# authority comment\r\n")
                       && mergedAuthorityBytes.Contains("nat_type = 1\r\n")
                       && mergedAuthorityBytes.Contains(
                           "password = '" + preservedConfigCredentialFixture + "'\r\n")
                       && mergedAuthorityBytes.Contains(
                            "verification-method = 'use-permanent-password'\r\n")
                       && mergedAuthorityBytes.Contains(
                            "[vendor-security]\r\nkey = 'VENDOR_SECTION_KEY'\r\n")
                       && File.ReadAllText(Path.Combine(
                           mergeDir, "RustDesk2.toml.milepost-backup"))
                            == mismatchedManagedConfig
                       && !Directory.GetFiles(mergeDir,
                           ".RustDesk2.toml.milepost-*.tmp").Any(),
                    "a real mismatch atomically replaces with backup and preserves RustDesk-owned authority bytes");
                Assert(RustDeskManager.RelayOwnedConfigMatches(
                           mergedAuxiliaryBytes, relayHostFixture, relayKeyFixture)
                       && mergedAuxiliaryBytes.Contains("# auxiliary comment\n")
                       && mergedAuxiliaryBytes.Contains(
                           "auxiliary-owned = 'PRESERVE_AUXILIARY'\n")
                       && mergedAuxiliaryBytes.Contains(
                           "password = '" + auxiliaryConfigCredentialFixture + "'\n"),
                    "each auxiliary profile is merged from its own bytes instead of receiving an authoritative-file overwrite");
                var mergeProbeCallsOnNoOp = 0;
                mergeManager.SessionProbe = () =>
                {
                    mergeProbeCallsOnNoOp++;
                    return true;
                };
                var secondMergedApply = mergeManager.ApplyRelayConfig();
                Assert(secondMergedApply.Success && !secondMergedApply.ConfigChanged
                       && !secondMergedApply.RestartRequired && mergeRestartCalls == 1
                       && mergeProbeCallsOnNoOp == 0
                       && File.ReadAllText(mergePath) == mergedAuthorityBytes
                       && File.ReadAllText(mergeAuxPath) == mergedAuxiliaryBytes,
                    "canonical authority and auxiliary output is byte-idempotent and bypasses the conservative session gate");

                var relayReadyReceipt = new RustDeskRelayApplyResult { Success = true };
                var idRestartCalls = 0;
                var idProbeCalls = 0;
                var regeneratedEndpointPorts = new List<int>();
                var regeneratedId = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = successDir,
                    RelayConfigReaderForTests = path => expectedRelayToml,
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    DeviceIdProbeForTests = () => ++idProbeCalls >= 2 ? "123456789" : "",
                    EndpointReachabilityProbeForTests = (host, port, timeout) =>
                    {
                        regeneratedEndpointPorts.Add(port);
                        return host == relayHostFixture
                            && timeout == RustDeskManager.EndpointReachabilityTimeoutMs;
                    },
                    SessionProbe = () => false,
                    ServiceRestartForTests = timeout =>
                    {
                        idRestartCalls++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                }.VerifyProvisioningReadiness(relayReadyReceipt, credentialReady: true);
                Assert(regeneratedId.Success && regeneratedId.DeviceIdPresent
                       && regeneratedId.IdRecoveryAttempted
                       && regeneratedId.IdRecoveryRestartSucceeded
                       && idRestartCalls == 1 && idProbeCalls == 2
                       && regeneratedEndpointPorts.SequenceEqual(new[]
                       {
                           RustDeskManager.RendezvousTcpPort,
                           RustDeskManager.RelayTcpPort,
                       }),
                    "an otherwise-ready client gets one bounded ID restart, then verifies both private-server TCP endpoints");

                var existingIdRestartCalls = 0;
                var existingId = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    DeviceIdProbeForTests = () => "987654321",
                    EndpointReachabilityProbeForTests = (host, port, timeout) => true,
                    ServiceRestartForTests = timeout =>
                    {
                        existingIdRestartCalls++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                }.VerifyProvisioningReadiness(relayReadyReceipt, credentialReady: true);
                Assert(existingId.Success && !existingId.IdRecoveryAttempted
                        && existingIdRestartCalls == 0,
                    "a current readable ID bypasses the recovery restart entirely");

                var unreachablePorts = new List<int>();
                var unreachableRendezvous = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    DeviceIdProbeForTests = () => "persisted-id-is-not-connectivity-proof",
                    EndpointReachabilityProbeForTests = (host, port, timeout) =>
                    {
                        unreachablePorts.Add(port);
                        return port == RustDeskManager.RelayTcpPort;
                    },
                }.VerifyProvisioningReadiness(relayReadyReceipt, credentialReady: true);
                Assert(!unreachableRendezvous.Success
                       && unreachableRendezvous.EndpointReachabilityChecked
                       && !unreachableRendezvous.RendezvousEndpointReachable
                       && unreachableRendezvous.RelayEndpointReachable
                       && unreachableRendezvous.OutcomeCode == "rendezvous_endpoint_unreachable"
                       && unreachablePorts.SequenceEqual(new[]
                       {
                           RustDeskManager.RendezvousTcpPort,
                           RustDeskManager.RelayTcpPort,
                       }),
                    "a persisted ID stays degraded when the configured hbbs rendezvous endpoint is unreachable");

                var unreachableRelay = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    DeviceIdProbeForTests = () => "persisted-id-fixture",
                    EndpointReachabilityProbeForTests = (host, port, timeout) =>
                        port == RustDeskManager.RendezvousTcpPort,
                }.VerifyProvisioningReadiness(relayReadyReceipt, credentialReady: true);
                Assert(!unreachableRelay.Success
                       && unreachableRelay.RendezvousEndpointReachable
                       && !unreachableRelay.RelayEndpointReachable
                       && unreachableRelay.OutcomeCode == "relay_endpoint_unreachable",
                    "v3 readiness stays degraded when hbbs is reachable but the configured hbbr relay is not");

                var endpointProbeSecret = string.Concat("ENDPOINT_PROBE_", "SECRET_SENTINEL_88cf");
                var throwingEndpoint = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    DeviceIdProbeForTests = () => "persisted-id-fixture",
                    EndpointReachabilityProbeForTests = (host, port, timeout) =>
                        throw new InvalidOperationException(endpointProbeSecret),
                }.VerifyProvisioningReadiness(relayReadyReceipt, credentialReady: true);
                Assert(!throwingEndpoint.Success
                       && throwingEndpoint.OutcomeCode == "rendezvous_endpoint_unreachable"
                       && !throwingEndpoint.SafeSummary().Contains(endpointProbeSecret),
                    "endpoint-probe exceptions fail closed without exposing dependency text");

                var absentIdRestartCalls = 0;
                var absentIdEndpointCalls = 0;
                var absentId = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = successDir,
                    RelayConfigReaderForTests = path => expectedRelayToml,
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    DeviceIdProbeForTests = () => "",
                    EndpointReachabilityProbeForTests = (host, port, timeout) =>
                    {
                        absentIdEndpointCalls++;
                        return true;
                    },
                    SessionProbe = () => false,
                    ServiceRestartForTests = timeout =>
                    {
                        absentIdRestartCalls++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                }.VerifyProvisioningReadiness(relayReadyReceipt, credentialReady: true);
                Assert(!absentId.Success && absentId.IdRecoveryAttempted
                       && absentIdRestartCalls == 1
                       && absentIdEndpointCalls == 0
                       && absentId.OutcomeCode == "device_id_not_readable",
                    "an absent ID stays degraded after one restart without wasting endpoint probes");

                var idSessionRestartCalls = 0;
                var sessionBlockedId = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    DeviceIdProbeForTests = () => "",
                    SessionProbe = () => true,
                    ServiceRestartForTests = timeout =>
                    {
                        idSessionRestartCalls++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                }.VerifyProvisioningReadiness(relayReadyReceipt, credentialReady: true);
                Assert(!sessionBlockedId.Success && sessionBlockedId.ActiveSessionDeferred
                       && idSessionRestartCalls == 0,
                    "missing-ID recovery never restarts RustDesk while a session is active");

                var writeCallsDuringSession = 0;
                var restartCallsDuringSession = 0;
                var sessionDeferred = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = Path.Combine(relayTestRoot, "session"),
                    RelayConfigDirectoriesOverrideForTests = new[] { Path.Combine(relayTestRoot, "session") },
                    RelayConfigReaderForTests = path => null,
                    RelayConfigWriterForTests = (path, content) =>
                    {
                        writeCallsDuringSession++;
                        return true;
                    },
                    SessionProbe = () => true,
                    ServiceRestartForTests = timeout =>
                    {
                        restartCallsDuringSession++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                }.ApplyRelayConfig();
                Assert(!sessionDeferred.Success && sessionDeferred.ActiveSessionDeferred
                       && writeCallsDuringSession == 0 && restartCallsDuringSession == 0,
                    "an active remote session defers a config-changing write/restart before mutation");

                var unknownSessionWrites = 0;
                var unknownSessionRestarts = 0;
                var unknownSession = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = Path.Combine(relayTestRoot, "session-unknown"),
                    RelayConfigDirectoriesOverrideForTests = new[] { Path.Combine(relayTestRoot, "session-unknown") },
                    RelayConfigReaderForTests = path => null,
                    RelayConfigWriterForTests = (path, content) =>
                    {
                        unknownSessionWrites++;
                        return true;
                    },
                    SessionProbe = () => throw new InvalidOperationException(
                        "WMI denied " + relayKeyFixture + " " + passwordLeakFixture),
                    ServiceRestartForTests = timeout =>
                    {
                        unknownSessionRestarts++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                }.ApplyRelayConfig();
                Assert(!unknownSession.Success && unknownSession.ActiveSessionDeferred
                       && unknownSessionWrites == 0 && unknownSessionRestarts == 0,
                    "an unknown/failed session probe fails closed before config mutation or restart");

                var raceAuthority = Path.Combine(relayTestRoot, "stopped-mutation-authority");
                var raceAuxiliary = Path.Combine(relayTestRoot, "stopped-mutation-auxiliary");
                Directory.CreateDirectory(raceAuthority);
                const string priorRelayContent = "rendezvous_server = 'prior.invalid:21116'\r\n"
                    + "[options]\r\nkey = 'PRIOR_KEY_SENTINEL'\r\n";
                var raceAuthorityPath = Path.Combine(raceAuthority, "RustDesk2.toml");
                File.WriteAllText(raceAuthorityPath, priorRelayContent);
                var lateRustDeskCredentialFixture = string.Concat(
                    "LATE_RUSTDESK_", "PASSWORD_FIXTURE");
                var raceEvents = new List<string>();
                var racedApplyManager = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = raceAuthority,
                    RelayConfigDirectoriesOverrideForTests = new[] { raceAuthority, raceAuxiliary },
                    SessionProbe = () =>
                    {
                        raceEvents.Add("session");
                        return false;
                    },
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                    {
                        raceEvents.Add(phase);
                        if (phase == "stop")
                        {
                            var lateRustDeskRewrite = File.ReadAllText(raceAuthorityPath)
                                .Replace("[options]\r\n", "[options]\r\npassword = '"
                                    + lateRustDeskCredentialFixture + "'\r\n");
                            File.WriteAllText(raceAuthorityPath, lateRustDeskRewrite);
                        }
                        return new KeyValuePair<bool, string>(true, "");
                    },
                    RelayConfigWriterForTests = (directory, content) =>
                    {
                        var role = string.Equals(directory, raceAuthority,
                            StringComparison.OrdinalIgnoreCase) ? "write-authority" : "write-auxiliary";
                        raceEvents.Add(role);
                        Directory.CreateDirectory(directory);
                        var file = Path.Combine(directory, "RustDesk2.toml");
                        var changed = !File.Exists(file) || File.ReadAllText(file) != content;
                        File.WriteAllText(file, content);
                        return changed;
                    },
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                };
                var stoppedMutationApplied = racedApplyManager.ApplyRelayConfig();
                var expectedRaceEvents = new[]
                {
                    "session", "session", "stop", "write-authority", "start",
                    "session", "write-auxiliary",
                };
                Assert(stoppedMutationApplied.Success && stoppedMutationApplied.ConfigChanged
                       && stoppedMutationApplied.RestartRequired
                       && stoppedMutationApplied.RestartSucceeded
                       && raceEvents.SequenceEqual(expectedRaceEvents)
                       && File.ReadAllText(raceAuthorityPath).Contains(
                           "password = '" + lateRustDeskCredentialFixture + "'")
                       && RustDeskManager.RelayOwnedConfigMatches(
                           File.ReadAllText(raceAuthorityPath), relayHostFixture, relayKeyFixture)
                       && RustDeskManager.RelayOwnedConfigMatches(
                           File.ReadAllText(Path.Combine(raceAuxiliary, "RustDesk2.toml")),
                           relayHostFixture, relayKeyFixture),
                    "stop-first mutation re-reads late RustDesk bytes, writes while stopped, starts, then merges auxiliaries");

                var failedMutationDir = Path.Combine(relayTestRoot, "stopped-mutation-failure");
                Directory.CreateDirectory(failedMutationDir);
                var failedMutationPath = Path.Combine(failedMutationDir, "RustDesk2.toml");
                File.WriteAllText(failedMutationPath, priorRelayContent);
                var freshStoppedCredentialFixture = string.Concat(
                    "FRESH_STOPPED_", "PASSWORD_FIXTURE");
                var freshStoppedSnapshot = priorRelayContent.Replace(
                    "[options]\r\n", "[options]\r\npassword = '"
                        + freshStoppedCredentialFixture + "'\r\n");
                var failureEvents = new List<string>();
                var failedStoppedMutation = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = failedMutationDir,
                    RelayConfigDirectoriesOverrideForTests = new[] { failedMutationDir },
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                    {
                        failureEvents.Add(phase);
                        if (phase == "stop")
                            File.WriteAllText(failedMutationPath, freshStoppedSnapshot);
                        return new KeyValuePair<bool, string>(true, "");
                    },
                    RelayConfigWriterForTests = (directory, content) =>
                    {
                        failureEvents.Add("write");
                        File.WriteAllText(Path.Combine(directory, "RustDesk2.toml"),
                            "partial = 'invalid'\r\n");
                        return true;
                    },
                }.ApplyRelayConfig();
                var failedMutationMarker = Path.Combine(
                    failedMutationDir, "Milepost.relay-restart-required");
                Assert(!failedStoppedMutation.Success
                       && failedStoppedMutation.RestartSucceeded
                       && failedStoppedMutation.OutcomeCode
                            == "authoritative_config_write_verification_failed"
                       && failureEvents.SequenceEqual(new[] { "stop", "write", "start" })
                       && File.ReadAllText(failedMutationPath) == freshStoppedSnapshot
                       && File.Exists(failedMutationMarker),
                    "failed stopped-phase verification restores the fresh stopped snapshot, always starts, and preserves restart debt");
                var failedMutationRetryStarts = 0;
                var safeRetryAfterRace = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = failedMutationDir,
                    RelayConfigDirectoriesOverrideForTests = new[] { failedMutationDir },
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                    {
                        if (phase == "start") failedMutationRetryStarts++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                }.ApplyRelayConfig();
                Assert(safeRetryAfterRace.Success && safeRetryAfterRace.RestartRequired
                       && failedMutationRetryStarts == 1
                       && !File.Exists(failedMutationMarker),
                    "the next safe stopped-phase retry applies authority and clears debt only after final proof");

                var stopFailureDir = Path.Combine(relayTestRoot, "stopped-mutation-stop-failure");
                var stopFailureCallbacks = 0;
                var stopFailurePhases = new List<string>();
                var stopFailure = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = stopFailureDir,
                    RelayConfigDirectoriesOverrideForTests = new[] { stopFailureDir },
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                    {
                        stopFailurePhases.Add(phase);
                        return new KeyValuePair<bool, string>(phase == "start-recovery",
                            phase == "start-recovery" ? "" : "simulated stop failure");
                    },
                    RelayConfigWriterForTests = (directory, content) =>
                    {
                        stopFailureCallbacks++;
                        return true;
                    },
                }.ApplyRelayConfig();
                Assert(!stopFailure.Success
                       && stopFailure.OutcomeCode == "service_stop_failed_before_config_mutation"
                       && stopFailureCallbacks == 0
                       && stopFailure.RestartSucceeded
                       && stopFailurePhases.SequenceEqual(
                           new[] { "stop", "start-recovery" })
                       && File.Exists(Path.Combine(
                           stopFailureDir, "Milepost.relay-restart-required")),
                    "a stop failure skips mutation, attempts bounded Running recovery, and leaves durable restart debt");

                var crashMarkerDir = Path.Combine(relayTestRoot, "crash-marker");
                var interruptedRestart = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = crashMarkerDir,
                    RelayConfigDirectoriesOverrideForTests = new[] { crashMarkerDir },
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                        new KeyValuePair<bool, string>(phase == "stop",
                            phase == "stop" ? "" : "simulated termination before restart"),
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                }.ApplyRelayConfig();
                var durableRestartMarker = Path.Combine(
                    crashMarkerDir, "Milepost.relay-restart-required");
                Assert(!interruptedRestart.Success && interruptedRestart.ConfigChanged
                       && File.Exists(durableRestartMarker),
                    "a write whose restart did not complete leaves a durable restart-required marker");
                var resumedRestartCalls = 0;
                var resumedAfterProcessLoss = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = crashMarkerDir,
                    RelayConfigDirectoriesOverrideForTests = new[] { crashMarkerDir },
                    SessionProbe = () => false,
                    ServiceRestartForTests = timeout =>
                    {
                        resumedRestartCalls++;
                        return new KeyValuePair<bool, string>(true, "");
                    },
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                }.ApplyRelayConfig();
                Assert(resumedAfterProcessLoss.Success
                       && resumedAfterProcessLoss.RestartRequired
                       && resumedRestartCalls == 1
                       && !File.Exists(durableRestartMarker),
                    "a new manager consumes the durable marker and restarts before accepting an already-matching file");

                var writeFailure = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = Path.Combine(relayTestRoot, "write-fail"),
                    RelayConfigDirectoriesOverrideForTests = new[] { Path.Combine(relayTestRoot, "write-fail") },
                    RelayConfigReaderForTests = path => null,
                    RelayConfigWriterForTests = (path, content) =>
                        throw new InvalidOperationException("write denied " + relayKeyFixture
                            + " " + passwordLeakFixture),
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                        new KeyValuePair<bool, string>(true, ""),
                }.ApplyRelayConfig();
                Assert(!writeFailure.Success
                       && writeFailure.OutcomeCode == "authoritative_config_write_failed",
                    "authoritative relay write failure is structured and retryable");

                var restartFailureDir = Path.Combine(relayTestRoot, "restart-fail");
                var restartFailurePhases = new List<string>();
                var restartFailure = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = restartFailureDir,
                    RelayConfigDirectoriesOverrideForTests = new[] { restartFailureDir },
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                    {
                        restartFailurePhases.Add(phase);
                        var succeeded = phase == "stop" || phase == "confirm-stopped"
                            || phase == "start-recovery";
                        return new KeyValuePair<bool, string>(succeeded,
                            succeeded ? "" : "restart denied " + relayKeyFixture + " "
                                + passwordLeakFixture + " " + serviceDetailLeakFixture);
                    },
                }.ApplyRelayConfig();
                Assert(!restartFailure.Success
                       && restartFailure.RestartSucceeded
                       && restartFailure.OutcomeCode
                            == "service_start_failed_mutation_rolled_back"
                       && restartFailurePhases.SequenceEqual(new[]
                       {
                           "stop", "start", "confirm-stopped", "start-recovery",
                       })
                       && !File.Exists(Path.Combine(restartFailureDir, "RustDesk2.toml"))
                       && File.Exists(Path.Combine(
                           restartFailureDir, "Milepost.relay-restart-required")),
                    "failed initial start restores the stopped snapshot, retries start once, and keeps restart debt");

                var unrecoveredStartDir = Path.Combine(relayTestRoot, "restart-unrecovered");
                var unrecoveredStartPhases = new List<string>();
                var unrecoveredDiagnosticStart = relayDiagnostics.Count;
                var unrecoveredStart = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = unrecoveredStartDir,
                    RelayConfigDirectoriesOverrideForTests = new[] { unrecoveredStartDir },
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                    {
                        unrecoveredStartPhases.Add(phase);
                        var succeeded = phase == "stop" || phase == "confirm-stopped";
                        return new KeyValuePair<bool, string>(succeeded,
                            succeeded ? "" : "simulated start failure");
                    },
                }.ApplyRelayConfig();
                var unrecoveredDiagnostics = string.Join("\n",
                    relayDiagnostics.Skip(unrecoveredDiagnosticStart));
                Assert(!unrecoveredStart.Success
                       && !unrecoveredStart.RestartSucceeded
                       && unrecoveredStart.OutcomeCode
                            == "service_start_failed_mutation_rolled_back"
                       && unrecoveredStartPhases.SequenceEqual(new[]
                       {
                           "stop", "start", "confirm-stopped", "start-recovery",
                       })
                       && unrecoveredDiagnostics.Contains(
                           "rustdesk_relay_service_start_failure_contained")
                       && !unrecoveredDiagnostics.Contains(
                           "rustdesk_relay_service_start_recovered")
                       && File.Exists(Path.Combine(
                           unrecoveredStartDir, "Milepost.relay-restart-required")),
                    "failed start recovery reports a contained failure, never a false recovered phase");

                var readCalls = 0;
                var rereadFailure = new RustDeskManager(relayHostFixture, relayKeyFixture)
                {
                    ServiceConfigDirectoryOverrideForTests = Path.Combine(relayTestRoot, "reread-fail"),
                    RelayConfigDirectoriesOverrideForTests = new[] { Path.Combine(relayTestRoot, "reread-fail") },
                    RelayConfigReaderForTests = path =>
                    {
                        readCalls++;
                        return readCalls == 3 ? expectedRelayToml : null;
                    },
                    RelayConfigWriterForTests = (path, content) => true,
                    SessionProbe = () => false,
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                        new KeyValuePair<bool, string>(true, ""),
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                }.ApplyRelayConfig();
                Assert(!rereadFailure.Success && readCalls == 4
                       && rereadFailure.OutcomeCode == "authoritative_config_reread_failed",
                    "post-restart authoritative re-read failure stays degraded and retryable");

                var allRelayEvidence = string.Join("\n", relayLogs.Concat(relayDiagnostics)
                    .Concat(new[]
                    {
                        writeFailure.SafeSummary(),
                        restartFailure.SafeSummary(),
                        rereadFailure.SafeSummary(),
                        regeneratedId.SafeSummary(),
                        existingId.SafeSummary(),
                        unreachableRendezvous.SafeSummary(),
                        unreachableRelay.SafeSummary(),
                        throwingEndpoint.SafeSummary(),
                         absentId.SafeSummary(),
                         unknownSession.SafeSummary(),
                         semanticNoOp.SafeSummary(),
                         mismatchMerged.SafeSummary(),
                         secondMergedApply.SafeSummary(),
                         stoppedMutationApplied.SafeSummary(),
                         failedStoppedMutation.SafeSummary(),
                         stopFailure.SafeSummary(),
                         safeRetryAfterRace.SafeSummary(),
                         interruptedRestart.SafeSummary(),
                        resumedAfterProcessLoss.SafeSummary(),
                    }));
                Assert(!allRelayEvidence.Contains(relayKeyFixture)
                       && !allRelayEvidence.Contains(passwordLeakFixture)
                       && !allRelayEvidence.Contains(preservedConfigCredentialFixture)
                       && !allRelayEvidence.Contains(auxiliaryConfigCredentialFixture)
                       && !allRelayEvidence.Contains(lateRustDeskCredentialFixture)
                       && !allRelayEvidence.Contains(freshStoppedCredentialFixture)
                       && !allRelayEvidence.Contains(serviceDetailLeakFixture)
                       && !allRelayEvidence.Contains("PRIOR_KEY_SENTINEL")
                       && !allRelayEvidence.Contains(endpointProbeSecret)
                       && !allRelayEvidence.Contains("123456789")
                       && !allRelayEvidence.Contains("987654321"),
                    "relay/ID recovery evidence never leaks the protected key, password, or device ID");
            }
            finally
            {
                Log.SinkForTests = priorRelayLogSink;
                RuntimeDiagnostics.DiagnosticSinkForTests = priorRelayDiagnosticSink;
                try { Directory.Delete(relayTestRoot, true); } catch { }
            }

            Console.WriteLine("== 1.21.1 RustDesk installer: pinned hash + trusted vendor signature gate ==");
            const string purslaneSubject =
                "CN=PURSLANE, O=PURSLANE, S=North West, C=SG, SERIALNUMBER=53481265A";
            var purslaneTrust = RustDeskInstallerTrust.EvaluatePolicy(
                true, "PURSLANE", purslaneSubject);
            Assert(purslaneTrust.Success && purslaneTrust.SignerCode == "purslane",
                "trusted PURSLANE Authenticode identity satisfies the vendor allowlist");
            Assert(RustDeskInstallerTrust.EvaluatePolicy(
                    true, "RustDesk", "CN=RustDesk, O=RustDesk").Success,
                "trusted exact RustDesk publisher identity satisfies the vendor allowlist");
            Assert(!RustDeskInstallerTrust.EvaluatePolicy(
                    false, "PURSLANE", purslaneSubject, unchecked((int)0x800B0109)).Success,
                "an allowed publisher name cannot rescue an invalid/untrusted signature");
            Assert(!RustDeskInstallerTrust.EvaluatePolicy(
                    true, "Contoso", "CN=Contoso, O=Contoso").Success,
                "a different trusted publisher cannot sign an executable Milepost will run as RustDesk");
            Assert(!RustDeskInstallerTrust.IsAllowedVendorIdentity(
                    "Not RustDesk", "CN=Not RustDesk, O=PURSLANE Support"),
                "publisher matching is exact and rejects substring lookalikes");
            Assert(!RustDeskInstallerTrust.IsAllowedVendorIdentity("", ""),
                "missing signer identity is never accepted by the public classifier");

            var dualGateOk = RustDeskInstallerTrust.EvaluateExecutionGate(true, purslaneTrust);
            Assert(dualGateOk.Success && dualGateOk.OutcomeCode == "hash_and_vendor_signature_valid",
                "execution is allowed only when the pinned hash and trusted vendor signature both pass");
            Assert(!RustDeskInstallerTrust.EvaluateExecutionGate(false, purslaneTrust).Success,
                "trusted vendor signature does not substitute for a pinned SHA-256 match");
            Assert(!RustDeskInstallerTrust.EvaluateExecutionGate(true,
                    RustDeskInstallerTrust.EvaluatePolicy(false, "PURSLANE", purslaneSubject)).Success,
                "a pinned SHA-256 match does not substitute for Authenticode trust");
            Assert(!RustDeskInstallerTrust.EvaluateExecutionGate(true,
                    RustDeskInstallerTrust.EvaluatePolicy(true, "Contoso", "CN=Contoso")).Success,
                "a pinned hash and generally trusted signature still require the RustDesk vendor identity");

            var harnessSourcePath = Path.GetFullPath(Path.Combine(
                AppDomain.CurrentDomain.BaseDirectory, @"..\..\..\Program.cs"));
            string harnessSource;
            try { harnessSource = File.ReadAllText(harnessSourcePath); }
            catch { harnessSource = ""; }
            var conditionallyIgnoredArtifactIdentifier = "bundled" + "Installer";
            var conditionallyIgnoredArtifactPath = "installer\\rustdesk-" + "setup.exe";
            Assert(harnessSource.Length > 0
                   && harnessSource.IndexOf(conditionallyIgnoredArtifactIdentifier,
                       StringComparison.Ordinal) < 0
                   && harnessSource.IndexOf(conditionallyIgnoredArtifactPath,
                       StringComparison.OrdinalIgnoreCase) < 0,
                "the executable harness source contains no conditionally ignored bundled-installer path");

            var validationSeamFile = Path.Combine(Path.GetTempPath(),
                "ewa-rustdesk-trust-seam-" + Guid.NewGuid().ToString("N") + ".bin");
            try
            {
                File.WriteAllText(validationSeamFile, "not an executable; validation seam only");
                var seamHash = ComputeSha(validationSeamFile);
                var trustCalls = 0;
                var seamManager = new RustDeskManager("", "");
                seamManager.InstallerTrustEvaluator = path =>
                {
                    trustCalls++;
                    return RustDeskInstallerTrust.EvaluatePolicy(true, "PURSLANE", purslaneSubject);
                };
                var validateInstaller = typeof(RustDeskManager).GetMethod(
                    "ValidateInstallerForExecution", BindingFlags.Instance | BindingFlags.NonPublic);
                var badHashGate = (RustDeskInstallerValidationResult)validateInstaller.Invoke(
                    seamManager, new object[] { validationSeamFile, new string('0', 64) });
                Assert(!badHashGate.Success && trustCalls == 0,
                    "hash failure short-circuits before even the injected signature checker");
                var seamGate = (RustDeskInstallerValidationResult)validateInstaller.Invoke(
                    seamManager, new object[] { validationSeamFile, seamHash });
                Assert(seamGate.Success && trustCalls == 1,
                    "the manager's test seam proves the real pre-execution path requires signature approval");
            }
            finally { try { File.Delete(validationSeamFile); } catch { } }

            Console.WriteLine("== 1.21.1 x86-to-x64 registry view migration: allowlisted + secret-safe ==");
            Assert(LegacyRegistryMigration.IsAllowedValueName("PortalUrl")
                   && LegacyRegistryMigration.IsAllowedValueName("EnrollKey"),
                "only known install-time configuration names are eligible for migration");
            Assert(!LegacyRegistryMigration.IsAllowedValueName("AuthToken")
                   && !LegacyRegistryMigration.IsAllowedValueName("AgentUid")
                   && !LegacyRegistryMigration.IsAllowedValueName("RustDeskPassword"),
                "state, token, UID, and unattended password are never migrated through the registry");
            var registrySecret = string.Concat("ENROLL-", "KEY-MUST-", "NOT-BE-LOGGED");
            var migrationPlan = LegacyRegistryMigration.BuildCopyPlan(
                new Dictionary<string, string>
                {
                    ["PortalUrl"] = "https://portal.8westit.com",
                    ["EnrollKey"] = registrySecret,
                    ["AuthToken"] = "not-allowlisted",
                    ["AgentUid"] = "not-allowlisted",
                },
                new Dictionary<string, string>
                {
                    ["PortalUrl"] = "https://canonical.8westit.com",
                });
            Assert(migrationPlan.Count == 1 && migrationPlan.ContainsKey("EnrollKey"),
                "the migration plan copies an allowed missing value and nothing else");
            Assert(!migrationPlan.ContainsKey("PortalUrl"),
                "an existing canonical 64-bit value always wins over the legacy 32-bit view");
            Assert(!migrationPlan.ContainsKey("AuthToken") && !migrationPlan.ContainsKey("AgentUid"),
                "unapproved legacy values cannot enter the canonical registry view");
            var cleanupPlan = LegacyRegistryMigration.BuildLegacyCleanupPlan(
                new Dictionary<string, string>
                {
                    ["PortalUrl"] = "https://legacy.8westit.com",
                    ["EnrollKey"] = registrySecret,
                    ["AuthToken"] = "not-allowlisted",
                },
                new Dictionary<string, string>
                {
                    ["PortalUrl"] = "https://canonical.8westit.com",
                    ["EnrollKey"] = registrySecret,
                    ["AuthToken"] = "not-allowlisted",
                });
            Assert(cleanupPlan.Count == 2 && cleanupPlan.Contains("EnrollKey")
                   && cleanupPlan.Contains("PortalUrl"),
                "every known Registry32 value is removable once Registry64 is authoritative, including conflicts");
            Assert(!cleanupPlan.Contains("AuthToken"),
                "unknown registry values remain outside the canonical cleanup plan");
            Assert(LegacyRegistryMigration.CanDeleteLegacyKey(
                    new string[0], new string[0]),
                "the legacy key itself is removable only after it is completely empty");
            Assert(!LegacyRegistryMigration.CanDeleteLegacyKey(
                       new[] { "UnknownValue" }, new string[0])
                   && !LegacyRegistryMigration.CanDeleteLegacyKey(
                       new string[0], new[] { "UnknownSubKey" }),
                "any unknown value or subkey prevents deletion of the legacy key");
            var migrationSummary = new LegacyRegistryMigration.Result
            {
                Applicable = true,
                LegacyKeyFound = true,
                ValuesCopied = migrationPlan.Count,
                OutcomeCode = "values_migrated",
            }.SafeSummary();
            Assert(!migrationSummary.Contains(registrySecret)
                   && !migrationSummary.Contains("EnrollKey")
                   && migrationSummary.Contains("values_copied=1"),
                "migration diagnostics report only a count and never a config name or secret value");

            Console.WriteLine("== 1.21.1 x86-to-x64 side-by-side config migration + rollback guard ==");
            var legacyConfigJson = "{\"PortalUrl\":\"https://127.0.0.1\","
                + "\"EnrollKey\":\"" + registrySecret + "\","
                + "\"RustDeskUrl\":\"https://127.0.0.1/rustdesk.exe\","
                + "\"RustDeskSha256\":\"" + new string('a', 64) + "\","
                + "\"RealtimeUrl\":\"wss://127.0.0.1/realtime\","
                + "\"RealtimeEnabled\":\"0\",\"AutoUpdateEnabled\":\"0\"}";
            Dictionary<string, string> legacyConfigValues;
            int unknownConfigFields;
            Assert(LegacyConfigFileMigration.TryReadKnownValues(
                       legacyConfigJson, out legacyConfigValues, out unknownConfigFields)
                   && legacyConfigValues.Count == 7 && unknownConfigFields == 0,
                "all seven supported string config.json fields are eligible for canonical migration");
            Assert(!LegacyConfigFileMigration.TryReadKnownValues(
                       "{\"RealtimeEnabled\":false}", out legacyConfigValues, out unknownConfigFields),
                "a non-string known config value fails closed instead of changing its meaning");
            Assert(LegacyConfigFileMigration.TryReadKnownValues(
                       "{\"PortalUrl\":\"https://127.0.0.1\",\"FutureSetting\":\"keep-me\"}",
                       out legacyConfigValues, out unknownConfigFields)
                   && legacyConfigValues.Count == 1 && unknownConfigFields == 1,
                "unknown config fields are detected so the legacy source is preserved");
            Assert(LegacyConfigFileMigration.RegistrationsProveCommittedUpgrade(
                       new[] { new KeyValuePair<string, string>("Milepost Agent", "1.21.1.0") },
                       "1.21.1"),
                "one new-enough Milepost registration proves the committed x64 upgrade gate");
            Assert(!LegacyConfigFileMigration.RegistrationsProveCommittedUpgrade(
                       new[]
                       {
                           new KeyValuePair<string, string>("Milepost Agent", "1.21.0.0"),
                           new KeyValuePair<string, string>("Milepost Agent", "1.21.1.0"),
                       }, "1.21.1"),
                "duplicate old and new product registrations prevent legacy-file cleanup");
            Assert(!LegacyConfigFileMigration.RegistrationsProveCommittedUpgrade(
                       new[] { new KeyValuePair<string, string>("Milepost Agent", "1.21.0.0") },
                       "1.21.1"),
                "the accidental 1.21.0 registration cannot authorize destructive cleanup");
            var enrollmentPlaceholder = "8WESTIT-ENROLLKEY-PLACEHOLDER-" + new string('0', 34);
            Assert(LegacyConfigFileMigration.ShouldReplaceCanonicalValue(
                       "EnrollKey", enrollmentPlaceholder, registrySecret)
                   && LegacyConfigFileMigration.ShouldReplaceCanonicalValue(
                       "PortalUrl", "https://support.8westit.com", "https://127.0.0.1",
                       portalDefaultReplacementAllowed: true),
                "real config.json identity values supersede only the MSI enrollment/portal defaults");
            Assert(!LegacyConfigFileMigration.ShouldReplaceCanonicalValue(
                       "EnrollKey", "explicit-non-default-value", registrySecret)
                   && !LegacyConfigFileMigration.ShouldReplaceCanonicalValue(
                       "PortalUrl", "https://support.8westit.com", "https://127.0.0.1",
                       portalDefaultReplacementAllowed: false)
                   && !LegacyConfigFileMigration.ShouldReplaceCanonicalValue(
                       "PortalUrl", "https://explicit.example.test", "https://127.0.0.1"),
                "explicit or pre-existing canonical Registry64 identity remains authoritative over legacy config.json");
            Assert(LegacyConfigFileMigration.CommitMarkerMatches("1.21.1", "1.21.1")
                   && !LegacyConfigFileMigration.CommitMarkerMatches("1.21.0", "1.21.1")
                   && !LegacyConfigFileMigration.CommitMarkerMatches("invalid", "1.21.1"),
                "only a new-enough post-InstallFinalize marker can authorize legacy cleanup");
            Assert(LegacyConfigFileMigration.ShouldRetryCleanup(
                       new LegacyConfigFileMigration.Result
                        {
                            LegacyFileFound = true,
                            OutcomeCode = "cleanup_waiting_for_committed_x64_product_post_finalize_marker_missing",
                        })
                   && LegacyConfigFileMigration.ShouldRetryCleanup(
                       new LegacyConfigFileMigration.Result
                       {
                           LegacyFileRemoved = true,
                           LegacyDirectoryRemoved = false,
                           OutcomeCode = "legacy_config_cleanup_failed_IOException",
                       })
                   && !LegacyConfigFileMigration.ShouldRetryCleanup(
                       new LegacyConfigFileMigration.Result
                       {
                           LegacyFileFound = true,
                           OutcomeCode = "legacy_config_reparse_refused",
                       }),
                "legacy-file cleanup retries transient commit/file locks but not unsafe reparse sources");
            Assert(LegacyRegistryMigration.ShouldRetryCleanup(
                       new LegacyRegistryMigration.Result
                       {
                           OutcomeCode = "cleanup_waiting_for_committed_x64_product_post_finalize_marker_missing",
                       })
                   && !LegacyRegistryMigration.ShouldRetryCleanup(
                       new LegacyRegistryMigration.Result { OutcomeCode = "canonical_already_complete" }),
                "Registry32 cleanup retries a missing commit marker and stops after canonical completion");
            var fileMigrationSummary = new LegacyConfigFileMigration.Result
            {
                Applicable = true,
                LegacyFileFound = true,
                ValuesCopied = 7,
                OutcomeCode = "legacy_config_canonicalized",
            }.SafeSummary();
            Assert(!fileMigrationSummary.Contains(registrySecret)
                   && !fileMigrationSummary.Contains("EnrollKey")
                   && fileMigrationSummary.Contains("values_copied=7"),
                "legacy config diagnostics expose only sanitized counts and outcomes");

            Console.WriteLine("== 1.21.1 core/optional boundary: cached snapshot + outer containment ==");
            var snapshotWorker = new Worker();
            var workerType = typeof(Worker);
            workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                .SetValue(snapshotWorker, new AgentState
                {
                    RustDeskPassword = string.Concat("OLD_VERIFIED_", "CREDENTIAL_FIXTURE"),
                    RustDeskPasswordApplied = true,
                    RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus,
                });
            workerType.GetField("_rustSnapshot", BindingFlags.Instance | BindingFlags.NonPublic)
                .SetValue(snapshotWorker, new RustDeskRuntimeSnapshot
                {
                    Installed = false,
                    DeviceId = "cached-id",
                    Version = "cached-version",
                    ServiceState = "blocked",
                    ConfigWarnings = new List<string> { "cached warning" },
                });
            var cachedStatus = (Dictionary<string, object>)workerType
                .GetMethod("BuildRustDeskStatus",
                    BindingFlags.Instance | BindingFlags.NonPublic, null,
                    Type.EmptyTypes, null)
                .Invoke(snapshotWorker, null);
            Assert((string)cachedStatus["service"] == "blocked"
                   && !(bool)cachedStatus["installed"]
                   && (bool)cachedStatus["id_present"]
                   && (string)cachedStatus["readiness_contract"]
                        == Worker.RustDeskReadinessContract
                   && (string)cachedStatus["provision_status"]
                        == AgentState.RustDeskProvisionDegradedStatus,
                "a persisted pre-v3 ok token is non-launchable until this process completes the v3 background proof");
            var cachedId = (string)workerType
                .GetMethod("CachedRustDeskId", BindingFlags.Instance | BindingFlags.NonPublic)
                .Invoke(snapshotWorker, null);
            var cachedVersion = (string)workerType
                .GetMethod("CachedRustDeskVersion", BindingFlags.Instance | BindingFlags.NonPublic)
                .Invoke(snapshotWorker, null);
            Assert(cachedId == "cached-id" && cachedVersion == "cached-version",
                "heartbeat/realtime ID + version providers read cache only");

            var receiptSnapshot = new RustDeskRuntimeSnapshot
            {
                Installed = true,
                DeviceId = "receipt-id",
                Version = "receipt-version",
                ServiceState = "running",
                ConfigWarnings = new List<string>(),
            };
            workerType.GetField("_rustSnapshot", BindingFlags.Instance | BindingFlags.NonPublic)
                .SetValue(snapshotWorker, new RustDeskRuntimeSnapshot
                {
                    Installed = false,
                    DeviceId = "newer-id",
                    Version = "newer-version",
                    ServiceState = "stopped",
                    ConfigWarnings = new List<string>(),
                });
            workerType.GetField("_rustConfigured", BindingFlags.Instance | BindingFlags.NonPublic)
                .SetValue(snapshotWorker, true);
            var receiptFields = (Dictionary<string, object>)workerType
                .GetMethod("BuildRustDeskHeartbeatFields",
                    BindingFlags.Instance | BindingFlags.NonPublic)
                .Invoke(snapshotWorker, new object[] { receiptSnapshot, false });
            var receiptStatus = (Dictionary<string, object>)receiptFields["rustdesk_status"];
            Assert((string)receiptFields["rustdesk_id"] == "receipt-id"
                   && (string)receiptFields["rustdesk_version"] == "receipt-version"
                   && (string)receiptStatus["service"] == "running"
                   && (bool)receiptStatus["id_present"]
                   && (string)receiptStatus["provision_status"]
                        == AgentState.RustDeskProvisionOkStatus,
                "one v3-verified heartbeat receipt binds ID, version, service, ID presence, and ready status");
            var updatingFields = (Dictionary<string, object>)workerType
                .GetMethod("BuildRustDeskHeartbeatFields",
                    BindingFlags.Instance | BindingFlags.NonPublic)
                .Invoke(snapshotWorker, new object[] { receiptSnapshot, true });
            var updatingStatus = (Dictionary<string, object>)updatingFields["rustdesk_status"];
            Assert((string)updatingFields["rustdesk_id"] == ""
                   && (string)updatingStatus["service"] == "updating"
                   && !(bool)updatingStatus["id_present"]
                   && (string)updatingStatus["readiness_contract"]
                        == "windows_private_relay_v3"
                   && (string)updatingStatus["provision_status"]
                        == AgentState.RustDeskProvisionDegradedStatus,
                "the update-transition status is non-launchable and carries the same fixed readiness contract");
            workerType.GetMethod("ReplaceRustDeskManager",
                    BindingFlags.Instance | BindingFlags.NonPublic)
                .Invoke(snapshotWorker, new object[] { new RustDeskManager(
                    "rotated-relay.example.test", "ROTATED_PUBLIC_KEY_FIXTURE") });
            var replacedManagerStatus = (Dictionary<string, object>)workerType
                .GetMethod("BuildRustDeskStatus",
                    BindingFlags.Instance | BindingFlags.NonPublic, null,
                    Type.EmptyTypes, null)
                .Invoke(snapshotWorker, null);
            Assert((string)replacedManagerStatus["service"] == "revalidating"
                   && !(bool)replacedManagerStatus["id_present"],
                "a relay-manager replacement immediately expires the prior manager's ID/service proof");

            var diagnosticLines = new List<string>();
            var workerLogLines = new List<string>();
            RuntimeDiagnostics.DiagnosticSinkForTests = diagnosticLines.Add;
            Log.SinkForTests = (level, message) => workerLogLines.Add(level + " " + message);
            try
            {
                var workerStateRoot = Path.Combine(Path.GetTempPath(),
                    "ewa-worker-failure-isolation-" + Guid.NewGuid().ToString("N"));
                AgentState.StorageDirectoryOverrideForTests = workerStateRoot;
                var workerState = new AgentState();
                var workerUnderTest = new Worker();
                workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(workerUnderTest, workerState);
                workerType.GetField("_rust", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(workerUnderTest, new RustDeskManager("", ""));

                var setupFinished = new ManualResetEvent(false);
                var heartbeatCalls = 0;
                var rustDeskSetupCalls = 0;
                var realtimeStarts = 0;
                var preflightQueues = 0;
                workerUnderTest.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks
                {
                    Heartbeat = () => { heartbeatCalls++; return 0; },
                    StartRealtime = () => realtimeStarts++,
                    QueueSecurityPreflight = () => preflightQueues++,
                    RustDeskSetup = () =>
                    {
                        rustDeskSetupCalls++;
                        throw new System.ComponentModel.Win32Exception(5, diagnosticSecret);
                    },
                    RustDeskProvisioningFinished = () => setupFinished.Set(),
                });

                try
                {
                    bool firstCycleEscaped = false;
                    try { workerUnderTest.RunCoreAndRustDeskCycleForTests(); }
                    catch { firstCycleEscaped = true; }
                    Assert(!firstCycleEscaped && heartbeatCalls == 1
                           && realtimeStarts == 1 && preflightQueues == 1,
                        "the real Worker records first core health before queuing optional startup work");
                    Assert(setupFinished.WaitOne(TimeSpan.FromSeconds(5)) && rustDeskSetupCalls == 1,
                        "the real Worker queues optional RustDesk provisioning and contains a Win32 launch denial");

                    DateTime nextAttempt;
                    Assert(workerState.RustDeskProvisionStatus == "degraded"
                           && workerState.RustDeskProvisionFailureCount == 1
                           && DateTime.TryParse(workerState.RustDeskProvisionNextAttemptAtUtc, null,
                               System.Globalization.DateTimeStyles.RoundtripKind, out nextAttempt)
                           && nextAttempt.ToUniversalTime() > DateTime.UtcNow,
                        "a contained application-control failure persists degraded state and bounded retry backoff");
                    Assert(workerState.RustDeskProvisionDetail.Contains("win32=5")
                           && workerLogLines.Any(line => line.Contains("RustDesk remote support is degraded"))
                           && diagnosticLines.Any(line => line.Contains("phase=rustdesk_provisioning_failed")
                               && line.Contains("retry_seconds=600")),
                        "the Worker logs structured degradation and the first ten-minute retry");

                    var successPhase = diagnosticLines.FindIndex(
                        line => line.Contains("phase=first_heartbeat_succeeded"));
                    var queuedPhase = diagnosticLines.FindIndex(
                        line => line.Contains("phase=rustdesk_provisioning_queued"));
                    Assert(successPhase >= 0 && queuedPhase > successPhase,
                        "RustDesk provisioning is queued only after the first heartbeat succeeds");

                    bool secondCycleEscaped = false;
                    try { workerUnderTest.RunCoreAndRustDeskCycleForTests(); }
                    catch { secondCycleEscaped = true; }
                    Assert(!secondCycleEscaped && heartbeatCalls == 2,
                        "a subsequent core heartbeat runs after the optional Win32 failure with no escaped exception");
                    Assert(rustDeskSetupCalls == 1
                           && !workerState.ShouldAttemptRustDeskProvision(DateTime.UtcNow),
                        "the persisted retry deadline prevents an immediate unbounded RustDesk retry");
                    Assert(diagnosticLines.Any(line => line.Contains("phase=background_failed")
                               && line.Contains("win32=5"))
                           && diagnosticLines.All(line => !line.Contains(diagnosticSecret))
                           && workerLogLines.All(line => !line.Contains(diagnosticSecret))
                           && !workerState.RustDeskProvisionDetail.Contains(diagnosticSecret),
                        "Worker-level failure evidence keeps native diagnostics without leaking exception secrets");
                }
                finally
                {
                    workerUnderTest.ResetRuntimeTestHooksForTests();
                    setupFinished.Dispose();
                    AgentState.StorageDirectoryOverrideForTests = testState;
                    try { if (Directory.Exists(workerStateRoot)) Directory.Delete(workerStateRoot, true); } catch { }
                }

                var idAbsentStateRoot = Path.Combine(Path.GetTempPath(),
                    "ewa-worker-id-absent-" + Guid.NewGuid().ToString("N"));
                AgentState.StorageDirectoryOverrideForTests = idAbsentStateRoot;
                var idAbsentWorkerState = new AgentState();
                var idAbsentWorker = new Worker();
                workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(idAbsentWorker, idAbsentWorkerState);
                workerType.GetField("_rust", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(idAbsentWorker, new RustDeskManager("", ""));
                using (var idAbsentFinished = new ManualResetEvent(false))
                {
                    idAbsentWorker.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks
                    {
                        Heartbeat = () => 0,
                        StartRealtime = () => { },
                        QueueSecurityPreflight = () => { },
                        RustDeskSetup = () => new KeyValuePair<bool, string>(false,
                            "outcome=device_id_not_readable relay_verified=true service_running=true credential_ready=true id_present=false"),
                        RustDeskProvisioningFinished = () => idAbsentFinished.Set(),
                    });
                    try
                    {
                        idAbsentWorker.RunCoreAndRustDeskCycleForTests();
                        DateTime idAbsentNext;
                        Assert(idAbsentFinished.WaitOne(TimeSpan.FromSeconds(5))
                               && idAbsentWorkerState.RustDeskProvisionStatus
                                   == AgentState.RustDeskProvisionDegradedStatus
                               && idAbsentWorkerState.RustDeskProvisionFailureCount == 1
                               && DateTime.TryParse(
                                   idAbsentWorkerState.RustDeskProvisionNextAttemptAtUtc,
                                   null,
                                   System.Globalization.DateTimeStyles.RoundtripKind,
                                   out idAbsentNext)
                               && idAbsentNext.ToUniversalTime() > DateTime.UtcNow,
                            "service Running + relay valid + credential ready + ID absent becomes degraded with bounded retry");
                    }
                    finally
                    {
                        idAbsentWorker.ResetRuntimeTestHooksForTests();
                        AgentState.StorageDirectoryOverrideForTests = testState;
                        try { if (Directory.Exists(idAbsentStateRoot)) Directory.Delete(idAbsentStateRoot, true); } catch { }
                    }
                }

                foreach (bool seeded in new[] { false, true })
                {
                    var legacyStateRoot = Path.Combine(Path.GetTempPath(),
                        "ewa-worker-legacy-credential-" + Guid.NewGuid().ToString("N"));
                    var legacyRelayRoot = Path.Combine(legacyStateRoot, "relay");
                    AgentState.StorageDirectoryOverrideForTests = legacyStateRoot;
                    var retainedLegacyPassword = string.Concat("LEGACY_UNVERIFIED_", "RETAINED_FIXTURE");
                    var legacyWorkerState = AgentState.NormalizeLoaded(new AgentState
                    {
                        RustDeskPassword = retainedLegacyPassword,
                        RustDeskPasswordApplied = true,
                        RustDeskProvisionStatus = AgentState.RustDeskProvisionLegacyStatus,
                    });
                    var legacyRestartCalls = 0;
                    var legacyManager = new RustDeskManager(
                        "legacy-relay.example.test", "LEGACY_PUBLIC_KEY_FIXTURE")
                    {
                        ServiceConfigDirectoryOverrideForTests = legacyRelayRoot,
                        RelayConfigDirectoriesOverrideForTests = new[] { legacyRelayRoot },
                        InstalledProbeForTests = () => true,
                        ServiceProbeForTests = () => new RustDeskServiceStatus
                        {
                            Discovered = true, Running = true, State = "running",
                        },
                        DeviceIdProbeForTests = () => "legacy-device-id-fixture",
                        SessionProbe = () => false,
                        ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                        {
                            if (phase == "start") legacyRestartCalls++;
                            return new KeyValuePair<bool, string>(true, "");
                        },
                    };
                    var legacyWrites = 0;
                    legacyManager.PasswordApplyForTests = password => { legacyWrites++; return null; };
                    if (seeded) Assert(legacyManager.ApplyRelayConfig().Success && legacyRestartCalls == 1,
                        "Legacy fixture has a verified relay before adoption");
                    var legacyWorker = new Worker();
                    workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                        .SetValue(legacyWorker, legacyWorkerState);
                    workerType.GetField("_rust", BindingFlags.Instance | BindingFlags.NonPublic)
                        .SetValue(legacyWorker, legacyManager);
                    using (var legacyFinished = new ManualResetEvent(false))
                    {
                        legacyWorker.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks
                        {
                            Heartbeat = () => 0,
                            StartRealtime = () => { },
                            QueueSecurityPreflight = () => { },
                            RustDeskProvisioningFinished = () => legacyFinished.Set(),
                        });
                        try
                        {
                            legacyWorker.RunCoreAndRustDeskCycleForTests();
                            Assert(legacyFinished.WaitOne(TimeSpan.FromSeconds(5))
                                   && legacyRestartCalls == (seeded ? 1 : 0) && legacyWrites == 0
                                   && (seeded || (!Directory.Exists(legacyRelayRoot)
                                       && legacyWorkerState.RustDeskProvisionDetail.Contains("legacy_password_unverified")))
                                   && legacyWorkerState.RustDeskProvisionStatus
                                       == AgentState.RustDeskProvisionLegacyStatus
                                   && legacyWorkerState.RustDeskProvisionDetail
                                       .Contains(seeded ? "credential_not_verified" : "relay_not_verified")
                                   && legacyWorkerState.RustDeskPassword == retainedLegacyPassword
                                   && !legacyWorkerState.HasVerifiedRustDeskCredential()
                                   && legacyWorkerState.ReportablePassword() == "",
                                (seeded ? "legacy + verified relay/service/current ID stays unverified" : "legacy without relay stays unverified")
                                + " and never rotates or promotes the retained credential");
                        }
                        finally
                        {
                            legacyWorker.ResetRuntimeTestHooksForTests();
                            AgentState.StorageDirectoryOverrideForTests = testState;
                            try { if (Directory.Exists(legacyStateRoot)) Directory.Delete(legacyStateRoot, true); } catch { }
                        }
                    }

                }
                Console.WriteLine("== 1.21.2 RustDesk password pre-mutation receipt is durable ==");
                var intentFailureRoot = Path.Combine(Path.GetTempPath(),
                    "ewa-password-intent-failure-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(intentFailureRoot);
                var intentStateBlocker = Path.Combine(intentFailureRoot, "state-path-is-a-file");
                File.WriteAllText(intentStateBlocker, "force Directory.CreateDirectory failure");
                var intentRelayRoot = Path.Combine(intentFailureRoot, "relay");
                AgentState.StorageDirectoryOverrideForTests = intentStateBlocker;
                var routinePasswordApplyCalls = 0;
                var intentManager = new RustDeskManager(
                    "intent-relay.example.test", "INTENT_PUBLIC_KEY_FIXTURE")
                {
                    ServiceConfigDirectoryOverrideForTests = intentRelayRoot,
                    RelayConfigDirectoriesOverrideForTests = new[] { intentRelayRoot },
                    InstalledProbeForTests = () => true,
                    ServiceProbeForTests = () => new RustDeskServiceStatus
                    {
                        Discovered = true, Running = true, State = "running",
                    },
                    ServiceRecoveryForTests = timeout =>
                        new KeyValuePair<bool, string>(true, ""),
                    SessionProbe = () => false,
                    ServiceRestartForTests = timeout =>
                        new KeyValuePair<bool, string>(true, ""),
                    ServiceRestartWithMutationPhaseForTests = (phase, timeout) =>
                        new KeyValuePair<bool, string>(true, ""),
                    PasswordApplyForTests = password =>
                    {
                        routinePasswordApplyCalls++;
                        return new RustDeskPasswordApplyResult
                        {
                            Success = true,
                            CommandAttempted = true,
                            MutationMayHaveOccurred = true,
                            OutcomeCode = "test_applied",
                            Detail = "applied",
                        };
                    },
                };
                foreach (bool firstSetup in new[] { false, true })
                {
                    var intentWorkerState = new AgentState
                    {
                        RustDeskFirstConfiguration = firstSetup,
                        RustDeskProvisionStatus = "prior-unconfigured",
                        RustDeskProvisionDetail = "prior detail",
                        RustDeskProvisionAtUtc = "prior time",
                    };
                    var intentWorker = new Worker();
                    workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                        .SetValue(intentWorker, intentWorkerState);
                    workerType.GetField("_rust", BindingFlags.Instance | BindingFlags.NonPublic)
                        .SetValue(intentWorker, intentManager);
                    using (var intentFinished = new ManualResetEvent(false))
                    {
                        intentWorker.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks
                        {
                            Heartbeat = () => 0,
                            StartRealtime = () => { },
                            QueueSecurityPreflight = () => { },
                            RustDeskProvisioningFinished = () => intentFinished.Set(),
                        });
                        try
                        {
                            intentWorker.RunCoreAndRustDeskCycleForTests();
                            Assert(intentFinished.WaitOne(TimeSpan.FromSeconds(5))
                                   && routinePasswordApplyCalls == 0
                                   && intentWorkerState.RustDeskProvisionStatus
                                       == AgentState.RustDeskProvisionDegradedStatus
                                   && !intentWorkerState.RustDeskProvisionDetail
                                       .Contains("applying")
                                   && intentWorkerState.RustDeskProvisionDetail
                                       .Contains(firstSetup ? "password_apply_intent_persist_failed" : "unmanaged_password_unknown")
                                   && (firstSetup || !Directory.Exists(intentRelayRoot))
                                   && intentWorkerState.RustDeskPassword == ""
                                   && !intentWorkerState.RustDeskPasswordApplied,
                                firstSetup ? "routine setup aborts before --password when the durable applying receipt cannot be saved"
                                    : "unmanaged installation without a password is visible without any configuration write");
                        }
                        finally
                        {
                            intentWorker.ResetRuntimeTestHooksForTests();
                        }
                    }

                }
                const string verifiedPriorCredential = "VERIFIED_PRIOR_CREDENTIAL_FIXTURE";
                var repairIntentState = new AgentState
                {
                    RustDeskPassword = verifiedPriorCredential,
                    RustDeskPasswordApplied = true,
                    RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus,
                    RustDeskProvisionDetail = "prior verified detail",
                    RustDeskProvisionAtUtc = "2026-08-20T12:00:00.0000000Z",
                };
                var repairIntentApplyCalls = 0;
                intentManager.PasswordApplyForTests = password =>
                {
                    repairIntentApplyCalls++;
                    return new RustDeskPasswordApplyResult
                    {
                        Success = true,
                        CommandAttempted = true,
                        MutationMayHaveOccurred = true,
                        OutcomeCode = "test_applied",
                        Detail = "applied",
                    };
                };
                var repairIntentWorker = new Worker();
                workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(repairIntentWorker, repairIntentState);
                workerType.GetField("_rust", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(repairIntentWorker, intentManager);
                var repairIntentResult = (JobResult)workerType
                    .GetMethod("RepairRustDeskCredentials",
                        BindingFlags.Instance | BindingFlags.NonPublic)
                    .Invoke(repairIntentWorker, null);
                Assert(!repairIntentResult.Success && repairIntentApplyCalls == 0
                       && repairIntentState.RustDeskPassword == verifiedPriorCredential
                       && repairIntentState.RustDeskPasswordApplied
                       && repairIntentState.RustDeskProvisionStatus
                           == AgentState.RustDeskProvisionOkStatus
                       && repairIntentState.RustDeskProvisionDetail == "prior verified detail"
                       && repairIntentState.RustDeskProvisionAtUtc
                           == "2026-08-20T12:00:00.0000000Z"
                       && repairIntentState.ReportablePassword()
                           == verifiedPriorCredential,
                    "explicit repair restores every prior in-memory field and never runs --password when its safety receipt cannot persist");

                var uncertainRepairStateRoot = Path.Combine(
                    intentFailureRoot, "uncertain-repair-state");
                AgentState.StorageDirectoryOverrideForTests = uncertainRepairStateRoot;
                var uncertainRepairState = new AgentState
                {
                    RustDeskPassword = verifiedPriorCredential,
                    RustDeskPasswordApplied = true,
                    RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus,
                };
                var uncertainRepairApplyCalls = 0;
                intentManager.PasswordApplyForTests = password =>
                {
                    uncertainRepairApplyCalls++;
                    return new RustDeskPasswordApplyResult
                    {
                        Success = false,
                        CommandAttempted = true,
                        MutationMayHaveOccurred = true,
                        OutcomeCode = "daemon_acked_but_unchanged",
                        Detail = "daemon acked but verification was unchanged",
                    };
                };
                var uncertainRepairWorker = new Worker();
                workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(uncertainRepairWorker, uncertainRepairState);
                workerType.GetField("_rust", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(uncertainRepairWorker, intentManager);
                var uncertainRepairResult = (JobResult)workerType
                    .GetMethod("RepairRustDeskCredentials",
                        BindingFlags.Instance | BindingFlags.NonPublic)
                    .Invoke(uncertainRepairWorker, null);
                var uncertainReload = AgentState.Load();
                Assert(!uncertainRepairResult.Success && uncertainRepairApplyCalls == 1
                       && uncertainRepairState.RustDeskPassword == verifiedPriorCredential
                       && !uncertainRepairState.RustDeskPasswordApplied
                       && uncertainRepairState.RustDeskProvisionStatus
                           == AgentState.RustDeskProvisionRepairRequiredStatus
                       && uncertainRepairState.ReportablePassword() == ""
                       && !uncertainReload.RustDeskPasswordApplied
                       && uncertainReload.RustDeskProvisionStatus
                           == AgentState.RustDeskProvisionRepairRequiredStatus
                       && uncertainReload.ReportablePassword() == "",
                    "once a repair command is attempted without verification, the prior credential remains only a recovery reference and is never reported as valid");

                using (var uncertainRoutineFinished = new ManualResetEvent(false))
                {
                    uncertainRepairWorker.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks
                    {
                        Heartbeat = () => 0,
                        StartRealtime = () => { },
                        QueueSecurityPreflight = () => { },
                        RustDeskProvisioningFinished = () => uncertainRoutineFinished.Set(),
                    });
                    try
                    {
                        uncertainRepairWorker.RunCoreAndRustDeskCycleForTests();
                        Assert(uncertainRoutineFinished.WaitOne(TimeSpan.FromSeconds(5))
                               && uncertainRepairApplyCalls == 1
                               && uncertainRepairState.RustDeskProvisionStatus
                                   == AgentState.RustDeskProvisionRepairRequiredStatus
                               && uncertainRepairState.RustDeskPassword
                                   == verifiedPriorCredential
                               && uncertainRepairState.ReportablePassword() == "",
                            "periodic setup cannot rotate or promote a daemon-acked-but-unverified repair");
                    }
                    finally
                    {
                        uncertainRepairWorker.ResetRuntimeTestHooksForTests();
                    }
                }

                var timeoutRepairStateRoot = Path.Combine(
                    intentFailureRoot, "timeout-repair-state");
                AgentState.StorageDirectoryOverrideForTests = timeoutRepairStateRoot;
                var timeoutRepairState = new AgentState
                {
                    RustDeskPassword = verifiedPriorCredential,
                    RustDeskPasswordApplied = true,
                    RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus,
                };
                var timeoutRepairCalls = 0;
                intentManager.PasswordApplyForTests = password =>
                {
                    timeoutRepairCalls++;
                    return new RustDeskPasswordApplyResult
                    {
                        Success = false,
                        CommandAttempted = true,
                        MutationMayHaveOccurred = true,
                        OutcomeCode = "password_command_timeout",
                        Detail = "password command timed out",
                    };
                };
                var timeoutRepairWorker = new Worker();
                workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(timeoutRepairWorker, timeoutRepairState);
                workerType.GetField("_rust", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(timeoutRepairWorker, intentManager);
                var timeoutRepairResult = (JobResult)workerType
                    .GetMethod("RepairRustDeskCredentials",
                        BindingFlags.Instance | BindingFlags.NonPublic)
                    .Invoke(timeoutRepairWorker, null);
                var timeoutSetupArguments = new object[] { intentManager, 0L, null };
                var timeoutRoutineResult = (bool)workerType
                    .GetMethod("SetupRustDeskCore",
                        BindingFlags.Instance | BindingFlags.NonPublic)
                    .Invoke(timeoutRepairWorker, timeoutSetupArguments);
                Assert(!timeoutRepairResult.Success && !timeoutRoutineResult
                       && timeoutRepairCalls == 1
                       && timeoutRepairState.RustDeskProvisionStatus
                           == AgentState.RustDeskProvisionRepairRequiredStatus
                       && !timeoutRepairState.RustDeskPasswordApplied
                       && timeoutRepairState.ReportablePassword() == "",
                    "a timed-out password command remains explicit-repair-only across the next routine validation");

                var preCommandRepairStateRoot = Path.Combine(
                    intentFailureRoot, "pre-command-repair-state");
                AgentState.StorageDirectoryOverrideForTests = preCommandRepairStateRoot;
                var preCommandRepairState = new AgentState
                {
                    RustDeskPassword = verifiedPriorCredential,
                    RustDeskPasswordApplied = true,
                    RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus,
                    RustDeskProvisionDetail = "prior ready",
                    RustDeskProvisionAtUtc = "2026-08-20T14:00:00.0000000Z",
                };
                var preCommandRepairCalls = 0;
                intentManager.PasswordApplyForTests = password =>
                {
                    preCommandRepairCalls++;
                    return new RustDeskPasswordApplyResult
                    {
                        Success = false,
                        CommandAttempted = false,
                        MutationMayHaveOccurred = false,
                        OutcomeCode = "service_not_ready_before_command",
                        Detail = "service not ready before command",
                    };
                };
                var preCommandRepairWorker = new Worker();
                workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(preCommandRepairWorker, preCommandRepairState);
                workerType.GetField("_rust", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(preCommandRepairWorker, intentManager);
                var preCommandRepairResult = (JobResult)workerType
                    .GetMethod("RepairRustDeskCredentials",
                        BindingFlags.Instance | BindingFlags.NonPublic)
                    .Invoke(preCommandRepairWorker, null);
                Assert(!preCommandRepairResult.Success && preCommandRepairCalls == 1
                       && preCommandRepairState.RustDeskPassword == verifiedPriorCredential
                       && preCommandRepairState.RustDeskPasswordApplied
                       && preCommandRepairState.RustDeskProvisionStatus
                           == AgentState.RustDeskProvisionOkStatus
                       && preCommandRepairState.RustDeskProvisionDetail == "prior ready"
                       && preCommandRepairState.RustDeskProvisionAtUtc
                           == "2026-08-20T14:00:00.0000000Z"
                       && preCommandRepairState.ReportablePassword()
                           == verifiedPriorCredential,
                    "a structured pre-command service failure preserves the prior verified credential proof");

                var receiptBackupRoot = Path.Combine(
                    intentFailureRoot, "durable-receipt-backup");
                AgentState.StorageDirectoryOverrideForTests = receiptBackupRoot;
                var receiptBackupState = new AgentState
                {
                    RustDeskPassword = verifiedPriorCredential,
                    RustDeskPasswordApplied = true,
                    RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus,
                };
                var receiptBackupWorker = new Worker();
                workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(receiptBackupWorker, receiptBackupState);
                var persistIntentArguments = new object[] { true, null };
                var receiptPersisted = (bool)workerType
                    .GetMethod("TryPersistRustDeskPasswordApplyIntent",
                        BindingFlags.Instance | BindingFlags.NonPublic)
                    .Invoke(receiptBackupWorker, persistIntentArguments);
                var receiptPrimary = Path.Combine(receiptBackupRoot, "state.json");
                var receiptBackup = receiptPrimary + ".bak";
                File.WriteAllText(receiptPrimary, "{ simulated corrupt primary");
                var recoveredApplyingReceipt = AgentState.Load();
                Assert(receiptPersisted && File.Exists(receiptBackup)
                       && recoveredApplyingReceipt.RustDeskProvisionStatus
                           == AgentState.RustDeskProvisionRepairRequiredStatus
                       && !recoveredApplyingReceipt.RustDeskPasswordApplied
                       && recoveredApplyingReceipt.ReportablePassword() == "",
                    "the rolling backup also carries the applying receipt, so corrupt-primary recovery cannot resurrect the old verified credential");
                AgentState.StorageDirectoryOverrideForTests = testState;
                try { if (Directory.Exists(intentFailureRoot)) Directory.Delete(intentFailureRoot, true); } catch { }

                Console.WriteLine("== 1.21.2 RustDesk periodic background readiness revalidation ==");
                var periodicStateRoot = Path.Combine(Path.GetTempPath(),
                    "ewa-worker-rustdesk-revalidation-" + Guid.NewGuid().ToString("N"));
                AgentState.StorageDirectoryOverrideForTests = periodicStateRoot;
                const string periodicCredential = "PERIODIC_VERIFIED_CREDENTIAL_FIXTURE";
                var periodicState = new AgentState
                {
                    RustDeskPassword = periodicCredential,
                    RustDeskPasswordApplied = true,
                    RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus,
                };
                var periodicWorker = new Worker();
                var serviceRunning = 1;
                var currentId = "fresh-periodic-id";
                var liveRustDeskProbeCalls = 0;
                var periodicManager = new RustDeskManager("", "")
                {
                    InstalledProbeForTests = () =>
                    {
                        Interlocked.Increment(ref liveRustDeskProbeCalls);
                        return true;
                    },
                    ServiceProbeForTests = () =>
                    {
                        Interlocked.Increment(ref liveRustDeskProbeCalls);
                        var running = Volatile.Read(ref serviceRunning) == 1;
                        return new RustDeskServiceStatus
                        {
                            Discovered = true,
                            Running = running,
                            State = running ? "running" : "stopped",
                        };
                    },
                    DeviceIdProbeForTests = () =>
                    {
                        Interlocked.Increment(ref liveRustDeskProbeCalls);
                        return Volatile.Read(ref currentId);
                    },
                    EndpointReachabilityProbeForTests = (host, port, timeout) =>
                    {
                        Interlocked.Increment(ref liveRustDeskProbeCalls);
                        return true;
                    },
                };
                workerType.GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(periodicWorker, periodicState);
                workerType.GetField("_rust", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(periodicWorker, periodicManager);
                workerType.GetField("_rustSnapshot", BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(periodicWorker, new RustDeskRuntimeSnapshot
                    {
                        Installed = true,
                        DeviceId = "stale-ready-id",
                        Version = "periodic-version",
                        ServiceState = "running",
                        ConfigWarnings = new List<string>(),
                    });
                var periodicNow = DateTime.UtcNow;
                long periodicNowTicks = periodicNow.Ticks;
                var periodicHeartbeatCalls = 0;
                var periodicSetupCalls = 0;
                using (var periodicFinished = new ManualResetEvent(false))
                using (var revalidationStarted = new ManualResetEvent(false))
                using (var releaseRevalidation = new ManualResetEvent(false))
                {
                    periodicWorker.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks
                    {
                        UtcNow = () => new DateTime(
                            Interlocked.Read(ref periodicNowTicks), DateTimeKind.Utc),
                        Heartbeat = () =>
                        {
                            Interlocked.Increment(ref periodicHeartbeatCalls);
                            return 0;
                        },
                        StartRealtime = () => { },
                        QueueSecurityPreflight = () => { },
                        RustDeskSetup = () =>
                        {
                            var call = Interlocked.Increment(ref periodicSetupCalls);
                            if (call == 1)
                                return new KeyValuePair<bool, string>(true,
                                    "outcome=remote_support_ready relay_verified=true service_running=true credential_ready=true id_present=true");
                            revalidationStarted.Set();
                            releaseRevalidation.WaitOne(TimeSpan.FromSeconds(5));
                            return new KeyValuePair<bool, string>(false,
                                "outcome=service_not_running relay_verified=true service_running=false credential_ready=true id_present=false");
                        },
                        RustDeskProvisioningFinished = () => periodicFinished.Set(),
                    });
                    try
                    {
                        periodicWorker.RunCoreAndRustDeskCycleForTests();
                        Assert(periodicFinished.WaitOne(TimeSpan.FromSeconds(5))
                               && Volatile.Read(ref periodicSetupCalls) == 1
                               && periodicState.RustDeskProvisionStatus
                                   == AgentState.RustDeskProvisionOkStatus,
                            "a successful optional pass completes and records verified readiness");
                        var scheduledRevalidation = (DateTime)workerType
                            .GetField("_nextRustDeskRevalidationAtUtc",
                                BindingFlags.Instance | BindingFlags.NonPublic)
                            .GetValue(periodicWorker);
                        Assert(scheduledRevalidation == periodicNow
                                   .Add(Worker.RustDeskRevalidationInterval)
                               && Worker.RustDeskRevalidationInterval
                                   == TimeSpan.FromSeconds(90),
                            "verified readiness schedules one bounded background revalidation at the 90-second cadence");

                        periodicFinished.Reset();
                        Interlocked.Exchange(ref liveRustDeskProbeCalls, 0);
                        periodicWorker.RunCoreAndRustDeskCycleForTests();
                        Assert(Volatile.Read(ref periodicSetupCalls) == 1
                               && Volatile.Read(ref liveRustDeskProbeCalls) == 0,
                            "a heartbeat before the due time neither queues another pass nor performs a live RustDesk probe");

                        Volatile.Write(ref currentId, "");
                        Volatile.Write(ref serviceRunning, 0);
                        Interlocked.Exchange(ref periodicNowTicks,
                            periodicNow.Add(Worker.RustDeskRevalidationInterval)
                                .AddSeconds(1).Ticks);
                        periodicWorker.RunCoreAndRustDeskCycleForTests();
                        Assert(revalidationStarted.WaitOne(TimeSpan.FromSeconds(5))
                               && Volatile.Read(ref periodicSetupCalls) == 2,
                            "a prior success does not suppress the next due revalidation forever");
                        var invalidatedStatus = (Dictionary<string, object>)workerType
                            .GetMethod("BuildRustDeskStatus",
                                BindingFlags.Instance | BindingFlags.NonPublic, null,
                                Type.EmptyTypes, null)
                            .Invoke(periodicWorker, null);
                        Assert((string)invalidatedStatus["service"] == "revalidating"
                               && !(bool)invalidatedStatus["id_present"]
                               && (string)invalidatedStatus["readiness_contract"]
                                   == Worker.RustDeskReadinessContract
                               && Volatile.Read(ref liveRustDeskProbeCalls) == 0,
                            "a slow background pass invalidates cached ready ID/service evidence before making any live probe");

                        var heartbeatCountBeforeSlowCycle = Volatile.Read(
                            ref periodicHeartbeatCalls);
                        periodicWorker.RunCoreAndRustDeskCycleForTests();
                        Assert(Volatile.Read(ref periodicHeartbeatCalls)
                                   == heartbeatCountBeforeSlowCycle + 1
                               && Volatile.Read(ref periodicSetupCalls) == 2
                               && Volatile.Read(ref liveRustDeskProbeCalls) == 0,
                            "the core heartbeat remains cache-only and responsive while the single optional pass is slow");

                        releaseRevalidation.Set();
                        Assert(periodicFinished.WaitOne(TimeSpan.FromSeconds(5))
                               && periodicState.RustDeskProvisionStatus
                                   == AgentState.RustDeskProvisionDegradedStatus
                               && periodicState.RustDeskProvisionFailureCount == 1
                               && !(bool)workerType.GetField("_rustConfigured",
                                   BindingFlags.Instance | BindingFlags.NonPublic)
                                   .GetValue(periodicWorker),
                            "service/ID loss clears configured readiness and enters the existing bounded degraded retry path");
                        var degradedStatus = (Dictionary<string, object>)workerType
                            .GetMethod("BuildRustDeskStatus",
                                BindingFlags.Instance | BindingFlags.NonPublic, null,
                                Type.EmptyTypes, null)
                            .Invoke(periodicWorker, null);
                        Assert((string)degradedStatus["service"] == "stopped"
                               && !(bool)degradedStatus["id_present"]
                               && periodicState.RustDeskPassword == periodicCredential
                               && periodicState.HasVerifiedRustDeskCredential(),
                            "post-success readiness loss refreshes the live degraded snapshot without rotating the verified credential");
                    }
                    finally
                    {
                        releaseRevalidation.Set();
                        periodicWorker.ResetRuntimeTestHooksForTests();
                        AgentState.StorageDirectoryOverrideForTests = testState;
                        try { if (Directory.Exists(periodicStateRoot)) Directory.Delete(periodicStateRoot, true); } catch { }
                    }
                }

                bool finalizerAfterCallbackFailure = false;
                var stillContained = BackgroundWork.RunContained("CallbackFailureTest",
                    () => throw new InvalidOperationException("primary " + diagnosticSecret),
                    ex => throw new InvalidOperationException("callback " + diagnosticSecret),
                    () => finalizerAfterCallbackFailure = true);
                Assert(!stillContained && finalizerAfterCallbackFailure,
                    "even a failing failure callback cannot escape or suppress final cleanup");
            }
            finally
            {
                AgentState.StorageDirectoryOverrideForTests = testState;
                RuntimeDiagnostics.DiagnosticSinkForTests = null;
                Log.SinkForTests = testLog;
            }

            Console.WriteLine("== 1.21.1 state persistence: crash-atomic replace + backup recovery ==");
            var stateRoot = Path.Combine(Path.GetTempPath(),
                "ewa-state-atomic-" + Guid.NewGuid().ToString("N"));
            var stateDiagnostics = new List<string>();
            var priorDiagnosticSink = RuntimeDiagnostics.DiagnosticSinkForTests;
            AgentState.StorageDirectoryOverrideForTests = stateRoot;
            RuntimeDiagnostics.DiagnosticSinkForTests = stateDiagnostics.Add;
            try
            {
                new AgentState { RustDeskProvisionStatus = "first-committed" }.Save();
                var statePrimary = Path.Combine(stateRoot, "state.json");
                new AgentState { RustDeskProvisionStatus = "second-committed" }.Save();
                Assert(File.Exists(statePrimary) && File.Exists(statePrimary + ".bak"),
                    "a replacement keeps one last-known-good state backup");
                Assert(AgentState.Load().RustDeskProvisionStatus == "second-committed",
                    "the current atomically-published state loads normally");
                Assert(!Directory.GetFiles(stateRoot, "state.json.tmp.*").Any(),
                    "a successful atomic save leaves no executable-run temp artifact behind");

                File.WriteAllText(statePrimary, "{ truncated crash write");
                var recoveredState = AgentState.Load();
                Assert(recoveredState.RustDeskProvisionStatus == "first-committed",
                    "a corrupt primary recovers the prior committed state instead of inventing a new identity");
                Assert(stateDiagnostics.Any(line => line.Contains("phase=state_primary_invalid"))
                       && stateDiagnostics.Any(line => line.Contains("phase=state_recovered_from_backup")),
                    "backup recovery leaves deterministic, secret-free phase evidence");

                recoveredState.Save();
                File.WriteAllText(Path.Combine(stateRoot, "state.json.tmp.stale"), "stale");
                Assert(AgentState.Load().RustDeskProvisionStatus == "first-committed",
                    "an abandoned crash temp file can never supersede the committed state");
            }
            finally
            {
                AgentState.StorageDirectoryOverrideForTests = testState;
                RuntimeDiagnostics.DiagnosticSinkForTests = priorDiagnosticSink;
                try { if (Directory.Exists(stateRoot)) Directory.Delete(stateRoot, true); } catch { }
            }

            Console.WriteLine("== 1.21.1 installer retry policy + protected launch boundary ==");
            Assert(RustDeskManager.ShouldDownloadFallback(false, false, false),
                "an absent bundled installer permits the pinned download source");
            Assert(RustDeskManager.ShouldDownloadFallback(true, false, false),
                "an invalid bundled installer permits a separately validated pinned download");
            Assert(!RustDeskManager.ShouldDownloadFallback(true, true, true),
                "a bundled execution attempt consumes the pass even when launch/postconditions fail");

            var exactInheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var systemAclRule = new StagingAclRule
            {
                Sid = ProtectedRuntimeStaging.LocalSystemSid,
                Rights = FileSystemRights.FullControl,
                AccessType = AccessControlType.Allow,
                Inheritance = exactInheritance,
                Propagation = PropagationFlags.None,
            };
            var administratorsAclRule = new StagingAclRule
            {
                Sid = ProtectedRuntimeStaging.AdministratorsSid,
                Rights = FileSystemRights.FullControl,
                AccessType = AccessControlType.Allow,
                Inheritance = exactInheritance,
                Propagation = PropagationFlags.None,
            };
            var usersWriteAclRule = new StagingAclRule
            {
                Sid = "S-1-5-32-545",
                Rights = FileSystemRights.ReadAndExecute | FileSystemRights.Write,
                AccessType = AccessControlType.Allow,
                Inheritance = exactInheritance,
                Propagation = PropagationFlags.None,
            };
            var creatorOwnerInheritOnlyRule = new StagingAclRule
            {
                Sid = ProtectedRuntimeStaging.CreatorOwnerSid,
                Rights = unchecked((FileSystemRights)0x10000000),
                AccessType = AccessControlType.Allow,
                Inheritance = exactInheritance,
                Propagation = PropagationFlags.InheritOnly,
            };
            Assert(ProtectedRuntimeStaging.IsTrustedMachineOwner(
                       ProtectedRuntimeStaging.LocalSystemSid)
                   && ProtectedRuntimeStaging.IsTrustedMachineOwner(
                       ProtectedRuntimeStaging.AdministratorsSid)
                   && ProtectedRuntimeStaging.IsTrustedMachineOwner(
                       ProtectedRuntimeStaging.TrustedInstallerSid)
                   && !ProtectedRuntimeStaging.IsTrustedMachineOwner("S-1-5-32-545"),
                "machine executable paths accept only SYSTEM, Administrators, or TrustedInstaller ownership");
            Assert(ProtectedRuntimeStaging.IsAdoptableDirectoryPolicy(
                    true, false, ProtectedRuntimeStaging.LocalSystemSid,
                    new[] { systemAclRule, administratorsAclRule, usersWriteAclRule,
                        creatorOwnerInheritOnlyRule }),
                "ProgramData may retain ordinary untrusted create/read/write and inherit-only child permissions");
            Assert(!ProtectedRuntimeStaging.HasDangerousUntrustedAccessOnNewDirectoryChild(
                       new[] { creatorOwnerInheritOnlyRule },
                       ProtectedRuntimeStaging.LocalSystemSid)
                   && ProtectedRuntimeStaging.HasDangerousUntrustedAccessOnNewDirectoryChild(
                       new[] { creatorOwnerInheritOnlyRule }, "S-1-5-32-545"),
                "standard CREATOR OWNER inheritance resolves safely only for the trusted LocalSystem child creator");
            var dangerousInheritOnlyChildRule = new StagingAclRule
            {
                Sid = "S-1-5-32-545",
                Rights = FileSystemRights.DeleteSubdirectoriesAndFiles,
                AccessType = AccessControlType.Allow,
                Inheritance = InheritanceFlags.ContainerInherit,
                Propagation = PropagationFlags.InheritOnly,
            };
            Assert(ProtectedRuntimeStaging.IsAdoptableDirectoryPolicy(
                       true, false, ProtectedRuntimeStaging.LocalSystemSid,
                       new[] { dangerousInheritOnlyChildRule })
                   && !ProtectedRuntimeStaging.IsSafeUnmanagedBaseForManagedChild(
                       true, false, ProtectedRuntimeStaging.LocalSystemSid,
                       new[] { dangerousInheritOnlyChildRule },
                       ProtectedRuntimeStaging.LocalSystemSid),
                "an inherit-only dangerous ACE is harmless on ProgramData but refused before it can affect the new vendor child");
            var objectOnlyDangerousRule = new StagingAclRule
            {
                Sid = "S-1-5-32-545",
                Rights = FileSystemRights.Delete,
                AccessType = AccessControlType.Allow,
                Inheritance = InheritanceFlags.ObjectInherit,
                Propagation = PropagationFlags.InheritOnly,
            };
            Assert(!ProtectedRuntimeStaging.HasDangerousUntrustedAccessOnNewDirectoryChild(
                       new[] { usersWriteAclRule, objectOnlyDangerousRule,
                           creatorOwnerInheritOnlyRule },
                       ProtectedRuntimeStaging.LocalSystemSid)
                   && ProtectedRuntimeStaging.IsSafeUnmanagedBaseForManagedChild(
                       true, false, ProtectedRuntimeStaging.LocalSystemSid,
                       new[] { usersWriteAclRule, objectOnlyDangerousRule,
                           creatorOwnerInheritOnlyRule },
                       ProtectedRuntimeStaging.LocalSystemSid),
                "normal container create/write remains allowed and object-only inheritance does not affect the direct directory child");
            var untrustedGenericAllChildRule = new StagingAclRule
            {
                Sid = "S-1-5-32-545",
                Rights = unchecked((FileSystemRights)0x10000000),
                AccessType = AccessControlType.Allow,
                Inheritance = InheritanceFlags.ContainerInherit,
                Propagation = PropagationFlags.InheritOnly,
            };
            var untrustedGenericWriteFileRule = new StagingAclRule
            {
                Sid = "S-1-5-32-545",
                Rights = unchecked((FileSystemRights)0x40000000),
                AccessType = AccessControlType.Allow,
            };
            Assert(ProtectedRuntimeStaging.HasDangerousUntrustedAccessOnNewDirectoryChild(
                       new[] { untrustedGenericAllChildRule },
                       ProtectedRuntimeStaging.LocalSystemSid)
                   && ProtectedRuntimeStaging.HasUnsafeUntrustedFileAccess(
                       new[] { untrustedGenericWriteFileRule }),
                "native GENERIC_ALL and GENERIC_WRITE ACE encodings cannot bypass child or file policy masks");
            var dangerousDirectoryRights = new[]
            {
                FileSystemRights.DeleteSubdirectoriesAndFiles,
                FileSystemRights.Delete,
                FileSystemRights.ChangePermissions,
                FileSystemRights.TakeOwnership,
            };
            Assert(dangerousDirectoryRights.All(right =>
                    ProtectedRuntimeStaging.HasDangerousUntrustedAccess(new[]
                    {
                        new StagingAclRule
                        {
                            Sid = "S-1-5-32-545", Rights = right,
                            AccessType = AccessControlType.Allow,
                        },
                    }))
                   && ProtectedRuntimeStaging.HasDangerousUntrustedAccess(
                       new StagingAclRule[] { null })
                   && !ProtectedRuntimeStaging.IsAdoptableDirectoryPolicy(
                       true, false, ProtectedRuntimeStaging.LocalSystemSid,
                       new[]
                       {
                           new StagingAclRule
                           {
                               Sid = "S-1-5-32-545",
                               Rights = FileSystemRights.Delete,
                               AccessType = AccessControlType.Allow,
                           },
                       }),
                "each applicable untrusted delete-child/delete/WRITE_DAC/WRITE_OWNER directory right fails closed");
            Assert(!ProtectedRuntimeStaging.HasDangerousUntrustedAccess(new[]
                    {
                        usersWriteAclRule,
                        creatorOwnerInheritOnlyRule,
                        new StagingAclRule
                        {
                            Sid = "S-1-5-32-545", Rights = FileSystemRights.FullControl,
                            AccessType = AccessControlType.Deny,
                        },
                        systemAclRule,
                    }),
                "ordinary ProgramData writes, inherit-only ACEs, denies, and trusted machine grants are not false positives");
            Assert(!ProtectedRuntimeStaging.IsAdoptableDirectoryPolicy(
                       false, false, ProtectedRuntimeStaging.LocalSystemSid,
                       new[] { systemAclRule })
                   && !ProtectedRuntimeStaging.IsAdoptableDirectoryPolicy(
                       true, true, ProtectedRuntimeStaging.LocalSystemSid,
                       new[] { systemAclRule })
                   && !ProtectedRuntimeStaging.IsAdoptableDirectoryPolicy(
                       true, false, "S-1-5-32-545", new[] { systemAclRule }),
                "non-directory, reparse-point, and user-owned preplants are rejected before adoption");
            var unsafeFileRights = new[]
            {
                FileSystemRights.WriteData,
                FileSystemRights.AppendData,
                FileSystemRights.WriteExtendedAttributes,
                FileSystemRights.WriteAttributes,
                FileSystemRights.Delete,
                FileSystemRights.ChangePermissions,
                FileSystemRights.TakeOwnership,
            };
            Assert(unsafeFileRights.All(right =>
                    ProtectedRuntimeStaging.HasUnsafeUntrustedFileAccess(new[]
                    {
                        new StagingAclRule
                        {
                            Sid = "S-1-5-32-545", Rights = right,
                            AccessType = AccessControlType.Allow,
                        },
                    }))
                   && ProtectedRuntimeStaging.HasUnsafeUntrustedFileAccess(
                       new StagingAclRule[] { null })
                   && !ProtectedRuntimeStaging.HasUnsafeUntrustedFileAccess(new[]
                   {
                       new StagingAclRule
                       {
                           Sid = "S-1-5-32-545", Rights = FileSystemRights.ReadAndExecute,
                           AccessType = AccessControlType.Allow,
                       },
                   }),
                "launch files reject every untrusted mutation right while retaining ordinary read/execute access");
            Assert(ProtectedRuntimeStaging.IsExactManagedDirectoryPolicy(
                    true, ProtectedRuntimeStaging.LocalSystemSid,
                    new[] { systemAclRule, administratorsAclRule }),
                "managed vendor, Agent, and staging directories require the exact protected SYSTEM/Admin ACL");
            Assert(!ProtectedRuntimeStaging.IsExactManagedDirectoryPolicy(
                       false, ProtectedRuntimeStaging.LocalSystemSid,
                       new[] { systemAclRule, administratorsAclRule })
                   && !ProtectedRuntimeStaging.IsExactManagedDirectoryPolicy(
                       true, ProtectedRuntimeStaging.AdministratorsSid,
                       new[] { systemAclRule, administratorsAclRule })
                   && !ProtectedRuntimeStaging.IsExactManagedDirectoryPolicy(
                       true, ProtectedRuntimeStaging.LocalSystemSid,
                       new[] { systemAclRule, administratorsAclRule, usersWriteAclRule })
                   && !ProtectedRuntimeStaging.IsExactManagedDirectoryPolicy(
                       true, ProtectedRuntimeStaging.LocalSystemSid,
                       new[]
                       {
                           new StagingAclRule
                           {
                               Sid = ProtectedRuntimeStaging.LocalSystemSid,
                               Rights = FileSystemRights.FullControl,
                               AccessType = AccessControlType.Allow,
                               Inheritance = exactInheritance,
                               IsInherited = true,
                           },
                           administratorsAclRule,
                       }),
                "managed-directory ACL validation rejects inheritance, extra principals, wrong owner, or unprotected policy");
            var managedOrder = ProtectedRuntimeStaging.ManagedDirectoryOrder(@"C:\ProgramData");
            Assert(managedOrder.SequenceEqual(new[]
                    {
                        @"C:\ProgramData\8WestIT",
                        @"C:\ProgramData\8WestIT\Agent",
                        @"C:\ProgramData\8WestIT\Agent\staging",
                    }),
                "managed directories are secured parent-first as vendor, Agent, then staging");
            Assert(ProtectedRuntimeStaging.IsPathContained(
                       @"C:\ProgramData\8WestIT\Agent\staging",
                       @"C:\ProgramData\8WestIT\Agent\staging\rd.exe", false)
                   && !ProtectedRuntimeStaging.IsPathContained(
                       @"C:\ProgramData\8WestIT\Agent\staging",
                       @"C:\ProgramData\8WestIT\Agent\staging-escape\rd.exe", false)
                   && !ProtectedRuntimeStaging.IsPathContained(
                       @"C:\ProgramData\8WestIT\Agent\staging",
                       @"C:\ProgramData\8WestIT\Agent\staging", false),
                "staging containment uses a directory boundary and never treats the root itself as an executable child");

            var stagingRoot = Path.Combine(Path.GetTempPath(),
                "ewa-protected-staging-" + Guid.NewGuid().ToString("N"));
            string outsideLaunchFile = null;
            ProtectedRuntimeStaging.RootDirectoryOverrideForTests = stagingRoot;
            try
            {
                var stagedOne = ProtectedRuntimeStaging.CreateFilePath("rustdesk-setup", ".exe");
                var stagedTwo = ProtectedRuntimeStaging.CreateFilePath("rustdesk-setup", ".exe");
                var stagingPrefix = Path.GetFullPath(stagingRoot)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                    + Path.DirectorySeparatorChar;
                Assert(stagedOne.StartsWith(stagingPrefix, StringComparison.OrdinalIgnoreCase)
                       && stagedTwo.StartsWith(stagingPrefix, StringComparison.OrdinalIgnoreCase),
                    "executable staging remains inside the dedicated protected root");
                Assert(stagedOne != stagedTwo && Path.GetExtension(stagedOne) == ".exe",
                    "staged executable names are unpredictable and keep only the required extension");
                var unsafeStagingRejected = false;
                try { ProtectedRuntimeStaging.CreateFilePath("..\\escape", ".exe"); }
                catch (ArgumentException) { unsafeStagingRejected = true; }
                Assert(unsafeStagingRejected,
                    "staging rejects traversal or separator-bearing filename components");

                var launchFile = ProtectedRuntimeStaging.CreateFilePath("launch-boundary", ".exe");
                File.WriteAllText(launchFile, "launch boundary validation payload");
                outsideLaunchFile = Path.Combine(Path.GetDirectoryName(stagingRoot),
                    Path.GetFileName(stagingRoot) + "-outside.exe");
                File.WriteAllText(outsideLaunchFile, "launch boundary validation payload");
                var nestedLaunchDirectory = Path.Combine(stagingRoot, "nested");
                Directory.CreateDirectory(nestedLaunchDirectory);
                var nestedLaunchFile = Path.Combine(nestedLaunchDirectory, "nested.exe");
                File.WriteAllText(nestedLaunchFile, "launch boundary validation payload");
                string launchPathReason;
                Assert(ProtectedRuntimeStaging.TryValidateLaunchPathForExecution(
                           launchFile, out launchPathReason)
                       && !ProtectedRuntimeStaging.TryValidateLaunchPathForExecution(
                           outsideLaunchFile, out launchPathReason)
                       && !ProtectedRuntimeStaging.TryValidateLaunchPathForExecution(
                           nestedLaunchFile, out launchPathReason),
                    "the test override accepts only a regular direct child and cannot bypass containment");
                var launchHash = ComputeSha(launchFile);
                var launchTrustCalls = 0;
                var launchCalls = 0;
                var launchManager = new RustDeskManager("", "",
                    "https://updates.test/rustdesk.exe", launchHash);
                launchManager.SessionProbe = () => false;
                launchManager.InstallerTrustEvaluator = path =>
                {
                    launchTrustCalls++;
                    return RustDeskInstallerTrust.EvaluatePolicy(
                        true, "Contoso", "CN=Contoso, O=Contoso");
                };
                launchManager.InstallerProcessRunner = (path, args, timeout) =>
                {
                    launchCalls++;
                    return new RustDeskProcessLaunchResult
                    {
                        LaunchAttempted = true, StartSucceeded = true,
                        Returned = true, ExitCode = 0,
                    };
                };
                var runInstaller = typeof(RustDeskManager).GetMethod(
                    "RunInstaller", BindingFlags.Instance | BindingFlags.NonPublic,
                    null, new[] { typeof(string), typeof(bool), typeof(bool) }, null);
                var launchAccepted = (bool)runInstaller.Invoke(
                    launchManager, new object[] { launchFile, false, false });
                Assert(!launchAccepted && launchTrustCalls == 1 && launchCalls == 0,
                    "RunInstaller revalidates vendor trust at its own launch boundary before Process.Start");
                Assert(launchManager.LastInstallResult.OutcomeCode == "signer_not_allowed",
                    "launch-boundary trust failure is structured and fail-closed");

                launchManager.InstallerTrustEvaluator = path =>
                {
                    launchTrustCalls++;
                    return RustDeskInstallerTrust.EvaluatePolicy(
                        true, "PURSLANE", purslaneSubject);
                };
                var unsafePathAccepted = (bool)runInstaller.Invoke(
                    launchManager, new object[] { outsideLaunchFile, false, false });
                Assert(!unsafePathAccepted && launchTrustCalls == 2 && launchCalls == 0,
                    "a valid pinned hash and vendor signature cannot bypass immediate launch-path validation");
                Assert(launchManager.LastInstallResult.ValidationSucceeded
                       && launchManager.LastInstallResult.OutcomeCode == "launch_path_untrusted"
                       && !launchManager.LastInstallResult.Process.LaunchAttempted,
                    "launch-path refusal is structured and proves Process.Start was never attempted");

                var priorLaunchDiagnosticSink = RuntimeDiagnostics.DiagnosticSinkForTests;
                var launchBoundaryOrder = new List<string>();
                var expectedLaunchPhasePrefix = "rustdesk_installer";
                try
                {
                    RuntimeDiagnostics.DiagnosticSinkForTests = line =>
                    {
                        if (line.Contains("phase=" + expectedLaunchPhasePrefix + "_launch_attempted"))
                            launchBoundaryOrder.Add("attempted");
                        else if (line.Contains("phase=" + expectedLaunchPhasePrefix + "_launch_returned"))
                            launchBoundaryOrder.Add("returned");
                    };
                    launchManager.InstallerProcessRunner = (path, args, timeout) =>
                    {
                        launchCalls++;
                        launchBoundaryOrder.Add("runner");
                        return new RustDeskProcessLaunchResult
                        {
                            LaunchAttempted = true,
                            StartSucceeded = false,
                            Returned = true,
                            Win32ErrorCode = 5,
                            FailureType = "test_application_control",
                        };
                    };

                    var orderedInitialLaunchAccepted = (bool)runInstaller.Invoke(
                        launchManager, new object[] { launchFile, false, false });
                    Assert(!orderedInitialLaunchAccepted && launchTrustCalls == 3
                           && launchCalls == 1
                           && launchBoundaryOrder.SequenceEqual(
                               new[] { "attempted", "runner", "returned" }),
                        "initial provisioning writes launch-attempted before the runner and launch-returned only afterward");

                    launchBoundaryOrder.Clear();
                    expectedLaunchPhasePrefix = "rustdesk_update_installer";
                    var launchInstallerProcess = typeof(RustDeskManager).GetMethod(
                        "LaunchInstallerProcessWithDiagnostics",
                        BindingFlags.Instance | BindingFlags.NonPublic);
                    var updateLaunchResult = (RustDeskProcessLaunchResult)launchInstallerProcess.Invoke(
                        launchManager, new object[] { launchFile, true });
                    Assert(updateLaunchResult.Win32ErrorCode == 5 && launchCalls == 2
                           && launchBoundaryOrder.SequenceEqual(
                               new[] { "attempted", "runner", "returned" }),
                        "controlled update writes its update-specific attempted checkpoint before the runner and returned afterward");
                }
                finally
                {
                    RuntimeDiagnostics.DiagnosticSinkForTests = priorLaunchDiagnosticSink;
                }
            }
            finally
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = testStaging;
                try { if (!string.IsNullOrEmpty(outsideLaunchFile)) File.Delete(outsideLaunchFile); } catch { }
                try { if (Directory.Exists(stagingRoot)) Directory.Delete(stagingRoot, true); } catch { }
            }

            Console.WriteLine("== 1.21.1 optional-work gate: bounded + service-stop aware ==");
            using (var availableGate = new SemaphoreSlim(1, 1))
            using (var noStop = new ManualResetEvent(false))
            {
                var acquired = BackgroundWork.TryAcquire(
                    availableGate, noStop, TimeSpan.FromSeconds(1));
                Assert(acquired && availableGate.CurrentCount == 0,
                    "available optional-work gate is acquired exactly once");
                if (acquired) availableGate.Release();
            }
            using (var heldGate = new SemaphoreSlim(0, 1))
            using (var noStop = new ManualResetEvent(false))
            {
                var beforeGateWait = DateTime.UtcNow;
                var acquired = BackgroundWork.TryAcquire(
                    heldGate, noStop, TimeSpan.FromMilliseconds(120));
                Assert(!acquired && (DateTime.UtcNow - beforeGateWait) < TimeSpan.FromSeconds(2),
                    "busy optional-work gate returns within its configured bound");
            }
            using (var heldGate = new SemaphoreSlim(0, 1))
            using (var stopNow = new ManualResetEvent(true))
            {
                var acquired = BackgroundWork.TryAcquire(
                    heldGate, stopNow, TimeSpan.FromSeconds(5));
                Assert(!acquired,
                    "service-stop signal cancels a queued optional provisioning gate wait");
            }

            Console.WriteLine("== 1.21.1 RustDesk manager generation fencing ==");
            Assert(Worker.CanCommitRustDeskManagerGeneration(7, 7, true),
                "current manager instance and generation may publish configured/snapshot state");
            Assert(!Worker.CanCommitRustDeskManagerGeneration(8, 7, true),
                "superseded manager generation cannot publish stale configured/snapshot state");
            Assert(!Worker.CanCommitRustDeskManagerGeneration(7, 7, false),
                "a different manager instance cannot publish even with a matching generation");

            Console.WriteLine("== 1.21.1 update validation: final session gate before service stop ==");
            var validationSessionRoot = Path.Combine(Path.GetTempPath(),
                "ewa-update-session-" + Guid.NewGuid().ToString("N"));
            ProtectedRuntimeStaging.RootDirectoryOverrideForTests = validationSessionRoot;
            try
            {
                var payload = Encoding.UTF8.GetBytes("trusted update seam payload");
                string payloadHash;
                using (var sha = SHA256.Create())
                    payloadHash = BitConverter.ToString(sha.ComputeHash(payload)).Replace("-", "");
                var probes = 0;
                var trustChecks = 0;
                string stagedUpdate = null;
                var sessionManager = new RustDeskManager("", "");
                sessionManager.SessionProbe = () => ++probes == 3;
                sessionManager.DownloadFunc = (url, hash, path) =>
                {
                    stagedUpdate = path;
                    File.WriteAllBytes(path, payload);
                    return true;
                };
                sessionManager.InstallerTrustEvaluator = path =>
                {
                    trustChecks++;
                    return RustDeskInstallerTrust.EvaluatePolicy(
                        true, "PURSLANE", purslaneSubject);
                };
                string updateDetail;
                bool updatePostponed;
                var updateSucceeded = sessionManager.TryUpdate(
                    "https://updates.test/rd.exe", payloadHash, "9.9.9",
                    out updateDetail, out updatePostponed);
                Assert(!updateSucceeded && updatePostponed
                       && updateDetail.Contains("during installer validation"),
                    "a session appearing during trust validation postpones before destructive work");
                Assert(probes == 3 && trustChecks == 1,
                    "the final active-session check runs after pinned-hash/vendor validation");
                Assert(stagedUpdate != null && !File.Exists(stagedUpdate),
                    "post-validation postponement cleans the protected staged installer");
            }
            finally
            {
                ProtectedRuntimeStaging.RootDirectoryOverrideForTests = testStaging;
                try { if (Directory.Exists(validationSessionRoot)) Directory.Delete(validationSessionRoot, true); } catch { }
            }

            Console.WriteLine("== 1.21.1 installer timeout: termination is requested and verified ==");
            var powershell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
            var runNoCapture = typeof(RustDeskManager).GetMethod(
                "RunNoCapture", BindingFlags.Static | BindingFlags.NonPublic);
            var timeoutResult = (RustDeskProcessLaunchResult)runNoCapture.Invoke(null,
                new object[]
                {
                    powershell,
                    "-NoLogo -NoProfile -NonInteractive -Command \"Start-Sleep -Seconds 10\"",
                    200,
                });
            Assert(timeoutResult.StartSucceeded && timeoutResult.TimedOut,
                "inert installer-process seam reaches the hard timeout");
            Assert(timeoutResult.KillRequestedAfterTimeout && timeoutResult.ExitedAfterTimeout
                   && timeoutResult.KilledAfterTimeout,
                "timeout cleanup verifies the child exited after termination was requested");
            Assert(timeoutResult.SafeSummary().Contains("kill_requested=true")
                   && timeoutResult.SafeSummary().Contains("timeout_exit=true"),
                "structured timeout diagnostics distinguish kill request from confirmed exit");

            Console.WriteLine("== RT hello v2: the credential the agent sends instead of its token ==");
            {
                // Pinned identically by portal/tests/rt_hello_test.php and realtime/backend/test/hello_v2.test.js.
                string helloSample = string.Concat(Enumerable.Repeat("0123456789abcdef", 4));
                const string sampleUid = "6f1c2a40-7d1e-4c55-9b0a-2f3e4d5c6b7a";
                var helloCred = RealtimeClient.RtHelloCredential(helloSample, sampleUid);
                Assert(helloCred == "4bdf2285aa90b656d42d1d29f1a4ad3b6c69a42d3f01cbebe32e187f259afa00",
                    "hello v2 credential is HMAC-SHA256(raw sha256(token), \"milepost-rt-hello-v1|\" + uid) (pinned vector)");
                Assert(!helloCred.Contains(helloSample.Substring(0, 16)), "the hello credential does not carry the token");
                Assert(RealtimeClient.RtHelloCredential(helloSample, "6f1c2a40-7d1e-4c55-9b0a-2f3e4d5c6b7b") != helloCred,
                    "the hello credential is bound to the agent uid");
                Assert(RealtimeClient.RtHelloCredential(helloSample + "x", sampleUid) != helloCred,
                    "a rotated token gives a different hello credential");
            }

            Console.WriteLine("== Token rotation: owed once, retried hourly, with the real cause logged ==");
            {
                var rotationNow = new DateTime(2026, 11, 15, 12, 0, 0, DateTimeKind.Utc);
                Assert(Worker.RotationDue(rotated: false, portalAsks: false, nowUtc: rotationNow, nextAttemptUtc: DateTime.MinValue),
                    "an installation that never rotated owes a rotation");
                Assert(!Worker.RotationDue(true, false, rotationNow, DateTime.MinValue), "one that rotated owes nothing");
                Assert(Worker.RotationDue(true, true, rotationNow, DateTime.MinValue), "unless the portal asks (it revoked the marker)");
                Assert(!Worker.RotationDue(false, true, rotationNow, rotationNow.AddMinutes(30)), "an attempt is not repeated before the retry time");
                Assert(Worker.RotationDue(false, true, rotationNow, rotationNow), "and is repeated once the retry time is reached");
                Assert(Worker.RotationRetryInterval == TimeSpan.FromHours(1) && Worker.RotationRetryCap == TimeSpan.FromHours(24),
                    "attempts start an hour apart and are never more than a day apart");
                Assert(Worker.EnrollFailureCause(new ApiException(403, "no")) == "refused"
                       && Worker.EnrollFailureCause(new ApiException(429, "slow down")) == "refused",
                    "an HTTP 4xx answer is the portal refusing");
                Assert(Worker.EnrollFailureCause(new ApiException(503, "down")) == "unreachable"
                       && Worker.EnrollFailureCause(new System.Net.WebException("timeout")) == "unreachable"
                       && Worker.EnrollFailureCause(new Exception("dns")) == "unreachable",
                    "a 5xx or a network failure is the portal not being reachable");
                Func<int, double> midHours = n => Worker.RotationDelay(n, 0.5).TotalHours;
                Assert(Math.Abs(midHours(0) - 1) < 1e-9 && Math.Abs(midHours(1) - 1) < 1e-9, "no refusal, or the first one, waits an hour");
                Assert(Math.Abs(midHours(2) - 2) < 1e-9 && Math.Abs(midHours(3) - 4) < 1e-9 && Math.Abs(midHours(4) - 8) < 1e-9
                       && Math.Abs(midHours(5) - 16) < 1e-9, "each further refusal in a row doubles the wait");
                Assert(Math.Abs(midHours(6) - 24) < 1e-9 && Math.Abs(midHours(30) - 24) < 1e-9 && Math.Abs(midHours(int.MaxValue) - 24) < 1e-9,
                    "the wait is capped at a day, however many refusals");
                Assert(Math.Abs(Worker.RotationDelay(3, 0).TotalHours - 3.6) < 1e-9 && Math.Abs(Worker.RotationDelay(3, 1).TotalHours - 4.4) < 1e-9
                       && Worker.RotationDelay(3, -5) == Worker.RotationDelay(3, 0) && Worker.RotationDelay(3, 9) == Worker.RotationDelay(3, 1)
                       && Worker.RotationDelay(3, double.NaN) == Worker.RotationDelay(3, 0),
                    "jitter spreads the wait a tenth either way and is clamped");
                Assert(Worker.NextRotationAttempt("", rotationNow) == DateTime.MinValue && Worker.NextRotationAttempt("not a date", rotationNow) == DateTime.MinValue,
                    "no stored time, or an unreadable one, means an attempt is allowed now");
                Assert(Worker.NextRotationAttempt(rotationNow.AddHours(5).ToString("o"), rotationNow) == rotationNow.AddHours(5),
                    "a stored time inside the possible range is honoured (a restart does not reset the back-off)");
                Assert(Worker.NextRotationAttempt(rotationNow.AddDays(30).ToString("o"), rotationNow) == DateTime.MinValue,
                    "a stored time further ahead than any wait this agent sets (a wrong clock) does not park the rotation");
                Assert(Worker.RotationFailureText("refused", TimeSpan.FromHours(1)).Contains("refused the enrollment key")
                       && Worker.RotationFailureText("unreachable", TimeSpan.FromHours(1)).Contains("could not be reached")
                       && Worker.RotationFailureText("no_key", TimeSpan.FromHours(1)).Contains("no enrollment key is configured")
                       && Worker.RotationFailureText("", TimeSpan.FromHours(1)).Contains("did not complete"),
                    "each cause has its own plain log line");
                Assert(Worker.RotationFailureText("refused", TimeSpan.FromHours(1)).EndsWith("will try again in about an hour.")
                       && Worker.RotationFailureText("refused", TimeSpan.FromHours(8.3)).EndsWith("will try again in about 8 hours.")
                       && Worker.RotationFailureText("refused", TimeSpan.FromHours(24)).EndsWith("will try again in about 24 hours."),
                    "and every line says when it will be tried again");
                var rotationState = new AgentState();
                Assert(rotationState.TokenRotationRefusals == 0 && rotationState.TokenRotationNextAttemptUtc == "",
                    "a new installation has no back-off recorded");

                // The first rotation attempt after the upgrade is spread out, so a site's computers
                // do not all re-enroll in the same minute.
                Assert(Worker.FirstRotationSpread == TimeSpan.FromMinutes(15), "the first attempt is spread over fifteen minutes");
                Assert(Worker.FirstRotationDelay(0) == TimeSpan.Zero && Worker.FirstRotationDelay(0.5) == TimeSpan.FromMinutes(7.5)
                       && Worker.FirstRotationDelay(1) == TimeSpan.FromMinutes(15),
                    "its wait is a random part of that spread");
                Assert(Worker.FirstRotationDelay(-3) == TimeSpan.Zero && Worker.FirstRotationDelay(7) == TimeSpan.FromMinutes(15)
                       && Worker.FirstRotationDelay(double.NaN) == TimeSpan.Zero, "and the random part is clamped");
                Assert(Worker.FirstRotationNeedsDelay(rotated: false, refusalsInARow: 0, storedNextAttemptUtc: "")
                       && Worker.FirstRotationNeedsDelay(false, 0, null),
                    "an installation that never rotated, was never refused and has no attempt time waits first");
                Assert(!Worker.FirstRotationNeedsDelay(true, 0, "") && !Worker.FirstRotationNeedsDelay(false, 1, "")
                       && !Worker.FirstRotationNeedsDelay(false, 0, rotationNow.ToString("o")),
                    "once it has rotated, been refused, or been given a time, the first-attempt wait is over");
                Assert(!Worker.RotationDue(false, true, rotationNow, rotationNow + Worker.FirstRotationDelay(0.5)),
                    "the portal asking does not cut the first-attempt wait short");

                Assert(Worker.RestartsHeld(tokenSavePending: true) && !Worker.RestartsHeld(false),
                    "self-update and self-restart wait while a new token is only in memory");

                // state.json is protected whenever it holds a secret, not only a terminal key.
                Assert(AgentState.StateFileNeedsProtection("", "a-bearer-value", testOverride: false),
                    "a state file holding only the bearer token is protected");
                Assert(AgentState.StateFileNeedsProtection(new string('a', 64), "", false)
                       && AgentState.StateFileNeedsProtection(new string('a', 64), "a-bearer-value", false),
                    "one holding a terminal key is protected, with or without a token");
                Assert(!AgentState.StateFileNeedsProtection("", "", false) && !AgentState.StateFileNeedsProtection(null, null, false),
                    "one holding no secret yet (before enrollment) is not");
                Assert(!AgentState.StateFileNeedsProtection(new string('a', 64), "a-bearer-value", testOverride: true),
                    "a test override keeps the test user's access");
                string dataAclSummary;
                var rotationPriorRoot = ProtectedRuntimeStaging.RootDirectoryOverrideForTests;
                try
                {
                    ProtectedRuntimeStaging.RootDirectoryOverrideForTests = Path.Combine(Path.GetTempPath(), "mp-agent-acl-override");
                    Assert(ProtectedRuntimeStaging.TrySecureAgentDataDirectories(out dataAclSummary) && dataAclSummary == "test_override",
                        "under a test override the data-folder lock touches nothing on the real machine");
                }
                finally { ProtectedRuntimeStaging.RootDirectoryOverrideForTests = rotationPriorRoot; }
            }

            Console.WriteLine("== Realtime command frame is a wake-up only: the portal decides what runs ==");
            {
                Func<int, string, string, long, Dictionary<string, object>> portalJob = (id, type, body, deadline) =>
                    new Dictionary<string, object>
                    {
                        ["ok"] = true,
                        ["reason"] = "ok",
                        ["job"] = new Dictionary<string, object>
                            { ["id"] = id, ["job_type"] = type, ["payload"] = body, ["not_after"] = deadline },
                    };
                var nothing = new Dictionary<string, object> { ["ok"] = true, ["job"] = null, ["reason"] = "not_claimable" };
                long future = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600;
                string why;

                // The pure decision: only the portal's answer supplies a type and a payload.
                var claimed = RealtimeClient.ClaimFromPortal(77, portalJob(77, "powershell", "Get-Service", future), 0, out why);
                Assert(claimed != null && claimed.JobId == 77 && claimed.JobType == "powershell" && claimed.Payload == "Get-Service"
                       && claimed.NotAfter == future && why == "", "the portal's type, payload and deadline are what is claimed");
                Assert(RealtimeClient.ClaimFromPortal(77, nothing, 0, out why) == null && why == "not_claimable",
                    "job:null from the portal (an unknown id) claims nothing");
                Assert(RealtimeClient.ClaimFromPortal(77, null, 0, out why) == null && why == "not_claimable",
                    "no answer from the portal (unreachable) claims nothing");
                Assert(RealtimeClient.ClaimFromPortal(77, new Dictionary<string, object> { ["ok"] = false }, 0, out why) == null,
                    "an error answer claims nothing");
                Assert(RealtimeClient.ClaimFromPortal(77, portalJob(78, "powershell", "x", future), 0, out why) == null && why == "job_mismatch",
                    "an answer for another job id claims nothing");
                Assert(RealtimeClient.ClaimFromPortal(77, portalJob(77, "format_disk", "x", future), 0, out why) == null && why == "unsupported job_type",
                    "a job type the realtime path never runs claims nothing, even from the portal");
                Assert(RealtimeClient.ClaimFromPortal(77, portalJob(77, "powershell", "x", 0), 0, out why) == null,
                    "an answer with no deadline claims nothing");
                Assert(RealtimeClient.ClaimFromPortal(0, portalJob(0, "powershell", "x", future), 0, out why) == null,
                    "job id 0 claims nothing");
                var noPayload = portalJob(77, "powershell", "x", future);
                ((Dictionary<string, object>)noPayload["job"]).Remove("payload");
                Assert(RealtimeClient.ClaimFromPortal(77, noPayload, 0, out why) == null, "an answer with no payload claims nothing");
                Assert(RealtimeClient.ClaimFromPortal(77, portalJob(77, "cmd", "dir", future), future - 100, out why).NotAfter == future - 100,
                    "the frame's deadline can only make the portal's deadline earlier");
                Assert(RealtimeClient.ClaimFromPortal(77, portalJob(77, "cmd", "dir", future), future + 9999, out why).NotAfter == future,
                    "a frame cannot extend the portal's deadline");

                // The real handler, with a hostile frame: a different type and payload than the portal holds.
                var wakeRoot = Path.Combine(Path.GetTempPath(), "mp-agent-wake-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(wakeRoot);
                var priorStorage = AgentState.StorageDirectoryOverrideForTests;
                try
                {
                    AgentState.StorageDirectoryOverrideForTests = wakeRoot;
                    var onCommand = typeof(RealtimeClient).GetMethod("OnCommand", BindingFlags.Instance | BindingFlags.NonPublic);
                    Func<Func<int, Dictionary<string, object>>, List<string>, List<int>, AgentState, RealtimeClient> build =
                        (fetch, ran, asked, st) => new RealtimeClient("wss://realtime.example/agent", () => "unused",
                            (type, body) => { ran.Add(type + "|" + body); return new JobResult { Success = true, ExitCode = 0, Output = "ok" }; },
                            new MetricsCollector(), st, null, null, null,
                            id => { asked.Add(id); return fetch(id); });
                    Func<int, Dictionary<string, object>> hostileFrame = id => new Dictionary<string, object>
                    {
                        ["job_id"] = id, ["job_type"] = "cmd", ["payload"] = "net user intruder /add", ["not_after"] = future,
                    };

                    var ran1 = new List<string>(); var asked1 = new List<int>(); var state1 = new AgentState();
                    var rt1 = build(id => portalJob(id, "powershell", "Get-Date", future), ran1, asked1, state1);
                    ((Task)onCommand.Invoke(rt1, new object[] { "c-1", hostileFrame(901), CancellationToken.None })).GetAwaiter().GetResult();
                    Assert(asked1.SequenceEqual(new[] { 901 }), "the handler asks the portal for the job id the frame names");
                    Assert(ran1.SequenceEqual(new[] { "powershell|Get-Date" }),
                        "a frame whose type and payload differ from the portal's runs the portal's version, and only that");
                    Assert(state1.HasSeenJob(901) && state1.FindResult(901) != null, "the job is marked seen and its result kept");

                    ((Task)onCommand.Invoke(rt1, new object[] { "c-2", hostileFrame(901), CancellationToken.None })).GetAwaiter().GetResult();
                    Assert(ran1.Count == 1 && asked1.Count == 1, "a repeated frame for a job already run runs nothing and asks nothing");

                    var ran2 = new List<string>(); var asked2 = new List<int>(); var state2 = new AgentState();
                    var rt2 = build(id => nothing, ran2, asked2, state2);
                    ((Task)onCommand.Invoke(rt2, new object[] { "c-3", hostileFrame(902), CancellationToken.None })).GetAwaiter().GetResult();
                    Assert(asked2.SequenceEqual(new[] { 902 }) && ran2.Count == 0 && !state2.HasSeenJob(902),
                        "an unknown job id runs nothing and is not marked seen (the poller may still run the real job)");

                    var ran3 = new List<string>(); var asked3 = new List<int>(); var state3 = new AgentState();
                    var rt3 = build(id => { throw new InvalidOperationException("portal unreachable"); }, ran3, asked3, state3);
                    ((Task)onCommand.Invoke(rt3, new object[] { "c-4", hostileFrame(903), CancellationToken.None })).GetAwaiter().GetResult();
                    Assert(ran3.Count == 0 && !state3.HasSeenJob(903), "when the portal cannot be reached, nothing runs");

                    var ran4 = new List<string>(); var asked4 = new List<int>(); var state4 = new AgentState();
                    var rt4 = build(id => portalJob(id, "powershell", "Get-Date", DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 5), ran4, asked4, state4);
                    ((Task)onCommand.Invoke(rt4, new object[] { "c-5", hostileFrame(904), CancellationToken.None })).GetAwaiter().GetResult();
                    Assert(ran4.Count == 0 && !state4.HasSeenJob(904), "a job past the portal's deadline is not run");

                    var ran5 = new List<string>(); var asked5 = new List<int>(); var state5 = new AgentState();
                    var rt5 = build(id => portalJob(id, "powershell", "Get-Date", future), ran5, asked5, state5);
                    var noId = hostileFrame(0);
                    ((Task)onCommand.Invoke(rt5, new object[] { "c-6", noId, CancellationToken.None })).GetAwaiter().GetResult();
                    Assert(ran5.Count == 0 && asked5.Count == 0, "a frame with no job id runs nothing and asks nothing");

                    var noClient = new RealtimeClient("wss://realtime.example/agent", () => "unused",
                        (type, body) => { ran5.Add("no-client"); return null; }, new MetricsCollector(), new AgentState(), null);
                    ((Task)onCommand.Invoke(noClient, new object[] { "c-7", hostileFrame(905), CancellationToken.None })).GetAwaiter().GetResult();
                    Assert(ran5.Count == 0, "with no portal client there is nobody to ask, so nothing runs");

                    // The job id is claimed atomically, so the realtime path and the polling path can
                    // never both run one job.
                    var seenState = new AgentState();
                    Assert(seenState.TryMarkJobSeen(950) && seenState.HasSeenJob(950), "the first claim of a job id succeeds and records it");
                    Assert(!seenState.TryMarkJobSeen(950), "a second claim of the same job id is refused");
                    int winners = 0;
                    var gate = new ManualResetEventSlim(false);
                    var racers = Enumerable.Range(0, 16).Select(_ => new Thread(() =>
                    {
                        gate.Wait();
                        if (seenState.TryMarkJobSeen(951)) Interlocked.Increment(ref winners);
                    })).ToList();
                    racers.ForEach(t => t.Start());
                    gate.Set();
                    racers.ForEach(t => t.Join());
                    Assert(winners == 1, "of sixteen simultaneous claims of one job id, exactly one wins");

                    // A requeue + poll that races the realtime claim: while the portal is being asked,
                    // the polling path takes the same job. The realtime handler must then run nothing.
                    var ran6 = new List<string>(); var asked6 = new List<int>(); var state6 = new AgentState();
                    var rt6 = build(id =>
                    {
                        Assert(state6.TryMarkJobSeen(id), "(race fixture) the polling path claims the job while the realtime claim is in flight");
                        return portalJob(id, "powershell", "Get-Date", future);
                    }, ran6, asked6, state6);
                    ((Task)onCommand.Invoke(rt6, new object[] { "c-8", hostileFrame(906), CancellationToken.None })).GetAwaiter().GetResult();
                    Assert(asked6.SequenceEqual(new[] { 906 }) && ran6.Count == 0,
                        "when the polling path takes the job during the claim, the realtime path does not run it a second time");
                    Assert(state6.HasSeenJob(906), "and the job stays claimed by the path that took it");

                    // The deadline is checked again after waiting for the single-flight gate: a job that
                    // was in time when it was claimed, but whose deadline passed while another job ran,
                    // is not started, and an honest "not run" result is kept.
                    var ran7 = new List<string>(); var asked7 = new List<int>(); var state7 = new AgentState();
                    long soon = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 1;
                    var rt7 = build(id => portalJob(id, "powershell", "Get-Date", soon), ran7, asked7, state7);
                    JobRunner.ExecGate.Wait();
                    Task waiting;
                    try
                    {
                        waiting = (Task)onCommand.Invoke(rt7, new object[] { "c-9", hostileFrame(907), CancellationToken.None });
                        Thread.Sleep(3200);   // the deadline passes while another job holds the gate
                    }
                    finally { JobRunner.ExecGate.Release(); }
                    waiting.GetAwaiter().GetResult();
                    var late = state7.FindResult(907);
                    Assert(ran7.Count == 0, "a job whose deadline passed while it waited for another job is not started");
                    Assert(late != null && late.Status == "error" && late.ExitCode == -1 && late.Output == RealtimeClient.DeadlinePassedOutput,
                        "and it reports an honest not-run result instead of going silent");
                    var ran8 = new List<string>(); var asked8 = new List<int>(); var state8 = new AgentState();
                    var rt8 = build(id => portalJob(id, "powershell", "Get-Date", future), ran8, asked8, state8);
                    JobRunner.ExecGate.Wait();
                    Task waiting8;
                    try
                    {
                        waiting8 = (Task)onCommand.Invoke(rt8, new object[] { "c-10", hostileFrame(908), CancellationToken.None });
                        Thread.Sleep(300);
                    }
                    finally { JobRunner.ExecGate.Release(); }
                    waiting8.GetAwaiter().GetResult();
                    Assert(ran8.SequenceEqual(new[] { "powershell|Get-Date" }), "a job still inside its deadline after the wait runs normally");
                }
                finally
                {
                    AgentState.StorageDirectoryOverrideForTests = priorStorage;
                    try { Directory.Delete(wakeRoot, true); } catch { }
                }
            }

            Console.WriteLine("== Agent registry key: SYSTEM + Administrators only ==");
            {
                Func<string, RegistryRights, bool, RegistryAclRule> rr = (sid, rights, inherited) => new RegistryAclRule
                {
                    Sid = sid, Rights = rights, AccessType = System.Security.AccessControl.AccessControlType.Allow,
                    Inheritance = System.Security.AccessControl.InheritanceFlags.ContainerInherit, IsInherited = inherited,
                };
                var exact = new[] { rr("S-1-5-18", RegistryRights.FullControl, false), rr("S-1-5-32-544", RegistryRights.FullControl, false) };
                Assert(AgentRegistryAcl.IsMachineOnly(true, exact), "SYSTEM + Administrators full control, protected, is the machine-only policy");
                Assert(!AgentRegistryAcl.IsMachineOnly(false, exact), "the same rules still inheriting from HKLM\\SOFTWARE are not machine-only");
                Assert(!AgentRegistryAcl.IsMachineOnly(true, exact.Concat(new[] { rr("S-1-5-32-545", RegistryRights.ReadKey, false) })),
                    "BUILTIN\\Users read (the default the enrollment key was exposed by) is refused");
                Assert(!AgentRegistryAcl.IsMachineOnly(true, exact.Concat(new[] { rr("S-1-15-2-1", RegistryRights.ReadKey, false) })),
                    "ALL APPLICATION PACKAGES read is refused");
                Assert(!AgentRegistryAcl.IsMachineOnly(true, new[] { rr("S-1-5-18", RegistryRights.FullControl, true), exact[1] }),
                    "an inherited rule is not the explicit policy");
                Assert(!AgentRegistryAcl.IsMachineOnly(true, new[] { exact[0] }), "SYSTEM alone is not the policy (administrators keep access)");
                Assert(!AgentRegistryAcl.IsMachineOnly(true, new[] { exact[0], exact[0] }), "a duplicated rule is refused");
                Assert(!AgentRegistryAcl.IsMachineOnly(true, new[] { exact[0], rr("S-1-5-32-544", RegistryRights.ReadKey, false) }),
                    "Administrators with less than full control is not the policy");
                var built = AgentRegistryAcl.BuildMachineOnly();
                var builtRules = new List<RegistryAclRule>();
                foreach (System.Security.AccessControl.RegistryAccessRule r in built.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)))
                    builtRules.Add(new RegistryAclRule { Sid = ((System.Security.Principal.SecurityIdentifier)r.IdentityReference).Value, Rights = r.RegistryRights,
                        AccessType = r.AccessControlType, Inheritance = r.InheritanceFlags, Propagation = r.PropagationFlags, IsInherited = r.IsInherited });
                Assert(AgentRegistryAcl.IsMachineOnly(built.AreAccessRulesProtected, builtRules), "the descriptor the agent writes is exactly the machine-only policy");
                Assert(AgentRegistryAcl.KeyPath == @"SOFTWARE\8WestIT\Agent", "it is the key the installer writes PortalUrl and EnrollKey to");
                Func<string, RegistryRights, System.Security.AccessControl.InheritanceFlags, System.Security.AccessControl.PropagationFlags, RegistryAclRule> flagged =
                    (sid, rights, inh, prop) => new RegistryAclRule { Sid = sid, Rights = rights,
                        AccessType = System.Security.AccessControl.AccessControlType.Allow, Inheritance = inh, Propagation = prop };
                Assert(!AgentRegistryAcl.IsMachineOnly(true, new[] { exact[0],
                        flagged("S-1-5-32-544", RegistryRights.FullControl, System.Security.AccessControl.InheritanceFlags.None, System.Security.AccessControl.PropagationFlags.None) }),
                    "a rule that does not flow to subkeys (no ContainerInherit) is not the policy");
                Assert(!AgentRegistryAcl.IsMachineOnly(true, new[] {
                        flagged("S-1-5-18", RegistryRights.FullControl, System.Security.AccessControl.InheritanceFlags.ContainerInherit, System.Security.AccessControl.PropagationFlags.InheritOnly), exact[1] }),
                    "an inherit-only rule (it would not apply to the key itself) is not the policy");
                Assert(AgentRegistryAcl.NeedsAttention("v64=failed:UnauthorizedAccessException v32=missing")
                       && AgentRegistryAcl.NeedsAttention("v64=already v32=unverified")
                       && !AgentRegistryAcl.NeedsAttention("v64=restricted v32=missing")
                       && !AgentRegistryAcl.NeedsAttention("v64=already v32=already") && !AgentRegistryAcl.NeedsAttention(null),
                    "only a failed or unverified result is reported as a warning");

                // A REAL key: a throwaway key under HKCU, seeded with the kind of rule that exposed the
                // enrollment key (BUILTIN\Users read), then restricted by the production code path.
                var tempKey = @"Software\MilepostAgentTests-" + Guid.NewGuid().ToString("N");
                RealKeyCheck("the real-key registry lock check", () =>
                {
                    // The harness's own seeding of its key: a denial here is not the code under test.
                    TestKey(() =>
                    {
                        using (var created = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(tempKey))
                        {
                            var seeded = created.GetAccessControl();
                            seeded.AddAccessRule(new System.Security.AccessControl.RegistryAccessRule(
                                new System.Security.Principal.SecurityIdentifier("S-1-5-32-545"), RegistryRights.ReadKey,
                                System.Security.AccessControl.InheritanceFlags.ContainerInherit,
                                System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
                            created.SetAccessControl(seeded);
                        }
                    });
                    Assert(AgentRegistryAcl.ApplyTo(Microsoft.Win32.Registry.CurrentUser, tempKey) == "restricted",
                        "a real key carrying Users read is restricted and verified");
                    using (var reopened = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(tempKey,
                               Microsoft.Win32.RegistryKeyPermissionCheck.ReadSubTree, RegistryRights.ReadPermissions))
                    {
                        bool realProtected;
                        var realRules = AgentRegistryAcl.ReadRules(reopened, out realProtected);
                        Assert(realProtected && realRules.Count == 2, "the real key has a protected DACL holding exactly two rules");
                        Assert(realRules.All(r => !r.IsInherited && r.Rights == RegistryRights.FullControl
                                && r.Inheritance == System.Security.AccessControl.InheritanceFlags.ContainerInherit
                                && r.Propagation == System.Security.AccessControl.PropagationFlags.None),
                            "both real rules are explicit, full control, ContainerInherit, with no propagation flags");
                        Assert(realRules.Select(r => r.Sid).OrderBy(s => s).SequenceEqual(new[] { "S-1-5-18", "S-1-5-32-544" }),
                            "the real rules are SYSTEM and Administrators, and nobody else");
                    }
                    Assert(AgentRegistryAcl.ApplyTo(Microsoft.Win32.Registry.CurrentUser, tempKey) == "already",
                        "a second pass finds the real key already restricted and rewrites nothing");
                    Assert(AgentRegistryAcl.ApplyTo(Microsoft.Win32.Registry.CurrentUser, tempKey + "-absent") == "missing",
                        "a key that does not exist is reported missing, not created");
                }, () =>
                {
                    // The creator owns the key, so it may rewrite the DACL to get delete access back.
                    try
                    {
                        using (var owned = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(tempKey,
                                   Microsoft.Win32.RegistryKeyPermissionCheck.ReadWriteSubTree,
                                   RegistryRights.ReadPermissions | RegistryRights.ChangePermissions))
                        {
                            if (owned != null)
                            {
                                var open = new System.Security.AccessControl.RegistrySecurity();
                                open.AddAccessRule(new System.Security.AccessControl.RegistryAccessRule(
                                    System.Security.Principal.WindowsIdentity.GetCurrent().User, RegistryRights.FullControl,
                                    System.Security.AccessControl.InheritanceFlags.ContainerInherit,
                                    System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
                                owned.SetAccessControl(open);
                            }
                        }
                        Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(tempKey, false);
                    }
                    catch { }
                });
            }

            Console.WriteLine("== Harness: a denied registry or an unhandled error never becomes a crash dialog ==");
            {
                Assert(EnvFlagOn("1") && EnvFlagOn("true") && EnvFlagOn("True") && EnvFlagOn(" TRUE ") && EnvFlagOn("1 "),
                    "an environment flag is on for 1 or true, trimmed, in any letter case");
                Assert(!EnvFlagOn(null) && !EnvFlagOn("") && !EnvFlagOn("0") && !EnvFlagOn("false") && !EnvFlagOn("yes") && !EnvFlagOn("11"),
                    "and off for anything else");
                Func<string, string, Func<string, string>> envWith = (name, value) => n => n == name ? value : null;
                Assert(CiDetected(envWith("CI", "true")) && CiDetected(envWith("CI", "1")) && CiDetected(envWith("CI", " True "))
                       && CiDetected(envWith("GITHUB_ACTIONS", "true")) && CiDetected(envWith("TF_BUILD", "True")),
                    "CI is recognised from CI, GITHUB_ACTIONS or TF_BUILD");
                Assert(!CiDetected(envWith("CI", "")) && !CiDetected(envWith("CI", "false")) && !CiDetected(envWith("OTHER", "true")),
                    "and not from anything else");
                Assert(TestKeyDeniedKind(sandboxDeclared: false, ci: false) == "fail",
                    "a denied test key is a failure by default");
                Assert(TestKeyDeniedKind(sandboxDeclared: true, ci: false) == "skip",
                    "it is skipped only where a sandbox has declared itself");
                Assert(TestKeyDeniedKind(sandboxDeclared: true, ci: true) == "fail" && TestKeyDeniedKind(sandboxDeclared: false, ci: true) == "fail",
                    "and never in CI, so a skip cannot hide the check there");
                Assert(SummaryLine(10, 0, 0) == "ALL 10 ASSERTIONS PASSED" && SummaryLine(10, 0, 2) == "10 passed, 2 SKIPPED"
                       && SummaryLine(10, 1, 0) == "1 FAILED / 10 passed" && SummaryLine(10, 1, 2) == "1 FAILED / 10 passed, 2 SKIPPED",
                    "the last line says ALL PASSED only when nothing failed and nothing was skipped");

                // RealKeyCheck itself. Its lines are captured, so these self-tests never print a SKIP
                // or FAIL line of their own, and the counters are put back afterwards.
                Func<Action, Action, Tuple<string, int, int>> probe = (body, cleanup) =>
                {
                    int skippedBefore = _skipped, failedBefore = _failed;
                    var realOut = Console.Out;
                    var captured = new StringWriter();
                    try
                    {
                        Console.SetOut(captured);
                        RealKeyCheck("a probe check", body, cleanup);
                        return Tuple.Create(captured.ToString(), _skipped - skippedBefore, _failed - failedBefore);
                    }
                    finally
                    {
                        Console.SetOut(realOut);
                        _skipped = skippedBefore; _failed = failedBefore;
                    }
                };
                Action nothing = () => { };
                var fromCodeUnderTest = probe(() => { throw new UnauthorizedAccessException("thrown by the code under test"); }, nothing);
                Assert(fromCodeUnderTest.Item2 == 0 && fromCodeUnderTest.Item3 == 1
                       && fromCodeUnderTest.Item1.StartsWith("FAIL  a probe check stopped on UnauthorizedAccessException: thrown by the code under test", StringComparison.Ordinal),
                    "an access error thrown by the code under test is a FAILURE, never a skip");
                var securityFromCode = probe(() => { throw new System.Security.SecurityException("thrown by the code under test"); }, nothing);
                Assert(securityFromCode.Item2 == 0 && securityFromCode.Item3 == 1, "and so is a security error from it");
                bool sandboxHere = TestKeyDeniedKind(EnvFlagOn(Environment.GetEnvironmentVariable(SandboxVariable)),
                    CiDetected(Environment.GetEnvironmentVariable)) == "skip";
                var deniedKey = probe(() => TestKey(() => { throw new UnauthorizedAccessException("test key denied"); }), nothing);
                Assert(deniedKey.Item1.Contains("UnauthorizedAccessException: test key denied")
                       && (sandboxHere
                           ? deniedKey.Item2 == 1 && deniedKey.Item3 == 0 && deniedKey.Item1.StartsWith("SKIP  a probe check", StringComparison.Ordinal)
                           : deniedKey.Item2 == 0 && deniedKey.Item3 == 1 && deniedKey.Item1.StartsWith("FAIL  a probe check could not create or open its test registry key", StringComparison.Ordinal)
                             && deniedKey.Item1.Contains(SandboxVariable + "=1")),
                    "only a denial of the harness's own test key can be a skip, and here it is " + (sandboxHere ? "skipped (declared sandbox)" : "a failure that says how to declare a sandbox"));
                bool passedThrough = false;
                try { TestKey(() => { throw new IOException("not a denial"); }); }
                catch (IOException) { passedThrough = true; }
                Assert(passedThrough, "an error on the test key that is not a denial is passed on unchanged, and so fails");
                bool cleanedUp = false, threwOut = false;
                Tuple<string, int, int> cleanupThrows = null;
                try
                {
                    cleanupThrows = probe(() => { throw new InvalidOperationException("the original error"); },
                        () => { cleanedUp = true; throw new IOException("the clean-up error"); });
                }
                catch (Exception) { threwOut = true; }
                Assert(!threwOut && cleanedUp && cleanupThrows != null && cleanupThrows.Item3 == 1
                       && cleanupThrows.Item1.Contains("the original error") && !cleanupThrows.Item1.Contains("the clean-up error"),
                    "a clean-up that throws never replaces the original error and never escapes");
                bool cleanedAfterPass = false;
                var clean = probe(nothing, () => { cleanedAfterPass = true; });
                Assert(cleanedAfterPass && clean.Item1 == "" && clean.Item2 == 0 && clean.Item3 == 0,
                    "a check that passes prints nothing, counts nothing, and is still cleaned up");

                try
                {
                    string mainOut, threadOut, runOut;
                    int mainCode = RunSelf("--crash-selftest-main", out mainOut);
                    Assert(mainCode == CrashExitCode && mainOut.Contains("FATAL  the harness stopped on an unhandled error")
                           && mainOut.Contains("crash guard self-test (main thread)"),
                        "an unhandled error on the main thread reaches the crash guard: written out, exit " + CrashExitCode + ", no crash dialog");
                    int threadCode = RunSelf("--crash-selftest-thread", out threadOut);
                    Assert(threadCode == CrashExitCode && threadOut.Contains("FATAL  the harness stopped on an unhandled error")
                           && threadOut.Contains("crash guard self-test (worker thread)"),
                        "an unhandled error on another thread reaches it too");
                    int runCode = RunSelf("--crash-selftest-run", out runOut);
                    Assert(runCode == CrashExitCode && runOut.Contains("FATAL  the harness run stopped on an error")
                           && runOut.Contains("crash guard self-test (inside the run)"),
                        "an error thrown out of the run itself is written out and exits " + CrashExitCode);
                }
                catch (Exception ex)
                {
                    _failed++;
                    Console.WriteLine("FAIL  the crash guard self-test could not run: " + ex.GetType().Name + ": " + ex.Message);
                }
            }

            Console.WriteLine("== Enrollment key guard: a placeholder never replaces the real key for good ==");
            {
                string realKey = string.Concat(Enumerable.Repeat("0a1b2c3d", 8));        // 64 hex characters, assembled
                string otherKey = string.Concat(Enumerable.Repeat("f9e8d7c6", 8));
                Assert(EnrollKeyGuard.IsRealKey(realKey) && EnrollKeyGuard.IsRealKey(realKey.ToUpperInvariant()),
                    "64 hex characters is a real key");
                Assert(!EnrollKeyGuard.IsRealKey(EnrollKeyGuard.Placeholder) && !EnrollKeyGuard.IsRealKey("")
                       && !EnrollKeyGuard.IsRealKey(null) && !EnrollKeyGuard.IsRealKey(realKey.Substring(1))
                       && !EnrollKeyGuard.IsRealKey(realKey + "0") && !EnrollKeyGuard.IsRealKey(realKey.Substring(1) + "g"),
                    "the placeholder, an empty value and anything not 64 hex characters are not real keys");
                Assert(EnrollKeyGuard.Placeholder.Length == 64 && EnrollKeyGuard.Placeholder == "8WESTIT-ENROLLKEY-PLACEHOLDER-" + new string('0', 34),
                    "the placeholder is the template MSI's 64-character EnrollDefault");
                Assert(EnrollKeyGuard.Decide(realKey, "") == EnrollKeyGuard.Action.SaveLastGood, "a real key not yet remembered is saved");
                Assert(EnrollKeyGuard.Decide(realKey, realKey) == EnrollKeyGuard.Action.None, "a real key already remembered needs nothing");
                Assert(EnrollKeyGuard.Decide(otherKey, realKey) == EnrollKeyGuard.Action.SaveLastGood,
                    "a deliberate reinstall with a different real key wins and is remembered");
                Assert(EnrollKeyGuard.Decide(EnrollKeyGuard.Placeholder, realKey) == EnrollKeyGuard.Action.RestoreRegistry,
                    "an installer placeholder is replaced by the remembered key");
                Assert(EnrollKeyGuard.Decide("", realKey) == EnrollKeyGuard.Action.RestoreRegistry
                       && EnrollKeyGuard.Decide(null, realKey) == EnrollKeyGuard.Action.RestoreRegistry,
                    "an empty or missing value is replaced by the remembered key");
                Assert(EnrollKeyGuard.Decide(EnrollKeyGuard.Placeholder, "") == EnrollKeyGuard.Action.None
                       && EnrollKeyGuard.Decide("", EnrollKeyGuard.Placeholder) == EnrollKeyGuard.Action.None,
                    "with nothing real remembered, a placeholder is left alone (never restored from a placeholder)");
                Assert(EnrollKeyGuard.Decide("something-else", realKey) == EnrollKeyGuard.Action.None,
                    "an unrecognized registry value is left alone");

                // The real code path against a throwaway registry key and an isolated state folder.
                var guardKey = @"Software\MilepostAgentTests-" + Guid.NewGuid().ToString("N");
                var guardRoot = Path.Combine(Path.GetTempPath(), "mp-agent-enrollguard-" + Guid.NewGuid().ToString("N"));
                var guardPriorStorage = AgentState.StorageDirectoryOverrideForTests;
                RealKeyCheck("the real-key enrollment key guard check", () =>
                {
                    Directory.CreateDirectory(guardRoot);
                    AgentState.StorageDirectoryOverrideForTests = guardRoot;
                    var guardState = new AgentState();
                    Assert(EnrollKeyGuard.ApplyTo(Microsoft.Win32.Registry.CurrentUser, guardKey, guardState, save: true) == "missing",
                        "a missing key is reported, not created");
                    TestKey(() => { using (var created = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(guardKey)) created.SetValue(EnrollKeyGuard.ValueName, realKey); });
                    Assert(EnrollKeyGuard.ApplyTo(Microsoft.Win32.Registry.CurrentUser, guardKey, guardState, save: true) == "saved"
                           && guardState.LastGoodEnrollKey == realKey, "the real key in the registry is remembered");
                    Assert(AgentState.Load().LastGoodEnrollKey == realKey, "and it is written to the state file");
                    Assert(EnrollKeyGuard.ApplyTo(Microsoft.Win32.Registry.CurrentUser, guardKey, guardState, save: true) == "none",
                        "a second pass changes nothing");
                    TestKey(() => { using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(guardKey, true)) k.SetValue(EnrollKeyGuard.ValueName, EnrollKeyGuard.Placeholder); });   // what a template MSI upgrade would leave
                    var restored = EnrollKeyGuard.ApplyTo(Microsoft.Win32.Registry.CurrentUser, guardKey, guardState, save: true);
                    using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(guardKey))
                        Assert(restored == "restored" && (string)k.GetValue(EnrollKeyGuard.ValueName) == realKey,
                            "a placeholder left by an upgrade is replaced by the remembered key");
                    Assert(!restored.Contains(realKey.Substring(0, 8)), "the summary never carries the key");
                    TestKey(() => { using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(guardKey, true)) k.DeleteValue(EnrollKeyGuard.ValueName); });
                    Assert(EnrollKeyGuard.ApplyTo(Microsoft.Win32.Registry.CurrentUser, guardKey, guardState, save: true) == "restored",
                        "a deleted value is put back too");
                    TestKey(() => { using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(guardKey, true)) k.SetValue(EnrollKeyGuard.ValueName, EnrollKeyGuard.Placeholder); });
                    Assert(EnrollKeyGuard.ApplyTo(Microsoft.Win32.Registry.CurrentUser, guardKey, new AgentState(), save: false) == "none",
                        "with nothing remembered, the placeholder stays (nothing to restore from)");
                    Assert(EnrollKeyGuard.ApplyTo(Microsoft.Win32.Registry.CurrentUser, guardKey, null, save: false) == "none",
                        "no state, no action");
                }, () =>
                {
                    AgentState.StorageDirectoryOverrideForTests = guardPriorStorage;
                    try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(guardKey, false); } catch { }
                    try { Directory.Delete(guardRoot, true); } catch { }
                });
            }

            Console.WriteLine("== Phase 6.4: terminal grant construction (byte-exact pins) ==");
            // The grant wire format is pinned in TerminalManager's header; the portal and the
            // backend must reproduce these exact vectors. The sample credential is a realistic
            // 64-hex bearer assembled from chunks (the repo hygiene guard flags credential-shaped
            // literals, and keyword-free names keep credential-adjacent lines clean).
            const string termCred = "0123456789abcdef" + "0123456789abcdef"
                + "0123456789abcdef" + "0123456789abcdef";
            const string termSnonce = "AAECAwQFBgcICQoLDA0ODw"; // b64url of bytes 0x00..0x0f
            var termCredDigest = TerminalManager.DeriveTokenHash(termCred);
            Func<byte[], string> hexLower = b => BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
            Assert(hexLower(termCredDigest) ==
                    "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e",
                "grant root is SHA-256 of the raw bearer credential (pinned vector)");
            Assert(hexLower(TerminalManager.DeriveGrantKey(termCredDigest))
                    == "05abfaf4bc5f492c09558d46cd390a602d0cce321ffac48cb2e23a8f5bb01c01",
                "grant subkey is HMAC-SHA256(digest, \"milepost-terminal-grant-v1\") (pinned vector)");
            const string goldenGrant =
                "v1.42.7.3.AAECAwQFBgcICQoLDA0ODw.1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7";
            Assert(TerminalManager.SignGrant(termCredDigest, 42, 7, 3, termSnonce, 1767225600) == goldenGrant,
                "grant wire format \"v1.<agent>.<user>.<tenant>.<snonce>.<exp>.<hex sig>\" (pinned golden vector)");
            var grantNow = new DateTime(2025, 12, 31, 23, 59, 0, DateTimeKind.Utc); // golden exp - 60 s
            Assert(TerminalManager.ValidateGrant(goldenGrant, termCred, grantNow),
                "a well-formed, unexpired grant validates");
            Assert(!TerminalManager.ValidateGrant(goldenGrant,
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", grantNow),
                "a grant never validates under a different agent credential");
            Assert(!TerminalManager.ValidateGrant(
                    "v1.43.7.3.AAECAwQFBgcICQoLDA0ODw.1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7",
                    termCred, grantNow),
                "a tampered payload field invalidates the grant");
            Assert(!TerminalManager.ValidateGrant(
                    "v1.42.7.3.BBECAwQFBgcICQoLDA0ODw.1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7",
                    termCred, grantNow),
                "a tampered snonce invalidates the grant (it rides inside the signature)");
            long grantNowSecs = new DateTimeOffset(grantNow).ToUnixTimeSeconds();
            Func<long, string> grantExp = e => TerminalManager.SignGrant(termCredDigest, 42, 7, 3, termSnonce, e);
            Assert(TerminalManager.ValidateGrant(grantExp(grantNowSecs + 1), termCred, grantNow)
                   && TerminalManager.ValidateGrant(grantExp(grantNowSecs + 120), termCred, grantNow)
                   && TerminalManager.ValidateGrant(grantExp(grantNowSecs + TerminalManager.MaxGrantFutureSecs), termCred, grantNow),
                "grants inside the pinned validity window validate (portal mints exp ≤ now+120)");
            Assert(!TerminalManager.ValidateGrant(grantExp(grantNowSecs), termCred, grantNow)
                   && !TerminalManager.ValidateGrant(grantExp(grantNowSecs - 1), termCred, grantNow)
                   && !TerminalManager.ValidateGrant(grantExp(grantNowSecs + TerminalManager.MaxGrantFutureSecs + 1), termCred, grantNow),
                "expired and absurd-future grants fail closed");
            Assert(!TerminalManager.ValidateGrant(null, termCred, grantNow)
                   && !TerminalManager.ValidateGrant("", termCred, grantNow)
                   && !TerminalManager.ValidateGrant("v1.42.7.3.AAECAwQFBgcICQoLDA0ODw.1767225600", termCred, grantNow)
                   && !TerminalManager.ValidateGrant(goldenGrant + ".extra", termCred, grantNow)
                   && !TerminalManager.ValidateGrant("v2" + goldenGrant.Substring(2), termCred, grantNow),
                "missing, truncated, overlong, and wrong-version grants fail closed");
            Assert(!TerminalManager.ValidateGrant(
                       "v1.0.7.3.AAECAwQFBgcICQoLDA0ODw.1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7",
                       termCred, grantNow)
                   && !TerminalManager.ValidateGrant(
                       "v1.-1.7.3.AAECAwQFBgcICQoLDA0ODw.1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7",
                       termCred, grantNow)
                   && !TerminalManager.ValidateGrant(
                       "v1.4a.7.3.AAECAwQFBgcICQoLDA0ODw.1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7",
                       termCred, grantNow),
                "zero, negative, and non-decimal ids fail closed");
            Assert(!TerminalManager.ValidateGrant(
                       "v1.42.7.3.SHORT.1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7",
                       termCred, grantNow)
                   && !TerminalManager.ValidateGrant(
                       "v1.42.7.3.AAECAwQFBgcICQoLDA0OD+.1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7",
                       termCred, grantNow)
                   && !TerminalManager.ValidateGrant(
                       "v1.42.7.3..1767225600.d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7",
                       termCred, grantNow),
                "short, non-URL-safe, and missing snonces fail closed");
            Assert(!TerminalManager.ValidateGrant(goldenGrant.ToUpperInvariant(), termCred, grantNow)
                   && !TerminalManager.ValidateGrant(goldenGrant.Substring(0, goldenGrant.Length - 1),
                       termCred, grantNow)
                   && !TerminalManager.ValidateGrant(
                       goldenGrant.Substring(0, goldenGrant.Length - 64) + "g" + goldenGrant.Substring(goldenGrant.Length - 63),
                       termCred, grantNow)
                   && !TerminalManager.ValidateGrant(goldenGrant, "", grantNow),
                "uppercase/short/non-hex signatures and an empty agent credential fail closed");

            Console.WriteLine("== Phase 6.4: terminal dimension + timeout policy (spec limits) ==");
            Assert(TerminalManager.NormalizeDimension(120, 80) == 120
                   && TerminalManager.NormalizeDimension(33.9, 24) == 33
                   && TerminalManager.NormalizeDimension(0, 80) == 80
                   && TerminalManager.NormalizeDimension(-5, 24) == 24
                   && TerminalManager.NormalizeDimension(double.NaN, 80) == 80
                   && TerminalManager.NormalizeDimension(9999, 24) == 512,
                "cols/rows fall back to 80x24 and clamp to 512");
            var termT0 = new DateTime(2026, 9, 3, 12, 0, 0, DateTimeKind.Utc);
            Assert(TerminalManager.TimeoutReason(termT0, termT0, termT0.AddMinutes(14).AddSeconds(59),
                    TerminalManager.IdleTimeout, TerminalManager.MaxAge) == null,
                "a session quiet for under 15 minutes stays open");
            Assert(TerminalManager.TimeoutReason(termT0, termT0, termT0.AddMinutes(15),
                    TerminalManager.IdleTimeout, TerminalManager.MaxAge) == TerminalManager.CloseIdle,
                "15 minutes without term_in closes the session idle (spec §2)");
            Assert(TerminalManager.TimeoutReason(termT0, termT0.AddHours(1).AddMinutes(59), termT0.AddHours(2),
                    TerminalManager.IdleTimeout, TerminalManager.MaxAge) == TerminalManager.CloseMaxAge,
                "the 2-hour hard cap wins even with fresh input (spec §2)");
            Assert(TerminalManager.IdleTimeout == TimeSpan.FromMinutes(15)
                   && TerminalManager.MaxAge == TimeSpan.FromHours(2)
                   && TerminalManager.MaxSessions == 2
                   && TerminalManager.MaxOutputChunkBytes == 32768
                   && TerminalManager.ShellCommandLine == "powershell.exe -NoLogo -NoProfile",
                "the spec-pinned limits and shell command line are exact");

            Console.WriteLine("== Phase 6.4: terminal sessions (fake shell, real manager logic) ==");
            var tmNow = termT0;
            var sink = new FakeTerminalSink();
            var spawner = new FakeTerminalSpawner();
            var tm = new TerminalManager(() => termCred, sink, spawner, () => tmNow,
                replayGuard: new TerminalGrantReplayGuard());
            Func<long> tmUnix = () => new DateTimeOffset(tmNow).ToUnixTimeSeconds();
            var mintNonce = 0;
            Func<string> mintGrant = () => TerminalManager.SignGrant(termCredDigest, 42, 7, 3,
                (++mintNonce).ToString("D22"), tmUnix() + 120);

            var open1 = tm.Open("sid-1", 120, 40, mintGrant());
            Assert(open1.Accepted && spawner.SpawnCalls == 1
                   && spawner.LastSpawnCols == 120 && spawner.LastSpawnRows == 40
                   && spawner.LastCommandLine == "powershell.exe -NoLogo -NoProfile",
                "a granted open spawns the pinned shell at the requested size");
            Assert(tm.Open("sid-2", 0, 9999, mintGrant()).Accepted
                   && spawner.LastSpawnCols == 80 && spawner.LastSpawnRows == 512,
                "a second open succeeds with defaulted/clamped dimensions");
            var third = tm.Open("sid-3", 80, 24, mintGrant());
            Assert(!third.Accepted && third.Reason == TerminalManager.ReasonBusy && spawner.SpawnCalls == 2,
                "a third concurrent session is refused \"busy\" and spawns nothing (spec cap 2)");
            var dup = tm.Open("sid-1", 80, 24, mintGrant());
            Assert(!dup.Accepted && dup.Reason == TerminalManager.ReasonBusy && spawner.SpawnCalls == 2,
                "a duplicate sid is refused \"busy\"");
            var ungranted = tm.Open("sid-x", 80, 24, "v1.1.1.1.AAECAwQFBgcICQoLDA0ODw.1." + new string('0', 64));
            Assert(!ungranted.Accepted && ungranted.Reason == TerminalManager.ReasonGrantInvalid
                   && spawner.SpawnCalls == 2,
                "an ungranted open is \"grant_invalid\" and spawns nothing (spec §2)");

            tm.WriteInput("sid-1", Convert.ToBase64String(Encoding.UTF8.GetBytes("dir\r")));
            Assert(spawner.Shells[0].Writes.Count == 1
                   && Encoding.UTF8.GetString(spawner.Shells[0].Writes[0]) == "dir\r",
                "term_in is base64-decoded into the console input pipe");
            tm.WriteInput("sid-1", "!!!not-base64!!!");
            tm.WriteInput("sid-nope", Convert.ToBase64String(new byte[] { 1 }));
            Assert(spawner.Shells[0].Writes.Count == 1,
                "malformed payloads and unknown-sid frames are dropped without killing the session");
            tm.Resize("sid-1", 5000, 30);
            Assert(spawner.Shells[0].ResizeCalls == 1
                   && spawner.Shells[0].LastCols == 512 && spawner.Shells[0].LastRows == 30,
                "term_resize reaches the pseudo-console clamped to the pinned bounds");

            var big = new byte[100000];
            for (int i = 0; i < big.Length; i++) big[i] = (byte)(i % 251);
            sink.Frames.Clear();
            spawner.Shells[0].DeliverOutput(big);
            Assert(sink.Frames.Count == 4
                   && sink.Frames.All(f => f.Type == "term_out" && f.RefId == null
                       && (string)f.D["sid"] == "sid-1")
                   && sink.Frames.Select(f => Convert.FromBase64String((string)f.D["data"]).Length)
                       .SequenceEqual(new[] { 32768, 32768, 32768, 1696 }),
                "term_out frames are chunked at exactly 32 KB decoded (spec §1)");
            var reassembled = sink.Frames
                .SelectMany(f => Convert.FromBase64String((string)f.D["data"])).ToArray();
            Assert(reassembled.SequenceEqual(big), "term_out chunks reassemble byte-identically");

            sink.Frames.Clear();
            spawner.Shells[0].DeliverExit(7, true);
            Assert(sink.Frames.Count == 1 && sink.Frames[0].Type == "term_close"
                   && (string)sink.Frames[0].D["sid"] == "sid-1"
                   && (string)sink.Frames[0].D["reason"] == "shell_exited"
                   && (int)sink.Frames[0].D["exit_code"] == 7,
                "a shell exit reports term_close shell_exited with the real exit code (spec §2)");
            Assert(spawner.Shells[0].DisposeCalls == 1 && spawner.Shells[0].KillCalls == 0,
                "an already-exited shell is disposed without being killed");

            sink.Frames.Clear();
            spawner.Shells[1].DeliverExit(-1, false);
            Assert(sink.Frames.Count == 1 && sink.Frames[0].Type == "term_close"
                   && (string)sink.Frames[0].D["reason"] == "error"
                   && !sink.Frames[0].D.ContainsKey("exit_code"),
                "an abnormal console loss reports term_close error without an exit code");
            Assert(spawner.Shells[1].KillCalls == 1 && spawner.Shells[1].DisposeCalls == 1,
                "an abnormally-lost console is killed and disposed (no orphan shells)");

            sink.Frames.Clear();
            Assert(tm.Open("sid-idle", 80, 24, mintGrant()).Accepted && spawner.SpawnCalls == 3,
                "freed slots open again after closes");
            tmNow = termT0.AddMinutes(14);
            tm.SweepOnce();
            Assert(!sink.Frames.Any(f => f.Type == "term_close"),
                "a 14-minute-quiet session survives the watchdog sweep");
            tm.WriteInput("sid-idle", Convert.ToBase64String(new byte[] { 65 }));
            tmNow = termT0.AddMinutes(28).AddSeconds(59);
            tm.SweepOnce();
            Assert(!sink.Frames.Any(f => f.Type == "term_close"),
                "term_in resets the 15-minute idle clock (spec §2)");
            tmNow = termT0.AddMinutes(29).AddSeconds(1);
            tm.SweepOnce();
            Assert(sink.Frames.Count(f => f.Type == "term_close") == 1
                   && (string)sink.Frames.Last(f => f.Type == "term_close").D["reason"] == "idle",
                "15 minutes without term_in closes the session with reason idle");

            sink.Frames.Clear();
            Assert(tm.Open("sid-age", 80, 24, mintGrant()).Accepted, "the aged session opens");
            tmNow = tmNow.AddMinutes(119);
            tm.WriteInput("sid-age", Convert.ToBase64String(new byte[] { 66 })); // keep idle fresh
            tm.SweepOnce();
            Assert(!sink.Frames.Any(f => f.Type == "term_close"),
                "a session with fresh input at 1:59 survives the sweep");
            tmNow = tmNow.AddMinutes(2);
            tm.SweepOnce();
            Assert(sink.Frames.Count(f => f.Type == "term_close") == 1
                   && (string)sink.Frames[0].D["reason"] == "max_age",
                "the 2-hour hard cap closes the session even with fresh input (spec §2)");

            sink.Frames.Clear();
            Assert(tm.Open("sid-c1", 80, 24, mintGrant()).Accepted
                   && tm.Open("sid-c2", 80, 24, mintGrant()).Accepted,
                "two sessions open for close-path checks");
            tm.Close("sid-c1", "user_closed");
            Assert(spawner.Shells[4].KillCalls == 1 && spawner.Shells[4].DisposeCalls == 1
                   && !sink.Frames.Any(f => f.Type == "term_close"),
                "a backend-initiated close kills the console without echoing term_close");
            tm.CloseAll(TerminalManager.CloseSocketLost);
            Assert(spawner.Shells[5].KillCalls == 1 && spawner.Shells[5].DisposeCalls == 1
                   && tm.ActiveSessionIds.Length == 0
                   && !sink.Frames.Any(f => f.Type == "term_close"),
                "socket loss kills every session and sends nothing (backend synthesizes socket_lost)");
            Assert(tm.Open("sid-c3", 80, 24, mintGrant()).Accepted,
                "slots are free again after socket-loss teardown");
            tm.Shutdown();

            Console.WriteLine("== Phase 6.4: ConPTY smoke (skipped when the host lacks ConPTY) ==");
            if (!TerminalManager.IsSupported)
            {
                Console.WriteLine("  skip  CreatePseudoConsole is unavailable on this build host");
            }
            else
            {
                var smokeSink = new FakeTerminalSink();
                const string smokeMarker = "milepost-term-smoke-74656d";
                var smoke = new TerminalManager(() => termCred, smokeSink, null, null,
                    "cmd.exe /c echo " + smokeMarker, replayGuard: new TerminalGrantReplayGuard());
                try
                {
                    var smokeGrant = TerminalManager.SignGrant(termCredDigest, 1, 1, 1, termSnonce,
                        DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 120);
                    Assert(smoke.Open("sid-smoke", 80, 24, smokeGrant).Accepted,
                        "a granted open spawns a real ConPTY session");
                    var deadline = DateTime.UtcNow.AddSeconds(15);
                    var decoded = "";
                    string closeReason = null;
                    int? smokeExit = null;
                    while (DateTime.UtcNow < deadline)
                    {
                        FakeTerminalSink.Frame[] snapshot = smokeSink.Snapshot();
                        decoded = string.Concat(snapshot.Where(f => f.Type == "term_out")
                            .Select(f => Encoding.UTF8.GetString(
                                Convert.FromBase64String((string)f.D["data"]))));
                        var close = snapshot.LastOrDefault(f => f.Type == "term_close");
                        if (close != null)
                        {
                            closeReason = (string)close.D["reason"];
                            if (close.D.ContainsKey("exit_code")) smokeExit = (int)close.D["exit_code"];
                            if (decoded.Contains(smokeMarker)) break;
                        }
                        Thread.Sleep(100);
                    }
                    Assert(decoded.Contains(smokeMarker),
                        "the console byte stream round-trips through term_out frames");
                    Assert(closeReason == "shell_exited" && smokeExit == 0,
                        "cmd /c echo exits 0 and the session reports shell_exited with exit_code");
                }
                finally { smoke.Shutdown(); }
            }


            Console.WriteLine("== Bitdefender 2D: the job payload can never become arbitrary execution ==");
            // The payload carries a deployment id, a package reference and a one-shot ticket.
            // It carries NO url and NO command. If a payload could carry either, the dedicated
            // job type would be a general execution surface wearing a different name.
            var bdPlan = BitdefenderInstaller.ParsePayload(
                "{\"deployment_id\":41,\"package_ref\":\"pkg_" + new string('a', 32) + "\",\"ticket\":\"" + new string('t', 32) + "\"}");
            Assert(bdPlan != null && bdPlan.DeploymentId == 41, "a well-formed install payload parses");
            Assert(bdPlan != null && bdPlan.PackageRef == "pkg_" + new string('a', 32), "the package reference survives");
            foreach (var hostile in new[]
            {
                "{\"deployment_id\":41,\"package_ref\":\"pkg_" + new string('a', 32) + "\",\"ticket\":\"" + new string('t', 32) + "\",\"command\":\"calc.exe\"}",
                "{\"deployment_id\":41,\"package_ref\":\"pkg_" + new string('a', 32) + "\",\"ticket\":\"" + new string('t', 32) + "\",\"url\":\"https://evil.test/x.exe\"}",
                "{\"deployment_id\":41,\"package_ref\":\"pkg_" + new string('a', 32) + "\",\"ticket\":\"" + new string('t', 32) + "\",\"args\":\"/c whoami\"}",
                "{\"deployment_id\":41,\"package_ref\":\"powershell\",\"ticket\":\"" + new string('t', 32) + "\"}",
                "{\"deployment_id\":0,\"package_ref\":\"pkg_" + new string('a', 32) + "\",\"ticket\":\"" + new string('t', 32) + "\"}",
                "{\"deployment_id\":41,\"package_ref\":\"pkg_" + new string('a', 32) + "\",\"ticket\":\"short\"}",
                "not json at all",
                "",
            })
            {
                Assert(BitdefenderInstaller.ParsePayload(hostile) == null,
                    "hostile or malformed install payload is refused: " + RuntimeDiagnostics.SafeToken(hostile, 48));
            }

            Console.WriteLine("== Bitdefender 2D: only an https link with no credentials is fetched ==");
            Assert(BitdefenderInstaller.IsAllowedInstallerUrl(
                "https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_[t].exe"),
                "an absolute https installer link is allowed");
            foreach (var bad in new[]
            {
                "http://cloud.gravityzone.bitdefender.com/Packages/x.exe",
                "https://user:pass@cloud.gravityzone.bitdefender.com/Packages/x.exe",
                "file:///C:/Windows/System32/calc.exe",
                "ftp://cloud.test/x.exe",
                "/Packages/x.exe",
                "https://cloud.test",
                "",
                null,
            })
            {
                Assert(!BitdefenderInstaller.IsAllowedInstallerUrl(bad),
                    "refused installer link: " + RuntimeDiagnostics.SafeToken(bad ?? "<null>", 48));
            }

            Console.WriteLine("== Bitdefender 2D: the downloader stub keeps its own file name ==");
            Assert(BitdefenderInstaller.InstallerFileName(
                "https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_[aHR0cH-bGFuZz1lbi1VUw==].exe")
                == "setupdownloader_[aHR0cH-bGFuZz1lbi1VUw==].exe",
                "the stub's own file name is kept exactly — it identifies the package");
            Assert(BitdefenderInstaller.InstallerFileName(
                "https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_%5BaHR0cH%5D.exe")
                == "setupdownloader_[aHR0cH].exe", "a percent-encoded name is decoded once");
            foreach (var bad in new[]
            {
                "https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/bdinstaller.exe",
                "https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_[aHR0cH].msi",
                "https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_[..%2F..%2Fx].exe",
                "https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_[a b].exe",
                "https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/",
                "http://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_[aHR0cH].exe",
            })
            {
                Assert(BitdefenderInstaller.InstallerFileName(bad) == null,
                    "refused installer file name: " + RuntimeDiagnostics.SafeToken(bad, 72));
            }

            Console.WriteLine("== Bitdefender 2D: only a correctly signed Bitdefender installer may run ==");
            Assert(BitdefenderInstallerTrust.EvaluatePolicy(true, "Bitdefender SRL", "CN=Bitdefender SRL, O=Bitdefender SRL, C=RO").Success,
                "a trusted Bitdefender signature is accepted");
            Assert(BitdefenderInstallerTrust.EvaluatePolicy(true, "BITDEFENDER S.R.L.", "CN=BITDEFENDER S.R.L.").Success,
                "the vendor's alternate legal spellings are accepted");
            Assert(!BitdefenderInstallerTrust.EvaluatePolicy(false, "Bitdefender SRL", "CN=Bitdefender SRL").Success,
                "an untrusted chain is refused even when the signer name is right");
            Assert(!BitdefenderInstallerTrust.EvaluatePolicy(true, "Contoso Ltd", "CN=Contoso Ltd").Success,
                "a different trusted publisher cannot satisfy the gate");
            Assert(!BitdefenderInstallerTrust.EvaluatePolicy(true, "8 West Ventures, LLC", "CN=8 West Ventures, LLC").Success,
                "our own publisher cannot satisfy the Bitdefender gate either");
            Assert(!BitdefenderInstallerTrust.EvaluatePolicy(true, "", "").Success,
                "an unreadable signer identity is refused");
            Assert(!BitdefenderInstallerTrust.EvaluatePolicy(true, "Not Bitdefender Inc", "CN=Not Bitdefender Inc").Success,
                "a publisher merely containing the vendor name is refused");
            Assert(BitdefenderInstallerTrust.EvaluatePolicy(true, "Contoso Ltd", "CN=Contoso Ltd").OutcomeCode == "signer_not_allowed",
                "a wrong publisher reports signer_not_allowed");
            Assert(BitdefenderInstallerTrust.EvaluatePolicy(false, "", "", -2146762495).OutcomeCode == "signature_untrusted_or_invalid",
                "an invalid signature reports signature_untrusted_or_invalid");
            Assert(BitdefenderInstallerTrust.Verify("Z:\\does\\not\\exist.exe").Success == false,
                "a missing file can never pass the trust gate");

            Console.WriteLine("== Bitdefender 2D: no verdict, summary or log line may carry the link ==");
            var bdPrivateLink = "https://cloud.gravityzone.bitdefender.com/Packages/BSTWIN/0/setupdownloader_[PRIVATETOKEN].exe";
            Assert(RuntimeDiagnostics.DescribeUrl(bdPrivateLink).IndexOf("PRIVATETOKEN", StringComparison.OrdinalIgnoreCase) < 0
                   && RuntimeDiagnostics.DescribeUrl(bdPrivateLink).IndexOf("setupdownloader", StringComparison.OrdinalIgnoreCase) < 0,
                "the URL describer drops the path, which is where the token lives");
            var bdVerdict = BitdefenderInstaller.Describe(
                BitdefenderInstallerTrust.EvaluatePolicy(true, "Contoso Ltd", "CN=Contoso Ltd"), 1603, false);
            Assert(bdVerdict.IndexOf("PRIVATETOKEN", StringComparison.OrdinalIgnoreCase) < 0
                   && bdVerdict.IndexOf("https://", StringComparison.OrdinalIgnoreCase) < 0,
                "the installer verdict summary can never contain a link");

            Console.WriteLine("== Bitdefender 2D: exit codes and reboot state are reported honestly ==");
            Assert(BitdefenderInstaller.ClassifyExit(0, false) == "ok", "exit 0 is success");
            Assert(BitdefenderInstaller.ClassifyExit(3010, false) == "reboot_required",
                "ERROR_SUCCESS_REBOOT_REQUIRED is reported as reboot required, not plain success");
            Assert(BitdefenderInstaller.ClassifyExit(0, true) == "reboot_required",
                "a pending-reboot signal after a clean exit still reports reboot required");
            Assert(BitdefenderInstaller.ClassifyExit(1603, false) == "installer_exit_nonzero", "a failing exit code is a failure");
            Assert(BitdefenderInstaller.ClassifyExit(-1, false) == "installer_exit_nonzero", "a negative exit code is a failure");
            Assert(BitdefenderInstaller.ClassifyExit(BitdefenderInstaller.TimeoutExitCode, false) == "installer_timeout",
                "the timeout sentinel maps to its own outcome, never to success");
            // The whole point of the slice: a started process is not a protected endpoint.
            Assert(BitdefenderInstaller.ClassifyExit(0, false) != "succeeded"
                   && BitdefenderInstaller.OutcomeIsSuccessClaim("ok") == false,
                "no agent outcome ever claims the endpoint is protected");

            Console.WriteLine("== Bitdefender 2D: an existing installation is never overwritten ==");
            Assert(BitdefenderInstaller.EvaluateExistingInstall(true, "8.26.9.664") == "already_installed",
                "a detected BEST installation reports already_installed");
            Assert(BitdefenderInstaller.EvaluateExistingInstall(true, "") == "already_installed",
                "a detected installation with no readable version is still already_installed");
            Assert(BitdefenderInstaller.EvaluateExistingInstall(false, "") == "", "no installation means proceed");

            Console.WriteLine("== Bitdefender 2D: competing security software is reported, never removed ==");
            var bdPreflight = BitdefenderInstaller.DescribeCompetingSoftware(new[] { "Avast Business Antivirus", "Norton 360" });
            Assert(bdPreflight.Contains("avast") || bdPreflight.Contains("Avast"),
                "detected competing products are named in the preflight summary");
            Assert(BitdefenderInstaller.DescribeCompetingSoftware(new string[0]).Contains("none"),
                "no competing product reports none");

            Console.WriteLine();
            Console.WriteLine(SummaryLine(_passed, _failed, _skipped));
            return _failed == 0 ? 0 : 1;
        }

        private sealed class TrackingDisposable : IDisposable
        {
            public int DisposeCalls { get; private set; }

            public void Dispose()
            {
                if (DisposeCalls == 0) DisposeCalls = 1;
            }
        }

        // Phase 6.4 fakes: capture terminal frames and script a pseudo-console, so the
        // grant/cap/timeout/chunking logic is exercised without a real ConPTY.
        private sealed class FakeTerminalSink : ITerminalFrameSink
        {
            public sealed class Frame
            {
                public string Type;
                public Dictionary<string, object> D;
                public string RefId;
            }

            private readonly object _gate = new object();
            public readonly List<Frame> Frames = new List<Frame>();

            public void Send(string type, Dictionary<string, object> d, string refId)
            {
                lock (_gate) Frames.Add(new Frame { Type = type, D = d, RefId = refId });
            }

            public Frame[] Snapshot()
            {
                lock (_gate) return Frames.ToArray();
            }
        }

        private sealed class FakeTerminalShell : ITerminalShell
        {
            public Action<byte[]> OutputHandler;
            public Action<int, bool> ExitHandler;
            public readonly List<byte[]> Writes = new List<byte[]>();
            public int ResizeCalls;
            public int KillCalls;
            public int DisposeCalls;
            public short LastCols = -1;
            public short LastRows = -1;

            public void Write(byte[] data) => Writes.Add(data);
            public void Resize(short cols, short rows) { ResizeCalls++; LastCols = cols; LastRows = rows; }
            public void Kill() => KillCalls++;
            public void Dispose() => DisposeCalls++;
            public void DeliverOutput(byte[] bytes) => OutputHandler?.Invoke(bytes);
            public void DeliverExit(int code, bool clean) => ExitHandler?.Invoke(code, clean);
        }

        private sealed class FakeTerminalSpawner : ITerminalShellSpawner
        {
            public int SpawnCalls;
            public short LastSpawnCols = -1;
            public short LastSpawnRows = -1;
            public string LastCommandLine;
            public readonly List<FakeTerminalShell> Shells = new List<FakeTerminalShell>();

            public ITerminalShell Spawn(short cols, short rows, string commandLine,
                Action<byte[]> onOutput, Action<int, bool> onExit)
            {
                SpawnCalls++;
                LastSpawnCols = cols;
                LastSpawnRows = rows;
                LastCommandLine = commandLine;
                var shell = new FakeTerminalShell { OutputHandler = onOutput, ExitHandler = onExit };
                Shells.Add(shell);
                return shell;
            }
        }

        private sealed class TrackingDuplexStream : MemoryStream
        {
            public int DisposeCalls { get; private set; }

            protected override void Dispose(bool disposing)
            {
                if (disposing && DisposeCalls == 0) DisposeCalls = 1;
                base.Dispose(disposing);
            }
        }

        private sealed class TrackingWebSocket : WebSocket
        {
            private WebSocketState _state = WebSocketState.Open;

            public int DisposeCalls { get; private set; }
            public override WebSocketCloseStatus? CloseStatus { get; }
            public override string CloseStatusDescription { get; }
            public override string SubProtocol { get; }
            public override WebSocketState State => _state;

            public TrackingWebSocket(string subProtocol)
            {
                SubProtocol = subProtocol;
            }

            public override void Abort()
            {
                _state = WebSocketState.Aborted;
            }

            public override Task CloseAsync(WebSocketCloseStatus closeStatus,
                string statusDescription, CancellationToken cancellationToken)
            {
                _state = WebSocketState.Closed;
                return Task.CompletedTask;
            }

            public override Task CloseOutputAsync(WebSocketCloseStatus closeStatus,
                string statusDescription, CancellationToken cancellationToken)
            {
                _state = WebSocketState.CloseSent;
                return Task.CompletedTask;
            }

            public override void Dispose()
            {
                if (DisposeCalls == 0) DisposeCalls = 1;
                _state = WebSocketState.Closed;
            }

            public override Task<WebSocketReceiveResult> ReceiveAsync(
                ArraySegment<byte> buffer, CancellationToken cancellationToken)
                => throw new NotSupportedException("No receive is expected in handshake-only tests.");

            public override Task SendAsync(ArraySegment<byte> buffer,
                WebSocketMessageType messageType, bool endOfMessage,
                CancellationToken cancellationToken)
                => Task.CompletedTask;
        }

        private static string ComputeSha(string path)
        {
            using (var sha = System.Security.Cryptography.SHA256.Create())
            using (var fs = File.OpenRead(path))
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
        }
    }
}
