using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;

namespace EightWest.Agent
{
    internal enum RustDeskSessionObservation { Unknown, Clear, Session }

    /// <summary>Sanitized outcome of launching the vendor installer process.</summary>
    public sealed class RustDeskProcessLaunchResult
    {
        public bool LaunchAttempted { get; set; }
        public bool StartSucceeded { get; set; }
        public bool Returned { get; set; }
        public bool TimedOut { get; set; }
        public bool KillRequestedAfterTimeout { get; set; }
        public bool ExitedAfterTimeout { get; set; }
        public bool KilledAfterTimeout { get; set; }
        public int? Win32ErrorCode { get; set; }
        public int? ExitCode { get; set; }
        public string FailureType { get; set; } = "";

        public string SafeSummary()
        {
            return "start=" + (StartSucceeded ? "ok" : "failed")
                 + " returned=" + (Returned ? "true" : "false")
                 + " timeout=" + (TimedOut ? "true" : "false")
                 + " kill_requested=" + (KillRequestedAfterTimeout ? "true" : "false")
                 + " timeout_exit=" + (ExitedAfterTimeout ? "true" : "false")
                 + " exit=" + (ExitCode.HasValue ? ExitCode.Value.ToString() : "none")
                 + " win32=" + (Win32ErrorCode.HasValue ? Win32ErrorCode.Value.ToString() : "none")
                 + (string.IsNullOrEmpty(FailureType) ? "" : " failure=" + RuntimeDiagnostics.SafeToken(FailureType, 120));
        }
    }

    /// <summary>Complete postcondition receipt for one validated RustDesk install attempt.</summary>
    public sealed class RustDeskInstallResult
    {
        public bool ValidationSucceeded { get; set; }
        public RustDeskProcessLaunchResult Process { get; set; } = new RustDeskProcessLaunchResult();
        public bool ExecutableAppeared { get; set; }
        public bool ServiceDiscovered { get; set; }
        public bool ServiceRunning { get; set; }
        public string ServiceState { get; set; } = "not-installed";
        public string OutcomeCode { get; set; } = "not_attempted";
        public bool Success { get; set; }

        public string SafeSummary()
        {
            return "outcome=" + RuntimeDiagnostics.SafeToken(OutcomeCode, 80)
                 + " validation=" + (ValidationSucceeded ? "ok" : "failed")
                 + " " + (Process ?? new RustDeskProcessLaunchResult()).SafeSummary()
                 + " exe=" + (ExecutableAppeared ? "present" : "missing")
                 + " service=" + RuntimeDiagnostics.SafeToken(ServiceState, 80)
                 + " running=" + (ServiceRunning ? "true" : "false");
        }
    }

    public sealed class RustDeskPasswordApplyResult
    {
        public bool Success { get; set; }
        public bool CommandAttempted { get; set; }
        public bool MutationMayHaveOccurred { get; set; }
        public string OutcomeCode { get; set; } = "";
        public string Detail { get; set; } = "";

        public string SafeSummary()
            => "outcome=" + RuntimeDiagnostics.SafeToken(OutcomeCode, 100)
               + " success=" + (Success ? "true" : "false")
               + " command_attempted=" + (CommandAttempted ? "true" : "false")
               + " mutation_uncertain=" + (MutationMayHaveOccurred ? "true" : "false");
    }

    /// <summary>Sanitized service probe used by the runtime and assertion harness.</summary>
    public sealed class RustDeskServiceStatus
    {
        public bool Discovered { get; set; }
        public bool Running { get; set; }
        public string State { get; set; } = "not-installed";
    }

    /// <summary>
    /// Complete, secret-free receipt for applying the private RustDesk server identity.
    /// It deliberately records only match booleans; neither the protected public key nor
    /// any credential can reach logs, heartbeat status, or persisted provisioning detail.
    /// </summary>
    public sealed class RustDeskRelayApplyResult
    {
        public bool DirectiveComplete { get; set; }
        public bool AuthoritativeWriteSucceeded { get; set; }
        public bool ConfigChanged { get; set; }
        public bool RestartRequired { get; set; }
        public bool RestartSucceeded { get; set; }
        public bool ReadBackSucceeded { get; set; }
        public bool RelayHostMatches { get; set; }
        public bool RelayKeyMatches { get; set; }
        public bool ServiceRunning { get; set; }
        public bool ActiveSessionDeferred { get; set; }
        public int AuxiliaryWriteFailures { get; set; }
        public string OutcomeCode { get; set; } = "not_attempted";
        public bool Success { get; set; }

        public string SafeSummary()
        {
            return "outcome=" + RuntimeDiagnostics.SafeToken(OutcomeCode, 80)
                + " directive=" + (DirectiveComplete ? "complete" : "incomplete")
                + " write=" + (AuthoritativeWriteSucceeded ? "ok" : "failed")
                + " changed=" + (ConfigChanged ? "true" : "false")
                + " restart_required=" + (RestartRequired ? "true" : "false")
                + " restart=" + (RestartSucceeded ? "ok" : "not_verified")
                + " reread=" + (ReadBackSucceeded ? "ok" : "failed")
                + " host_match=" + (RelayHostMatches ? "true" : "false")
                + " key_match=" + (RelayKeyMatches ? "true" : "false")
                + " service_running=" + (ServiceRunning ? "true" : "false")
                + " active_session_deferred=" + (ActiveSessionDeferred ? "true" : "false")
                + " auxiliary_write_failures=" + AuxiliaryWriteFailures;
        }
    }

    /// <summary>
    /// Final provisioning receipt. A configured relay and Running service are not remotely
    /// useful until a current nonempty RustDesk ID is readable and a verified credential is
    /// available. Only presence booleans are retained; the ID/key/password are never included.
    /// </summary>
    public sealed class RustDeskProvisioningReadinessResult
    {
        public bool RelayVerified { get; set; }
        public bool ServiceRunning { get; set; }
        public bool CredentialReady { get; set; }
        public bool DeviceIdPresent { get; set; }
        public bool EndpointReachabilityChecked { get; set; }
        public bool RendezvousEndpointReachable { get; set; }
        public bool RelayEndpointReachable { get; set; }
        public bool IdRecoveryAttempted { get; set; }
        public bool IdRecoveryRestartSucceeded { get; set; }
        public bool ActiveSessionDeferred { get; set; }
        public string OutcomeCode { get; set; } = "not_attempted";
        public bool Success { get; set; }

        public string SafeSummary()
        {
            return "outcome=" + RuntimeDiagnostics.SafeToken(OutcomeCode, 80)
                + " relay_verified=" + (RelayVerified ? "true" : "false")
                + " service_running=" + (ServiceRunning ? "true" : "false")
                + " credential_ready=" + (CredentialReady ? "true" : "false")
                + " id_present=" + (DeviceIdPresent ? "true" : "false")
                + " endpoints_checked=" + (EndpointReachabilityChecked ? "true" : "false")
                + " rendezvous_reachable=" + (RendezvousEndpointReachable ? "true" : "false")
                + " relay_reachable=" + (RelayEndpointReachable ? "true" : "false")
                + " id_recovery_attempted=" + (IdRecoveryAttempted ? "true" : "false")
                + " id_recovery_restart=" + (IdRecoveryRestartSucceeded ? "ok" : "not_verified")
                + " active_session_deferred=" + (ActiveSessionDeferred ? "true" : "false");
        }
    }

    /// <summary>
    /// Immutable-by-convention cache object. Core heartbeat/realtime code reads this object only;
    /// all live RustDesk file/process/service probes happen on optional background work.
    /// </summary>
    public sealed class RustDeskRuntimeSnapshot
    {
        public bool Installed { get; set; }
        public string ExePath { get; set; } = "";
        public string DeviceId { get; set; } = "";
        public string Version { get; set; } = "";
        public string ServiceState { get; set; } = "not-probed";
        public List<string> ConfigWarnings { get; set; } = new List<string>();

        public static RustDeskRuntimeSnapshot Unavailable()
            => new RustDeskRuntimeSnapshot { ServiceState = "not-probed" };

        public static RustDeskRuntimeSnapshot Capture(RustDeskManager manager)
        {
            if (manager == null) return Unavailable();
            var snapshot = new RustDeskRuntimeSnapshot();
            try { snapshot.Installed = manager.IsInstalled; } catch { }
            try { snapshot.ExePath = RustDeskManager.ExePath ?? ""; } catch { }
            try { snapshot.DeviceId = snapshot.Installed ? manager.GetId() : ""; } catch { }
            try { snapshot.Version = manager.InstalledVersion(); } catch { }
            try { snapshot.ServiceState = manager.ServiceState(); } catch { snapshot.ServiceState = "unavailable"; }
            try { snapshot.ConfigWarnings = manager.ConfigWarnings() ?? new List<string>(); } catch { }
            return snapshot;
        }
    }

    /// <summary>
    /// Owns the RustDesk client used for remote-support sessions:
    ///  - silently installs RustDesk if it isn't present (bundled or HTTPS download), but only
    ///    after both the pinned hash and trusted PURSLANE/RustDesk signature validate
    ///  - points it at your self-hosted relay (hbbs/hbbr on your VPS)
    ///  - sets a permanent unattended password and VERIFIES it was applied
    ///  - reads the device ID / installed version to report back to the portal
    ///  - performs pinned, vendor-signed upgrades on portal instruction
    ///
    /// Targets RustDesk 1.4.x installed as a service. Key 1.4.x facts this class is built
    /// around (verified against rustdesk 1.4.8 source):
    ///  - rustdesk.exe ALWAYS exits 0 — success/failure of --password is signalled only by
    ///    "Done!" on stdout (GUI-subsystem binary: output is visible only when redirected).
    ///  - --password is delivered by IPC to the RUNNING RustDesk service (1s connect
    ///    timeout, no file fallback) — the service must be Running before we call it.
    ///  - An elevated/SYSTEM process's RustDesk config path remaps to the LocalService
    ///    profile, so we can read the SAME RustDesk.toml the service uses to verify the
    ///    encrypted password value actually changed.
    /// The installer URL can be overridden per-machine via HKLM\SOFTWARE\8WestIT\Agent\RustDeskUrl
    /// (an override REQUIRES a matching RustDeskSha256 value — unverified downloads are refused).
    /// </summary>
    public class RustDeskManager
    {
        private sealed class StoppedRelayMutationResult
        {
            public bool SessionDeferred { get; set; }
            public bool StopSucceeded { get; set; }
            public bool MutationSucceeded { get; set; }
            public bool StartSucceeded { get; set; }
            public bool InitialStartFailed { get; set; }
            public bool MutationRollbackAttempted { get; set; }
            public bool MutationRollbackSucceeded { get; set; }
            public string SafeReason { get; set; } = "";
        }

        private sealed class StoppedRelayConfigMutationState
        {
            public bool SnapshotCaptured { get; set; }
            public bool PriorRead { get; set; }
            public string PriorContent { get; set; } = "";
        }

        // The module and the vendor fallback use the same pinned Windows x64 build.
        public const string DefaultInstallerUrl =
            "https://github.com/rustdesk/rustdesk/releases/download/1.4.8/rustdesk-1.4.8-x86_64.exe";
        // SHA-256 of the exact file above (verified against the official GitHub release asset).
        public const string DefaultInstallerSha256 =
            "F0053229FA2A2459C8B86F326C3E7423018A72F010F9758DC21BE171B112D1B2";
        // This download is independent of the two Westy runtime pins and the core catalog.
        internal static readonly EightWest.Endpoint.ModulePin Package = new EightWest.Endpoint.ModulePin(
            "rustdesk", "1.4.8", "rustdesk-setup.exe", "", 24464752, DefaultInstallerSha256.ToLowerInvariant());
        internal Func<string> PackageSource;
        internal Action BeforePackageLaunch;
        internal Func<bool> CanInstall;
        public const int MaxInstallerDownloadRedirects = 5;
        // RustDesk's private-server config uses the standard hbbs rendezvous/ID port and
        // hbbr relay port. Both TCP listeners must be reachable before the v3 readiness
        // contract can be reported; a persisted ID alone is not evidence of connectivity.
        public const int RendezvousTcpPort = 21116;
        public const int RelayTcpPort = 21117;
        public const int EndpointReachabilityTimeoutMs = 4000;

        public const string ServiceName = "RustDesk";

        // The service's config profile (SYSTEM-context RustDesk remaps systemprofile here).
        private const string ServiceConfigDir =
            @"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config";
        private const string LegacySystemConfigDir =
            @"C:\Windows\System32\config\systemprofile\AppData\Roaming\RustDesk\config";
        private const string RelayRestartMarkerFileName =
            "Milepost.relay-restart-required";

        private readonly string _relayHost;
        private readonly string _relayKey;
        private readonly string _installerUrl;
        private readonly string _installerSha256;
        // Set before the authoritative file can change and cleared only after the service is
        // Running and the final owned-field proof succeeds. This survives process loss and
        // prevents a matching file alone from hiding an unapplied daemon generation.
        private bool _relayRestartRequired;

        public RustDeskInstallResult LastInstallResult { get; private set; } = new RustDeskInstallResult();

        // Test seam. Null in production; the default runs the real process with a hard timeout.
        public Func<string, string, int, RustDeskProcessLaunchResult> InstallerProcessRunner;
        // Test seam. Null in production; WinVerifyTrust + the narrow RustDesk publisher
        // allowlist is mandatory before any bundled/downloaded installer is executed.
        public Func<string, RustDeskAuthenticodeResult> InstallerTrustEvaluator;

        // Assertion-harness seams. Null in production. They let the harness exercise the
        // real incomplete-install and relay-verification orchestration without touching the
        // workstation's actual RustDesk files or service. Every execution path still uses
        // the pinned-hash/vendor-trust launch gate before InstallerProcessRunner is reached.
        public Func<bool> InstalledProbeForTests;
        public Func<RustDeskServiceStatus> ServiceProbeForTests;
        public Func<int, KeyValuePair<bool, string>> ServiceRecoveryForTests;
        public Func<int, KeyValuePair<bool, string>> ServiceRestartForTests;
        // Phase-aware seam for the relay stop -> stopped mutation -> start transaction.
        // Production uses ServiceController; tests can prove callback ordering and recovery.
        public Func<string, int, KeyValuePair<bool, string>>
            ServiceRestartWithMutationPhaseForTests;
        public Func<string, string, bool> RelayConfigWriterForTests;
        public Func<string, string> RelayConfigReaderForTests;
        public Func<string> DeviceIdProbeForTests;
        public Func<string, int, int, bool> EndpointReachabilityProbeForTests;
        public Func<string, RustDeskPasswordApplyResult> PasswordApplyForTests;
        public RustDeskPasswordApplyResult LastPasswordApplyResult { get; private set; }
        public string ServiceConfigDirectoryOverrideForTests;
        public string[] RelayConfigDirectoriesOverrideForTests;
        public string BundledInstallerPathOverrideForTests;

        /// <summary>
        /// The relay hostname the portal handed us at enroll ("" when none). Read-only exposure
        /// for the 6.1c isolation allowlist — the management plane the firewall must keep alive.
        /// </summary>
        public string RelayHost => _relayHost;

        public RustDeskManager(string relayHost, string relayKey,
                               string installerUrl = null, string installerSha256 = null)
        {
            _relayHost = relayHost ?? "";
            _relayKey = relayKey ?? "";
            if (string.IsNullOrEmpty(installerUrl))
            {
                _installerUrl = DefaultInstallerUrl;
                _installerSha256 = DefaultInstallerSha256;
            }
            else
            {
                _installerUrl = installerUrl;
                _installerSha256 = installerSha256 ?? "";
            }
        }

        public static string ExePath
        {
            get
            {
                var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                var candidate = Path.Combine(pf, "RustDesk", "rustdesk.exe");
                if (File.Exists(candidate)) return candidate;
                var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                candidate = Path.Combine(pf86, "RustDesk", "rustdesk.exe");
                return File.Exists(candidate) ? candidate : null;
            }
        }

        public bool IsInstalled
        {
            get
            {
                var probe = InstalledProbeForTests;
                return probe != null ? probe() : ExePath != null;
            }
        }

        /* ---------- install ---------- */

        /// <summary>
        /// Make sure RustDesk is installed. If missing, run the verified module or a
        /// hash-pinned, trusted-vendor-signed download of the pinned version silently (which also
        /// registers RustDesk's own service for unattended access). Returns true only when both
        /// rustdesk.exe and a Running service are verified. Fleet provisioning leaves a partial
        /// installation for explicit repair and recovers a stopped service in place.
        /// </summary>
        public bool EnsureInstalled(bool repairMissingService = false)
        {
            var incompleteInstallRepair = false;
            if (IsInstalled)
            {
                var service = ProbeService();
                if (service.Running)
                {
                    LastInstallResult = ExistingInstallResult(
                        service, "already_installed_running", success: true);
                    return true;
                }

                // An executable plus an SCM registration is an installed client whose service
                // may simply have been left stopped by an interrupted update or shutdown.
                // Recover it in place; never invoke an installer merely because Start failed.
                if (service.Discovered)
                {
                    string recoveryReason;
                    var recovered = EnsureServiceRunning(45000, out recoveryReason);
                    var afterRecovery = ProbeService();
                    var running = recovered && afterRecovery.Running;
                    LastInstallResult = ExistingInstallResult(afterRecovery,
                        running ? "existing_service_recovered_running" : "existing_service_recovery_failed",
                        running);
                    if (!running)
                    {
                        RuntimeDiagnostics.Phase("rustdesk_existing_service_recovery_failed",
                            LastInstallResult.SafeSummary());
                        return false;
                    }
                    RuntimeDiagnostics.Phase("rustdesk_existing_service_recovered",
                        LastInstallResult.SafeSummary());
                    return true;
                }

                // rustdesk.exe without an SCM service is an incomplete/manual installation,
                // not success. Fall through to the exact same pinned-hash + trusted-vendor
                // installer path used for a fresh install so service registration is repaired.
                RuntimeDiagnostics.Phase("rustdesk_incomplete_install_detected",
                    PackageSource == null ? "exe=present service=missing repair=pinned_trusted_installer"
                        : "exe=present service=missing repair=required");
                if (PackageSource != null && !repairMissingService)
                {
                    LastInstallResult = new RustDeskInstallResult { OutcomeCode = "existing_install_requires_repair" };
                    return false;
                }
                incompleteInstallRepair = true;
            }

            // Program Files absence is not proof that RustDesk is idle: a technician may be
            // connected through a portable copy elsewhere. Every installer path, fresh or
            // repair, therefore fails closed on active/unknown session state before source
            // work and again at the final launch boundary.
            var installMode = incompleteInstallRepair ? "incomplete_repair" : "fresh_install";
            if (DeferInstallerForSession("before_source_selection", installMode))
                return false;

            // The first source is the authenticated resumable download. Only source failures
            // may use the vendor mirror. Never execute twice after a launch was attempted.
            string bundled = BundledInstallerPathOverrideForTests;
            if (PackageSource != null && string.Equals(_installerSha256, Package.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                try { bundled = PackageSource(); }
                catch (Exception) { RuntimeDiagnostics.Phase("rustdesk_package_unavailable"); }
            }
            var bundledPresent = !string.IsNullOrEmpty(bundled) && File.Exists(bundled);
            var bundledValidationSucceeded = false;
            var bundledExecutionAttempted = false;
            if (bundledPresent)
            {
                var validation = ValidateInstallerForExecution(bundled, _installerSha256);
                bundledValidationSucceeded = validation.Success;
                if (validation.Success)
                {
                    RuntimeDiagnostics.Phase("rustdesk_installer_validation_succeeded",
                        "source=package vendor=" + validation.Authenticode.SignerCode);
                    // A validated bundle owns this provisioning pass. A launch denial, timeout,
                    // bad exit, or missing postcondition is recorded and retried with backoff;
                    // it must not immediately download and execute a second installer.
                    bundledExecutionAttempted = true;
                    return RunInstaller(bundled, deleteAfter: false, incompleteInstallRepair);
                }
                else
                {
                    RecordInstallerValidationFailure(validation);
                    Log.Warn("RustDesk module refused — " + validation.SafeSummary());
                }
            }

            // 2) Fall back to downloading the pinned version — refused without a pinned hash.
            // Fallback is only for an absent or invalid bundle, never an execution failure.
            if (!ShouldDownloadFallback(bundledPresent, bundledValidationSucceeded,
                    bundledExecutionAttempted))
                return false;
            if (string.IsNullOrEmpty(_installerUrl))
            {
                LastInstallResult = new RustDeskInstallResult { OutcomeCode = "installer_source_missing" };
                return false;
            }
            if (string.IsNullOrEmpty(_installerSha256))
            {
                Log.Warn("RustDesk download refused: a custom RustDeskUrl is set without a RustDeskSha256 pin.");
                LastInstallResult = new RustDeskInstallResult { OutcomeCode = "hash_pin_missing" };
                return false;
            }
            string tmp = null;
            try
            {
                tmp = ProtectedRuntimeStaging.CreateFilePath("rustdesk-setup", ".exe");
                if (!(DownloadFunc ?? DownloadVerified)(
                        _installerUrl, _installerSha256, tmp))
                {
                    LastInstallResult = new RustDeskInstallResult { OutcomeCode = "download_or_validation_failed" };
                    return false;
                }
                // DownloadVerified enforces HTTPS and checks the pin once. Re-check the exact
                // staged file and its Authenticode publisher immediately before execution.
                var validation = ValidateInstallerForExecution(tmp, _installerSha256);
                if (!validation.Success)
                {
                    RecordInstallerValidationFailure(validation);
                    Log.Warn("Downloaded RustDesk installer refused — " + validation.SafeSummary());
                    return false;
                }
                RuntimeDiagnostics.Phase("rustdesk_installer_validation_succeeded",
                    "source=download vendor=" + validation.Authenticode.SignerCode);
                return RunInstaller(tmp, deleteAfter: true, incompleteInstallRepair);
            }
            catch (Exception ex)
            {
                LastInstallResult = new RustDeskInstallResult
                {
                    OutcomeCode = "download_exception",
                    Process = new RustDeskProcessLaunchResult
                    {
                        FailureType = ex.GetType().FullName ?? "Exception",
                    },
                };
                Log.Warn("RustDesk download/install failed: " + RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
            finally
            {
                try { if (!string.IsNullOrEmpty(tmp) && File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        private static RustDeskInstallResult ExistingInstallResult(
            RustDeskServiceStatus service, string outcomeCode, bool success)
        {
            service = service ?? new RustDeskServiceStatus();
            return new RustDeskInstallResult
            {
                ValidationSucceeded = true,
                Process = new RustDeskProcessLaunchResult
                {
                    LaunchAttempted = false,
                    StartSucceeded = true,
                    Returned = true,
                    ExitCode = 0,
                },
                ExecutableAppeared = true,
                ServiceDiscovered = service.Discovered,
                ServiceRunning = service.Running,
                ServiceState = string.IsNullOrEmpty(service.State) ? "unknown" : service.State,
                OutcomeCode = outcomeCode,
                Success = success,
            };
        }

        /// <summary>Pure fallback policy seam used by production and the assertion harness.</summary>
        public static bool ShouldDownloadFallback(bool bundledPresent,
            bool bundledValidationSucceeded, bool bundledExecutionAttempted)
        {
            if (!bundledPresent) return true;
            return !bundledValidationSucceeded && !bundledExecutionAttempted;
        }

        /// <summary>
        /// HTTPS-only download with a mandatory SHA-256 pin. Redirects are followed manually so
        /// every hop is bounded and independently rejects plaintext or embedded credentials.
        /// False (and no executable launch) on any policy/hash mismatch.
        /// </summary>
        private static bool DownloadVerified(string url, string expectedSha256, string destPath)
        {
            Uri current;
            if (!TryParseAllowedInstallerDownloadUri(url, out current))
            {
                Log.Warn("RustDesk download refused: URL must be absolute HTTPS with no userinfo. endpoint="
                    + RuntimeDiagnostics.DescribeUrl(url));
                return false;
            }
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            Log.Info("Downloading RustDesk installer from " + RuntimeDiagnostics.DescribeUrl(url));

            var redirectsFollowed = 0;
            while (true)
            {
                var request = (HttpWebRequest)WebRequest.Create(current);
                request.Method = "GET";
                request.Timeout = 120000;
                request.ReadWriteTimeout = 120000;
                request.UserAgent = "EightWestAgent/" + Worker.Version;
                request.AllowAutoRedirect = false;

                using (var response = (HttpWebResponse)request.GetResponse())
                {
                    var statusCode = (int)response.StatusCode;
                    if (IsRedirectStatus(statusCode))
                    {
                        string next;
                        if (!TryResolveInstallerDownloadRedirect(
                                current.AbsoluteUri, response.Headers["Location"],
                                redirectsFollowed, out next))
                        {
                            Log.Warn("RustDesk download redirect refused. from="
                                + RuntimeDiagnostics.DescribeUrl(current.AbsoluteUri)
                                + " to=" + RuntimeDiagnostics.DescribeUrl(response.Headers["Location"])
                                + " redirects_followed=" + redirectsFollowed);
                            return false;
                        }

                        redirectsFollowed++;
                        current = new Uri(next, UriKind.Absolute);
                        RuntimeDiagnostics.Phase("rustdesk_download_redirect_followed",
                            "hop=" + redirectsFollowed + " endpoint="
                            + RuntimeDiagnostics.DescribeUrl(current.AbsoluteUri));
                        continue;
                    }

                    if (statusCode < 200 || statusCode >= 300)
                    {
                        Log.Warn("RustDesk download refused unexpected HTTP status=" + statusCode
                            + " endpoint=" + RuntimeDiagnostics.DescribeUrl(current.AbsoluteUri));
                        return false;
                    }

                    using (var source = response.GetResponseStream())
                    using (var destination = new FileStream(
                        destPath, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        if (source == null)
                        {
                            Log.Warn("RustDesk download returned an empty response stream.");
                            return false;
                        }
                        source.CopyTo(destination);
                    }
                    break;
                }
            }

            if (!VerifyFileSha256(destPath, expectedSha256))
            {
                Log.Warn("RustDesk installer failed SHA-256 verification — deleted, not run.");
                try { File.Delete(destPath); } catch { }
                return false;
            }
            return true;
        }

        /// <summary>Pure initial/hop URL policy used by the downloader and assertion harness.</summary>
        public static bool IsAllowedInstallerDownloadUrl(string value)
        {
            Uri ignored;
            return TryParseAllowedInstallerDownloadUri(value, out ignored);
        }

        /// <summary>
        /// Pure redirect-policy seam. <paramref name="redirectsFollowed"/> is the count already
        /// consumed; a final response after five redirects is allowed, but a sixth redirect is not.
        /// Relative Location values resolve against the current trusted HTTPS hop.
        /// </summary>
        public static bool TryResolveInstallerDownloadRedirect(
            string currentUrl, string location, int redirectsFollowed, out string nextUrl)
        {
            nextUrl = "";
            if (redirectsFollowed < 0 || redirectsFollowed >= MaxInstallerDownloadRedirects)
                return false;

            Uri current;
            if (!TryParseAllowedInstallerDownloadUri(currentUrl, out current)
                || string.IsNullOrWhiteSpace(location))
                return false;

            Uri candidate;
            if (!Uri.TryCreate(current, location, out candidate)
                || !TryParseAllowedInstallerDownloadUri(candidate.AbsoluteUri, out candidate))
                return false;

            nextUrl = candidate.AbsoluteUri;
            return true;
        }

        private static bool TryParseAllowedInstallerDownloadUri(string value, out Uri uri)
        {
            uri = null;
            Uri parsed;
            if (!Uri.TryCreate(value, UriKind.Absolute, out parsed)
                || !string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(parsed.Host)
                || !string.IsNullOrEmpty(parsed.UserInfo))
                return false;
            uri = parsed;
            return true;
        }

        private static bool IsRedirectStatus(int statusCode)
            => statusCode == 301 || statusCode == 302 || statusCode == 303
                || statusCode == 307 || statusCode == 308;

        /// <summary>Streamed SHA-256 compare (case-insensitive hex). Public: exercised by tests.</summary>
        public static bool VerifyFileSha256(string path, string expectedHex)
        {
            if (string.IsNullOrEmpty(expectedHex)) return false;
            try
            {
                using (var sha = SHA256.Create())
                using (var fs = File.OpenRead(path))
                {
                    var hex = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
                    return string.Equals(hex, expectedHex.Trim(), StringComparison.OrdinalIgnoreCase);
                }
            }
            catch { return false; }
        }

        private RustDeskInstallerValidationResult ValidateInstallerForExecution(
            string path, string expectedSha256)
        {
            var hashMatches = VerifyFileSha256(path, expectedSha256);
            RustDeskAuthenticodeResult signature;
            if (!hashMatches)
            {
                signature = new RustDeskAuthenticodeResult
                {
                    OutcomeCode = "signature_not_checked_after_hash_failure",
                };
            }
            else
            {
                try
                {
                    signature = (InstallerTrustEvaluator ?? RustDeskInstallerTrust.Verify)(path)
                        ?? new RustDeskAuthenticodeResult { OutcomeCode = "signature_check_returned_null" };
                }
                catch (Exception ex)
                {
                    signature = new RustDeskAuthenticodeResult
                    {
                        NativeStatus = ex.HResult,
                        OutcomeCode = "signature_check_failed",
                    };
                }
            }
            return RustDeskInstallerTrust.EvaluateExecutionGate(hashMatches, signature);
        }

        private void RecordInstallerValidationFailure(RustDeskInstallerValidationResult validation)
        {
            LastInstallResult = new RustDeskInstallResult
            {
                ValidationSucceeded = false,
                OutcomeCode = validation == null ? "validation_failed" : validation.OutcomeCode,
            };
            RuntimeDiagnostics.Phase("rustdesk_installer_validation_failed",
                (validation ?? new RustDeskInstallerValidationResult()).SafeSummary());
        }

        private bool RunInstaller(string installerPath, bool deleteAfter, bool incompleteInstallRepair)
        {
            var validationSucceeded = false;
            try
            {
                // Re-open and revalidate the exact staged path at the launch boundary. The
                // earlier validation selects the source; this one gates Process.Start after
                // any intervening work. ProtectedRuntimeStaging prevents non-admin replacement.
                var launchValidation = ValidateInstallerForExecution(installerPath, _installerSha256);
                if (!launchValidation.Success)
                {
                    RecordInstallerValidationFailure(launchValidation);
                    Log.Warn("RustDesk installer changed or became untrusted before launch — "
                        + launchValidation.SafeSummary());
                    return false;
                }
                validationSucceeded = true;
                RuntimeDiagnostics.Phase("rustdesk_installer_launch_validation_succeeded",
                    "vendor=" + launchValidation.Authenticode.SignerCode);

                // Fresh installs and repairs can both coexist with a portable RustDesk
                // connection. Re-check after any download/signature work and before the final
                // protected-path/Process.Start boundary so a newly active or unknown session
                // is deferred without mutation.
                if (DeferInstallerForSession("before_installer_launch", "validated_installer"))
                    return false;

                // Validate the complete ancestor chain, executable owner/type, and applicable
                // DACL at the final launch boundary. Keep Process.Start adjacent to this check;
                // no path lookup or mutable callback may intervene.
                string launchPathReason;
                if (!ProtectedRuntimeStaging.TryValidateLaunchPathForExecution(
                        installerPath, out launchPathReason))
                {
                    LastInstallResult = new RustDeskInstallResult
                    {
                        ValidationSucceeded = true,
                        Process = new RustDeskProcessLaunchResult
                        {
                            FailureType = "untrusted_launch_path",
                        },
                        OutcomeCode = "launch_path_untrusted",
                    };
                    RuntimeDiagnostics.Phase("rustdesk_installer_launch_path_refused",
                        "reason=" + RuntimeDiagnostics.SafeToken(launchPathReason, 80));
                    Log.Warn("RustDesk installer launch path became unsafe before execution. reason="
                        + RuntimeDiagnostics.SafeToken(launchPathReason, 80));
                    return false;
                }
                if ((CanInstall != null && !CanInstall()) || ((CanInstall != null || PackageSource != null) &&
                    (IsInstalled != incompleteInstallRepair || ProbeService().Discovered)))
                {
                    LastInstallResult = new RustDeskInstallResult { OutcomeCode = "install_conditions_changed" };
                    return false;
                }
                BeforePackageLaunch?.Invoke();
                var process = LaunchInstallerProcessWithDiagnostics(installerPath, isUpdate: false);

                // The installer registers + starts the RustDesk service asynchronously; give it
                // time to appear (official deployment docs use a 20s sleep + service poll).
                bool serviceDiscovered, serviceRunning; string serviceState;
                if (process.StartSucceeded && process.Returned && !process.TimedOut
                    && process.ExitCode.HasValue && process.ExitCode.Value == 0)
                    WaitForService(60000, out serviceDiscovered, out serviceRunning, out serviceState);
                else
                {
                    var service = ProbeService();
                    serviceDiscovered = service.Discovered;
                    serviceRunning = service.Running;
                    serviceState = service.State;
                }
                bool exeAppeared = IsInstalled;
                LastInstallResult = EvaluateInstallerOutcome(
                    validationSucceeded, process, exeAppeared, serviceDiscovered, serviceRunning, serviceState);
                RuntimeDiagnostics.Phase("rustdesk_installer_postconditions", LastInstallResult.SafeSummary());
                if (LastInstallResult.Success)
                {
                    Log.Info("RustDesk install verified (executable present; service Running).");
                    return true;
                }
                Log.Warn("RustDesk install degraded: " + LastInstallResult.SafeSummary());
                return false;
            }
            catch (Exception ex)
            {
                LastInstallResult = new RustDeskInstallResult
                {
                    ValidationSucceeded = validationSucceeded,
                    Process = new RustDeskProcessLaunchResult
                    {
                        LaunchAttempted = true,
                        FailureType = ex.GetType().FullName ?? "Exception",
                    },
                    OutcomeCode = "installer_exception",
                };
                Log.Warn("RustDesk install failed: " + RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
            finally
            {
                if (deleteAfter) { try { if (File.Exists(installerPath)) File.Delete(installerPath); } catch { } }
            }
        }

        /// <summary>Pure postcondition decision used by production and the assertion harness.</summary>
        public static RustDeskInstallResult EvaluateInstallerOutcome(
            bool validationSucceeded,
            RustDeskProcessLaunchResult process,
            bool executableAppeared,
            bool serviceDiscovered,
            bool serviceRunning,
            string serviceState)
        {
            process = process ?? new RustDeskProcessLaunchResult { FailureType = "missing_process_result" };
            var result = new RustDeskInstallResult
            {
                ValidationSucceeded = validationSucceeded,
                Process = process,
                ExecutableAppeared = executableAppeared,
                ServiceDiscovered = serviceDiscovered,
                ServiceRunning = serviceRunning,
                ServiceState = string.IsNullOrEmpty(serviceState) ? "unknown" : serviceState,
            };

            if (!validationSucceeded) result.OutcomeCode = "validation_failed";
            else if (!process.StartSucceeded)
                result.OutcomeCode = process.Win32ErrorCode.HasValue ? "launch_denied_or_failed" : "launch_failed";
            else if (process.TimedOut) result.OutcomeCode = "installer_timeout";
            else if (!process.Returned) result.OutcomeCode = "installer_did_not_return";
            else if (!process.ExitCode.HasValue) result.OutcomeCode = "installer_exit_unknown";
            else if (process.ExitCode.Value != 0) result.OutcomeCode = "installer_bad_exit";
            else if (!executableAppeared) result.OutcomeCode = "executable_missing";
            else if (!serviceDiscovered) result.OutcomeCode = "service_missing";
            else if (!serviceRunning) result.OutcomeCode = "service_not_running";
            else
            {
                result.OutcomeCode = "installed_running";
                result.Success = true;
            }
            return result;
        }

        /// <summary>Log-safe URL origin; never includes path, query, fragment, userinfo, or tickets.</summary>
        public static string SafeUrlOriginForLog(string url)
            => RuntimeDiagnostics.DescribeUrl(url);

        /* ---------- service ---------- */

        /// <summary>"running" | "stopped" | "start-pending" | ... | "not-installed".</summary>
        public string ServiceState()
        {
            var service = ProbeService();
            return string.IsNullOrEmpty(service.State) ? "unknown" : service.State;
        }

        /// <summary>Best-effort wait for the RustDesk service to exist and reach Running.</summary>
        private bool WaitForService(int timeoutMs)
        {
            bool discovered, running; string state;
            WaitForService(timeoutMs, out discovered, out running, out state);
            return running;
        }

        private void WaitForService(int timeoutMs, out bool discovered,
                                    out bool running, out string finalState)
        {
            discovered = false;
            running = false;
            finalState = "not-installed";
            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (DateTime.UtcNow < deadline)
            {
                var service = ProbeService();
                discovered = service.Discovered;
                running = service.Running;
                finalState = service.State;
                if (running) return;
                System.Threading.Thread.Sleep(3000);
            }
            var finalService = ProbeService();
            discovered = finalService.Discovered;
            running = finalService.Running;
            finalState = finalService.State;
        }

        private RustDeskServiceStatus ProbeService()
        {
            var testProbe = ServiceProbeForTests;
            if (testProbe != null)
            {
                try { return testProbe() ?? new RustDeskServiceStatus(); }
                catch
                {
                    return new RustDeskServiceStatus { State = "probe-failed" };
                }
            }
            var result = new RustDeskServiceStatus();
            try
            {
                using (var sc = new ServiceController(ServiceName))
                {
                    var status = sc.Status;
                    result.Discovered = true;
                    result.Running = status == ServiceControllerStatus.Running;
                    result.State = status.ToString().ToLowerInvariant();
                }
            }
            catch { }
            return result;
        }

        /// <summary>
        /// Ensure the RustDesk service is Running (starting it if stopped) — the 1.4.x
        /// --password IPC call requires it. Returns false with a sanitized reason.
        /// </summary>
        public bool EnsureServiceRunning(int timeoutMs, out string reason)
        {
            reason = "";
            var testRecovery = ServiceRecoveryForTests;
            if (testRecovery != null)
            {
                try
                {
                    var testResult = testRecovery(timeoutMs);
                    reason = testResult.Key ? "" : SafeRelayFailureReason(testResult.Value);
                    return testResult.Key;
                }
                catch (Exception ex)
                {
                    reason = RuntimeDiagnostics.DescribeException(ex);
                    return false;
                }
            }
            // Probe existence first so a start failure is never misreported as "not installed".
            ServiceControllerStatus status;
            try
            {
                using (var sc = new ServiceController(ServiceName)) status = sc.Status;
            }
            catch
            {
                reason = "RustDesk service is not installed";
                return false;
            }
            try
            {
                using (var sc = new ServiceController(ServiceName))
                {
                    // A StopPending service rejects Start — let the stop finish first.
                    if (status == ServiceControllerStatus.StopPending)
                    {
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromMilliseconds(timeoutMs / 2));
                        sc.Refresh();
                    }
                    if (sc.Status == ServiceControllerStatus.Stopped)
                        sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(timeoutMs));
                }
                // Small settle so the daemon's IPC endpoint is accepting connections.
                System.Threading.Thread.Sleep(2000);
                return true;
            }
            catch (System.ServiceProcess.TimeoutException)
            {
                reason = "RustDesk service did not reach Running in time";
                return false;
            }
            catch (Exception ex)
            {
                reason = "RustDesk service could not be started: "
                    + RuntimeDiagnostics.DescribeException(ex);
                return false;
            }
        }

        private bool DeferInstallerForSession(string checkpoint, string installMode)
        {
            if (!SessionActive()) return false;
            LastInstallResult = new RustDeskInstallResult
            {
                OutcomeCode = "active_or_unknown_session_deferred_installer",
                Process = new RustDeskProcessLaunchResult
                {
                    FailureType = "active_or_unknown_session",
                },
            };
            RuntimeDiagnostics.Phase("rustdesk_installer_session_deferred",
                "checkpoint=" + RuntimeDiagnostics.SafeToken(checkpoint, 80)
                + " mode=" + RuntimeDiagnostics.SafeToken(installMode, 40));
            return true;
        }

        /* ---------- relay config ---------- */

        /// <summary>Check the authoritative service configuration without applying or restarting.</summary>
        internal RustDeskRelayApplyResult ReadExistingRelay()
        {
            if (!IsSafeRelayHost(_relayHost) || !IsSafeRelayKey(_relayKey))
                return new RustDeskRelayApplyResult { OutcomeCode = "relay_directive_invalid" };
            var dir = AuthoritativeServiceConfigDirectory();
            var read = TryReadRelayConfig(dir, out var text);
            var result = EvaluateRelayPostcondition(read, text, _relayHost, _relayKey, ProbeService().Running);
            if (RelayRestartMarkerExists(dir)) { result.Success = false; result.OutcomeCode = "pending_relay_restart"; }
            return result;
        }

        /// <summary>
        /// Apply and VERIFY the portal-managed private-server identity. The LocalService
        /// RustDesk2.toml is authoritative because it is the profile used by the service.
        /// Success requires exact host + protected public-key read-back there AND a Running
        /// service. Result/log text contains booleans and outcome codes only, never values.
        /// A config-changing restart is deferred while a remote session is active.
        /// </summary>
        public RustDeskRelayApplyResult ApplyRelayConfig()
        {
            var result = new RustDeskRelayApplyResult();
            if (!IsSafeRelayHost(_relayHost) || !IsSafeRelayKey(_relayKey))
            {
                result.OutcomeCode = string.IsNullOrWhiteSpace(_relayHost)
                    ? "relay_host_missing_or_invalid" : "relay_key_missing_or_invalid";
                Log.Warn("RustDesk private relay directive is incomplete or invalid. "
                    + result.SafeSummary());
                return result;
            }
            result.DirectiveComplete = true;

            var authoritativeDir = AuthoritativeServiceConfigDirectory();
            string before;
            var beforeRead = TryReadRelayConfig(authoritativeDir, out before);
            var beforeExisted = RelayConfigExists(authoritativeDir);
            _relayRestartRequired = _relayRestartRequired
                || RelayRestartMarkerExists(authoritativeDir);
            if (beforeExisted && !beforeRead)
            {
                result.OutcomeCode = "authoritative_config_preread_failed";
                RuntimeDiagnostics.Phase("rustdesk_relay_preread_failed", result.SafeSummary());
                return result;
            }
            if (beforeRead && HasAmbiguousManagedOptionsLayout(before))
            {
                // Repeated/aliased TOML tables are invalid or ambiguous. Refuse before the
                // marker, service stop, write, or restart instead of guessing their semantics.
                result.OutcomeCode = "authoritative_config_ambiguous";
                RuntimeDiagnostics.Phase("rustdesk_relay_config_ambiguous", result.SafeSummary());
                return result;
            }
            // RustDesk owns every other byte in RustDesk2.toml. In particular, its password
            // command may add or rewrite encrypted/security fields after Milepost applies the
            // relay. Only the five relay keys owned by Milepost decide whether a restart is due.
            var fileChangeRequired = !beforeRead
                || !RelayOwnedConfigMatches(before, _relayHost, _relayKey);
            var changeRequired = _relayRestartRequired || fileChangeRequired;

            if (changeRequired && SessionActive())
            {
                result.ActiveSessionDeferred = true;
                result.OutcomeCode = "active_session_deferred_before_config_change";
                RuntimeDiagnostics.Phase("rustdesk_relay_apply_deferred", result.SafeSummary());
                return result;
            }

            if (fileChangeRequired && !_relayRestartRequired)
            {
                if (!SetRelayRestartMarker(authoritativeDir))
                {
                    result.OutcomeCode = "restart_marker_write_failed";
                    RuntimeDiagnostics.Phase("rustdesk_relay_restart_marker_write_failed",
                        result.SafeSummary());
                    return result;
                }
                _relayRestartRequired = true;
            }

            string serviceReason;
            if (fileChangeRequired)
            {
                result.RestartRequired = true;
                var stoppedMutationState = new StoppedRelayConfigMutationState();
                var transaction = RestartServiceWithStoppedMutation(
                    60000,
                    () => MutateAuthoritativeRelayConfigWhileStopped(
                        authoritativeDir, result, stoppedMutationState),
                    () => stoppedMutationState.SnapshotCaptured
                        && RestoreRelayConfigWhileStopped(
                            authoritativeDir, stoppedMutationState.PriorRead,
                            stoppedMutationState.PriorContent));
                result.RestartSucceeded = transaction.StartSucceeded;
                if (transaction.SessionDeferred)
                {
                    result.ActiveSessionDeferred = true;
                    result.OutcomeCode = "active_session_deferred_before_stopped_mutation";
                    RuntimeDiagnostics.Phase("rustdesk_relay_restart_deferred", result.SafeSummary());
                    return result;
                }
                if (!transaction.StopSucceeded)
                {
                    result.OutcomeCode = "service_stop_failed_before_config_mutation";
                    RuntimeDiagnostics.Phase("rustdesk_relay_service_stop_failed",
                        transaction.SafeReason);
                    return result;
                }
                if (!transaction.MutationSucceeded)
                {
                    if (string.IsNullOrEmpty(result.OutcomeCode)
                        || result.OutcomeCode == "not_attempted")
                        result.OutcomeCode = "authoritative_config_write_failed";
                    RuntimeDiagnostics.Phase("rustdesk_relay_stopped_mutation_failed",
                        result.SafeSummary());
                    return result;
                }
                if (transaction.InitialStartFailed)
                {
                    if (transaction.MutationRollbackSucceeded)
                    {
                        result.ConfigChanged = false;
                        result.AuthoritativeWriteSucceeded = false;
                    }
                    result.OutcomeCode = transaction.MutationRollbackSucceeded
                        ? "service_start_failed_mutation_rolled_back"
                        : "service_restart_failed";
                    RuntimeDiagnostics.Phase(transaction.StartSucceeded
                            ? "rustdesk_relay_service_start_recovered"
                            : "rustdesk_relay_service_start_failure_contained",
                        result.SafeSummary());
                    return result;
                }
                if (!transaction.StartSucceeded)
                {
                    result.OutcomeCode = "service_restart_failed";
                    RuntimeDiagnostics.Phase("rustdesk_relay_service_start_failed",
                        transaction.SafeReason);
                    return result;
                }
            }
            else if (_relayRestartRequired)
            {
                result.AuthoritativeWriteSucceeded = true;
                result.RestartRequired = true;
                // A marker means a prior process may have changed the file without proving the
                // daemon generation. Recheck immediately before the destructive restart.
                if (SessionActive())
                {
                    result.ActiveSessionDeferred = true;
                    result.OutcomeCode = "active_session_deferred_before_pending_restart";
                    RuntimeDiagnostics.Phase("rustdesk_relay_restart_deferred", result.SafeSummary());
                    return result;
                }
                if (!RestartService(60000, out serviceReason))
                {
                    result.OutcomeCode = "service_restart_failed";
                    Log.Warn("RustDesk private relay service restart failed. " + result.SafeSummary());
                    return result;
                }
                result.RestartSucceeded = true;
            }
            else
            {
                result.AuthoritativeWriteSucceeded = true;
                // A matching file is insufficient when the daemon is stopped. Recover it in
                // place and still require the post-start read-back below.
                if (!EnsureServiceRunning(45000, out serviceReason))
                {
                    result.OutcomeCode = "service_not_running";
                    Log.Warn("RustDesk private relay service is not ready. " + result.SafeSummary());
                    return result;
                }
                result.RestartSucceeded = true;
            }

            // Compatibility copies are best-effort and are touched only after the authority
            // has recovered. They can help an interactive client but never gate authority.
            MergeAuxiliaryRelayConfigs(authoritativeDir, result);

            var service = ProbeService();
            string after;
            var reread = TryReadRelayConfig(authoritativeDir, out after);
            var verified = EvaluateRelayPostcondition(
                reread, after, _relayHost, _relayKey, service.Running);
            verified.DirectiveComplete = result.DirectiveComplete;
            verified.AuthoritativeWriteSucceeded = result.AuthoritativeWriteSucceeded;
            verified.ConfigChanged = result.ConfigChanged;
            verified.RestartRequired = result.RestartRequired;
            verified.RestartSucceeded = result.RestartSucceeded;
            verified.ActiveSessionDeferred = result.ActiveSessionDeferred;
            verified.AuxiliaryWriteFailures = result.AuxiliaryWriteFailures;
            if (verified.Success && _relayRestartRequired)
            {
                if (!ClearRelayRestartMarker(authoritativeDir))
                {
                    verified.Success = false;
                    verified.OutcomeCode = "restart_marker_clear_failed";
                    RuntimeDiagnostics.Phase("rustdesk_relay_restart_marker_clear_failed",
                        verified.SafeSummary());
                }
                else
                {
                    _relayRestartRequired = false;
                }
            }
            RuntimeDiagnostics.Phase("rustdesk_relay_postconditions", verified.SafeSummary());
            if (verified.Success)
                Log.Info("RustDesk private relay configuration verified.");
            else
                Log.Warn("RustDesk private relay configuration is degraded. " + verified.SafeSummary());
            return verified;
        }

        /// <summary>Pure secret-free postcondition classifier used by runtime and tests.</summary>
        public static RustDeskRelayApplyResult EvaluateRelayPostcondition(
            bool readBackSucceeded, string content, string expectedHost,
            string expectedKey, bool serviceRunning)
        {
            var result = new RustDeskRelayApplyResult
            {
                DirectiveComplete = IsSafeRelayHost(expectedHost) && IsSafeRelayKey(expectedKey),
                ReadBackSucceeded = readBackSucceeded,
                ServiceRunning = serviceRunning,
            };
            var unsupportedSyntax = readBackSucceeded
                && HasAmbiguousManagedOptionsLayout(content);
            if (readBackSucceeded && !unsupportedSyntax)
            {
                string value;
                result.RelayHostMatches =
                    TryReadUniqueOwnedTomlValue(content, "", "rendezvous_server", out value)
                    && string.Equals(value, expectedHost + ":21116", StringComparison.Ordinal)
                    && TryReadUniqueOwnedTomlValue(content, "options",
                        "custom-rendezvous-server", out value)
                    && string.Equals(value, expectedHost, StringComparison.Ordinal)
                    && TryReadUniqueOwnedTomlValue(content, "options", "relay-server", out value)
                    && string.Equals(value, expectedHost, StringComparison.Ordinal)
                    && TryReadUniqueOwnedTomlValue(content, "options", "api-server", out value)
                    && string.Equals(value, "", StringComparison.Ordinal);
                result.RelayKeyMatches = TryReadUniqueOwnedTomlValue(
                        content, "options", "key", out value)
                    && string.Equals(value, expectedKey, StringComparison.Ordinal);
            }

            if (!result.DirectiveComplete) result.OutcomeCode = "relay_directive_invalid";
            else if (!readBackSucceeded) result.OutcomeCode = "authoritative_config_reread_failed";
            else if (unsupportedSyntax)
                result.OutcomeCode = "authoritative_config_unsupported_syntax";
            else if (!result.RelayHostMatches) result.OutcomeCode = "relay_host_mismatch";
            else if (!result.RelayKeyMatches) result.OutcomeCode = "relay_key_mismatch";
            else if (!serviceRunning) result.OutcomeCode = "service_not_running_after_relay_apply";
            else
            {
                result.OutcomeCode = "relay_config_and_service_verified";
                result.Success = true;
            }
            return result;
        }

        /// <summary>
        /// Re-probe the final endpoint conditions after relay/service setup and credential
        /// verification. This is the only gate Worker may use before publishing "ok".
        /// </summary>
        public RustDeskProvisioningReadinessResult VerifyProvisioningReadiness(
            RustDeskRelayApplyResult relay, bool credentialReady, bool recoverMissingId = true)
        {
            var service = ProbeService();
            var id = GetId();
            var relayVerified = relay != null && relay.Success;
            var recoveryAttempted = false;
            var recoveryRestarted = false;
            var activeSessionDeferred = false;
            var endpointReachabilityChecked = false;
            var rendezvousReachable = false;
            var relayReachable = false;

            // A live daemon with an empty --get-id result is the observed stuck-new-device
            // shape. After every other gate passes, make exactly one bounded regeneration
            // attempt. Never interrupt a session, never loop here, and re-verify the private
            // relay file after the restart before accepting the regenerated ID.
            if (recoverMissingId && relayVerified && service.Running && credentialReady
                && string.IsNullOrWhiteSpace(id))
            {
                try
                {
                    if (SessionActive())
                    {
                        activeSessionDeferred = true;
                    }
                    else
                    {
                        recoveryAttempted = true;
                        string restartReason;
                        recoveryRestarted = RestartService(60000, out restartReason);
                        service = ProbeService();
                        if (recoveryRestarted && service.Running)
                        {
                            string configAfterRestart;
                            var reread = TryReadRelayConfig(
                                AuthoritativeServiceConfigDirectory(), out configAfterRestart);
                            relayVerified = EvaluateRelayPostcondition(
                                reread, configAfterRestart, _relayHost, _relayKey,
                                service.Running).Success;
                            id = WaitForDeviceId(30000);
                        }
                    }
                }
                catch (Exception ex)
                {
                    RuntimeDiagnostics.Phase("rustdesk_id_recovery_failed",
                        RuntimeDiagnostics.DescribeException(ex));
                }
            }

            // A locally persisted ID can survive loss of DNS, firewall routing, hbbs, or
            // hbbr. Probe both standard endpoints only after every local readiness gate has
            // passed. This method runs exclusively in optional background/job work; core
            // heartbeat serialization consumes cached receipts and never performs network IO.
            if (relayVerified && service.Running && credentialReady
                && !string.IsNullOrWhiteSpace(id))
            {
                endpointReachabilityChecked = true;
                rendezvousReachable = ProbeTcpEndpoint(
                    RendezvousTcpPort, EndpointReachabilityTimeoutMs, "rendezvous");
                relayReachable = ProbeTcpEndpoint(
                    RelayTcpPort, EndpointReachabilityTimeoutMs, "relay");
            }

            var result = EvaluateProvisioningReadiness(
                relayVerified,
                service.Running,
                credentialReady,
                !string.IsNullOrWhiteSpace(id),
                endpointReachabilityChecked,
                rendezvousReachable,
                relayReachable);
            result.IdRecoveryAttempted = recoveryAttempted;
            result.IdRecoveryRestartSucceeded = recoveryRestarted;
            result.ActiveSessionDeferred = activeSessionDeferred;
            if (activeSessionDeferred && !result.Success)
                result.OutcomeCode = "device_id_missing_active_session_deferred";
            else if (recoveryAttempted && !recoveryRestarted && !result.Success)
                result.OutcomeCode = "device_id_recovery_restart_failed";
            else if (recoveryRestarted && !relayVerified && !result.Success)
                result.OutcomeCode = "relay_not_verified_after_id_recovery";
            RuntimeDiagnostics.Phase("rustdesk_provisioning_postconditions", result.SafeSummary());
            return result;
        }

        private string WaitForDeviceId(int timeoutMs)
        {
            // Test probes are deterministic and must never introduce wall-clock sleeps.
            if (DeviceIdProbeForTests != null) return GetId();
            var deadline = DateTime.UtcNow.AddMilliseconds(Math.Max(1000, timeoutMs));
            string id;
            do
            {
                id = GetId();
                if (!string.IsNullOrWhiteSpace(id)) return id;
                if (DateTime.UtcNow >= deadline) break;
                System.Threading.Thread.Sleep(3000);
            }
            while (DateTime.UtcNow < deadline);
            return "";
        }

        /// <summary>Pure final readiness classifier used by runtime and tests.</summary>
        public static RustDeskProvisioningReadinessResult EvaluateProvisioningReadiness(
            bool relayVerified, bool serviceRunning,
            bool credentialReady, bool deviceIdPresent,
            bool endpointReachabilityChecked,
            bool rendezvousEndpointReachable,
            bool relayEndpointReachable)
        {
            var result = new RustDeskProvisioningReadinessResult
            {
                RelayVerified = relayVerified,
                ServiceRunning = serviceRunning,
                CredentialReady = credentialReady,
                DeviceIdPresent = deviceIdPresent,
                EndpointReachabilityChecked = endpointReachabilityChecked,
                RendezvousEndpointReachable = rendezvousEndpointReachable,
                RelayEndpointReachable = relayEndpointReachable,
            };
            if (!relayVerified) result.OutcomeCode = "relay_not_verified";
            else if (!serviceRunning) result.OutcomeCode = "service_not_running";
            else if (!credentialReady) result.OutcomeCode = "credential_not_verified";
            else if (!deviceIdPresent) result.OutcomeCode = "device_id_not_readable";
            else if (!endpointReachabilityChecked) result.OutcomeCode = "endpoint_reachability_not_checked";
            else if (!rendezvousEndpointReachable) result.OutcomeCode = "rendezvous_endpoint_unreachable";
            else if (!relayEndpointReachable) result.OutcomeCode = "relay_endpoint_unreachable";
            else
            {
                result.OutcomeCode = "remote_support_ready";
                result.Success = true;
            }
            return result;
        }

        private bool ProbeTcpEndpoint(int port, int timeoutMs, string role)
        {
            var safeRole = string.Equals(role, "relay", StringComparison.Ordinal)
                ? "relay" : "rendezvous";
            try
            {
                var testProbe = EndpointReachabilityProbeForTests;
                if (testProbe != null)
                    return testProbe(_relayHost, port, timeoutMs);

                using (var client = new TcpClient())
                {
                    IAsyncResult pending = client.BeginConnect(_relayHost, port, null, null);
                    var wait = pending.AsyncWaitHandle;
                    try
                    {
                        if (!wait.WaitOne(Math.Max(250, timeoutMs)))
                        {
                            RuntimeDiagnostics.Phase("rustdesk_endpoint_reachability_failed",
                                "role=" + safeRole + " outcome=timeout");
                            return false;
                        }
                        client.EndConnect(pending);
                        return client.Connected;
                    }
                    finally
                    {
                        try { wait.Close(); } catch { }
                    }
                }
            }
            catch (Exception ex)
            {
                RuntimeDiagnostics.Phase("rustdesk_endpoint_reachability_failed",
                    "role=" + safeRole + " outcome=probe_failed "
                    + RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
        }

        private StoppedRelayMutationResult RestartServiceWithStoppedMutation(
            int timeoutMs, Func<bool> mutation, Func<bool> rollback)
        {
            var result = new StoppedRelayMutationResult();
            var phaseTimeoutMs = Math.Max(1000, timeoutMs / 2);
            // This is the final active/unknown-session gate and is deliberately inside the
            // helper immediately before the stop phase. No file callback can run if it fires.
            if (SessionActive())
            {
                result.SessionDeferred = true;
                result.SafeReason = "active_or_unknown_session";
                return result;
            }

            var stopped = ControlRelayServiceMutationPhase("stop", phaseTimeoutMs);
            if (!stopped.Key)
            {
                result.SafeReason = "service_stop_failed";
                // Stop can time out while StopPending and complete just after the exception.
                // Never invoke mutation without proven Stopped; only recover Running once.
                var stopRecovery = ControlRelayServiceMutationPhase(
                    "start-recovery", phaseTimeoutMs);
                result.StartSucceeded = stopRecovery.Key;
                return result;
            }
            result.StopSucceeded = true;

            try
            {
                result.MutationSucceeded = mutation != null && mutation();
            }
            catch (Exception ex)
            {
                result.MutationSucceeded = false;
                result.SafeReason = RuntimeDiagnostics.DescribeException(ex);
            }
            finally
            {
                // Once Stop succeeds, Start is attempted even if read/merge/write/read-back or
                // stopped-phase rollback fails. The durable marker remains until final proof.
                var started = ControlRelayServiceMutationPhase("start", phaseTimeoutMs);
                result.StartSucceeded = started.Key;
                if (!started.Key)
                {
                    result.InitialStartFailed = true;
                    result.SafeReason = "service_start_failed";
                }
            }

            if (result.InitialStartFailed)
            {
                var confirmedStopped = ControlRelayServiceMutationPhase(
                    "confirm-stopped", phaseTimeoutMs);
                if (result.MutationSucceeded && confirmedStopped.Key && rollback != null)
                {
                    result.MutationRollbackAttempted = true;
                    try { result.MutationRollbackSucceeded = rollback(); }
                    catch { result.MutationRollbackSucceeded = false; }
                }
                // Whether the rollback succeeded or Stopped could not be proven, make one
                // bounded non-mutating attempt to recover a Running endpoint.
                var startRecovery = ControlRelayServiceMutationPhase(
                    "start-recovery", phaseTimeoutMs);
                result.StartSucceeded = startRecovery.Key;
            }
            return result;
        }

        private KeyValuePair<bool, string> ControlRelayServiceMutationPhase(
            string phase, int timeoutMs)
        {
            var testPhase = ServiceRestartWithMutationPhaseForTests;
            if (testPhase != null)
            {
                try
                {
                    var testResult = testPhase(phase, timeoutMs);
                    return new KeyValuePair<bool, string>(testResult.Key,
                        testResult.Key ? "" : "test_service_phase_failed");
                }
                catch (Exception ex)
                {
                    return new KeyValuePair<bool, string>(false,
                        RuntimeDiagnostics.DescribeException(ex));
                }
            }

            try
            {
                using (var sc = new ServiceController(ServiceName))
                {
                    var wait = TimeSpan.FromMilliseconds(Math.Max(1000, timeoutMs));
                    var status = sc.Status;
                    if (string.Equals(phase, "confirm-stopped", StringComparison.Ordinal))
                        return new KeyValuePair<bool, string>(
                            status == ServiceControllerStatus.Stopped,
                            status == ServiceControllerStatus.Stopped
                                ? "" : "RustDesk service was not confirmed Stopped");
                    if (string.Equals(phase, "stop", StringComparison.Ordinal))
                    {
                        if (status == ServiceControllerStatus.Running)
                        {
                            sc.Stop();
                            sc.WaitForStatus(ServiceControllerStatus.Stopped, wait);
                        }
                        else if (status == ServiceControllerStatus.StopPending)
                        {
                            sc.WaitForStatus(ServiceControllerStatus.Stopped, wait);
                        }
                        else if (status != ServiceControllerStatus.Stopped)
                        {
                            return new KeyValuePair<bool, string>(false,
                                "RustDesk service was not in a stoppable state");
                        }
                        sc.Refresh();
                        return new KeyValuePair<bool, string>(
                            sc.Status == ServiceControllerStatus.Stopped,
                            sc.Status == ServiceControllerStatus.Stopped
                                ? "" : "RustDesk service did not reach Stopped");
                    }

                    if (!string.Equals(phase, "start", StringComparison.Ordinal)
                        && !string.Equals(phase, "start-recovery", StringComparison.Ordinal))
                        return new KeyValuePair<bool, string>(false,
                            "unsupported RustDesk service-control phase");
                    if (status == ServiceControllerStatus.StopPending)
                    {
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, wait);
                        sc.Refresh();
                        status = sc.Status;
                    }
                    if (status == ServiceControllerStatus.Stopped)
                        sc.Start();
                    else if (status != ServiceControllerStatus.StartPending
                        && status != ServiceControllerStatus.Running)
                        return new KeyValuePair<bool, string>(false,
                            "RustDesk service was not in a startable state");
                    sc.WaitForStatus(ServiceControllerStatus.Running, wait);
                }
                System.Threading.Thread.Sleep(2000);
                return new KeyValuePair<bool, string>(true, "");
            }
            catch (Exception ex)
            {
                return new KeyValuePair<bool, string>(false,
                    RuntimeDiagnostics.DescribeException(ex));
            }
        }

        private bool MutateAuthoritativeRelayConfigWhileStopped(
            string authoritativeDir, RustDeskRelayApplyResult result,
            StoppedRelayConfigMutationState mutationState)
        {
            string stoppedBefore;
            var stoppedBeforeRead = TryReadRelayConfig(authoritativeDir, out stoppedBefore);
            var stoppedBeforeExisted = RelayConfigExists(authoritativeDir);
            if (stoppedBeforeExisted && !stoppedBeforeRead)
            {
                result.OutcomeCode = "authoritative_config_stopped_preread_failed";
                return false;
            }
            mutationState.SnapshotCaptured = true;
            mutationState.PriorRead = stoppedBeforeRead;
            mutationState.PriorContent = stoppedBeforeRead ? stoppedBefore : "";
            if (stoppedBeforeRead && HasAmbiguousManagedOptionsLayout(stoppedBefore))
            {
                result.OutcomeCode = "authoritative_config_ambiguous";
                return false;
            }
            if (stoppedBeforeRead
                && RelayOwnedConfigMatches(stoppedBefore, _relayHost, _relayKey))
            {
                result.AuthoritativeWriteSucceeded = true;
                return true;
            }

            var merged = MergeRelayConfigContent(
                stoppedBeforeRead ? stoppedBefore : "", _relayHost, _relayKey);
            var mutationStarted = false;
            var mutationVerified = false;
            try
            {
                mutationStarted = true;
                result.ConfigChanged = WriteToml(authoritativeDir, merged);
                string exactReadBack;
                if (!TryReadRelayConfig(authoritativeDir, out exactReadBack)
                    || !string.Equals(exactReadBack, merged, StringComparison.Ordinal))
                {
                    result.OutcomeCode = "authoritative_config_write_verification_failed";
                    return false;
                }
                result.AuthoritativeWriteSucceeded = true;
                mutationVerified = true;
                return true;
            }
            catch (Exception ex)
            {
                result.OutcomeCode = "authoritative_config_write_failed";
                RuntimeDiagnostics.Phase("rustdesk_relay_write_failed",
                    RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
            finally
            {
                if (mutationStarted && !mutationVerified
                    && !RestoreRelayConfigWhileStopped(
                        authoritativeDir, stoppedBeforeRead, stoppedBefore))
                {
                    result.OutcomeCode = "authoritative_config_stopped_rollback_failed";
                }
            }
        }

        private void MergeAuxiliaryRelayConfigs(
            string authoritativeDir, RustDeskRelayApplyResult result)
        {
            foreach (var path in RelayConfigDirectories().Where(p =>
                !string.Equals(p, authoritativeDir, StringComparison.OrdinalIgnoreCase)))
            {
                try
                {
                    string auxiliaryBefore;
                    var auxiliaryRead = TryReadRelayConfig(path, out auxiliaryBefore);
                    if (RelayConfigExists(path) && !auxiliaryRead)
                        throw new IOException("RustDesk auxiliary config could not be read safely.");
                    if (auxiliaryRead && HasAmbiguousManagedOptionsLayout(auxiliaryBefore))
                        throw new InvalidDataException("RustDesk auxiliary config is ambiguous.");
                    if (auxiliaryRead
                        && RelayOwnedConfigMatches(auxiliaryBefore, _relayHost, _relayKey))
                        continue;
                    // Preserve the same conservative session boundary for an auxiliary write,
                    // but do not let this best-effort copy degrade an authoritative success.
                    if (SessionActive())
                    {
                        result.AuxiliaryWriteFailures++;
                        RuntimeDiagnostics.Phase(
                            "rustdesk_relay_auxiliary_active_session_deferred",
                            "outcome=active_or_unknown_session");
                        continue;
                    }
                    // Re-read after the gate so a late RustDesk-owned change is merged too.
                    auxiliaryRead = TryReadRelayConfig(path, out auxiliaryBefore);
                    if (RelayConfigExists(path) && !auxiliaryRead)
                        throw new IOException("RustDesk auxiliary config could not be read safely.");
                    if (auxiliaryRead && HasAmbiguousManagedOptionsLayout(auxiliaryBefore))
                        throw new InvalidDataException("RustDesk auxiliary config is ambiguous.");
                    if (auxiliaryRead
                        && RelayOwnedConfigMatches(auxiliaryBefore, _relayHost, _relayKey))
                        continue;
                    var auxiliaryMerged = MergeRelayConfigContent(
                        auxiliaryRead ? auxiliaryBefore : "", _relayHost, _relayKey);
                    WriteToml(path, auxiliaryMerged);
                }
                catch (Exception ex)
                {
                    result.AuxiliaryWriteFailures++;
                    RuntimeDiagnostics.Phase("rustdesk_relay_auxiliary_write_failed",
                        RuntimeDiagnostics.DescribeException(ex));
                }
            }
        }

        private string AuthoritativeServiceConfigDirectory()
            => string.IsNullOrEmpty(ServiceConfigDirectoryOverrideForTests)
                ? ServiceConfigDir : ServiceConfigDirectoryOverrideForTests;

        private IEnumerable<string> RelayConfigDirectories()
        {
            if (RelayConfigDirectoriesOverrideForTests != null)
                return RelayConfigDirectoriesOverrideForTests;
            return new[]
            {
                AuthoritativeServiceConfigDirectory(),
                LegacySystemConfigDir,
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "RustDesk", "config"),
            };
        }

        /// <summary>
        /// Merge Milepost's five private-relay keys into a validated RustDesk2.toml subset
        /// while leaving every RustDesk-owned line intact. Duplicate/complex input is refused
        /// before mutation so a stale first value cannot mask the canonical value.
        /// </summary>
        public static string MergeRelayConfigContent(
            string content, string relayHost, string relayKey)
        {
            if (!IsSafeRelayHost(relayHost) || !IsSafeRelayKey(relayKey))
                throw new ArgumentException("The relay directive is incomplete or invalid.");
            if (HasAmbiguousManagedOptionsLayout(content))
                throw new InvalidDataException(
                    "RustDesk config uses syntax outside the safe relay-merge subset.");

            content = content ?? "";
            var newline = content.IndexOf("\r\n", StringComparison.Ordinal) >= 0
                ? "\r\n" : "\n";
            var normalized = content.Replace("\r\n", "\n").Replace('\r', '\n');
            var trailingNewline = normalized.EndsWith("\n", StringComparison.Ordinal)
                || normalized.Length == 0;
            var lines = normalized.Length == 0
                ? new List<string>()
                : normalized.Split(new[] { '\n' }).ToList();
            if (trailingNewline && lines.Count > 0 && lines[lines.Count - 1] == "")
                lines.RemoveAt(lines.Count - 1);

            var output = new List<string>();
            var section = "";
            var topLevelInserted = false;
            var optionsInserted = false;
            foreach (var line in lines)
            {
                string nextSection;
                if (TryParseTomlSection(line, out nextSection))
                {
                    if (!topLevelInserted)
                    {
                        output.Add("rendezvous_server = '" + relayHost + ":21116'");
                        topLevelInserted = true;
                    }
                    section = nextSection;
                    output.Add(line);
                    if (!optionsInserted && string.Equals(section, "options", StringComparison.Ordinal))
                    {
                        AppendOwnedOptions(output, relayHost, relayKey);
                        optionsInserted = true;
                    }
                    continue;
                }

                if ((section.Length == 0
                        && IsTomlAssignmentForKey(line, "rendezvous_server"))
                    || (string.Equals(section, "options", StringComparison.Ordinal)
                        && IsOwnedOptionsAssignment(line)))
                    continue;
                output.Add(line);
            }

            if (!topLevelInserted)
            {
                output.Add("rendezvous_server = '" + relayHost + ":21116'");
                topLevelInserted = true;
            }
            if (!optionsInserted)
            {
                if (output.Count > 0 && output[output.Count - 1].Length != 0)
                    output.Add("");
                output.Add("[options]");
                AppendOwnedOptions(output, relayHost, relayKey);
            }

            var merged = string.Join(newline, output);
            return trailingNewline ? merged + newline : merged;
        }

        /// <summary>
        /// True only when each managed key occurs exactly once in its owned section and has
        /// the expected semantic value. Unrelated TOML bytes do not participate.
        /// </summary>
        public static bool RelayOwnedConfigMatches(
            string content, string expectedHost, string expectedKey)
        {
            string value;
            return IsSafeRelayHost(expectedHost)
                && IsSafeRelayKey(expectedKey)
                && !HasAmbiguousManagedOptionsLayout(content)
                && TryReadUniqueOwnedTomlValue(
                    content, "", "rendezvous_server", out value)
                && string.Equals(value, expectedHost + ":21116", StringComparison.Ordinal)
                && TryReadUniqueOwnedTomlValue(
                    content, "options", "custom-rendezvous-server", out value)
                && string.Equals(value, expectedHost, StringComparison.Ordinal)
                && TryReadUniqueOwnedTomlValue(
                    content, "options", "relay-server", out value)
                && string.Equals(value, expectedHost, StringComparison.Ordinal)
                && TryReadUniqueOwnedTomlValue(
                    content, "options", "api-server", out value)
                && string.Equals(value, "", StringComparison.Ordinal)
                && TryReadUniqueOwnedTomlValue(content, "options", "key", out value)
                && string.Equals(value, expectedKey, StringComparison.Ordinal);
        }

        private static void AppendOwnedOptions(
            List<string> output, string relayHost, string relayKey)
        {
            output.Add("custom-rendezvous-server = '" + relayHost + "'");
            output.Add("relay-server = '" + relayHost + "'");
            output.Add("api-server = ''");
            output.Add("key = '" + relayKey + "'");
        }

        private static bool IsOwnedOptionsAssignment(string line)
            => IsTomlAssignmentForKey(line, "custom-rendezvous-server")
                || IsTomlAssignmentForKey(line, "relay-server")
                || IsTomlAssignmentForKey(line, "api-server")
                || IsTomlAssignmentForKey(line, "key");

        private static bool TryReadUniqueOwnedTomlValue(
            string content, string expectedSection, string key, out string value)
        {
            value = "";
            if (content == null) return false;
            if (expectedSection.Length != 0
                && CountTomlSections(content, expectedSection) != 1) return false;
            var section = "";
            var count = 0;
            var parsed = false;
            foreach (var raw in content.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                string nextSection;
                if (TryParseTomlSection(raw, out nextSection))
                {
                    section = nextSection;
                    continue;
                }
                if (!string.Equals(section, expectedSection, StringComparison.Ordinal)
                    || !IsTomlAssignmentForKey(raw, key))
                    continue;
                count++;
                string candidate;
                parsed = TryParseTomlAssignmentValue(raw, key, out candidate);
                if (parsed) value = candidate;
            }
            return count == 1 && parsed;
        }

        private static int CountTomlSections(string content, string expectedSection)
        {
            if (string.IsNullOrEmpty(content)) return 0;
            var count = 0;
            foreach (var raw in content.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                string section;
                if (TryParseTomlSection(raw, out section)
                    && string.Equals(section, expectedSection, StringComparison.Ordinal))
                    count++;
            }
            return count;
        }

        private static bool TryParseTomlSection(string raw, out string section)
        {
            section = "";
            var line = (raw ?? "").Trim();
            if (line.Length < 3 || line[0] != '['
                || line.StartsWith("[[", StringComparison.Ordinal)) return false;
            var close = line.IndexOf(']', 1);
            if (close <= 1) return false;
            var tail = line.Substring(close + 1).TrimStart();
            if (tail.Length != 0 && !tail.StartsWith("#", StringComparison.Ordinal))
                return false;
            section = line.Substring(1, close - 1).Trim();
            return IsBareTomlKeyExpression(section);
        }

        /// <summary>
        /// Fail-closed lexer for the small RustDesk serializer subset Milepost can merge
        /// without a full TOML parser. It deliberately rejects otherwise-valid alternate
        /// syntax (quoted/dotted keys, complex/quoted/array tables, inline/array values, and
        /// multiline strings) so line-oriented rewriting can neither delete nor certify bytes
        /// whose TOML scope it does not understand.
        /// </summary>
        private static bool HasAmbiguousManagedOptionsLayout(string content)
        {
            if (content == null) return false;
            var section = "";
            var sections = new HashSet<string>(StringComparer.Ordinal);
            var keysBySection = new Dictionary<string, HashSet<string>>(
                StringComparer.Ordinal)
            {
                [""] = new HashSet<string>(StringComparer.Ordinal),
            };
            foreach (var raw in content.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                var line = (raw ?? "").Trim();
                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal))
                    continue;

                if (line.StartsWith("[", StringComparison.Ordinal))
                {
                    string nextSection;
                    if (!TryParseTomlSection(line, out nextSection)) return true;
                    section = nextSection;
                    if (!sections.Add(section)
                        || string.Equals(section, "rendezvous_server",
                            StringComparison.Ordinal)
                        || keysBySection[""].Contains(section)) return true;
                    keysBySection[section] = new HashSet<string>(StringComparer.Ordinal);
                    continue;
                }

                var equals = line.IndexOf('=');
                if (equals <= 0) return true;
                var keyExpression = line.Substring(0, equals).Trim();
                if (!IsBareTomlKeyExpression(keyExpression)) return true;
                HashSet<string> sectionKeys;
                if (!keysBySection.TryGetValue(section, out sectionKeys)) return true;
                if (!sectionKeys.Add(keyExpression)
                    && !IsOwnedRelayKeyInExactScope(section, keyExpression)) return true;
                if (section.Length == 0
                    && (string.Equals(keyExpression, "options", StringComparison.Ordinal)
                        || sections.Contains(keyExpression)))
                    return true;
                var scalar = line.Substring(equals + 1).TrimStart();
                if (!IsSupportedSingleLineTomlScalar(scalar)) return true;
            }
            return false;
        }

        private static bool IsOwnedRelayKeyInExactScope(string section, string key)
            => (section.Length == 0
                    && string.Equals(key, "rendezvous_server", StringComparison.Ordinal))
                || (string.Equals(section, "options", StringComparison.Ordinal)
                    && (string.Equals(key, "custom-rendezvous-server", StringComparison.Ordinal)
                        || string.Equals(key, "relay-server", StringComparison.Ordinal)
                        || string.Equals(key, "api-server", StringComparison.Ordinal)
                        || string.Equals(key, "key", StringComparison.Ordinal)));

        private static bool IsBareTomlKeyExpression(string value)
        {
            if (string.IsNullOrEmpty(value)) return false;
            foreach (var c in value)
            {
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false;
            }
            return true;
        }

        private static bool IsSupportedSingleLineTomlScalar(string value)
        {
            value = value ?? "";
            if (value.Length == 0
                || value.StartsWith("\"\"\"", StringComparison.Ordinal)
                || value.StartsWith("'''", StringComparison.Ordinal)) return false;
            if (value[0] == '\'' || value[0] == '"')
            {
                var quote = value[0];
                for (var i = 1; i < value.Length; i++)
                {
                    var c = value[i];
                    if ((c < 0x20 && c != '\t') || c == 0x7f) return false;
                    if (quote == '"' && c == '\\')
                    {
                        if (++i >= value.Length) return false;
                        var escape = value[i];
                        if (escape == '"' || escape == '\\' || escape == 'b'
                            || escape == 't' || escape == 'n' || escape == 'f'
                            || escape == 'r') continue;
                        var hexLength = escape == 'u' ? 4 : escape == 'U' ? 8 : 0;
                        if (hexLength == 0 || i + hexLength >= value.Length) return false;
                        for (var h = 1; h <= hexLength; h++)
                        {
                            var hex = value[i + h];
                            if (!((hex >= '0' && hex <= '9')
                                || (hex >= 'a' && hex <= 'f')
                                || (hex >= 'A' && hex <= 'F'))) return false;
                        }
                        i += hexLength;
                        continue;
                    }
                    if (c == quote)
                    {
                        var tail = value.Substring(i + 1).TrimStart();
                        return tail.Length == 0
                            || tail.StartsWith("#", StringComparison.Ordinal);
                    }
                }
                return false;
            }

            var comment = value.IndexOf('#');
            var token = (comment >= 0 ? value.Substring(0, comment) : value).Trim();
            if (string.Equals(token, "true", StringComparison.Ordinal)
                || string.Equals(token, "false", StringComparison.Ordinal)) return true;
            // RustDesk's serializer emits ordinary decimal integers/floats. Enforce their
            // actual grammar rather than a character allowlist, which would admit invalid
            // TOML such as --1 or 1..2 and let an invalid preserved file be certified.
            return System.Text.RegularExpressions.Regex.IsMatch(token,
                @"^[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*(?:[eE][+-]?[0-9](?:_?[0-9])*)?|[eE][+-]?[0-9](?:_?[0-9])*)?\z");
        }

        private static bool IsTomlAssignmentForKey(string raw, string key)
        {
            var line = (raw ?? "").TrimStart();
            if (!line.StartsWith(key, StringComparison.Ordinal)) return false;
            var rest = line.Substring(key.Length).TrimStart();
            return rest.StartsWith("=", StringComparison.Ordinal);
        }

        private static bool TryParseTomlAssignmentValue(
            string raw, string key, out string value)
        {
            value = "";
            if (!IsTomlAssignmentForKey(raw, key)) return false;
            var line = raw.TrimStart();
            var rest = line.Substring(key.Length).TrimStart().Substring(1).TrimStart();
            if (rest.Length == 0) return false;
            if (rest[0] == '\'' || rest[0] == '"')
            {
                var quote = rest[0];
                var end = rest.IndexOf(quote, 1);
                if (end < 1) return false;
                var tail = rest.Substring(end + 1).TrimStart();
                if (tail.Length != 0 && !tail.StartsWith("#", StringComparison.Ordinal))
                    return false;
                value = rest.Substring(1, end - 1);
                return true;
            }
            // All five managed values are TOML strings. Accepting an unquoted bare token
            // would let an invalid file pass read-back even though RustDesk may ignore it.
            return false;
        }

        private static bool IsSafeRelayHost(string value)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Length > 253
                || value.Any(char.IsControl)
                || value.IndexOfAny(new[] { '\'', '"', '\\', '/', ':', ' ', '\t' }) >= 0)
                return false;
            var kind = Uri.CheckHostName(value);
            return kind == UriHostNameType.Dns || kind == UriHostNameType.IPv4;
        }

        private static bool IsSafeRelayKey(string value)
            => !string.IsNullOrWhiteSpace(value) && value.Length <= 512
                && !value.Any(char.IsControl)
                && value.IndexOfAny(new[] { '\'', '"', '\r', '\n' }) < 0;

        /// <summary>Returns true when the file was created or its content changed.</summary>
        private bool WriteToml(string configDir, string content)
        {
            var testWriter = RelayConfigWriterForTests;
            if (testWriter != null) return testWriter(configDir, content);
            Directory.CreateDirectory(configDir);
            var path = Path.Combine(configDir, "RustDesk2.toml");
            try
            {
                if (File.Exists(path) && File.ReadAllText(path) == content) return false;
            }
            catch { /* unreadable — rewrite it */ }
            WriteTomlFileAtomically(path, content);
            return true;
        }

        private static void WriteTomlFileAtomically(string path, string content)
        {
            var directory = Path.GetDirectoryName(path);
            if (string.IsNullOrEmpty(directory))
                throw new InvalidOperationException("RustDesk config directory is unavailable.");
            Directory.CreateDirectory(directory);
            var tempPath = Path.Combine(directory,
                ".RustDesk2.toml.milepost-" + Guid.NewGuid().ToString("N") + ".tmp");
            var backupPath = Path.Combine(directory, "RustDesk2.toml.milepost-backup");
            try
            {
                using (var stream = new FileStream(tempPath, FileMode.CreateNew,
                    FileAccess.Write, FileShare.None))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
                {
                    writer.Write(content ?? "");
                    writer.Flush();
                    stream.Flush(true);
                }
                if (File.Exists(path))
                {
                    if (File.Exists(backupPath)) File.Delete(backupPath);
                    File.Replace(tempPath, path, backupPath, true);
                }
                else
                {
                    File.Move(tempPath, path);
                }
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            }
        }

        private bool TryReadRelayConfig(string configDir, out string content)
        {
            content = "";
            var path = Path.Combine(configDir, "RustDesk2.toml");
            try
            {
                var testReader = RelayConfigReaderForTests;
                if (testReader != null)
                {
                    content = testReader(path);
                    return content != null;
                }
                if (!File.Exists(path)) return false;
                content = File.ReadAllText(path);
                return true;
            }
            catch { return false; }
        }

        private bool RelayConfigExists(string configDir)
        {
            try
            {
                return File.Exists(Path.Combine(configDir, "RustDesk2.toml"));
            }
            catch { return false; }
        }

        private bool RelayRestartMarkerExists(string configDir)
        {
            try
            {
                return File.Exists(Path.Combine(configDir, RelayRestartMarkerFileName));
            }
            catch { return true; }
        }

        private bool SetRelayRestartMarker(string configDir)
        {
            var path = Path.Combine(configDir, RelayRestartMarkerFileName);
            try
            {
                Directory.CreateDirectory(configDir);
                File.WriteAllText(path, "restart-required");
                return File.Exists(path)
                    && string.Equals(File.ReadAllText(path), "restart-required",
                        StringComparison.Ordinal);
            }
            catch (Exception ex)
            {
                RuntimeDiagnostics.Phase("rustdesk_relay_restart_marker_write_failed",
                    RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
        }

        private bool ClearRelayRestartMarker(string configDir)
        {
            var path = Path.Combine(configDir, RelayRestartMarkerFileName);
            try
            {
                if (File.Exists(path)) File.Delete(path);
                return !File.Exists(path);
            }
            catch (Exception ex)
            {
                RuntimeDiagnostics.Phase("rustdesk_relay_restart_marker_clear_failed",
                    RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
        }

        /// <summary>
        /// Restore the exact snapshot captured only after RustDesk reached Stopped. The caller
        /// invokes this before the finally-start path, so RustDesk cannot concurrently rewrite
        /// unrelated bytes. Success is proven byte-for-byte (or by proven absence).
        /// </summary>
        private bool RestoreRelayConfigWhileStopped(
            string configDir, bool priorRead, string priorContent)
        {
            var path = Path.Combine(configDir, "RustDesk2.toml");
            try
            {
                if (priorRead)
                {
                    WriteTomlFileAtomically(path, priorContent ?? "");
                    return File.Exists(path)
                        && string.Equals(File.ReadAllText(path), priorContent ?? "",
                            StringComparison.Ordinal);
                }
                if (File.Exists(path)) File.Delete(path);
                return !File.Exists(path);
            }
            catch (Exception ex)
            {
                RuntimeDiagnostics.Phase("rustdesk_relay_stopped_write_rollback_failed",
                    RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
        }

        private bool RestartService(int timeoutMs, out string reason)
        {
            reason = "";
            var testRestart = ServiceRestartForTests;
            if (testRestart != null)
            {
                try
                {
                    var testResult = testRestart(timeoutMs);
                    reason = testResult.Key ? "" : SafeRelayFailureReason(testResult.Value);
                    return testResult.Key;
                }
                catch (Exception ex)
                {
                    reason = RuntimeDiagnostics.DescribeException(ex);
                    return false;
                }
            }
            try
            {
                using (var sc = new ServiceController(ServiceName))
                {
                    var half = TimeSpan.FromMilliseconds(Math.Max(1000, timeoutMs / 2));
                    if (sc.Status == ServiceControllerStatus.Running)
                    {
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, half);
                    }
                    else if (sc.Status == ServiceControllerStatus.StopPending)
                    {
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, half);
                    }
                    sc.Refresh();
                    if (sc.Status == ServiceControllerStatus.Stopped) sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, half);
                }
                System.Threading.Thread.Sleep(2000);
                return true;
            }
            catch (Exception ex)
            {
                reason = RuntimeDiagnostics.DescribeException(ex);
                return false;
            }
        }

        private string SafeRelayFailureReason(string value)
            => RuntimeDiagnostics.SafeToken(Redact(value ?? "", _relayKey), 160);

        /* ---------- permanent password (verified apply) ---------- */

        /// <summary>
        /// Apply <paramref name="pw"/> as the endpoint's permanent password and VERIFY it
        /// took. Success requires the RustDesk service Running, then either the daemon's
        /// "Done!" ack on stdout or an observed change of the encrypted password value in
        /// the service's RustDesk.toml (both, normally). Never logs the password;
        /// <paramref name="detail"/> is sanitized and safe to persist/report.
        /// </summary>
        public bool TryApplyPassword(string pw, out string detail)
        {
            var testApply = PasswordApplyForTests;
            if (testApply != null)
            {
                var testResult = testApply(pw) ?? new RustDeskPasswordApplyResult
                {
                    OutcomeCode = "test_apply_returned_no_result",
                    Detail = "password apply returned no result",
                };
                return CompletePasswordApply(testResult, out detail);
            }
            var result = new RustDeskPasswordApplyResult();
            var exe = ExePath;
            if (exe == null)
            {
                result.OutcomeCode = "executable_missing";
                result.Detail = "rustdesk.exe not installed";
                return CompletePasswordApply(result, out detail);
            }
            if (!IsPasswordSafe(pw))
            {
                result.OutcomeCode = "password_shape_invalid";
                result.Detail = "generated password failed the charset safety check";
                return CompletePasswordApply(result, out detail);
            }

            string reason;
            if (!EnsureServiceRunning(45000, out reason))
            {
                result.OutcomeCode = "service_not_ready_before_command";
                result.Detail = "service not ready: " + Redact(reason, pw);
                return CompletePasswordApply(result, out detail);
            }

            // DEFINITIVE-or-null snapshot (see TryReadServicePasswordValue): a transient read
            // failure here must never masquerade as "the value used to be empty".
            var before = TryReadServicePasswordValue();

            int exitCode; bool timedOut; string output; string errOut;
            result.CommandAttempted = true;
            result.MutationMayHaveOccurred = true;
            try
            {
                output = RunCapture(exe, "--password " + pw, 30000, out exitCode, out timedOut, out errOut);
            }
            catch (Exception ex)
            {
                result.OutcomeCode = "password_command_launch_or_wait_failed";
                result.Detail = "could not run rustdesk.exe: " + Redact(ex.Message, pw);
                return CompletePasswordApply(result, out detail);
            }
            if (timedOut)
            {
                result.OutcomeCode = "password_command_timeout";
                result.Detail = "--password command timed out";
                return CompletePasswordApply(result, out detail);
            }

            bool doneSeen = output != null && output.Contains("Done!");

            // The daemon persists the new (encrypted) value to RustDesk.toml asynchronously —
            // poll briefly for the change, keeping only DEFINITIVE reads. We always set a
            // FRESH random password, so on success the stored value must differ from the
            // snapshot (RustDesk re-encrypts with a random nonce; identical ciphertext means
            // nothing was written).
            string after = null;   // last DEFINITIVE post-apply read (null = none succeeded)
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (DateTime.UtcNow < deadline)
            {
                var read = TryReadServicePasswordValue();
                if (read != null)
                {
                    after = read;
                    if (before != null && read != "" && read != before) break;   // verified change
                }
                System.Threading.Thread.Sleep(1500);
            }

            var verdict = EvaluateApplyResult(doneSeen, before, after);
            // Redact BEFORE truncating: a secret split by truncation could no longer be matched.
            var diag = doneSeen ? "" : " (no daemon ack; output: " +
                Truncate(Redact(((output ?? "") + " " + (errOut ?? "")).Trim(), pw), 120) + ")";
            result.Success = verdict.Key;
            result.OutcomeCode = verdict.Key
                ? "password_apply_verified" : "password_apply_not_verified";
            result.Detail = Redact(verdict.Value + diag, pw);
            return CompletePasswordApply(result, out detail);
        }

        private bool CompletePasswordApply(
            RustDeskPasswordApplyResult result, out string detail)
        {
            result = result ?? new RustDeskPasswordApplyResult
            {
                OutcomeCode = "password_apply_returned_no_result",
                Detail = "password apply returned no result",
            };
            result.Detail = RuntimeDiagnostics.SafeToken(result.Detail ?? "", 300);
            LastPasswordApplyResult = result;
            detail = result.Detail;
            RuntimeDiagnostics.Phase("rustdesk_password_apply_result", result.SafeSummary());
            return result.Success;
        }

        /// <summary>
        /// Pure decision table for a --password attempt (public: exercised by tests).
        ///   doneSeen = daemon printed "Done!" (the only success signal — exit code is always 0).
        ///   before / after = tri-state config snapshots (null = NOT definitively read;
        ///                    "" = definitively no password; else the encrypted value).
        /// Rules:
        ///   - The no-ack path succeeds ONLY on two DEFINITIVE reads showing a change to a
        ///     non-empty value. An unreadable before snapshot can never satisfy it, even if
        ///     a later read returns some value (that value could be the OLD password).
        ///   - "Done!" is authoritative on RustDesk 1.4.x (printed only after the daemon's
        ///     IPC ack), so it succeeds when the config could not be double-checked — but a
        ///     DEFINITIVELY-observed unchanged value overrules it (fail).
        /// </summary>
        public static KeyValuePair<bool, string> EvaluateApplyResult(bool doneSeen, string before, string after)
        {
            bool bothDefinitive = before != null && after != null;
            bool changed = bothDefinitive && after != "" && after != before;

            if (doneSeen && changed)
                return new KeyValuePair<bool, string>(true, "applied (daemon ack + config verified)");
            if (doneSeen && bothDefinitive)   // definitively observed NOT changed-to-a-new-value
                return new KeyValuePair<bool, string>(false, "daemon acked but the stored password value did not change");
            if (doneSeen)
                return new KeyValuePair<bool, string>(true, "applied (daemon ack; config could not be double-checked)");
            if (changed)
                return new KeyValuePair<bool, string>(true, "applied (config verified; no ack text captured)");
            return new KeyValuePair<bool, string>(false, "password was NOT applied");
        }

        /// <summary>
        /// Raw (encrypted) `password` value from the service profile's RustDesk.toml, with
        /// read-success made EXPLICIT:
        ///   null  = NOT definitively read — file missing, locked, unreadable, torn/malformed
        ///           (no `=` lines, or a `password` line whose value can't be parsed);
        ///   ""    = definitively read, and no password is set (no `password` line at all);
        ///   other = the stored encrypted value.
        /// The distinction is load-bearing: the no-ack "config changed" success path may only
        /// trust DEFINITIVE before/after snapshots — a transient read failure must never be
        /// mistaken for "the value used to be empty".
        /// The FIRST existing config file decides (the service-profile dir is authoritative;
        /// the legacy dir is consulted only when the primary file doesn't exist).
        /// </summary>
        public string TryReadServicePasswordValue()
        {
            foreach (var dir in new[] { ServiceConfigDir, LegacySystemConfigDir })
            {
                var path = Path.Combine(dir, "RustDesk.toml");
                bool exists;
                try { exists = File.Exists(path); } catch { return null; }
                if (!exists) continue;
                try
                {
                    return ClassifyTomlPasswordRead(File.ReadAllText(path));
                }
                catch { return null; }   // locked / IO error / access denied => unsuccessful read
            }
            return null;   // no config file anywhere => nothing definitive to compare against
        }

        /// <summary>
        /// Classify RustDesk.toml content into the tri-state above (public: exercised by tests).
        /// </summary>
        public static string ClassifyTomlPasswordRead(string content)
        {
            // A machine-written RustDesk.toml always carries `key = value` lines; content
            // without any (empty file, torn write, garbage) is NOT a definitive read.
            if (string.IsNullOrWhiteSpace(content) || content.IndexOf('=') < 0) return null;
            var value = ParseTomlValue(content, "password");
            if (value != "") return value;
            // A `password` line that exists but parsed to "" is torn/malformed — not definitive.
            foreach (var raw in content.Split('\n'))
            {
                var line = raw.TrimEnd('\r').TrimStart();
                if (line.StartsWith("password", StringComparison.Ordinal) &&
                    line.Substring("password".Length).TrimStart().StartsWith("="))
                    return null;
            }
            return "";   // definitively read; no password set
        }

        /// <summary>Minimal TOML line scan: first `key = 'value'` / `key = "value"` at line start.</summary>
        public static string ParseTomlValue(string content, string key)
        {
            if (string.IsNullOrEmpty(content)) return "";
            foreach (var raw in content.Split('\n'))
            {
                var line = raw.TrimEnd('\r').Trim();
                if (!line.StartsWith(key, StringComparison.Ordinal)) continue;
                var rest = line.Substring(key.Length).TrimStart();
                if (!rest.StartsWith("=")) continue;
                rest = rest.Substring(1).Trim();
                if (rest.Length >= 2 && (rest[0] == '\'' || rest[0] == '"'))
                {
                    var q = rest[0];
                    var end = rest.IndexOf(q, 1);
                    return end > 0 ? rest.Substring(1, end - 1) : "";
                }
                return rest;
            }
            return "";
        }

        /* ---------- diagnostics for the portal ---------- */

        /// <summary>
        /// Option flags in the service's RustDesk2.toml that would break permanent-password
        /// use even when the password itself is correct. Surfaced to the portal as warnings.
        /// </summary>
        public List<string> ConfigWarnings()
        {
            var warns = new List<string>();
            try
            {
                var path = Path.Combine(ServiceConfigDir, "RustDesk2.toml");
                if (!File.Exists(path)) path = Path.Combine(LegacySystemConfigDir, "RustDesk2.toml");
                if (!File.Exists(path)) return warns;
                var content = File.ReadAllText(path);
                var vm = ParseTomlValue(content, "verification-method");
                if (vm == "use-temporary-password")
                    warns.Add("verification-method=use-temporary-password (permanent password logins are rejected)");
                var am = ParseTomlValue(content, "approve-mode");
                if (am == "click")
                    warns.Add("approve-mode=click (someone must accept each connection on the endpoint)");
                var dis = ParseTomlValue(content, "disable-change-permanent-password");
                if (dis == "Y" || dis == "true")
                    warns.Add("disable-change-permanent-password is set (password changes are blocked)");
            }
            catch { /* diagnostics only */ }
            return warns;
        }

        /// <summary>Installed RustDesk version: uninstall-registry DisplayVersion, else exe file metadata. "" when absent.</summary>
        public string InstalledVersion()
        {
            try
            {
                using (var baseKey = Microsoft.Win32.RegistryKey.OpenBaseKey(
                           Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64))
                using (var key = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RustDesk"))
                {
                    var v = key?.GetValue("DisplayVersion") as string;
                    if (!string.IsNullOrEmpty(v)) return v.Trim();
                }
            }
            catch { }
            try
            {
                var exe = ExePath;
                if (exe != null)
                {
                    var v = FileVersionInfo.GetVersionInfo(exe).ProductVersion;
                    if (!string.IsNullOrEmpty(v)) return v.Trim();
                }
            }
            catch { }
            return "";
        }

        /// <summary>
        /// True when a remote session appears active: RustDesk spawns a connection-manager
        /// process (rustdesk.exe --cm) while a peer is connected. RustDesk 1.4.8 can carry a
        /// controlled session over UDP/KCP, so absence of an owner-PID TCP row cannot safely
        /// override --cm. WMI/probe uncertainty returns true (conservative defer) so optional
        /// work never restarts an unknown session.
        /// </summary>
        public bool HasActiveSession()
        {
            try { return ProbeSession() != RustDeskSessionObservation.Clear; }
            catch (Exception ex)
            {
                RuntimeDiagnostics.Phase("rustdesk_session_probe_unknown",
                    RuntimeDiagnostics.DescribeException(ex));
                return true;
            }
        }

        internal static readonly TimeSpan SessionProbeTimeout = TimeSpan.FromSeconds(5);
        private static readonly object SessionProbeGate = new object();

        internal static HashSet<(int Pid, long StartedUtcTicks)> SnapshotRustDeskProcesses()
        {
            var processes = Process.GetProcessesByName("rustdesk");
            try
            {
                var snapshot = new HashSet<(int, long)>();
                foreach (var process in processes)
                    snapshot.Add((process.Id, process.StartTime.ToUniversalTime().Ticks));
                return snapshot;
            }
            finally { foreach (var process in processes) process.Dispose(); }
        }

        // The watch collects the PIDs actually classified so it can verify the result
        // against its process-table snapshot. Direct safety checks always query WMI.
        internal static RustDeskSessionObservation ProbeSession(HashSet<int> observedPids = null)
        {
            using (var searcher = new System.Management.ManagementObjectSearcher(
                       "SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name='rustdesk.exe'"))
            {
                searcher.Options.Timeout = TimeSpan.FromSeconds(5);
                var budget = Stopwatch.StartNew();
                if (!System.Threading.Monitor.TryEnter(SessionProbeGate, searcher.Options.Timeout))
                    return RustDeskSessionObservation.Unknown;
                try
                {
                    // Time spent waiting for another probe counts against this query's timeout.
                    var remaining = searcher.Options.Timeout - budget.Elapsed;
                    if (remaining <= TimeSpan.Zero) return RustDeskSessionObservation.Unknown;
                    searcher.Options.Timeout = remaining;
                    var result = RustDeskSessionObservation.Clear;
                    using (var rows = searcher.Get())
                    {
                        foreach (System.Management.ManagementObject process in rows)
                        {
                            using (process)
                            {
                                if (observedPids != null && (!(process["ProcessId"] is uint pid)
                                    || !observedPids.Add((int)pid))) return RustDeskSessionObservation.Unknown;
                                var observed = ClassifySessionCommandLine(process["CommandLine"] as string);
                                if (observedPids == null && observed != RustDeskSessionObservation.Clear) return observed;
                                if (observed == RustDeskSessionObservation.Session || result == RustDeskSessionObservation.Clear)
                                    result = observed;
                            }
                        }
                    }
                    return result;
                }
                finally { System.Threading.Monitor.Exit(SessionProbeGate); }
            }
        }

        internal static RustDeskSessionObservation ClassifySessionCommandLine(string cl)
        {
            if (!IsActiveOrUnknownSessionCommandLine(cl)) return RustDeskSessionObservation.Clear;
            return string.IsNullOrWhiteSpace(cl) ? RustDeskSessionObservation.Unknown : RustDeskSessionObservation.Session;
        }

        /// <summary>
        /// A RustDesk process whose command line cannot be read is session-probe uncertainty,
        /// not proof of inactivity. Public and pure for deterministic safety-gate coverage.
        /// </summary>
        public static bool IsActiveOrUnknownSessionCommandLine(string commandLine)
            => string.IsNullOrWhiteSpace(commandLine)
                || commandLine.IndexOf("--cm", StringComparison.OrdinalIgnoreCase) >= 0;

        /* ---------- controlled upgrade ---------- */

        // Test seams (leave null in production — the real probes are used). SessionProbe
        // stands in for HasActiveSession(); DownloadFunc for staging. Even when that seam
        // returns true, the real pinned-hash + vendor-signature execution gate still runs.
        // They exist so the destructive-phase gating ORDER is provable in tests without
        // touching real services or the network.
        public Func<bool> SessionProbe;
        public Func<string, string, string, bool> DownloadFunc;

        private bool SessionActive()
        {
            try { return SessionProbe != null ? SessionProbe() : HasActiveSession(); }
            catch (Exception ex)
            {
                RuntimeDiagnostics.Phase("rustdesk_session_probe_unknown",
                    RuntimeDiagnostics.DescribeException(ex));
                return true;
            }
        }

        /// <summary>
        /// Upgrade RustDesk to a pinned, admin-approved build. Sequence: refuse during an
        /// active session → HTTPS/hash-verified download → RE-CHECK for a session that began
        /// during the download → trusted-vendor signature check → RE-CHECK after validation
        /// (all gates are BEFORE anything destructive) → stop service +
        /// kill processes (a silent install over a RUNNING RustDesk is a known no-op) →
        /// --silent-install → wait for service Running → verify installed version == target
        /// and the device ID survived. NEVER touches the permanent password (config lives
        /// outside the install dir and is preserved). Returns false with a sanitized reason
        /// on any failure; <paramref name="postponed"/> distinguishes "try again later —
        /// nothing was touched" (session gates) from a real failure, so callers don't burn
        /// the retry backoff on a postponement.
        /// </summary>
        public bool TryUpdate(string url, string sha256, string targetVersion, out string detail, out bool postponed)
        {
            detail = "";
            postponed = false;
            if (string.IsNullOrEmpty(url) || string.IsNullOrEmpty(sha256) || string.IsNullOrEmpty(targetVersion))
            { detail = "update directive incomplete (url/sha256/version required)"; return false; }
            // The version string is used in a temp FILENAME below — reject (never repair)
            // anything that isn't a plain dotted version. No separators, traversal,
            // whitespace, or shell characters can reach the path.
            if (!IsValidVersionShape(targetVersion))
            { detail = "update refused: target version has an invalid format"; return false; }

            var current = InstalledVersion();
            if (VersionsEqual(current, targetVersion))
            { detail = "already at " + targetVersion; return true; }

            if (SessionActive())
            { detail = "Update postponed because a remote session is active. Nothing was changed; retry later."; postponed = true; return false; }

            var idBefore = GetId();
            string tmp = null;
            try
            {
                tmp = ProtectedRuntimeStaging.CreateFilePath(
                    "rustdesk-update-" + targetVersion.Replace('.', '-'), ".exe");
                if (!(DownloadFunc ?? DownloadVerified)(url, sha256, tmp))
                { detail = "installer download failed SHA-256 verification (or non-https URL)"; return false; }

                // SECOND session gate: the download can take minutes and a technician may have
                // connected meanwhile. Checked AFTER hash verification and IMMEDIATELY BEFORE
                // the first destructive step — past this point the service gets stopped and
                // processes killed, so an active session must abort HERE, leaving the current
                // installation, service, and credentials untouched.
                if (SessionActive())
                { detail = "Update postponed because a remote session became active during the download. Nothing was changed; retry later."; postponed = true; return false; }

                var validation = ValidateInstallerForExecution(tmp, sha256);
                if (!validation.Success)
                {
                    detail = "update refused before service changes: " + validation.SafeSummary();
                    return false;
                }

                // THIRD session gate: Authenticode validation can itself block on Windows trust
                // infrastructure. Re-check after it completes so a session that began during
                // validation cannot be torn down by the service stop below.
                if (SessionActive())
                {
                    detail = "Update postponed because a remote session became active during installer validation. Nothing was changed; retry later.";
                    postponed = true;
                    return false;
                }

                // Stop the service + kill client processes first: silently installing over a
                // running RustDesk is a documented no-overwrite failure mode.
                try
                {
                    using (var sc = new ServiceController(ServiceName))
                    {
                        if (sc.Status == ServiceControllerStatus.Running)
                        {
                            sc.Stop();
                            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(45));
                        }
                    }
                }
                catch { /* not installed / already stopped */ }
                foreach (var p in Process.GetProcessesByName("rustdesk"))
                { try { p.Kill(); p.WaitForExit(5000); } catch { } }

                // The file was trusted before destructive work and lives below a machine-only
                // ACL. Re-open it one final time at the Process.Start boundary; if AV or an
                // administrator replaced/quarantined it meanwhile, fail closed and recover the
                // existing service in the catch path.
                var launchValidation = ValidateInstallerForExecution(tmp, sha256);
                if (!launchValidation.Success)
                {
                    RuntimeDiagnostics.Phase("rustdesk_update_launch_validation_failed",
                        launchValidation.SafeSummary());
                    throw new InvalidOperationException(
                        "RustDesk update installer failed launch-boundary validation: "
                        + launchValidation.SafeSummary());
                }

                string launchPathReason;
                if (!ProtectedRuntimeStaging.TryValidateLaunchPathForExecution(
                        tmp, out launchPathReason))
                {
                    RuntimeDiagnostics.Phase("rustdesk_update_launch_path_refused",
                        "reason=" + RuntimeDiagnostics.SafeToken(launchPathReason, 80));
                    throw new InvalidOperationException(
                        "RustDesk update installer launch path became unsafe: "
                        + RuntimeDiagnostics.SafeToken(launchPathReason, 80));
                }
                var installProcess = LaunchInstallerProcessWithDiagnostics(tmp, isUpdate: true);
                if (!installProcess.StartSucceeded || installProcess.TimedOut || !installProcess.Returned
                    || !installProcess.ExitCode.HasValue || installProcess.ExitCode.Value != 0)
                    throw new InvalidOperationException("RustDesk update installer process failed: "
                        + installProcess.SafeSummary());
                WaitForService(90000);
                // The installer normally restarts the service itself; make sure — and this
                // result GATES success: version + ID alone don't prove the endpoint is
                // remotely reachable (--get-id reads config directly, service or not).
                string svcReason;
                bool svcRunning = EnsureServiceRunning(30000, out svcReason);

                var verdict = EvaluateUpdateOutcome(current, InstalledVersion(), targetVersion,
                                                    svcRunning, svcReason, idBefore, GetId());
                detail = verdict.Value;
                return verdict.Key;
            }
            catch (Exception ex)
            {
                detail = "update_failed " + RuntimeDiagnostics.DescribeException(ex);
                // Best-effort: never leave the endpoint with the service down.
                string _;
                EnsureServiceRunning(30000, out _);
                return false;
            }
            finally
            {
                try { if (!string.IsNullOrEmpty(tmp) && File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        /// <summary>
        /// Final process boundary used only after the caller has completed hash, Authenticode,
        /// ancestor, and file-policy validation. The attempted checkpoint is deliberately the
        /// last managed action before the runner so an external termination at Process.Start
        /// leaves deterministic evidence; returned is written only after control comes back.
        /// </summary>
        private RustDeskProcessLaunchResult LaunchInstallerProcessWithDiagnostics(
            string installerPath, bool isUpdate)
        {
            var phasePrefix = isUpdate ? "rustdesk_update_installer" : "rustdesk_installer";
            RuntimeDiagnostics.Phase(phasePrefix + "_launch_attempted",
                "file=" + RuntimeDiagnostics.SafeToken(Path.GetFileName(installerPath), 120));
            var process = (InstallerProcessRunner ?? RunNoCapture)(
                installerPath, "--silent-install", 180000);
            RuntimeDiagnostics.Phase(phasePrefix + "_launch_returned", process.SafeSummary());
            return process;
        }

        /// <summary>
        /// Pure post-install verdict for an update attempt (public: exercised by tests).
        /// SUCCESS requires ALL THREE: installed version == target, RustDesk service Running,
        /// and the device ID preserved. A stopped service fails the update even when the
        /// version matches — the endpoint is not remotely reachable, and reporting "done"
        /// would hide exactly the outage the admin needs to see. All strings are sanitized
        /// inputs (service reasons come from ServiceController messages; no credential ever
        /// enters this flow).
        /// </summary>
        public static KeyValuePair<bool, string> EvaluateUpdateOutcome(
            string versionBefore, string versionInstalled, string targetVersion,
            bool serviceRunning, string serviceReason, string idBefore, string idAfter)
        {
            if (!VersionsEqual(versionInstalled, targetVersion))
                return new KeyValuePair<bool, string>(false,
                    "expected " + targetVersion + " but installed version is " +
                    (versionInstalled == "" ? "unknown" : versionInstalled) +
                    " (was " + (versionBefore == "" ? "unknown" : versionBefore) + ")");
            if (!serviceRunning)
                return new KeyValuePair<bool, string>(false,
                    "update did not complete: the RustDesk service did not reach Running after install" +
                    (string.IsNullOrEmpty(serviceReason) ? "" : " (" + serviceReason + ")") +
                    " — remote access is unavailable until the service starts");
            if (idBefore != "" && idAfter != "" && idAfter != idBefore)
                return new KeyValuePair<bool, string>(false,
                    "updated to " + versionInstalled + " but the device ID changed (" + idBefore + " -> " + idAfter + ")");
            return new KeyValuePair<bool, string>(true,
                "updated " + (versionBefore == "" ? "unknown" : versionBefore) + " -> " + versionInstalled +
                ", service running" + (idAfter == "" ? " (id not readable yet)" : " (id preserved)"));
        }

        /// <summary>
        /// Strict dotted-version shape (2–4 numeric components) — the only format the update
        /// configuration supports, and safe to embed in a filename. Public: exercised by tests.
        /// </summary>
        public static bool IsValidVersionShape(string v)
        {
            if (string.IsNullOrEmpty(v)) return false;
            // \z (not $): $ would match before a trailing newline, letting "1.4.9\n" through.
            return System.Text.RegularExpressions.Regex.IsMatch(v, @"^[0-9]+(\.[0-9]+){1,3}\z");
        }

        /// <summary>Version equality tolerant of "1.4.8" vs "1.4.8.0" (public: exercised by tests).</summary>
        public static bool VersionsEqual(string a, string b)
        {
            a = (a ?? "").Trim(); b = (b ?? "").Trim();
            if (a == "" || b == "") return false;
            Version va, vb;
            if (Version.TryParse(a.Contains(".") ? a : a + ".0", out va) &&
                Version.TryParse(b.Contains(".") ? b : b + ".0", out vb))
            {
                // Normalize to 4 fields so 1.4.8 == 1.4.8.0.
                Func<Version, Version> norm = v => new Version(
                    Math.Max(v.Major, 0), Math.Max(v.Minor, 0),
                    Math.Max(v.Build, 0), Math.Max(v.Revision, 0));
                return norm(va) == norm(vb);
            }
            return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        /* ---------- id ---------- */

        /// <summary>Read the RustDesk device ID (parsed from stdout only — stderr diagnostics never contaminate it).</summary>
        public string GetId()
        {
            var testProbe = DeviceIdProbeForTests;
            if (testProbe != null)
            {
                try { return ParseIdOutput(testProbe()); }
                catch (Exception ex)
                {
                    RuntimeDiagnostics.Phase("rustdesk_id_probe_failed",
                        RuntimeDiagnostics.DescribeException(ex));
                    return "";
                }
            }
            var exe = ExePath;
            if (exe == null) return "";
            try
            {
                int exit; bool timedOut; string stderr;
                var output = RunCapture(exe, "--get-id", 8000, out exit, out timedOut, out stderr);
                var id = EvaluateIdCommandOutput(output, exit, timedOut);
                if (id.Length == 0 && (timedOut || exit != 0))
                    RuntimeDiagnostics.Phase("rustdesk_id_probe_failed",
                        timedOut ? "outcome=timeout" : "outcome=nonzero_exit exit=" + exit);
                return id;
            }
            catch (Exception ex)
            {
                Log.Warn("GetId failed: " + RuntimeDiagnostics.DescribeException(ex));
                return "";
            }
        }

        /// <summary>
        /// Fail-closed process receipt for --get-id. RustDesk diagnostics can contain a final
        /// alphanumeric word that resembles a custom ID, so stdout is never parsed after a
        /// timeout or nonzero exit. Public and pure for deterministic regression coverage.
        /// </summary>
        public static string EvaluateIdCommandOutput(
            string stdout, int exitCode, bool timedOut)
            => !timedOut && exitCode == 0 ? ParseIdOutput(stdout) : "";

        /// <summary>
        /// Extract the device ID from --get-id stdout (public: exercised by tests). The ID
        /// is the last line that is purely digits (standard RustDesk IDs); if none matches
        /// (e.g. a custom alphanumeric ID), fall back to the last non-empty trimmed line.
        /// </summary>
        public static string ParseIdOutput(string stdout)
        {
            if (string.IsNullOrEmpty(stdout)) return "";
            string lastNonEmpty = "", lastDigits = "";
            foreach (var raw in stdout.Split('\n'))
            {
                var line = raw.TrimEnd('\r').Trim();
                if (line.Length == 0) continue;
                lastNonEmpty = line;
                if (line.All(char.IsDigit)) lastDigits = line;
            }
            if (lastDigits != "" && lastDigits.Length <= 64) return lastDigits;
            // Custom (renamed) IDs are alphanumeric; anything else is diagnostics, not an ID.
            if (lastNonEmpty.Length == 0 || lastNonEmpty.Length > 64
                || !lastNonEmpty.All(c => char.IsLetterOrDigit(c) || c == '-' || c == '_'))
                return "";
            switch (lastNonEmpty.ToLowerInvariant())
            {
                case "error":
                case "failed":
                case "failure":
                case "timeout":
                case "offline":
                case "unknown":
                case "none":
                case "null":
                case "warning":
                case "warn":
                    return "";
                default:
                    return lastNonEmpty;
            }
        }

        /* ---------- process helpers ---------- */

        /// <summary>
        /// Run and capture stdout (return value) + stderr (out param) with a hard timeout
        /// (the process is KILLED on timeout, never abandoned). Safe for short CLI verbs
        /// (--get-id, --password, --version) — NOT for --silent-install, which must stay
        /// uncaptured (below). Streams are kept separate so diagnostic stderr lines can
        /// never contaminate parsed stdout (e.g. the device ID).
        /// </summary>
        private static string RunCapture(string exe, string args, int timeoutMs,
                                         out int exitCode, out bool timedOut, out string stderr)
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            using (var p = Process.Start(psi))
            {
                var so = new StringBuilder();
                var se = new StringBuilder();
                p.OutputDataReceived += (s, e) => SafeAppendProcessOutput(so, e.Data);
                p.ErrorDataReceived += (s, e) => SafeAppendProcessOutput(se, e.Data);
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs))
                {
                    timedOut = true;
                    exitCode = -1;
                    try { p.Kill(); } catch { }
                    try { p.WaitForExit(3000); } catch { }
                }
                else
                {
                    p.WaitForExit();   // flush async output buffers
                    timedOut = false;
                    exitCode = p.ExitCode;
                }
                stderr = SnapshotProcessOutput(se);
                return SnapshotProcessOutput(so);
            }
        }

        private static void SafeAppendProcessOutput(StringBuilder buffer, string line)
        {
            if (line == null) return;
            try { lock (buffer) buffer.AppendLine(line); } catch { }
        }

        private static string SnapshotProcessOutput(StringBuilder buffer)
        {
            try { lock (buffer) return buffer.ToString(); } catch { return ""; }
        }

        /// <summary>
        /// Run without redirecting stdout/stderr. REQUIRED for the RustDesk installer:
        /// --silent-install spawns the RustDesk service which inherits the parent's stdout
        /// handle, so a captured ReadToEnd() would block until the service exits (i.e. forever).
        /// </summary>
        private static RustDeskProcessLaunchResult RunNoCapture(string exe, string args, int timeoutMs)
        {
            var result = new RustDeskProcessLaunchResult { LaunchAttempted = true };
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            try
            {
                using (var p = new Process { StartInfo = psi })
                {
                    if (!p.Start())
                    {
                        result.FailureType = "Process.Start returned false";
                        return result;
                    }
                    result.StartSucceeded = true;
                    if (!p.WaitForExit(timeoutMs))
                    {
                        result.TimedOut = true;
                        try
                        {
                            p.Kill();
                            result.KillRequestedAfterTimeout = true;
                        }
                        catch { }
                        try { result.ExitedAfterTimeout = p.WaitForExit(5000); }
                        catch { result.ExitedAfterTimeout = false; }
                        result.KilledAfterTimeout = result.KillRequestedAfterTimeout
                            && result.ExitedAfterTimeout;
                        if (!result.ExitedAfterTimeout && string.IsNullOrEmpty(result.FailureType))
                            result.FailureType = "Process remained running after timeout termination request";
                        return result;
                    }
                    result.Returned = true;
                    result.ExitCode = p.ExitCode;
                    return result;
                }
            }
            catch (Win32Exception ex)
            {
                result.Win32ErrorCode = ex.NativeErrorCode;
                result.FailureType = ex.GetType().FullName ?? "Win32Exception";
                return result;
            }
            catch (Exception ex)
            {
                result.FailureType = ex.GetType().FullName ?? "Exception";
                return result;
            }
        }

        /* ---------- password generation ---------- */

        // 64 characters (a power of two: byte % 64 has NO modulo bias), every one of them
        // safe in CMD, PowerShell, URIs, HTML and query strings.
        public const string PasswordChars =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
        public const int PasswordLength = 24;

        /// <summary>Cryptographically random permanent password (shell- and URL-safe charset).</summary>
        public static string GeneratePassword()
        {
            var bytes = new byte[PasswordLength];
            using (var rng = new RNGCryptoServiceProvider())
                rng.GetBytes(bytes);
            var sb = new StringBuilder(PasswordLength);
            foreach (var b in bytes) sb.Append(PasswordChars[b % PasswordChars.Length]);
            return sb.ToString();
        }

        /// <summary>True when every character is from the approved safe charset (defense before shelling out).</summary>
        public static bool IsPasswordSafe(string pw)
        {
            if (string.IsNullOrEmpty(pw) || pw.Length < PasswordLength) return false;
            foreach (var c in pw)
                if (PasswordChars.IndexOf(c) < 0) return false;
            return true;
        }

        /// <summary>Strip a secret out of free text before it can reach logs/status (public: exercised by tests).</summary>
        public static string Redact(string text, string secret)
        {
            if (string.IsNullOrEmpty(text)) return "";
            if (string.IsNullOrEmpty(secret)) return text;
            return text.Replace(secret, "***");
        }

        private static string Truncate(string s, int max)
            => s.Length <= max ? s : s.Substring(0, max) + "…";
    }
}
