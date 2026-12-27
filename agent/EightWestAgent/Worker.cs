using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;

namespace EightWest.Agent
{
    /// <summary>
    /// Instance-scoped assertion-harness seams for the 1.21.1 startup boundary. Production never
    /// sets this object. Tests must install it explicitly on a Worker and reset it in finally.
    /// The real Worker scheduling, background containment, state/backoff, and phase logging remain
    /// in the exercised path; only external heartbeat/RustDesk operations are substituted.
    /// </summary>
    public sealed class WorkerRuntimeTestHooks
    {
        public Func<int> Heartbeat { get; set; }
        public Func<string, object, bool, Dictionary<string, object>> PortalPost { get; set; }
        internal Func<HttpWebRequest, object, Dictionary<string, object>> HeartbeatSend { get; set; }
        internal Func<string> HeartbeatLocalIp { get; set; }
        internal IFronteraTunnelForegroundHost FronteraForeground { get; set; }
        internal Func<FronteraTunnelWire.Request, CancellationToken, FronteraTunnelWire.ExchangeReply> FronteraBrokerExchange { get; set; }
        internal IFronteraBrokerExpirySource FronteraBrokerExpiry { get; set; }
        public Action StartRealtime { get; set; }
        public Action QueueSecurityPreflight { get; set; }
        public Func<KeyValuePair<bool, string>> RustDeskSetup { get; set; }
        public Action RustDeskProvisioningFinished { get; set; }
        public Func<DateTime> UtcNow { get; set; }
        internal Func<Config> ReadEnrollmentConfig { get; set; }
        internal Func<ITransferApi> TransferApi { get; set; }
        internal Func<IInstallIntakeKey> OpenAgentKey { get; set; }
        internal Func<TimeSpan> EnrollmentElapsed { get; set; }
        internal Func<TimeSpan, bool> WaitForEnrollment { get; set; }
        internal Func<string,int,int,bool> InstallStageClaim { get; set; }
        internal Action<string,Dictionary<string,object>> InstallStagePost { get; set; }
    }

    /// <summary>
    /// The agent's main loop: enroll once, then heartbeat / run jobs / report inventory
    /// until the service stops.
    /// </summary>
    public partial class Worker
    {
        public const string RustDeskReadinessContract = "windows_private_relay_v3";
        private const string LegacyPasswordReview = "legacy_password_unverified ";

        // Reported to the portal (enroll/heartbeat) and used by the Updater/SelfHeal as the
        // RUNNING process version. Derived from the executing assembly (set by the csproj
        // <Version>) rather than a hand-maintained literal: a stale literal kept reporting an
        // old version after a successful upgrade, so the portal re-advertised the same update
        // forever. The literal below is only a fallback if assembly metadata is unavailable —
        // keep it in sync with the csproj <Version> when bumping.
        public static readonly string Version = ResolveRunningVersion();
        private static readonly Lazy<System.Threading.Tasks.Task> LanInstallCleanup =
            new Lazy<System.Threading.Tasks.Task>(() => System.Threading.Tasks.Task.Run(LanInstaller.StartupCleanup));

        private static string ResolveRunningVersion()
        {
            try
            {
                var v = Assembly.GetExecutingAssembly().GetName().Version;
                if (v != null)
                    return v.Major + "." + v.Minor + "." + (v.Build < 0 ? 0 : v.Build);
            }
            catch { /* fall through to the literal */ }
            return "1.40.2";
        }

        private readonly ManualResetEvent _stop = new ManualResetEvent(false);
        private Thread _thread;

        private Config _cfg;
        private AgentState _state;
        private ApiClient _api;
        private readonly object _rustManagerGate = new object();
        private RustDeskManager _rust;
        private long _rustManagerGeneration;

        private int _heartbeatSecs = 60;
        private DateTime _lastInventory = DateTime.MinValue;
        private DateTime _lastSelfHealCheck = DateTime.MinValue;

        // --- Patch management (Phase 3) --- advertised by the heartbeat "patch" directive.
        private bool _patchEnabled = false;
        private int _patchIntervalHours = 8;
        private volatile bool _patchScanBusy = false;

        // --- Service monitoring (Phase 2.1) --- advertised by the "monitor_services" directive:
        // a policy-driven list of Windows service names the collector samples as svc_running 1/0.
        // Empty/absent = monitor nothing. The collector reference lets each heartbeat re-apply it.
        private MetricsCollector _metrics;
        private List<string> _watchedServices = new List<string>();
        private List<string> _watchedProcesses = new List<string>();
        private EventLogWatch.Directive _eventLogDirective = new EventLogWatch.Directive();

        // --- AV/EDR posture sensor (Phase 6.1a) --- advertised by the "sensor_av_posture"
        // heartbeat directive (SENSING ONLY). Overwritten every cycle; absent/disabled = sample
        // nothing. Kept as a field so a collector created after the directive still gets it.
        private AvPosture.Directive _avDirective = new AvPosture.Directive();
        private RwCanary.Directive _rwDirective = new RwCanary.Directive();   // 6.1b (SENSING ONLY)
        private UsbStorage.Directive _usbDirective = new UsbStorage.Directive();   // 6.2b (SENSING ONLY)

        // --- Third-party app patching (Phase 3, winget) --- advertised by the "winget" directive.
        private bool _wingetEnabled = false;
        private int _wingetIntervalHours = 12;
        private volatile bool _wingetScanBusy = false;

        // --- LAN discovery (Phase 5) --- advertised by the heartbeat "lan_scan" directive.
        // The last-run marker is persisted (AgentState.LanLastScanAtUtc), unlike the
        // patch/winget in-memory ones: a multi-hour scan interval must survive a service
        // restart or every boot would re-sweep the LAN.
        private bool _lanEnabled = false;
        private int _lanIntervalHours = 6;
        // Guards the background periodic sweep (a scan can take minutes: never run two
        // concurrently, never stall the heartbeat loop). On-demand lan_scan jobs run
        // through JobRunner.ExecGate like the other long jobs.
        private volatile bool _lanScanBusy = false;
        // --- SNMP discovery, health, and interface polling (Phase 7.3) ---
        // No durable credential/lease state lives here. The dedicated collector owns one
        // background cycle and is stopped within one heartbeat when the directive disappears.
        private bool _snmpCollectorEnabled = false;
        private bool _rustConfigured = false;
        public static readonly TimeSpan RustDeskRevalidationInterval = TimeSpan.FromSeconds(90);
        private DateTime _nextRustDeskRevalidationAtUtc = DateTime.MinValue;
        // Guards the background RustDesk setup thread (install + verified provisioning can
        // take minutes; it must never stall the heartbeat loop or run twice concurrently).
        private bool _rustSetupBusy = false;
        // True while a rustdesk_update job is replacing the install. While set, heartbeats
        // must NOT spawn rustdesk.exe (--get-id) or touch the exe's metadata — a running
        // rustdesk process during --silent-install is the documented no-op-upgrade failure.
        // Cached last-known values are reported instead.
        private volatile bool _rustUpdateBusy = false;
        private volatile string _lastRustDeskId = "";       // optional-worker cache only
        private volatile string _lastRustDeskVersion = "";  // optional-worker cache only
        private RustDeskRuntimeSnapshot _rustSnapshot = RustDeskRuntimeSnapshot.Unavailable();
        private RustDeskInboundWatch _inboundWatch;
        private Thread _inboundThread;

        // Startup gates: no realtime or optional security/RustDesk work runs until a core
        // heartbeat has completed successfully.
        private bool _firstHeartbeatAttempted;
        private bool _firstHeartbeatFailureLogged;
        private bool _coreHealthy;
        private volatile bool _securityPreflightQueued;
        private volatile bool _legacyConfigCleanupQueued;
        private WorkerRuntimeTestHooks _runtimeTestHooks;

        // --- Governed host isolation (Phase 6.1c i2) ---
        // D4 re-resolve + external-removal watch cadence while isolated (the dead-man itself is
        // evaluated every loop from persisted contact stamps). The firewall work lives ENTIRELY
        // in IsolationManager; the Worker only gathers the management plane from its own config,
        // runs the maintenance cadence, and reports state on the heartbeat.
        private DateTime _lastIsoReconcile = DateTime.MinValue;
        // i4 (take-five repair): in-memory apply-watchdog arming. Set BEFORE IsolationManager.Apply
        // runs and cleared when it returns — a wedged apply (an unbounded wait anywhere in the
        // firewall COM shell) must never leave live rules without a watchdog. The dead-man-armed
        // case of a COMPLETED apply is the persisted _state.Isolated; this covers the in-flight
        // case. In-memory is correct: a process death wipes it, and the startup orphan sweep
        // (fail-open) removes whatever the dead process left behind.
        private volatile bool _isolationApplyInFlight = false;
        private DateTime _isolationApplyStartedUtc = DateTime.MinValue;
        private DateTime _lastOrphanCheck = DateTime.MinValue;

        // --- Milepost real-time (Phase 1) ---
        private RealtimeClient _rt;
        // The wss URL the portal advertised (enroll/heartbeat "realtime_url"); a
        // RealtimeUrl registry/json override takes precedence over this.
        private string _advertisedRtUrl = "";

        // --- Agent auto-update ---
        // The "update" directive the portal advertised this cycle (enroll/heartbeat),
        // or null when absent. Consumed once per MainLoop iteration by Updater.MaybeUpdate
        // and then cleared, so a no-update heartbeat clears any prior directive.
        private Dictionary<string, object> _pendingUpdate;
        private readonly object _updateGate = new object();
        private DesktopPairingBroker _desktopPairing;
        private EndpointTerminalWorker _endpointTerminal;
        private ModuleFetcher _modules;

        public void Start()
        {
            StartFronteraPause();
            if (_runtimeTestHooks == null) BackgroundWork.Start("InstallerReceipt", () => FleetInstaller.WatchReceipt(_stop));
            _thread = BackgroundWork.Start("EightWestAgentWorker", Run);
        }

        private static readonly TimeSpan FronteraStopCleanupTimeout = TimeSpan.FromSeconds(9);

        public void Stop()
        {
            WorkerFronteraRun fronteraRun;
            lock (_fronteraGate)
            {
                _fronteraStopped = true;
                InvalidateFronteraOffer();
                fronteraRun = _fronteraRun;
            }
            StopFronteraBounded(fronteraRun);
            _modules?.Stop();
            try { _endpointTerminal?.Dispose(); } catch { }
            try { _desktopPairing?.Dispose(); } catch { }
            try { _stop.Set(); }
            catch (Exception ex)
            {
                RuntimeDiagnostics.Phase("worker_stop_signal_failed",
                    RuntimeDiagnostics.DescribeException(ex));
            }
            UpdateSession updates;
            lock (_updateGate) updates = _state?.ActiveUpdateSession;
            updates?.Stop();
            try { SnmpCollector.Stop(); } catch { }
            FileTransfers.Stop();
            try { LanInstaller.Stop(); } catch { }
            try { _rt?.Stop(); } catch { }
            try
            {
                _thread?.Join(TimeSpan.FromSeconds(10));
                _inboundThread?.Join(RustDeskManager.SessionProbeTimeout + TimeSpan.FromSeconds(1));
            }
            catch (Exception ex)
            {
                RuntimeDiagnostics.Phase("worker_stop_join_failed",
                    RuntimeDiagnostics.DescribeException(ex));
            }
        }

        private void StopFronteraBounded(WorkerFronteraRun fronteraRun)
        {
            var elapsed = System.Diagnostics.Stopwatch.StartNew();
            var foreground = Volatile.Read(ref _fronteraForeground);
            var revoked = false;
            try
            {
                if (fronteraRun != null)
                {
                    // Revoke first so live media latches disabled and REVOKE flushes before any foreground disposal.
                    fronteraRun.Stop();
                    revoked = true;
                    var completion = fronteraRun.Completion;
                    var remaining = FronteraStopCleanupTimeout - elapsed.Elapsed;
                    if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;
                    // Discovery HTTP may still be unwinding. Only a local launch owns
                    // a helper or proof reader that must settle before host disposal.
                    var busy = foreground?.HasActiveLaunch == true || (Volatile.Read(ref _fronteraConsole)?.Host.Occupancy ?? FronteraOccupancy.None) != FronteraOccupancy.None;
                    if (busy && completion != null && !completion.Wait(remaining))
                    {
                        foreground?.MarkShutdownTimeoutUnconfirmed();
                        RuntimeDiagnostics.Phase("frontera_stop_cleanup_unconfirmed", "reason=timeout");
                        Log.Warn("Frontera attended support cleanup did not confirm within the bounded shutdown window.");
                    }
                    else if (fronteraRun.HadUnconfirmedStopCleanup || foreground?.HasUnconfirmedStopOutcome == true)
                    {
                        RuntimeDiagnostics.Phase("frontera_stop_cleanup_unconfirmed", "reason=unconfirmed");
                        Log.Warn("Frontera attended support cleanup completed without confirmed teardown.");
                    }
                }
            }
            catch (Exception ex)
            {
                foreground?.MarkShutdownTimeoutUnconfirmed();
                RuntimeDiagnostics.Phase("frontera_stop_cleanup_unconfirmed",
                    RuntimeDiagnostics.DescribeException(ex));
                if (revoked)
                    Log.Warn("Frontera attended support cleanup could not be confirmed during service stop.");
            }
            finally
            {
                var remainingMs = (int)Math.Max(0, (FronteraStopCleanupTimeout - elapsed.Elapsed).TotalMilliseconds);
                foreground?.BoundShutdownBudget(remainingMs);
                StopFronteraForeground();
            }
        }

        /// <summary>Assertion-harness only. Hooks are instance-scoped and inert until installed.</summary>
        [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
        public void SetRuntimeTestHooksForTests(WorkerRuntimeTestHooks hooks)
        {
            if (hooks == null) throw new ArgumentNullException(nameof(hooks));
            _runtimeTestHooks = hooks;
        }

        /// <summary>Assertion-harness only. Always call from a test finally block.</summary>
        [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
        public void ResetRuntimeTestHooksForTests() => _runtimeTestHooks = null;

        /// <summary>
        /// Assertion-harness entry point for the heartbeat and optional workers that MainLoop
        /// schedules together, without waiting for the service cadence or running inventory.
        /// </summary>
        [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
        public void RunCoreAndRustDeskCycleForTests()
        {
            if (_runtimeTestHooks == null)
                throw new InvalidOperationException("Runtime test hooks are not installed.");
            RunHeartbeatAndScheduleWorkers();
        }

        private void Run()
        {
            RuntimeDiagnostics.Phase("worker_started");
            bool intakeChecked = false;
            while (!_stop.WaitOne(0))
            {
                try
                {
                    // The Intel 1.21.0 MSI's always-64 components kept installer-owned config
                    // in Registry64. Reconcile any defensive legacy/admin Registry32 values
                    // into that canonical view before Config.Load; values are never logged.
                    var migration = LegacyRegistryMigration.TryMigrate();
                    RuntimeDiagnostics.Phase("registry_view_migration_checked", migration.SafeSummary());
                    // A supported config.json may have lived beside the accidental x86 install.
                    // Canonicalize its allowlisted values before loading configuration, but leave
                    // the source in place until the new x64 MSI has committed so rollback is lossless.
                    var fileMigration = LegacyConfigFileMigration.TryMigrate();
                    RuntimeDiagnostics.Phase("legacy_config_migration_checked", fileMigration.SafeSummary());
                    // The data folder holds state.json (the bearer token). Make %ProgramData%\8WestIT and
                    // \Agent SYSTEM + Administrators only at every start, and verify it, instead of
                    // only when an installer is first staged.
                    string dataAclReason;
                    bool dataAclOk = ProtectedRuntimeStaging.TrySecureAgentDataDirectories(out dataAclReason);
                    RuntimeDiagnostics.Phase("agent_data_acl_checked", dataAclReason);
                    if (dataAclOk) ScriptFile.DeleteLeftovers();
                    _dataAclFailed = !dataAclOk;   // also told to the portal in every heartbeat
                    if (!dataAclOk)
                        Log.Warn("The agent's data folder could not be restricted to SYSTEM and Administrators ("
                            + dataAclReason + "). Its files may be readable by signed-in users.");
                    // HKLM\SOFTWARE\8WestIT\Agent holds the EnrollKey; under the default ACL any signed-in
                    // user can read it. Only this service and the installer read the key, so it is made
                    // SYSTEM + Administrators only at every start. Values are never read here.
                    var registryAcl = AgentRegistryAcl.Apply();
                    RuntimeDiagnostics.Phase("agent_registry_acl_checked", registryAcl);
                    if (AgentRegistryAcl.NeedsAttention(registryAcl))
                        Log.Warn("The agent's registry key could not be restricted to SYSTEM and Administrators ("
                            + registryAcl + "). The enrollment key may still be readable by signed-in users.");
                    SetWorkerConfig(Config.Load());
                    RuntimeDiagnostics.Phase("config_loaded",
                        "portal_configured=" + (!string.IsNullOrEmpty(_cfg.PortalUrl) ? "true" : "false"));
                    QueueLegacyUpgradeCleanup(migration, fileMigration);
                    lock (AgentState.FileGate) _state = AgentState.Load();
                    RuntimeDiagnostics.Phase("state_loaded",
                        "enrolled=" + (_state.IsEnrolled ? "true" : "false"));
                    intakeChecked = CheckInstallCredential(intakeChecked);
                    EnsureRustDeskManager();
                    StartInboundWatch();
                    PatchManager.Init(_cfg.PortalUrl, () => _state.AuthToken);   // patch jobs self-report
                    WingetManager.Init(_cfg.PortalUrl, () => _state.AuthToken);  // winget jobs self-report
                    LanScanner.Init(_cfg.PortalUrl, () => _state.AuthToken);     // lan_scan jobs self-report
                    SnmpCollector.Init(_cfg.PortalUrl, () => _state.AuthToken); // lease-fenced SNMP cycles
                    LanDeployer.Init(_cfg.PortalUrl, () => _state.AuthToken);    // lan_deploy: msi_url host pin (token deliberately unused)
                    LanInstaller.Init(_cfg.PortalUrl, () => _state.AuthToken, _stop);
                    try { LanInstallCleanup.Value.Wait(TimeSpan.FromSeconds(2)); }
                    catch (Exception e) { Log.Warn("LAN install startup cleanup: " + e.GetType().Name + " " + e.HResult); }
                    Log.Info($"Agent {Version} starting.");

                    // Startup self-heal: if a prior update swapped the on-disk binary but the
                    // service was never cycled (the SCM restart missed), the running image can be
                    // OLDER than the file on disk. Detect that and self-restart once so SCM loads
                    // the new binary. Cheap, best-effort, and clears its marker on the healthy path.
                    RuntimeDiagnostics.Phase("self_heal_check_started");
                    System.Threading.Tasks.Task.Run(() => PackageCache.RemoveFinishedTask(SystemTask.Heal));
                    SelfHeal.CheckStaleBinary(_state);

                    if (string.IsNullOrEmpty(_cfg.PortalUrl))
                    {
                        Log.Error("No portal URL configured. Set HKLM\\SOFTWARE\\8WestIT\\Agent\\PortalUrl.");
                        if (_stop.WaitOne(TimeSpan.FromMinutes(2))) return;
                        ClearRustDeskManager(); // rebuild from any config that appears before the retry
                        continue;
                    }

                    _api = new ApiClient(_cfg.PortalUrl, _state.IsEnrolled ? _state.AuthToken : null);
                    BindInstallFunnel();
                    RuntimeDiagnostics.Phase("api_initialized");

                    if (!_state.IsEnrolled)
                    {
                        if (!Enroll() && !ScheduleRetry()) return;
                        // A first enrollment on this version: its token was never sent to the
                        // realtime backend, so there is nothing to rotate.
                        _state.TokenRotatedForVersion = Version;
                        SaveStateQuiet();
                    }
                    else
                    {
                        RotateTokenForHelloV2(portalAsks: false);
                    }

                    if (_stop.WaitOne(0)) return;
                    FileTransfers.StartupRecover(_state, TransferApi);

                    // Optional identity-only broker. It never runs UI or returns the
                    // agent token, and startup failure cannot impair core monitoring.
                    try
                    {
                        _desktopPairing?.Dispose();
                        _desktopPairing = new DesktopPairingBroker(() => _api);
                        _desktopPairing.Start();
                    }
                    catch { _desktopPairing = null; }

                    try
                    {
                        _modules?.Stop();
                        var modules = new ModuleFetcher(_state, new EightWest.Endpoint.ModuleStore(AppDomain.CurrentDomain.BaseDirectory),
                            (pin, offset) => ModuleResponse.Request(_cfg.PortalUrl, _state.AuthToken, pin, offset),
                            () => { lock (_rustManagerGate) return _rustSetupBusy; }, _stop);
                        var funnel = _installFunnel;
                        if (funnel != null) modules.InstallResult = funnel.Modules;
                        _state.ActiveModuleFetcher = _modules = modules;
                        modules.Start();
                    }
                    catch { _state.ActiveModuleFetcher = _modules = null; }
                    try
                    {
                        _endpointTerminal?.Dispose();
                        _endpointTerminal = new EndpointTerminalWorker(() => _api);
                        if (_modules != null) _endpointTerminal.RejectedImage = _modules.BadImage;
                        _endpointTerminal.Start(_modules?.StartupCleanup);
                    }
                    catch { _endpointTerminal = null; }

                    // MainLoop performs the first heartbeat before it starts realtime or queues
                    // either AV preflight or RustDesk optional work.
                    MainLoop();
                    return;
                }
                catch (Exception ex)
                {
                    lock (_fronteraGate) InvalidateFronteraOffer();
                    SignalFronteraRun();
                    RuntimeDiagnostics.Phase("worker_supervisor_failure", RuntimeDiagnostics.DescribeException(ex));
                    FileTransfers.Stop();
                    _state?.ActiveUpdateSession?.Stop();
                    try { _endpointTerminal?.Dispose(); } catch { }
                    _endpointTerminal = null;
                    try { _desktopPairing?.Dispose(); } catch { }
                    _desktopPairing = null;
                    try { _rt?.Stop(); } catch { }
                    _rt = null;
                    if (_stop.WaitOne(TimeSpan.FromSeconds(30))) return;
                    RuntimeDiagnostics.Phase("worker_supervisor_retrying");
                }
            }
        }

        private void StartInboundWatch()
        {
            lock (AgentState.FileGate)
            {
                if (_inboundWatch == null)
                {
                    var clock = System.Diagnostics.Stopwatch.StartNew();
                    _inboundWatch = new RustDeskInboundWatch(_state, () => DateTime.UtcNow, () => clock.Elapsed,
                        RustDeskManager.SnapshotRustDeskProcesses, RustDeskManager.ProbeSession, SaveInboundLedger);
                }
                else
                {
                    // The supervisor reloads state on retry. Keep the live watch and have all
                    // subsequent saves include its ledger, even while enrollment is waiting.
                    _state.RustDeskInbound = _inboundWatch.Ledger;
                }
                if (_inboundThread == null || !_inboundThread.IsAlive)
                    _inboundThread = BackgroundWork.Start("RustDeskInboundWatch", () => _inboundWatch.Run(_stop.WaitOne));
            }
        }

        // The watch holds FileGate. A supervisor retry may already have loaded a new state
        // while restoring the manager, so publish this sample on the current state before saving.
        internal void SaveInboundLedger(RustDeskInboundLedger ledger)
        {
            _state.RustDeskInbound = ledger;
            SaveStateQuiet();
        }

        private IInstallIntakeKey OpenAgentKey() => (_runtimeTestHooks?.OpenAgentKey ?? InstallIntake.OpenRegistry)();

        internal bool CheckInstallCredential(bool intakeChecked)
        {
            if (!intakeChecked)
            {
                var result = InstallIntake.Apply(_state, OpenAgentKey, InstallIntake.ExpandPath, RuntimeUtcNow(), _rotationJitter.NextDouble());
                RuntimeDiagnostics.Phase("install_intake", result);
                intakeChecked = result != "deferred";
                SetWorkerConfig(_runtimeTestHooks?.ReadEnrollmentConfig?.Invoke() ?? Config.Load());
            }
            var keepPending = ReconcilePendingSlot();
            var enrollKeyGuard = "none";
            if (!keepPending
                && ((_state.IsEnrolled && EnrollmentRetry.Remaining(_state, _cfg.EnrollKey, RuntimeUtcNow()) == TimeSpan.Zero)
                    || EnrollKeyGuard.IsMissingOrPlaceholder(_cfg.EnrollKey)))
            {
                if (_runtimeTestHooks?.OpenAgentKey == null) enrollKeyGuard = EnrollKeyGuard.Apply(_state);
                else enrollKeyGuard = EnrollKeyGuard.Apply(_state, OpenAgentKey);
            }
            RuntimeDiagnostics.Phase("enroll_key_guard_checked", enrollKeyGuard);
            if (enrollKeyGuard == "restored")
            {
                Log.Warn("The enrollment key in the registry was missing or an installer placeholder. "
                    + "It was restored from the agent's saved copy.");
                SetWorkerConfig(_runtimeTestHooks?.ReadEnrollmentConfig == null ? Config.Load() : _runtimeTestHooks.ReadEnrollmentConfig());
            }
            else if (enrollKeyGuard.StartsWith("failed:", StringComparison.Ordinal))
                Log.Warn("The enrollment key check could not run (" + enrollKeyGuard + ").");
            return intakeChecked;
        }

        private bool ReconcilePendingSlot()
        {
            if (string.IsNullOrEmpty(_state.PendingEnrollFingerprint)) return false;
            try
            {
                using (var key = OpenAgentKey())
                    if (EnrollCredential.IsPending(_state, key.Read(EnrollKeyGuard.ValueName))) return true;
            }
            catch { return true; } // A registry read error cannot establish that the slot changed.
            ClearPending();
            return false;
        }

        private void ClearPending()
        {
            lock (AgentState.FileGate)
            {
                _state.PendingEnrollFingerprint = _state.PreviousEnrollKey = "";
                SaveStateQuiet();
            }
        }

        private void QueueLegacyUpgradeCleanup(
            LegacyRegistryMigration.Result initialRegistry,
            LegacyConfigFileMigration.Result initialFile)
        {
            var registryCleanupNeeded = initialRegistry != null && initialRegistry.LegacyKeyFound;
            var fileCleanupNeeded = initialFile != null && initialFile.LegacyFileFound
                && (initialFile.ReadyForCleanup
                    || LegacyConfigFileMigration.ShouldRetryCleanup(initialFile));
            if ((!registryCleanupNeeded && !fileCleanupNeeded) || _legacyConfigCleanupQueued) return;
            _legacyConfigCleanupQueued = true;
            BackgroundWork.Start("LegacyUpgradeCleanup", () =>
                {
                    // The SCM starts the service before InstallFinalize. The MSI's commit custom
                    // action writes a durable marker only after successful transaction commit;
                    // until that marker and canonical ARP state both exist, cleanup is read-only.
                    for (var attempt = 0; ; attempt++)
                    {
                        var delay = attempt < 10 ? TimeSpan.FromSeconds(30) : TimeSpan.FromHours(1);
                        if (_stop.WaitOne(delay)) return;

                        LegacyRegistryMigration.Result registryResult = null;
                        LegacyConfigFileMigration.Result fileResult = null;
                        if (registryCleanupNeeded)
                        {
                            registryResult = LegacyRegistryMigration
                                .TryFinalizeAfterCommittedUpgrade(Version, _stop);
                            RuntimeDiagnostics.Phase("registry_view_cleanup_checked",
                                registryResult.SafeSummary());
                        }
                        if (fileCleanupNeeded)
                        {
                            fileResult = LegacyConfigFileMigration
                                .TryFinalizeAfterCommittedUpgrade(Version, _stop);
                            RuntimeDiagnostics.Phase("legacy_config_cleanup_checked",
                                fileResult.SafeSummary());
                        }

                        var registryDone = !registryCleanupNeeded
                            || (registryResult.OperationSucceeded
                                && (!registryResult.LegacyKeyFound
                                    || registryResult.KnownLegacyValuesRemaining == 0));
                        var fileDone = !fileCleanupNeeded
                            || (fileResult.LegacyFileRemoved
                                && fileResult.LegacyDirectoryRemoved);
                        if (registryDone && fileDone) return;

                        var retry = (!registryDone
                                && LegacyRegistryMigration.ShouldRetryCleanup(registryResult))
                            || (!fileDone
                                && LegacyConfigFileMigration.ShouldRetryCleanup(fileResult));
                        if (!retry)
                        {
                            RuntimeDiagnostics.Phase("legacy_upgrade_cleanup_retained",
                                "outcome=non_transient_or_unrecognized_source");
                            return;
                        }
                    }
                },
                onFinally: () =>
                {
                    _legacyConfigCleanupQueued = false;
                });
        }

        private const int MaximumHeartbeatSeconds = 3600;
        private static int HeartbeatSeconds(double requested) => double.IsNaN(requested) ? 60 :
            (int)Math.Min(MaximumHeartbeatSeconds, Math.Max(30, requested));
        private static readonly TimeSpan KeyReadInterval = TimeSpan.FromMinutes(5);
        private readonly System.Diagnostics.Stopwatch enrollmentClock = System.Diagnostics.Stopwatch.StartNew();
        private TimeSpan _nextEnrollment, _nextKeyRead;
        private string _enrollmentUid;
        private volatile InstallFunnel _installFunnel;
        private bool _missingInstructionLogged;
        private string EnrollmentUid() => !string.IsNullOrEmpty(_state.AgentUid) ? _state.AgentUid
            : _enrollmentUid ?? (_enrollmentUid = Guid.NewGuid().ToString());

        private void BindInstallFunnel()
        {
            try
            {
                var token = EnrollToken.Parse(_cfg.EnrollKey);
                if (token == null) { _installFunnel = null; return; }
                var uid = EnrollmentUid();
                if (_installFunnel?.Matches(_cfg.PortalUrl, token, uid) == true) return;
                var hooks = _runtimeTestHooks;
                if (hooks != null && (hooks.InstallStageClaim == null || hooks.InstallStagePost == null)) return;
                var funnel = hooks != null ? new InstallFunnel(_cfg.PortalUrl, token, uid, hooks.InstallStageClaim, hooks.InstallStagePost)
                    : new InstallFunnel(_cfg.PortalUrl, token, uid, InstallFunnel.ClaimRegistry, new ApiClient(_cfg.PortalUrl).PostInstallStage);
                _installFunnel = funnel;
                funnel.Start();
            }
            catch { _installFunnel = null; }
        }
        private TimeSpan EnrollmentElapsed => _runtimeTestHooks?.EnrollmentElapsed?.Invoke() ?? enrollmentClock.Elapsed;
        private bool WaitForEnrollment(TimeSpan interval) => _runtimeTestHooks?.WaitForEnrollment?.Invoke(interval) ?? _stop.WaitOne(interval);
        private int _enrollFailures;
        private bool _lastWasRefusal;

        private TimeSpan EnrollmentDelay()
        {
            var now = RuntimeUtcNow();
            if (!string.IsNullOrEmpty(_state.EnrollStopUntilUtc))
            {
                var remaining = EnrollmentRetry.Remaining(_state, _cfg.EnrollKey, now);
                if (remaining > TimeSpan.Zero) return remaining;
                _state.EnrollStopUntilUtc = _state.EnrollStopFingerprint = "";
                _state.TokenRotationNextAttemptUtc = "";
                _nextEnrollment = TimeSpan.Zero;
                SaveStateQuiet();
            }
            var remainingRetry = _nextEnrollment - EnrollmentElapsed;
            return remainingRetry > TimeSpan.Zero ? remainingRetry : TimeSpan.Zero;
        }

        private void RefreshEnrollmentKey(bool force = false)
        {
            var elapsed = EnrollmentElapsed;
            if (!force && elapsed < _nextKeyRead) return;
            _nextKeyRead = elapsed + KeyReadInterval;
            var fresh = _runtimeTestHooks == null ? Config.Load() : _runtimeTestHooks.ReadEnrollmentConfig?.Invoke() ?? _cfg;
            if (!string.Equals(fresh.PortalUrl, _cfg.PortalUrl, StringComparison.OrdinalIgnoreCase) || fresh.EnrollKey == _cfg.EnrollKey) return;
            _cfg.EnrollKey = fresh.EnrollKey;
            _enrollFailures = 0;
            _nextEnrollment = TimeSpan.Zero;
        }

        private bool ScheduleRetry(bool recovering = false)
        {
            while (!_stop.WaitOne(0))
            {
                RefreshEnrollmentKey();
                var delay = EnrollmentDelay();
                if (delay <= TimeSpan.Zero)
                {
                    if (Enroll()) return true;
                    continue;
                }
                var interval = _nextKeyRead - EnrollmentElapsed;
                if (recovering && interval > TimeSpan.FromMinutes(1)) interval = TimeSpan.FromMinutes(1);
                if (interval <= TimeSpan.Zero) continue;
                if (WaitForEnrollment(delay < interval ? delay : interval)) return false;
                if (recovering)
                {
                    try { IsolationMaintenance(false); }
                    catch (Exception ex) { Log.Warn("Isolation maintenance failed. " + ex.GetType().Name); }
                }
            }
            return false;
        }

        private bool WaitForHeartbeat()
        {
            var until = EnrollmentElapsed + TimeSpan.FromSeconds(HeartbeatSeconds(_heartbeatSecs));
            while (true)
            {
                var remaining = until - EnrollmentElapsed;
                if (remaining <= TimeSpan.Zero) return true;
                if (_state.IsEnrolled && string.IsNullOrEmpty(_state.EnrollStopUntilUtc)) return !_stop.WaitOne(remaining);
                RefreshEnrollmentKey();
                if (EnrollmentDelay() == TimeSpan.Zero) return true;
                var interval = _nextKeyRead - EnrollmentElapsed;
                if (interval > TimeSpan.Zero && WaitForEnrollment(remaining < interval ? remaining : interval)) return false;
            }
        }

        /// <summary>
        /// Start the real-time client once, after enrollment. It runs on its own
        /// background thread alongside MainLoop (which keeps polling as the always-on
        /// fallback, constraint 3). A RealtimeUrl override or the portal-advertised
        /// URL is required; with neither, the agent stays pure-polling.
        /// </summary>
        private void StartRealtime()
        {
            var testStart = _runtimeTestHooks?.StartRealtime;
            if (testStart != null)
            {
                testStart();
                RuntimeDiagnostics.Phase("realtime_queued");
                return;
            }
            if (_rt != null) return;                       // start once
            if (!_cfg.RealtimeEnabledFlag)
            {
                Log.Info("Realtime disabled by config (RealtimeEnabled=0); polling only.");
                return;
            }
            var url = ResolveRtUrl();
            if (string.IsNullOrEmpty(url))
            {
                Log.Info("Realtime URL not configured/advertised yet; polling only.");
                return;
            }
            try
            {
                _metrics = new MetricsCollector();
                _metrics.SetWatchedServices(_watchedServices);   // apply any directive that arrived first
                _metrics.SetWatchedProcesses(_watchedProcesses);
                _metrics.SetEventLogWatch(_eventLogDirective);
                _metrics.SetAvPosture(_avDirective.Enabled, _avDirective.IntervalMinutes); // 6.1a: same
                _metrics.SetRwCanary(_rwDirective.Enabled, _rwDirective.IntervalMinutes,
                                     _rwDirective.TripOpen, _state.AgentUid);              // 6.1b: same
                _metrics.SetUsbStorage(_usbDirective.Enabled, _usbDirective.IntervalMinutes);   // 6.2b: same
                _metrics.SetUpdateHealth(_cfg != null && _cfg.AutoUpdateEnabledFlag, _state);   // F6: same
                _rt = new RealtimeClient(
                    url,
                    () => _state.AuthToken,
                    JobRunner.Execute,
                    _metrics,
                    _state,
                    _api,
                    () => CachedRustDeskId());
                _rt.Start();
                RuntimeDiagnostics.Phase("realtime_queued");
            }
            catch (Exception ex)
            {
                Log.Warn("Realtime start failed (polling continues): " + RuntimeDiagnostics.DescribeException(ex));
                _rt = null;
            }
        }

        private void MarkFirstHeartbeatFailure(Exception ex)
        {
            if (_coreHealthy || _firstHeartbeatFailureLogged) return;
            _firstHeartbeatFailureLogged = true;
            RuntimeDiagnostics.Phase("first_heartbeat_failed", RuntimeDiagnostics.DescribeException(ex));
        }

        private void QueueSecurityPreflight()
        {
            var testQueue = _runtimeTestHooks?.QueueSecurityPreflight;
            if (testQueue != null)
            {
                testQueue();
                RuntimeDiagnostics.Phase("security_preflight_queued");
                return;
            }
            if (_securityPreflightQueued) return;
            _securityPreflightQueued = true;
            RuntimeDiagnostics.Phase("security_preflight_queued");
            try
            {
                BackgroundWork.Start("SecurityProductPreflight", () =>
                {
                    var result = SecurityProductPreflight.Detect();
                    RuntimeDiagnostics.Phase("security_preflight_completed",
                        SecurityProductPreflight.Describe(result));
                });
            }
            catch (Exception ex)
            {
                RuntimeDiagnostics.Phase("security_preflight_queue_failed",
                    RuntimeDiagnostics.DescribeException(ex));
            }
        }

        /// <summary>RealtimeUrl override (registry/json) wins; else the portal-advertised URL.</summary>
        private string ResolveRtUrl()
        {
            // A locally-configured override is trusted, but must still be wss:// so the
            // bearer token never traverses plaintext.
            if (!string.IsNullOrEmpty(_cfg.RealtimeUrl))
                return ValidateRtUrl(_cfg.RealtimeUrl, requireSameDomain: false);
            // The portal-advertised URL arrives over the wire, so it is less trusted:
            // require wss:// AND that its host shares the portal's registrable domain, so a
            // tampered/compromised response can't redirect the agent + token to an
            // attacker-controlled endpoint.
            return ValidateRtUrl(_advertisedRtUrl ?? "", requireSameDomain: true);
        }

        /// <summary>
        /// Returns the URL only if it is wss:// (and, when required, on the same
        /// registrable domain as the portal); otherwise "" so RT stays off and polling
        /// carries the load.
        /// </summary>
        private string ValidateRtUrl(string url, bool requireSameDomain)
        {
            if (string.IsNullOrEmpty(url)) return "";
            Uri u;
            try { u = new Uri(url); }
            catch
            {
                Log.Warn("Realtime: ignoring malformed URL: endpoint="
                    + RuntimeDiagnostics.DescribeUrl(url));
                return "";
            }

            if (!string.Equals(u.Scheme, "wss", StringComparison.OrdinalIgnoreCase))
            {
                Log.Warn("Realtime: ignoring non-wss URL (token must stay encrypted): endpoint="
                    + RuntimeDiagnostics.DescribeUrl(url));
                return "";
            }
            if (requireSameDomain)
            {
                var portalHost = TryHost(_cfg.PortalUrl);
                if (portalHost.Length == 0 || !SameRegistrableDomain(u.Host, portalHost))
                {
                    Log.Warn($"Realtime: ignoring advertised host '{u.Host}' (not on portal domain '{portalHost}').");
                    return "";
                }
            }
            return url;
        }

        private static string TryHost(string url)
        {
            try { return new Uri(url).Host; } catch { return ""; }
        }

        // Registrable-domain heuristic (no public-suffix list): compare the last two DNS
        // labels, so support.8westit.com and rt.8westit.com both reduce to 8westit.com.
        private static bool SameRegistrableDomain(string a, string b)
        {
            var ra = LastTwoLabels(a);
            var rb = LastTwoLabels(b);
            return ra.Length > 0 && ra == rb;
        }

        private static string LastTwoLabels(string host)
        {
            var parts = (host ?? "").ToLowerInvariant().TrimEnd('.').Split('.');
            if (parts.Length <= 2) return string.Join(".", parts);
            return parts[parts.Length - 2] + "." + parts[parts.Length - 1];
        }

        /// <summary>
        /// Once, on the first start of a version that sends hello v2 (docs/TERMINAL_USER_SHELL_DESIGN.md
        /// §6.1): re-enroll with the enrollment key so the portal issues a new bearer token. Older
        /// versions sent their raw token to the realtime backend; this retires any copy of it. The
        /// enrollment key is the one credential the backend never saw. If the portal refuses (an
        /// expired or inactive key), the current token is kept, the agent works as before, and the
        /// rotation is tried again on the next start. It is recorded only after it succeeds.
        /// </summary>
        private void RotateTokenForHelloV2(bool portalAsks)
        {
            if (!string.IsNullOrEmpty(_state.EnrollStopUntilUtc))
            {
                RefreshEnrollmentKey();
                if (EnrollmentDelay() > TimeSpan.Zero) return;
            }
            bool rotated = !string.IsNullOrEmpty(_state.TokenRotatedForVersion);
            var now = RuntimeUtcNow();
            // The first time this installation considers rotating (straight after the upgrade), wait
            // a random part of FirstRotationSpread. A whole site is upgraded together; without this
            // every computer there would re-enroll in the same minute.
            if (FirstRotationNeedsDelay(rotated, _state.TokenRotationRefusals, _state.TokenRotationNextAttemptUtc))
            {
                var first = FirstRotationDelay(_rotationJitter.NextDouble());
                _state.TokenRotationNextAttemptUtc = (now + first).ToString("o");
                SaveStateQuiet();
                Log.Info("This computer will renew its agent token in about "
                    + Math.Max(1, (int)Math.Round(first.TotalMinutes)) + " minute(s).");
                return;
            }
            var pending = EnrollCredential.IsPending(_state, _cfg.EnrollKey);
            portalAsks |= pending;
            if (!RotationDue(rotated, portalAsks, now, NextRotationAttempt(_state.TokenRotationNextAttemptUtc, now))) return;
            if (string.IsNullOrEmpty(_cfg.EnrollKey)) RefreshEnrollmentKey(force: true);
            if (string.IsNullOrEmpty(_cfg.EnrollKey))
            {
                var wait = RotationDelay(0, _rotationJitter.NextDouble());
                _state.TokenRotationNextAttemptUtc = (now + wait).ToString("o");
                SaveStateQuiet();
                Log.Warn(RotationFailureText("no_key", wait));
                return;
            }
            Log.Info(pending
                ? "Confirming this computer's new enrollment credential." : portalAsks
                ? "The portal asked this computer to renew its agent token. Renewing it now."
                : "Rotating the agent token once for the new realtime sign-in.");
            if (Enroll())
            {
                _state.TokenRotatedForVersion = Version;
                _state.TokenRotationRefusals = 0;
                _state.TokenRotationNextAttemptUtc = "";
                SaveStateQuiet();   // the new token is already in use; a failed write is retried
                _portalAsksRotation = false;
                Log.Info("Token rotated.");
            }
            else
            {
                if (!string.IsNullOrEmpty(_state.EnrollStopUntilUtc)) return;
                // Only a REFUSAL lengthens the wait (1 h, 2 h, 4 h ... capped at 24 h). An expired key
                // would otherwise have every computer at a site asking again each hour from one
                // address, which the portal's per-address enrollment limit would then hold against
                // real enrollments. A portal that cannot be reached keeps the one-hour retry.
                bool refused = _lastEnrollFailure != null && _lastEnrollFailure.StartsWith("refused", StringComparison.Ordinal);
                if (refused) _state.TokenRotationRefusals = Math.Min(_state.TokenRotationRefusals + 1, 30);
                var wait = RotationDelay(refused ? _state.TokenRotationRefusals : 0, _rotationJitter.NextDouble());
                _state.TokenRotationNextAttemptUtc = (now + wait).ToString("o");
                SaveStateQuiet();
                Log.Warn(RotationFailureText(_lastEnrollFailure, wait));
            }
        }

        private readonly Random _rotationJitter = new Random();
        private bool _restartHoldLogged;

        /// <summary>PURE: must self-update and self-restart wait? Yes while a token the portal
        /// issued is still only in memory, so a restart cannot bring the replaced one back.</summary>
        public static bool RestartsHeld(bool tokenSavePending) => tokenSavePending;

        /// <summary>The first rotation attempt of an installation is spread over this long.</summary>
        public static readonly TimeSpan FirstRotationSpread = TimeSpan.FromMinutes(15);

        /// <summary>PURE: is this the first time the installation considers rotating? Never rotated,
        /// never refused, and no attempt time on record yet.</summary>
        public static bool FirstRotationNeedsDelay(bool rotated, int refusalsInARow, string storedNextAttemptUtc)
            => !rotated && refusalsInARow == 0 && string.IsNullOrEmpty(storedNextAttemptUtc);

        /// <summary>PURE: how long the first attempt waits (jitter01 in [0,1), clamped).</summary>
        public static TimeSpan FirstRotationDelay(double jitter01)
        {
            if (double.IsNaN(jitter01) || jitter01 < 0) jitter01 = 0;
            if (jitter01 > 1) jitter01 = 1;
            return TimeSpan.FromSeconds(FirstRotationSpread.TotalSeconds * jitter01);
        }

        /// <summary>The shortest wait between rotation attempts, and the longest after repeated refusals.</summary>
        public static readonly TimeSpan RotationRetryInterval = TimeSpan.FromHours(1);
        public static readonly TimeSpan RotationRetryCap = TimeSpan.FromHours(24);

        /// <summary>
        /// PURE: how long to wait before the next rotation attempt. One hour to start with; doubled
        /// for each refusal in a row (1, 2, 4, 8, 16 h) and capped at 24 h. A tenth either way of
        /// jitter (jitter01 in [0,1)) keeps the computers of one site from all asking together.
        /// </summary>
        public static TimeSpan RotationDelay(int refusalsInARow, double jitter01)
        {
            double hours = RotationRetryInterval.TotalHours;
            for (int i = 1; i < refusalsInARow && hours < RotationRetryCap.TotalHours; i++) hours *= 2;
            if (hours > RotationRetryCap.TotalHours) hours = RotationRetryCap.TotalHours;
            if (double.IsNaN(jitter01) || jitter01 < 0) jitter01 = 0;
            if (jitter01 > 1) jitter01 = 1;
            return TimeSpan.FromHours(hours * (0.9 + 0.2 * jitter01));
        }

        /// <summary>
        /// PURE: the next allowed attempt from the persisted value. "" or an unreadable value means
        /// now. A time further ahead than any wait this agent could have set (the clock was wrong
        /// when it was stored) also means now, so a bad clock cannot park the rotation for good.
        /// </summary>
        public static DateTime NextRotationAttempt(string storedUtc, DateTime nowUtc)
        {
            DateTime parsed;
            if (string.IsNullOrEmpty(storedUtc)
                || !DateTime.TryParse(storedUtc, System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.RoundtripKind, out parsed))
                return DateTime.MinValue;
            parsed = parsed.ToUniversalTime();
            return parsed > nowUtc + TimeSpan.FromHours(RotationRetryCap.TotalHours * 1.1 + 1) ? DateTime.MinValue : parsed;
        }

        /// <summary>
        /// PURE: is a token rotation due now? It is owed while this installation has never rotated,
        /// or whenever the portal asks (it revoked the marker). Attempts are spaced out, so an
        /// expired enrollment key cannot turn into a request every heartbeat.
        /// </summary>
        public static bool RotationDue(bool rotated, bool portalAsks, DateTime nowUtc, DateTime nextAttemptUtc)
            => (portalAsks || !rotated) && nowUtc >= nextAttemptUtc;

        /// <summary>
        /// PURE: the plain log line for a rotation that did not happen, by its real cause:
        /// "refused" (the portal answered and said no), "unreachable" (no answer), "no_key".
        /// </summary>
        public static string RotationFailureText(string cause, TimeSpan wait)
        {
            int hours = Math.Max(1, (int)Math.Round(wait.TotalHours));
            string tail = " Keeping the current token; will try again in about " + (hours == 1 ? "an hour" : hours + " hours") + ".";
            if (cause == "no_key")
                return "Token rotation skipped: no enrollment key is configured on this computer." + tail;
            if (cause != null && cause.StartsWith("refused", StringComparison.Ordinal))
                return "Token rotation skipped: the portal refused the enrollment key (it may be expired or inactive)." + tail;
            if (cause == "unreachable")
                return "Token rotation skipped: the portal could not be reached." + tail;
            return "Token rotation skipped: enrollment did not complete." + tail;
        }

        /// <summary>PURE: classify an enrollment failure for the log: an HTTP 4xx is the portal
        /// refusing; anything else (timeouts, DNS, 5xx) is the portal not being reachable.</summary>
        public static string EnrollFailureCause(Exception ex)
        {
            var api = ex as ApiException;
            if (api != null && api.StatusCode >= 400 && api.StatusCode < 500) return "refused";
            return "unreachable";
        }

        private string _lastEnrollFailure = "";              // "refused" | "unreachable" (set by Enroll)
        private volatile bool _portalAsksRotation;          // heartbeat "rotate_token"
        private bool _dataAclFailed;                        // reported in the heartbeat as data_acl=failed
        private TimeSpan _refreshQuietUntil;

        private bool Enroll()
        {
            TimeSpan started = EnrollmentElapsed;
            bool awaitingAnswer = false;
            bool pending = false;
            bool pausedFrontera = false;
            bool replacedBearer = false;
            try
            {
                RefreshEnrollmentKey(force: true);
                ReconcilePendingSlot();
                BindInstallFunnel();
                if (EnrollmentDelay() > TimeSpan.Zero) return false;
                if (EnrollKeyGuard.IsMissingOrPlaceholder(_cfg.EnrollKey))
                {
                    if (!_missingInstructionLogged)
                    {
                        _missingInstructionLogged = true;
                        Log.Warn("This installer has no enrollment token. Download it again from the portal, or run msiexec with ENROLLTOKEN=...");
                    }
                    _lastEnrollFailure = "no_key";
                    SetEnrollmentWait(400, null);
                    return false;
                }
                RuntimeDiagnostics.Phase("enrollment_attempted");
                var uid = EnrollmentUid();
                var credential = _cfg.EnrollKey;
                var instruction = EnrollToken.Parse(credential);
                pending = EnrollCredential.IsPending(_state, credential);
                var body = new Dictionary<string, object>
                {
                    [instruction == null ? "enrollment_key" : "enroll_token"] = instruction ?? credential,
                    ["enroll_stop"] = 1,
                    ["agent_uid"] = uid,
                    ["hostname"] = Environment.MachineName,
                    ["os_name"] = OsName(),
                    ["os_version"] = OsVersion(),
                    ["agent_version"] = Version,
                };
                // A computer that already holds a token sends it. The portal then knows this is
                // the computer itself rotating its token and not a new enrollment: a refusal is
                // recorded on this computer and does not count against its site's address. A
                // first enrollment has no token and sends none.
                lock (_fronteraGate)
                {
                    _fronteraEnrollmentInFlight++;
                    InvalidateFronteraOffer();
                    pausedFrontera = true;
                }
                SignalFronteraRun();
                awaitingAnswer = true;
                var resp = PostPortal(instruction == null ? "/api/enroll.php" : "/api/enroll_exchange.php",
                    body, auth: !string.IsNullOrEmpty(_state.AuthToken));
                awaitingAnswer = false;
                if (!IsOk(resp) || !resp.TryGetValue("token", out var value) || !(value is string token) || string.IsNullOrWhiteSpace(token))
                {
                    RuntimeDiagnostics.Phase("enrollment_failed", "reason=portal_rejected");
                    Log.Error("Enroll rejected by the portal.");
                    _lastEnrollFailure = "refused";
                    _installFunnel?.Exchange(false, 200, (long)(EnrollmentElapsed - started).TotalMilliseconds);
                    if (!SettlePendingRefusal(pending, 200)) SetEnrollmentWait(403, null);
                    return false;
                }

                _enrollFailures = 0;
                _nextEnrollment = TimeSpan.Zero;
                lock (AgentState.FileGate)
                {
                    _state.AgentUid = uid;
                    if (EnrollKeyGuard.IsRealKey(credential)) _state.LastGoodEnrollKey = credential;
                    if (pending) _state.PendingEnrollFingerprint = _state.PreviousEnrollKey = "";
                    _state.ApplyEnrollmentToken(token);
                }
                replacedBearer = true;
                _installFunnel?.Exchange(true, 200, (long)(EnrollmentElapsed - started).TotalMilliseconds);
                _api.SetToken(_state.AuthToken);
                _heartbeatSecs = HeartbeatSeconds(Num(resp, "heartbeat_secs", 60));

                // Phase 1: the portal may advertise the real-time WS endpoint here
                // (old agents simply ignore the key). A registry/json RealtimeUrl
                // override, if set, wins over this in ResolveRtUrl().
                var advertised = Str(resp, "realtime_url");
                if (!string.IsNullOrEmpty(advertised)) _advertisedRtUrl = advertised;

                // The portal may advertise an "update" directive here too (old agents
                // ignore the key). Stash it; MainLoop hands it to Updater once per cycle.
                _pendingUpdate = resp.ContainsKey("update") ? resp["update"] as Dictionary<string, object> : null;

                // A fresh token was just minted — let any halted RT client reconnect.
                _rt?.NotifyTokenRotated();

                // Persist before MainLoop can hand an update directive to the updater. If that
                // update restarts this service, startup must still know the private relay.
                ApplyRustDeskDirective(resp);

                Log.Info("Enrolled successfully. uid=" + _state.AgentUid);
                RuntimeDiagnostics.Phase("enrollment_succeeded");
                return true;
            }
            catch (Exception ex)
            {
                var api = ex as ApiException;
                if (awaitingAnswer) _installFunnel?.Exchange(false, api?.StatusCode ?? 0, (long)(EnrollmentElapsed - started).TotalMilliseconds);
                _lastEnrollFailure = EnrollFailureCause(ex);
                if (!awaitingAnswer || !SettlePendingRefusal(pending, api?.StatusCode ?? 0))
                    SetEnrollmentWait(api?.StatusCode ?? 0, api?.RetryAfter);
                if (api?.StatusCode != 410)
                    Log.Warn("Enrollment failed. " + RuntimeDiagnostics.DescribeException(ex));
                RuntimeDiagnostics.Phase("enrollment_failed", _lastEnrollFailure);
                return false;
            }
            finally
            {
                if (pausedFrontera)
                {
                    lock (_fronteraGate)
                    {
                        if (replacedBearer) _fronteraAgentId = 0;
                        _fronteraEnrollmentInFlight--;
                    }
                }
            }
        }

        private bool SettlePendingRefusal(bool pending, int status)
        {
            if (!pending || EnrollCredential.Classify(status, false) != EnrollCredential.Outcome.Refused) return false;
            _refreshQuietUntil = EnrollmentElapsed + TimeSpan.FromHours(24);
            if (!EnrollKeyGuard.IsRealKey(_state.PreviousEnrollKey))
            {
                ClearPending();
                return false; // No usable previous credential. Keep the ordinary refusal handling.
            }

            var reports = _installFunnel?.Pending;
            if (reports != null && !reports.IsCompleted)
            {
                var limit = TimeSpan.FromSeconds(10);
                if (_runtimeTestHooks?.WaitForEnrollment is Func<TimeSpan,bool> wait) wait(limit);
                else reports.Wait(limit);
            }
            try
            {
                using (var key = OpenAgentKey())
                    if (EnrollCredential.Restore(_state, key))
                    {
                        _cfg.EnrollKey = _state.PreviousEnrollKey;
                        ClearPending();
                        _nextEnrollment = TimeSpan.Zero;
                        _enrollFailures = 0;
                        return true;
                    }
            }
            catch { /* A registry open failure also leaves the credential pending. */ }
            _lastEnrollFailure = "restore_failed";
            SetEnrollmentWait(0, null);
            return true;
        }

        private void SetEnrollmentWait(int status, int? header)
        {
            var refused = status >= 400 && status < 500;
            _enrollFailures = _lastWasRefusal == refused ? Math.Min(30, _enrollFailures + 1) : 1;
            _lastWasRefusal = refused;
            var now = RuntimeUtcNow();
            var wait = EnrollmentRetry.Wait(status, _enrollFailures, header, _rotationJitter.NextDouble());
            _nextEnrollment = EnrollmentElapsed + wait;
            if (status != 410) return;
            if (string.IsNullOrEmpty(_state.AgentUid)) _state.AgentUid = _enrollmentUid;
            _state.EnrollStopUntilUtc = (now + wait).ToString("o");
            _state.EnrollStopFingerprint = EnrollmentRetry.Fingerprint(_cfg.EnrollKey);
            if (_state.LastGoodEnrollKey == _cfg.EnrollKey) _state.LastGoodEnrollKey = "";
            SaveStateQuiet();
            Log.Warn("The portal no longer accepts this computer's enrollment key. It will ask again at "
                + _state.EnrollStopUntilUtc + ". Reinstalling with a current installer reconnects it.");
        }

        private void PublishUpdate(Dictionary<string,object> directive)
        {
            var held = RestartsHeld(_state.HasPendingTokenSave());
            lock (_updateGate)
                if (!_stop.WaitOne(0)) Updater.MaybeUpdate(directive, _cfg, _state, held);
        }

        private void MainLoop()
        {
            // Run the first cycle immediately, then every heartbeat interval.
            // The first iteration is inside the same try/catch so a stale token
            // (e.g. server-side reset) triggers re-enrollment instead of a crash.
            bool first = true;
            while (first || WaitForHeartbeat())
            {
                first = false;
                // 6.1c D1: did the control channel answer this cycle? Tracked across the whole
                // iteration so the isolation maintenance below gets an honest contact signal.
                bool portalContact = false;
                // A token the portal issued that is not on disk yet is written here, every cycle,
                // whether or not the portal can be reached this time.
                _state.RetryPendingTokenSave();
                try
                {
                    FileTransfers.RetryPendingResult(_state, TransferApi);
                    var pending = RunHeartbeatAndScheduleWorkers();
                    portalContact = true;
                    PublishUpdate(_pendingUpdate);
                    _pendingUpdate = null;
                    if (pending > 0) DrainJobs();

                    // Real-time fallback maintenance: flush any results the WS path
                    // couldn't durably deliver, via the existing REST endpoint
                    // (idempotent by job_id). Safe whether WS is up or down.
                    if (_rt != null) _rt.DrainResultOutboxViaRest();
                    else DrainResultOutboxViaRest();

                    // The portal may begin advertising the WS URL after enrollment
                    // (migration step 4). If so, start RT now without re-enrolling.
                    if (_coreHealthy && _rt == null) StartRealtime();

                    // A new sign-in token must reach disk before either restart path can run.
                    bool restartsHeld = RestartsHeld(_state.HasPendingTokenSave());
                    if (restartsHeld && !_restartHoldLogged)
                        Log.Warn("Updates and self-restart are on hold until the new sign-in token is saved.");
                    _restartHoldLogged = restartsHeld;

                    // Self-heal (periodic): an update may have landed on disk WITHOUT cycling
                    // this live process (the SCM restart missed). Catch the stale running image
                    // while the process is still up and self-restart once. Idempotent + loop-safe
                    // via a persisted marker; holds off while an update is still settling.
                    if (!restartsHeld && (DateTime.UtcNow - _lastSelfHealCheck).TotalMinutes >= 5)
                    {
                        _lastSelfHealCheck = DateTime.UtcNow;
                        SelfHeal.CheckStaleBinary(_state);
                    }

                    if ((DateTime.UtcNow - _lastInventory).TotalHours >= 6) SendInventory();

                    // Patch scan (Phase 3): when the portal advertises patch management, scan
                    // Windows Update on startup + every configured interval and report. The
                    // COM search can take minutes, so it runs off the heartbeat thread.
                    if (_patchEnabled && PeriodicScanDue(_state.PatchLastScanAtUtc, _patchIntervalHours, DateTime.UtcNow))
                        StartPatchScan();

                    // Third-party app scan (Phase 3, winget): same cadence model as the WU scan.
                    if (_wingetEnabled && PeriodicScanDue(_state.WingetLastScanAtUtc, _wingetIntervalHours, DateTime.UtcNow))
                        StartWingetScan();

                    // LAN discovery (Phase 5): same directive-gated cadence as the patch/winget
                    // scans, but a subnet sweep can take minutes — it runs on a BACKGROUND
                    // thread so a dead segment never holds the heartbeat loop hostage.
                    if (_lanEnabled && LanScanDue()) StartLanScan();

                    // Phase 7.3: claim is cheap/no-op when no profile is due. All network work is
                    // on the collector background thread and remains independently lease-fenced.
                    if (_snmpCollectorEnabled) SnmpCollector.MaybeStart();

                }
                catch (ApiException aex) when (aex.StatusCode == 401)
                {
                    MarkFirstHeartbeatFailure(aex);
                    Log.Warn("Token rejected (401). Re-enrolling.");
                    lock (_fronteraGate)
                    {
                        _state.AuthToken = "";
                        InvalidateFronteraOffer();
                    }
                    SignalFronteraRun();
                    portalContact = Enroll() || ScheduleRetry(recovering: true);
                    if (portalContact) { PublishUpdate(_pendingUpdate); _pendingUpdate = null; }
                }
                catch (Exception ex)
                {
                    MarkFirstHeartbeatFailure(ex);
                    Log.Warn("Loop iteration error: " + RuntimeDiagnostics.DescribeException(ex));
                }

                // 6.1c isolation maintenance runs OUTSIDE the heartbeat try/catch on purpose:
                // it must keep breathing precisely when the heartbeat is FAILING — a dead
                // portal is exactly the dead-man case (§6.2), and swallowing it inside the
                // loop's catch would freeze the D1 clock.
                try { IsolationMaintenance(portalContact); }
                catch (Exception mex) { Log.Warn("Isolation maintenance error: " + mex.Message); }
            }
            Log.Info("Worker stopped.");
        }

        private int RunHeartbeatAndScheduleWorkers()
        {
            var pending = RunCoreHeartbeatPhase();
            QueueRustDeskProvisioningIfDue();
            if (_coreHealthy) _modules?.CoreHealthy(RuntimeUtcNow());
            return pending;
        }

        private int RunCoreHeartbeatPhase()
        {
            if (!_firstHeartbeatAttempted)
            {
                _firstHeartbeatAttempted = true;
                RuntimeDiagnostics.Phase("first_heartbeat_attempted");
            }

            var heartbeat = _runtimeTestHooks?.Heartbeat;
            var pending = heartbeat != null ? heartbeat() : Heartbeat();
            // After a good heartbeat: rotate the token if it is still owed, at most once an hour.
            if (heartbeat == null) RotateTokenForHelloV2(_portalAsksRotation);
            if (!_coreHealthy)
            {
                _coreHealthy = true;
                RuntimeDiagnostics.Phase("first_heartbeat_succeeded");
                StartRealtime();
                QueueSecurityPreflight();
            }
            return pending;
        }

        private void QueueRustDeskProvisioningIfDue()
        {
            if (!_coreHealthy) return;
            var now = RuntimeUtcNow();
            bool due;
            lock (_rustManagerGate)
            {
                due = _rustConfigured
                    ? now >= _nextRustDeskRevalidationAtUtc
                    : _state.ShouldAttemptRustDeskProvision(now);
            }
            if (due) TrySetupRustDesk(now);
        }

        private DateTime RuntimeUtcNow()
        {
            var testClock = _runtimeTestHooks?.UtcNow;
            return (testClock == null ? DateTime.UtcNow : testClock()).ToUniversalTime();
        }

        // Keep real response handling in tests; replace only the external HTTP request.
        private Dictionary<string, object> PostPortal(string path, object body, bool auth = true)
        {
            var testPost = _runtimeTestHooks?.PortalPost;
            return testPost != null ? testPost(path, body, auth) : _api.Post(path, body, auth);
        }

        private int Heartbeat()
        {
            EnsureRustDeskManager();
            var body = BuildHeartbeatBody();
            string requestedCode = null;
            if (_state.IsEnrolled && string.IsNullOrEmpty(_state.PendingEnrollFingerprint)
                && EnrollmentElapsed >= _refreshQuietUntil && EnrollToken.Parse(_cfg.EnrollKey) != null)
            {
                // Config can fall back to a file. Only advertise a code actually held in the registry.
                try
                {
                    using (var key = OpenAgentKey()) requestedCode = EnrollToken.Parse(key.Read(EnrollKeyGuard.ValueName));
                    if (requestedCode != null) body["enroll_refresh"] = EnrollCredential.Fingerprint(requestedCode);
                }
                catch { requestedCode = null; }
            }
            var resp = PostHeartbeat(body, _api);
            ReportInstallHeartbeat(resp);
            if (requestedCode != null && resp != null && resp.TryGetValue("ok", out var ok) && Equals(ok, true)
                && resp.TryGetValue("enroll_refresh", out var refresh) && refresh is Dictionary<string,object> offer
                && offer.TryGetValue("token", out var value) && value is string replacement
                && EnrollCredential.OfferUsable(replacement, requestedCode))
                TakeCredentialOffer(requestedCode, replacement);
            // A token the portal issued that could not be written at the time is written now.
            _state.RetryPendingTokenSave();
            _state.ApplyTerminalHeartbeat(_cfg.PortalUrl, resp);

            // Enrollment is not repeated during an ordinary service restart. Heartbeat therefore
            // repeats the authoritative relay identity so older state can self-heal and server/key
            // rotations reach already-fielded endpoints. Persist this before processing updates.
            ApplyRustDeskDirective(resp);

            // 6.1c: a pending isolation event rode this heartbeat to a successful post — it is
            // reported exactly once, then cleared (the portal records it at receipt).
            if (!string.IsNullOrEmpty(_state.IsolationEvent))
            {
                _state.IsolationEvent = "";
                SaveStateQuiet();
            }

            // Phase 1: the portal advertises the WS endpoint on heartbeat too, so an
            // already-running agent can pick it up after a portal config flip without
            // re-enrolling (old agents ignore the key).
            var advertised = Str(resp, "realtime_url");
            if (!string.IsNullOrEmpty(advertised)) _advertisedRtUrl = advertised;

            // The portal says when this agent's token has not been rotated for hello v2 (it never
            // rotated, or the portal revoked the marker). The request is REMEMBERED until a rotation
            // succeeds: a later heartbeat that does not carry it does not cancel it.
            if (resp.ContainsKey("rotate_token") && resp["rotate_token"] is bool && (bool)resp["rotate_token"])
                _portalAsksRotation = true;

            // The portal advertises the "update" directive on heartbeat too. Overwrite each
            // cycle (null when absent), so a no-update heartbeat clears any prior directive.
            _pendingUpdate = resp.ContainsKey("update") ? resp["update"] as Dictionary<string, object> : null;
            if (!WindowsPackageUpdate.Core(_pendingUpdate)) _modules?.SetPending(Array.Empty<EightWest.Endpoint.ModulePin>());

            // Phase 3: a "patch" directive present => patch management is enabled; the agent runs
            // Windows Update scans on its own timer. Absent (feature off / old portal) => no scans.
            var patch = resp.ContainsKey("patch") ? resp["patch"] as Dictionary<string, object> : null;
            _patchEnabled = patch != null && patch.ContainsKey("enabled") && Convert.ToBoolean(patch["enabled"]);
            if (patch != null) _patchIntervalHours = Math.Max(1, (int)Num(patch, "interval_hours", 8));

            // A "winget" directive present => third-party app patching is enabled; the agent runs
            // winget scans on its own timer. Absent (feature off / old portal) => no scans.
            var winget = resp.ContainsKey("winget") ? resp["winget"] as Dictionary<string, object> : null;
            _wingetEnabled = winget != null && winget.ContainsKey("enabled") && Convert.ToBoolean(winget["enabled"]);
            if (winget != null) _wingetIntervalHours = Math.Max(1, (int)Num(winget, "interval_hours", 12));

            // Phase 5: a "lan_scan" directive present => LAN discovery is enabled; the agent
            // sweeps its local /24 subnet(s) on its own timer and POSTs /api/lan_report.php.
            // Absent (feature off / old portal) => no scans.
            var lan = resp.ContainsKey("lan_scan") ? resp["lan_scan"] as Dictionary<string, object> : null;
            _lanEnabled = lan != null && lan.ContainsKey("enabled") && Convert.ToBoolean(lan["enabled"]);
            if (lan != null) _lanIntervalHours = Math.Max(1, (int)Num(lan, "interval_hours", 6));

            // Phase 7.3: omission is the kill switch. SetEnabled(false) cancels the active scan
            // and best-effort releases its in-memory lease; no credential is persisted.
            var snmp = resp.ContainsKey("snmp_collector") ? resp["snmp_collector"] as Dictionary<string, object> : null;
            _snmpCollectorEnabled = snmp != null && snmp.ContainsKey("enabled") && Convert.ToBoolean(snmp["enabled"]);
            SnmpCollector.SetEnabled(_snmpCollectorEnabled);

            // Phase 2.1: "monitor_services" directive — policy-driven Windows-service watch list.
            // Overwritten every cycle (absent => empty), so removing a policy stops the sampling
            // within one heartbeat. ParseNames fails closed to an empty list on any bad shape.
            _watchedServices = ServiceWatch.ParseNames(
                resp.ContainsKey("monitor_services") ? resp["monitor_services"] : null);
            _metrics?.SetWatchedServices(_watchedServices);

            // Smarter Alerts v1. Process names are explicitly chosen in policy; Event Log error
            // burst sensing is enabled by default and may be disabled by policy.
            _watchedProcesses = ProcessWatch.ParseNames(
                resp.ContainsKey("monitor_processes") ? resp["monitor_processes"] : null);
            _eventLogDirective = EventLogWatch.ParseDirective(
                resp.ContainsKey("monitor_event_logs") ? resp["monitor_event_logs"] : null);
            _metrics?.SetWatchedProcesses(_watchedProcesses);
            _metrics?.SetEventLogWatch(_eventLogDirective);

            // Phase 6.1a: "sensor_av_posture" directive — the AV/EDR posture sensor (SENSING ONLY).
            // Overwritten every cycle (absent => disabled), so removing the policy stops the
            // sampling within one heartbeat. ParseDirective fails closed to disabled.
            _avDirective = AvPosture.ParseDirective(
                resp.ContainsKey("sensor_av_posture") ? resp["sensor_av_posture"] : null);
            _metrics?.SetAvPosture(_avDirective.Enabled, _avDirective.IntervalMinutes);

            // Phase 6.1b: "sensor_rw_canary" directive — ransomware canary + write-velocity
            // (SENSING ONLY). Overwritten every cycle (absent => disabled => watchers torn down),
            // so removing the policy stops all sensing within one heartbeat. trip_open is the D4
            // latch handshake: re-plant strictly follows the operator resolving the trip alert.
            _rwDirective = RwCanary.ParseDirective(
                resp.ContainsKey("sensor_rw_canary") ? resp["sensor_rw_canary"] : null);
            _metrics?.SetRwCanary(_rwDirective.Enabled, _rwDirective.IntervalMinutes,
                                  _rwDirective.TripOpen, _state.AgentUid);

            // Phase 6.2b: "sensor_usb_storage" directive — USB/removable storage presence
            // (SENSING ONLY). Overwritten every cycle (absent => disabled), so removing the
            // policy stops the sampling within one heartbeat. ParseDirective fails closed to
            // disabled.
            _usbDirective = UsbStorage.ParseDirective(
                resp.ContainsKey("sensor_usb_storage") ? resp["sensor_usb_storage"] : null);
            _metrics?.SetUsbStorage(_usbDirective.Enabled, _usbDirective.IntervalMinutes);
            // F6: refresh the self-update health inputs every cycle too, so a stalled upgrade
            // becomes visible without waiting for a service restart.
            _metrics?.SetUpdateHealth(_cfg != null && _cfg.AutoUpdateEnabledFlag, _state);

            return (int)Num(resp, "pending_jobs", 0);
        }

        private void TakeCredentialOffer(string requestedCode, string replacement)
        {
            try
            {
                lock (InstallFunnel.RegistryGate)
                using (var key = OpenAgentKey())
                {
                    var slot = key.Read(EnrollKeyGuard.ValueName);
                    if (!_state.IsEnrolled || !string.IsNullOrEmpty(_state.PendingEnrollFingerprint)
                        || EnrollToken.Parse(slot) != requestedCode) return;
                    if (EnrollCredential.Begin(_state, key, slot, replacement, true, RuntimeUtcNow(), _rotationJitter.NextDouble()) != "pending")
                        return;
                    _cfg.EnrollKey = replacement;
                    _enrollFailures = 0;
                    _nextEnrollment = TimeSpan.Zero;
                }
                Log.Info("The portal offered a new enrollment credential for this computer to confirm.");
            }
            catch { /* Optional refresh must not interrupt a successful check-in. */ }
        }

        /// <summary>Create the manager from durable state, including after an ordinary restart.</summary>
        private void EnsureRustDeskManager()
        {
            lock (_rustManagerGate)
            {
                if (_rust != null) return;
                _rust = NewRustDeskManager();
                unchecked { _rustManagerGeneration++; }
                _rustConfigured = false;
                _nextRustDeskRevalidationAtUtc = DateTime.MinValue;
            }
        }

        private RustDeskManager NewRustDeskManager()
            => new RustDeskManager(
                _state?.RustDeskRelayHost ?? "",
                _state?.RustDeskRelayKey ?? "", _cfg?.RustDeskUrl, _cfg?.RustDeskSha256) { PackageSource = FetchRustDeskPackage };

        private string FetchRustDeskPackage()
        {
            var pin = RustDeskManager.Package;
            var store = new EightWest.Endpoint.ModuleStore(AppDomain.CurrentDomain.BaseDirectory);
            var transfer = new ModuleTransfer(store, compiled: p => ReferenceEquals(p, pin));
            var state = _state;
            var token = state.AuthToken;
            var portal = _cfg.PortalUrl;
            bool Stopped() => _stop.WaitOne(0) || state != _state || !state.IsEnrolled
                || state.AuthToken != token || _cfg.PortalUrl != portal;
            if (Stopped()) return null;
            RuntimeDiagnostics.Phase("rustdesk_package_downloading");
            return transfer.Ensure(pin, offset => ModuleResponse.Request(portal, token, pin, offset),
                (phase, percent) => { }, Stopped) && !Stopped() ? pin.StorePath(store.Install) : null;
        }

        private void ReplaceRustDeskManager(RustDeskManager manager)
        {
            lock (_rustManagerGate)
            {
                _rust = manager;
                unchecked { _rustManagerGeneration++; }
                _rustConfigured = false;
                _nextRustDeskRevalidationAtUtc = DateTime.MinValue;
                // A relay/key rotation supersedes the proof captured by the prior manager.
                // Expire the ID/service receipt immediately so the next heartbeat cannot bind
                // an old identity to the new portal directive while setup is still queued.
                var prior = Volatile.Read(ref _rustSnapshot)
                    ?? RustDeskRuntimeSnapshot.Unavailable();
                Volatile.Write(ref _rustSnapshot, new RustDeskRuntimeSnapshot
                {
                    Installed = manager != null && prior.Installed,
                    ExePath = "",
                    DeviceId = "",
                    Version = prior.Version ?? "",
                    ServiceState = manager == null ? "unavailable" : "revalidating",
                    ConfigWarnings = new List<string>(),
                });
            }
        }

        private void ClearRustDeskManager()
            => ReplaceRustDeskManager(null);

        private RustDeskManager SnapshotRustDeskManager(out long generation)
        {
            lock (_rustManagerGate)
            {
                generation = _rustManagerGeneration;
                return _rust;
            }
        }

        public static bool CanCommitRustDeskManagerGeneration(long activeGeneration,
            long completedGeneration, bool sameInstance)
            => sameInstance && activeGeneration == completedGeneration;

        private bool IsCurrentRustDeskManager(RustDeskManager manager, long generation)
        {
            lock (_rustManagerGate)
                return CanCommitRustDeskManagerGeneration(_rustManagerGeneration, generation,
                    ReferenceEquals(_rust, manager));
        }

        /// <summary>
        /// Consume a portal RustDesk directive. Unknown/old portals omit it, in which case the
        /// last known-good durable settings remain untouched. Identical heartbeats are no-ops.
        /// </summary>
        private void ApplyRustDeskDirective(Dictionary<string, object> response)
        {
            var rd = response != null && response.ContainsKey("rustdesk")
                ? response["rustdesk"] as Dictionary<string, object>
                : null;
            if (rd == null) { EnsureRustDeskManager(); return; }

            var relayHost = Convert.ToString(rd.GetValueOrDefaultSafe("relay_host"));
            var relayKey = Convert.ToString(rd.GetValueOrDefaultSafe("relay_key"));
            var priorHost = _state.RustDeskRelayHost;
            var priorKey = _state.RustDeskRelayKey;
            var priorFailureCount = _state.RustDeskProvisionFailureCount;
            var priorNextAttempt = _state.RustDeskProvisionNextAttemptAtUtc;
            var changed = _state.UpdateRustDeskRelay(relayHost, relayKey);
            if (changed)
            {
                _state.ResetRustDeskProvisionBackoff();
                try { _state.Save(); }
                catch (Exception ex)
                {
                    // Roll back the in-memory values so the next heartbeat detects the directive
                    // as changed and retries the durable write. Never claim/configure a value that
                    // would disappear on the next service restart.
                    _state.UpdateRustDeskRelay(priorHost, priorKey);
                    _state.RustDeskProvisionFailureCount = priorFailureCount;
                    _state.RustDeskProvisionNextAttemptAtUtc = priorNextAttempt;
                    Log.Warn("RustDesk relay settings could not be persisted (will retry): "
                        + RuntimeDiagnostics.DescribeException(ex));
                    return;
                }
            }

            var currentManager = SnapshotRustDeskManager(out _);
            if (currentManager == null || changed)
                ReplaceRustDeskManager(NewRustDeskManager());
            if (changed)
            {
                Log.Info("RustDesk relay settings refreshed from the portal.");
            }
        }

        /// <summary>
        /// Phase 6 R3: the capability set this build advertises on every heartbeat. A compile-time
        /// constant ON PURPOSE — the set is version-pinned by construction (a build can never claim a
        /// capability its code does not ship), the portal whitelists it against its own registry
        /// (mp_capabilities_registry()), and old portals simply ignore the unknown heartbeat key.
        /// Keys must match the portal registry exactly (lowercase, underscores). The 6.1a AV/EDR
        /// posture sensor SHIPS in this build lineage (1.10.0) and is advertised; 6.1c i2 adds
        /// "action_host_isolate" (1.11.0) now that IsolationManager ships — the portal refuses to
        /// dispatch host_isolate/host_isolate_lift to any agent not advertising it; the planned 6.1
        /// script-signal sensor stays deliberately ABSENT until it ships (advertise only what exists).
        /// 2D adds "bitdefender_install" (1.25.0) now that BitdefenderInstaller ships — the portal
        /// refuses to mint the job for any agent that does not advertise it, so an older build in
        /// the fleet can never receive an installer job.
        /// 6.4 adds "terminal" (1.24.0) now that TerminalManager ships — the portal gates its
        /// terminal button on it instead of trying and failing.
        /// "lan_agent_install" says this build installs other computers only from the signed,
        /// unmodified MSI (LanDeployer); the portal sends lan_deploy jobs only to agents that
        /// advertise it, so builds that knew the byte-patched installer never receive one.
        /// "lan_agent_install_v2" identifies the polling contract for per-target LAN install results.
        /// </summary>
        public static readonly string[] AdvertisedCapabilities =
        {
            "heartbeat_presence",
            "terminal",
            "terminal_v2_capable",
            "frontera_support_v1",
            "inventory",
            "powershell_jobs",
            "metrics_stream",
            "rustdesk_remote_in",
            "rustdesk_inbound_watch_v1",
            "service_monitoring",
            "patch_scan",
            "action_patch_install",
            "action_patch_reboot",
            "winget_scan",
            "action_winget_install",
            "lan_scan",
            "lan_agent_install",
            "lan_agent_install_v2",
            "snmp_collector",
            "snmp_interface_polling",
            "snmp_lldp_topology",
            "self_update_signed",
            "realtime_ws",
            "sensor_av_posture",
            "action_host_isolate",
            "sensor_rw_canary",
            "sensor_usb_storage",
            "bitdefender_install",
            "modules_v1",
            "file_transfer",
            "computer_rename",
        };

        /// <summary>terminal_v2_capable always requests bootstrap key delivery. terminal_v2 is
        /// ready only with a held key, a trusted numeric identity, and the v2 verifier shipped here.</summary>
        public static string[] BuildAdvertisedCapabilities(TerminalGrantCredentials credentials)
        {
            return credentials != null && TerminalManager.IsTerminalKey(credentials.KeyHex)
                && credentials.AgentId > 0
                ? new[] { "terminal_v2" }.Concat(AdvertisedCapabilities).ToArray()
                : (string[])AdvertisedCapabilities.Clone();
        }

        /// <summary>
        /// Heartbeat body. rustdesk_pass is reported ONLY once the password verifiably
        /// applied on this endpoint (HasVerifiedRustDeskCredential) — an empty value tells the
        /// portal to KEEP its stored credential (heartbeat.php's CASE WHEN guard), so a
        /// failed provisioning can never overwrite a working one. rustdesk_version and
        /// rustdesk_status carry the RustDesk inventory (Phase 4); old portals ignore
        /// unknown keys.
        /// </summary>
        private Dictionary<string, object> BuildHeartbeatBody()
        {
            var terminalCredentials = _state.GetTerminalCredentials();
            var body = new Dictionary<string, object>
            {
                ["last_user"] = LoggedInUser(),
                ["local_ip"] = _runtimeTestHooks?.HeartbeatLocalIp?.Invoke() ?? LocalIp(),
                ["agent_version"] = Version,
                ["rustdesk_pass"] = _state.ReportablePassword(),
                // The key label and capability must describe the same heartbeat-state snapshot.
                ["capabilities"] = BuildAdvertisedCapabilities(terminalCredentials),
                ["modules"] = _modules?.Heartbeat() ?? ModuleFetcher.Absent(),
                ["terminal_key_id"] = TerminalManager.TerminalKeyId(terminalCredentials.KeyHex),
                // Phase 6.1c (D5, ruled Option B): the MEASURED isolation state — the badge reads
                // this, never job history. Always sent by capable agents; the portal writes it
                // CASE-guarded so agents that don't send the key never disturb the stored value.
                ["isolated"] = _state.Isolated ? 1 : 0,
            };
            // Only with the verified parts for it, and next to their digest. Milepost has to have approved exactly those.
            var fronteraCandidate = ReadFronteraCandidate();
            var installed = fronteraCandidate == null || _fronteraInstallation?.FleetSet != true
                ? null : FleetInstaller.ReadInstallation(_fronteraInstallation.Helper);
            Volatile.Write(ref _fleetInstallation, installed);
            if (installed != null)
            {
                body["frontera_helper_version"] = installed.Helper;
                body["frontera_installer_sha256"] = installed.Installer;
            }
            var failed = _state.FailedInstallerSha256;
            if (FronteraTunnelWire.IsDigest(failed))
                body["frontera_update"] = new Dictionary<string, string>
                    { ["installer_sha256"] = failed, ["state"] = "failed" };
            if (fronteraCandidate != null)
            {
                body["capabilities"] = ((string[])body["capabilities"]).Concat(new[] { FronteraTunnelWire.ConsolePayload }).ToArray();
                body["frontera_candidate_sha256"] = fronteraCandidate;
            }
            // Reported ONLY when a transition is pending (self_lift_deadman / lift_external) —
            // the portal acts on present events; absent means "nothing to tell" (spec §3.3).
            if (!string.IsNullOrEmpty(_state.IsolationEvent))
                body["isolation_event"] = _state.IsolationEvent;
            // Sent only when the data folder (it holds the bearer token) could not be restricted at
            // start. A fixed token, never the reason text; the portal records it in the activity trail.
            if (_dataAclFailed) body["data_acl"] = "failed";
            // Keep the ID, version and readiness on one receipt. Project the watch ages last,
            // after local inventory lookups, so they refer to the finished heartbeat body.
            var rustSnapshot = Volatile.Read(ref _rustSnapshot);
            var rustFields = BuildRustDeskHeartbeatFields(rustSnapshot, _rustUpdateBusy);
            foreach (var field in rustFields) body.Add(field.Key, field.Value);
            return body;
        }

        // Core heartbeat/realtime consumers NEVER make a live RustDesk process/service/file
        // call. Optional background work atomically replaces the immutable-by-convention cache.
        private string CachedRustDeskId()
            => Volatile.Read(ref _rustSnapshot)?.DeviceId ?? "";

        private string CachedRustDeskVersion()
            => Volatile.Read(ref _rustSnapshot)?.Version ?? "";

        private void RefreshRustDeskSnapshot(RustDeskManager rust, long generation)
        {
            var snapshot = RustDeskRuntimeSnapshot.Capture(rust);
            lock (_rustManagerGate)
            {
                if (!CanCommitRustDeskManagerGeneration(_rustManagerGeneration, generation,
                        ReferenceEquals(_rust, rust)))
                {
                    RuntimeDiagnostics.Phase("rustdesk_snapshot_stale_ignored");
                    return;
                }
                Volatile.Write(ref _rustSnapshot, snapshot);
                if (!string.IsNullOrEmpty(snapshot.DeviceId)) _lastRustDeskId = snapshot.DeviceId;
                if (!string.IsNullOrEmpty(snapshot.Version)) _lastRustDeskVersion = snapshot.Version;
            }
            RuntimeDiagnostics.Phase("rustdesk_snapshot_refreshed",
                "installed=" + (snapshot.Installed ? "true" : "false")
                + " service=" + RuntimeDiagnostics.SafeToken(snapshot.ServiceState, 80));
        }

        /// <summary>RustDesk inventory/diagnostics blob (sanitized — never contains the password).</summary>
        private Dictionary<string, object> BuildRustDeskStatus()
        {
            var snapshot = Volatile.Read(ref _rustSnapshot)
                ?? RustDeskRuntimeSnapshot.Unavailable();
            return BuildRustDeskStatus(snapshot, _rustUpdateBusy);
        }

        private Dictionary<string, object> BuildRustDeskHeartbeatFields(
            RustDeskRuntimeSnapshot snapshot, bool updateBusy)
        {
            snapshot = snapshot ?? RustDeskRuntimeSnapshot.Unavailable();
            return new Dictionary<string, object>
            {
                ["rustdesk_id"] = updateBusy ? "" : (snapshot.DeviceId ?? ""),
                ["rustdesk_version"] = snapshot.Version ?? "",
                ["rustdesk_status"] = BuildRustDeskStatus(snapshot, updateBusy),
            };
        }

        private Dictionary<string, object> BuildRustDeskStatus(
            RustDeskRuntimeSnapshot snapshot, bool updateBusy)
        {
            var status = BuildRustDeskReadiness(snapshot, updateBusy);
            var watch = _inboundWatch;
            if (watch != null) status["inbound"] = watch.Heartbeat();
            return status;
        }

        private Dictionary<string, object> BuildRustDeskReadiness(
            RustDeskRuntimeSnapshot snapshot, bool updateBusy)
        {
            var provisionStatus = ReportableRustDeskProvisionStatus(updateBusy);
            if (updateBusy)
            {
                // Don't probe the install while it's being replaced; report the transition.
                return new Dictionary<string, object>
                {
                    ["installed"] = true,
                    ["exe_path"] = "",
                    ["service"] = "updating",
                    ["id_present"] = false,
                    ["readiness_contract"] = RustDeskReadinessContract,
                    ["provision_status"] = provisionStatus,
                    ["provision_detail"] = _state.RustDeskProvisionDetail ?? "",
                    ["provision_at"] = _state.RustDeskProvisionAtUtc ?? "",
                    ["update_status"] = "running",
                    ["update_detail"] = "update in progress",
                    ["update_at"] = _state.RustDeskUpdateAtUtc ?? "",
                    ["config_warnings"] = new List<string>(),
                };
            }
            snapshot = snapshot ?? RustDeskRuntimeSnapshot.Unavailable();
            return new Dictionary<string, object>
            {
                ["installed"] = snapshot.Installed,
                ["exe_path"] = snapshot.ExePath ?? "",
                ["service"] = snapshot.ServiceState ?? "not-probed",
                ["id_present"] = !string.IsNullOrWhiteSpace(snapshot.DeviceId),
                ["readiness_contract"] = RustDeskReadinessContract,
                ["provision_status"] = provisionStatus,
                ["provision_detail"] = _state.RustDeskProvisionDetail ?? "",
                ["provision_at"] = _state.RustDeskProvisionAtUtc ?? "",
                ["update_status"] = _state.RustDeskUpdateStatus ?? "",
                ["update_detail"] = _state.RustDeskUpdateDetail ?? "",
                ["update_at"] = _state.RustDeskUpdateAtUtc ?? "",
                ["config_warnings"] = snapshot.ConfigWarnings == null
                    ? new List<string>() : new List<string>(snapshot.ConfigWarnings),
            };
        }

        private string ReportableRustDeskProvisionStatus(bool updateBusy)
        {
            var stored = _state?.RustDeskProvisionStatus ?? "";
            // Keep the legacy sentinel on disk so the retained password can never become
            // reportable. The heartbeat describes readiness and carries the review reason.
            if (stored == AgentState.RustDeskProvisionLegacyStatus
                && _state.RustDeskProvisionDetail?.StartsWith(LegacyPasswordReview, StringComparison.Ordinal) == true)
                return AgentState.RustDeskProvisionDegradedStatus;
            bool configuredThisProcess;
            lock (_rustManagerGate) configuredThisProcess = _rustConfigured;

            // The fixed v3 contract describes proof produced by this runtime, not merely the
            // presence of an old persisted "ok" token. In particular, 1.21.1 status did not
            // prove authoritative relay read-back, current ID, or endpoint reachability. On
            // every process start (and during update/manager rotation), fail closed until the
            // optional background verifier has completed all v3 gates in this process.
            if (stored == AgentState.RustDeskProvisionOkStatus
                && (!configuredThisProcess || updateBusy))
                return AgentState.RustDeskProvisionDegradedStatus;
            return stored;
        }

        /// <summary>
        /// Best-effort immediate check-in (used right after a credential repair so the new
        /// verified password reaches the portal in seconds, not on the next 60s cycle).
        /// </summary>
        private void PushHeartbeatQuiet()
        {
            try
            {
                var response = PostHeartbeat(BuildHeartbeatBody(), new ApiClient(_cfg.PortalUrl, _state.AuthToken));
                ReportInstallHeartbeat(response);
                _state.ApplyTerminalHeartbeat(_cfg.PortalUrl, response);
                // Same exactly-once contract as Heartbeat(): a pending isolation event that
                // rode this post successfully is cleared, never re-reported next cycle.
                if (!string.IsNullOrEmpty(_state.IsolationEvent))
                {
                    _state.IsolationEvent = "";
                    SaveStateQuiet();
                }
            }
            catch (Exception ex)
            {
                Log.Warn("Post-repair check-in failed (next cycle will deliver): "
                    + RuntimeDiagnostics.DescribeException(ex));
            }
        }

        private ITransferApi TransferApi() => _runtimeTestHooks?.TransferApi?.Invoke()
            ?? new ApiClient(_cfg.PortalUrl, _state.AuthToken);

        private void DrainJobs()
        {
            for (int i = 0; i < 25; i++) // safety cap per cycle
            {
                if (_stop.WaitOne(0)) return;
                Dictionary<string, object> resp;
                try { resp = _api.Get("/api/jobs.php"); }
                catch (ApiException) { throw; } // Preserve authentication failures and retry status.
                catch { throw new ApiException(0, "job_claim_unreadable"); } // Never propagate parser text from a claim.
                var job = resp.ContainsKey("job") ? resp["job"] as Dictionary<string, object> : null;
                if (job == null) return;

                var id = (int)Num(job, "id", 0);
                var type = Str(job, "job_type");
                var payload = Str(job, "payload");

                // Idempotency guard: claim the job id atomically. If the real-time path already
                // claimed it (or claims it at this very moment), never run it again here. This is
                // what prevents the double-execution a mid-run WS disconnect + requeue, or a
                // requeue racing the realtime claim, would otherwise cause. Every branch below runs
                // only after this claim succeeded (their own MarkJobSeen calls are then no-ops).
                if (id != 0 && !_state.TryMarkJobSeen(id))
                {
                    var prior = _state.FindResult(id);
                    if (prior != null)
                    {
                        // RT finished but its result hasn't been durably persisted yet —
                        // re-report the real cached result (never a fabricated one).
                        Log.Info($"Job {id} already ran via realtime; re-reporting cached result.");
                        _api.Post("/api/jobs.php", new Dictionary<string, object>
                        {
                            ["job_id"] = id,
                            ["status"] = prior.Status,
                            ["exit_code"] = prior.ExitCode,
                            ["output"] = prior.Output,
                            ["launch"] = prior.Launch?.ToWire(),
                        });
                        _state.RemoveResult(id);
                    }
                    else
                    {
                        // Claimed by RT and still in flight (or already delivered + acked):
                        // the RT path owns delivery. Do NOT execute or fabricate a result.
                        Log.Info($"Job {id} is owned by the realtime path; skipping poll execution.");
                    }
                    continue;
                }

                if (type == "computer_rename")
                {
                    var credential = job.GetValueOrDefaultSafe("credential") as Dictionary<string, object>;
                    job.Remove("credential");
                    JobResult renameResult;
                    JobRunner.ExecGate.Wait();
                    try
                    {
                        renameResult = ComputerRename.Run(payload,
                            credential.GetValueOrDefaultSafe("account") as string,
                            credential.GetValueOrDefaultSafe("password") as string,
                            ComputerRename.WmiRename, () => Environment.MachineName);
                    }
                    finally
                    {
                        credential?.Clear();
                        JobRunner.ExecGate.Release();
                    }
                    CompletePolledJob(id, renameResult, type);
                    continue;
                }

                if (type == "file_push" || type == "file_pull")
                {
                    if (id > 0) FileTransfers.Begin(id, type, payload, _state, TransferApi);
                    continue;
                }

                // Patch jobs are handled here in the Worker (which owns the API + PatchManager
                // reporting), not in JobRunner. Installs run on a BACKGROUND thread so a long
                // download/install never stalls the heartbeat loop (the agent stays online).
                if (type == "patch_scan" || type == "patch_install" || type == "patch_rollback")
                {
                    if (id != 0) _state.MarkJobSeen(id);
                    _state.PatchLastScanAtUtc = DateTime.UtcNow.ToString("o");
                    SaveStateQuiet();
                    if (type == "patch_install" || type == "patch_rollback")
                    {
                        int jobId = id; string kb = payload; string ptype = type;
                        BackgroundWork.Start("PatchOp", () =>
                        {
                            JobResult pr;
                            JobRunner.ExecGate.Wait();
                            try { pr = ptype == "patch_rollback" ? PatchManager.Rollback(kb) : PatchManager.Install(kb); }
                            catch (Exception ex) { pr = new JobResult { Success = false, ExitCode = -1, Output = ptype + " error: " + ex.Message }; }
                            finally { JobRunner.ExecGate.Release(); }
                            CompletePolledJob(jobId, pr, ptype);
                        });
                        Log.Info($"{type} job {id} started (background thread).");
                    }
                    else // patch_scan — quick, run inline
                    {
                        JobResult pr;
                        JobRunner.ExecGate.Wait();
                        try { pr = PatchManager.ScanAndReport(); }
                        catch (Exception ex) { pr = new JobResult { Success = false, ExitCode = -1, Output = "Scan error: " + ex.Message }; }
                        finally { JobRunner.ExecGate.Release(); }
                        CompletePolledJob(id, pr, type);
                    }
                    continue;
                }

                // Third-party app jobs (winget), same shape as patch: install on a BACKGROUND thread
                // (a long winget upgrade never stalls the heartbeat), scan inline.
                if (type == "winget_scan" || type == "winget_install")
                {
                    if (id != 0) _state.MarkJobSeen(id);
                    _state.WingetLastScanAtUtc = DateTime.UtcNow.ToString("o");
                    SaveStateQuiet();
                    if (type == "winget_install")
                    {
                        int jobId = id; string ids = payload;
                        BackgroundWork.Start("WingetInstall", () =>
                        {
                            JobResult wr;
                            JobRunner.ExecGate.Wait();
                            try { wr = WingetManager.Install(ids); }
                            catch (Exception ex) { wr = new JobResult { Success = false, ExitCode = -1, Output = "winget install error: " + ex.Message }; }
                            finally { JobRunner.ExecGate.Release(); }
                            CompletePolledJob(jobId, wr, "winget_install");
                        });
                        Log.Info($"winget_install job {id} started (background thread).");
                    }
                    else // winget_scan — run inline
                    {
                        JobResult wr;
                        JobRunner.ExecGate.Wait();
                        try { wr = WingetManager.ScanAndReport(); }
                        catch (Exception ex) { wr = new JobResult { Success = false, ExitCode = -1, Output = "winget scan error: " + ex.Message }; }
                        finally { JobRunner.ExecGate.Release(); }
                        CompletePolledJob(id, wr, type);
                    }
                    continue;
                }

                // Bitdefender deployment (Phase 2D): handled here in the Worker because it needs the
                // API (to exchange its one-shot ticket for a private installation link), never in
                // JobRunner — there is deliberately no path from this job type to a shell. Runs on a
                // BACKGROUND thread on the patch_install model: a download plus a vendor install can
                // take many minutes and must never stall the heartbeat loop. MarkJobSeen FIRST.
                if (type == "bitdefender_install")
                {
                    if (id != 0) _state.MarkJobSeen(id);
                    int bdJobId = id; string bdPayload = payload;
                    BackgroundWork.Start("BitdefenderInstall", () =>
                    {
                        JobResult br;
                        JobRunner.ExecGate.Wait();
                        try { br = RunBitdefenderInstall(bdJobId, bdPayload); }
                        catch (Exception ex)
                        {
                            br = new JobResult
                            {
                                Success = false,
                                ExitCode = -1,
                                Output = "outcome=unknown_error " + RuntimeDiagnostics.SafeToken(ex.GetType().Name, 80),
                            };
                        }
                        finally { JobRunner.ExecGate.Release(); }
                        CompletePolledJob(bdJobId, br, "bitdefender_install");
                    });
                    Log.Info($"bitdefender_install job {id} started (background thread).");
                    continue;
                }

                // LAN discovery scan job (Phase 5): handled here in the Worker (which owns
                // the API + LanScanner reporting), not in JobRunner. Runs on a BACKGROUND
                // thread (patch_install model) — a sweep can take minutes and must never
                // stall the heartbeat loop. MarkJobSeen FIRST for idempotency.
                if (type == "lan_scan")
                {
                    if (id != 0) _state.MarkJobSeen(id);
                    // An on-demand scan produces fresh data, so it also resets the periodic
                    // timer (otherwise the next heartbeat would immediately re-sweep).
                    _state.LanLastScanAtUtc = DateTime.UtcNow.ToString("o");
                    SaveStateQuiet();
                    int jobId = id;
                    BackgroundWork.Start("LanScanJob", () =>
                    {
                        JobResult lr;
                        JobRunner.ExecGate.Wait();
                        try { lr = new JobResult { Success = true, ExitCode = 0, Output = LanScanner.ScanAndReport(true) }; }
                        catch (Exception ex) { lr = new JobResult { Success = false, ExitCode = -1, Output = "lan_scan error: " + ex.Message }; }
                        finally { JobRunner.ExecGate.Release(); }
                        try
                        {
                            new ApiClient(_cfg.PortalUrl, _state.AuthToken).Post("/api/jobs.php", new Dictionary<string, object>
                            { ["job_id"] = jobId, ["status"] = lr.Success ? "done" : "error", ["exit_code"] = lr.ExitCode, ["output"] = lr.Output });
                        }
                        catch (Exception ex)
                        {
                            Log.Warn("lan_scan result report failed: "
                                + RuntimeDiagnostics.DescribeException(ex));
                        }
                    });
                    Log.Info($"lan_scan job {id} started (background thread).");
                    continue;
                }

                // LAN push-deploy job (Phase 5 PR 2): same model as lan_scan — handled here in
                // the Worker (owns the API), NOT in JobRunner; MarkJobSeen FIRST for
                // idempotency; a multi-target deploy can run for tens of minutes, so it runs
                // on a BACKGROUND thread under the shared ExecGate and the heartbeat loop
                // keeps breathing; the honest per-target result is POSTed via /api/jobs.php.
                // LanDeployer.Run never throws and never emits credentials in its output.
                if (type == "lan_deploy")
                {
                    if (id != 0) _state.MarkJobSeen(id);
                    int jobId = id; string dpayload = payload;
                    BackgroundWork.Start("LanDeployJob", () =>
                    {
                        JobResult dr;
                        JobRunner.ExecGate.Wait();
                        try { dr = LanDeployer.Run(dpayload); }
                        catch (Exception ex) { dr = new JobResult { Success = false, ExitCode = -1, Output = "lan_deploy error: " + ex.Message }; }
                        finally { JobRunner.ExecGate.Release(); }
                        try
                        {
                            new ApiClient(_cfg.PortalUrl, _state.AuthToken).Post("/api/jobs.php", new Dictionary<string, object>
                            { ["job_id"] = jobId, ["status"] = dr.Success ? "done" : "error", ["exit_code"] = dr.ExitCode, ["output"] = dr.Output });
                        }
                        catch (Exception ex)
                        {
                            Log.Warn("lan_deploy result report failed: "
                                + RuntimeDiagnostics.DescribeException(ex));
                        }
                    });
                    Log.Info($"lan_deploy job {id} started (background thread).");
                    continue;
                }

                if (type == "lan_install")
                {
                    if (id != 0) _state.MarkJobSeen(id);
                    int jobId = id;
                    void DeliverTracked(JobResult result)
                    {
                        try { CompletePolledJob(jobId, result, "lan_install"); }
                        finally { LanInstaller.Delivery.Finish(); }
                    }
                    if (LanInstaller.Delivery.TryBegin())
                    {
                        try
                        {
                            BackgroundWork.Start("LanInstallJob", () =>
                            {
                                JobResult result;
                                try
                                {
                                    JobRunner.ExecGate.Wait(LanInstaller.Delivery.StopToken);
                                    try { result = LanInstaller.Run(payload, jobId); }
                                    finally { JobRunner.ExecGate.Release(); }
                                }
                                catch (OperationCanceledException) { result = LanInstaller.StoppedBeforeStart(payload); }
                                catch { result = LanInstaller.EmptyResult(-1); }
                                DeliverTracked(result);
                            });
                        }
                        catch { DeliverTracked(LanInstaller.EmptyResult(-1)); }
                    }
                    else CompletePolledJob(jobId, LanInstaller.StoppedBeforeStart(payload), "lan_install");
                    continue;
                }

                // RustDesk credential repair / controlled update (reliability fix). Both run on
                // a BACKGROUND thread (service waits + a 24 MB download must never stall the
                // heartbeat loop) and report honest results; neither ever logs the password.
                if (type == "rustdesk_refresh" || type == "rustdesk_update")
                {
                    if (id != 0) _state.MarkJobSeen(id);
                    int jobId = id; string rpayload = payload; string rtype = type;
                    BackgroundWork.Start("RustDeskOp", () =>
                    {
                        JobResult rr;
                        JobRunner.ExecGate.Wait();
                        try
                        {
                            rr = rtype == "rustdesk_update"
                                ? RunRustDeskUpdate(rpayload)
                                : RepairRustDeskCredentials();
                        }
                        catch (Exception ex)
                        { rr = new JobResult { Success = false, ExitCode = -1, Output = rtype + " error: " + ex.Message }; }
                        finally { JobRunner.ExecGate.Release(); }
                        try
                        {
                            new ApiClient(_cfg.PortalUrl, _state.AuthToken).Post("/api/jobs.php", new Dictionary<string, object>
                            { ["job_id"] = jobId, ["status"] = rr.Success ? "done" : "error", ["exit_code"] = rr.ExitCode, ["output"] = rr.Output });
                        }
                        catch (Exception ex)
                        {
                            Log.Warn(rtype + " result report failed: "
                                + RuntimeDiagnostics.DescribeException(ex));
                        }
                    });
                    Log.Info($"{type} job {id} started (background thread).");
                    continue;
                }

                // Governed host isolation (Phase 6.1c i2): same shape as the patch-job branch —
                // handled HERE in the Worker (which owns the API + the management-plane config),
                // MarkJobSeen FIRST (the RT/poll idempotency guard is load-bearing: a twice-
                // delivered isolation must be a no-op, and IsolationManager.Apply is idempotent),
                // on a BACKGROUND thread under ExecGate (the §6.1 self-check does short TCP
                // probes — a sick network must never stall the heartbeat loop). The result post
                // carries the apply receipt. The payload is used for the human reason ONLY —
                // the agent never takes firewall instructions from it (design §9).
                if (type == "host_isolate" || type == "host_isolate_lift")
                {
                    if (id != 0) _state.MarkJobSeen(id);
                    int jobId = id; string ipayload = payload; string itype = type;
                    BackgroundWork.Start("IsolationOp", () =>
                    {
                        JobResult ir;
                        JobRunner.ExecGate.Wait();
                        try { ir = itype == "host_isolate" ? RunHostIsolate(ipayload) : RunHostIsolateLift(ipayload); }
                        catch (Exception ex) { ir = new JobResult { Success = false, ExitCode = -1, Output = itype + " error: " + ex.Message }; }
                        finally { JobRunner.ExecGate.Release(); }
                        try
                        {
                            new ApiClient(_cfg.PortalUrl, _state.AuthToken).Post("/api/jobs.php", new Dictionary<string, object>
                            { ["job_id"] = jobId, ["status"] = ir.Success ? "done" : "error", ["exit_code"] = ir.ExitCode, ["output"] = ir.Output });
                        }
                        catch (Exception ex)
                        {
                            Log.Warn(itype + " result report failed: "
                                + RuntimeDiagnostics.DescribeException(ex));
                            // i4 (take-five repair): an unreportable isolation must not persist —
                            // bounded confirm, else self-lift (report-or-rollback, design §6.5).
                            if (itype == "host_isolate" && ir.Success)
                            {
                                try { ConfirmIsolationOrLift(); }
                                catch (Exception cex) { Log.Warn("confirm-isolation error: " + cex.Message); }
                            }
                        }
                    });
                    Log.Info($"{type} job {id} started (background thread).");
                    continue;
                }

                Log.Info($"Running job {id} ({type})");

                // Single-flight across BOTH paths (shared with RealtimeClient): a poll job
                // and an RT-pushed job can never run concurrently on this machine.
                JobResult result;
                JobRunner.ExecGate.Wait();
                try { result = JobRunner.Execute(type, payload); }
                finally { JobRunner.ExecGate.Release(); }

                if (id != 0) _state.MarkJobSeen(id);
                _api.Post("/api/jobs.php", new Dictionary<string, object>
                {
                    ["job_id"] = id,
                    ["status"] = result.Success ? "done" : "error",
                    ["exit_code"] = result.ExitCode,
                    ["output"] = result.Output,
                    ["launch"] = result.Launch?.ToWire(),
                });
            }
        }

        /* ---------- governed host isolation (Phase 6.1c i2) ---------- */

        /// <summary>
        /// The management plane, assembled from the agent's OWN configuration — NEVER from a job
        /// payload (design §9). Portal: the configured portal URL. RT: the resolved realtime URL
        /// (only when RT is actually configured/allowed — an unused channel needs no allow entry).
        /// Relay: the RustDesk relay host the portal handed us at enroll (standard relay ports).
        /// </summary>
        private IsolationManager.Endpoint[] ManagementPlaneEndpoints()
        {
            var list = new List<IsolationManager.Endpoint>();
            try
            {
                var p = new Uri(_cfg.PortalUrl);
                if (p.Host.Length > 0)
                    list.Add(new IsolationManager.Endpoint
                    {
                        Key = "portal", Host = p.Host,
                        TcpPorts = new[] { p.IsDefaultPort ? 443 : p.Port },
                    });
            }
            catch { }
            var rt = ResolveRtUrl();
            if (!string.IsNullOrEmpty(rt))
            {
                try
                {
                    var u = new Uri(rt);
                    if (u.Host.Length > 0)
                        list.Add(new IsolationManager.Endpoint
                        {
                            Key = "rt", Host = u.Host,
                            TcpPorts = new[] { u.IsDefaultPort ? 443 : u.Port },
                        });
                }
                catch { }
            }
            var relayManager = SnapshotRustDeskManager(out _);
            var relay = relayManager != null ? (relayManager.RelayHost ?? "") : "";
            if (relay.Length > 0)
            {
                // Defensive: strip a ":port" suffix if the relay string carries one (config
                // writes rendezvous as host:21116; the allowlist wants the bare host).
                var host = relay;
                var colon = relay.IndexOf(':');
                if (colon > 0 && relay.IndexOf(':', colon + 1) < 0) host = relay.Substring(0, colon);
                if (host.Length > 0)
                    list.Add(new IsolationManager.Endpoint
                    {
                        Key = "relay", Host = host,
                        // RustDesk standard service ports: 21115 NAT-type test, 21116 rendezvous
                        // (TCP+UDP), 21117 relay. Hands-on remote access must survive isolation.
                        TcpPorts = new[] { 21115, 21116, 21117 },
                        UdpPorts = new[] { 21116 },
                    });
            }
            return list.ToArray();
        }

        /// <summary>
        /// job_type host_isolate: apply the governed ruleset and record the state honestly.
        /// IsolationManager.Apply does resolve-and-pin → §6.1 self-check → allows + inbound block
        /// → verify → profile default-deny flip (i5) → §6.5 commit check, all-or-nothing; on
        /// refusal/failure NOTHING changed and the result says why. The pre-isolation profile
        /// actions are captured and PERSISTED before the first firewall call, so any crash
        /// mid-apply still has a restorable receipt. Idempotent: re-applying while already
        /// isolated rebuilds the identical group.
        /// </summary>
        private JobResult RunHostIsolate(string payload)
        {
            var reason = IsolationManager.ParseReason(payload);   // audit text ONLY — never instructions
            string receipt;
            bool ok = false;

            // i5 (take-six repair): CAPTURE BEFORE ANYTHING CHANGES, and persist it — the
            // default-deny flip is only ever made against a restorable receipt. No capture →
            // refuse (we never default-deny what we cannot put back, §6.4). A re-apply while
            // already isolated keeps the ORIGINAL capture (the live values are ours).
            var captured = _state.Isolated
                ? IsolationManager.ParseOutboundActions(_state.IsolationCapturedOutbound)
                : IsolationManager.CaptureDefaultOutboundActions();
            if (captured.Count == 0)
            {
                receipt = "REFUSED (§6.4/i5): could not capture the current firewall profile state — "
                        + "the default-deny flip would be unrestorable. ZERO rules written; the host stays fully online.";
                Log.Warn("host_isolate did NOT isolate: " + receipt);
                return new JobResult
                {
                    Success = false, ExitCode = 1,
                    Output = "host_isolate refused/failed — the host was NOT isolated and no firewall state lingers. " + receipt,
                };
            }
            _state.IsolationCapturedOutbound = IsolationManager.SerializeOutboundActions(captured);
            SaveStateQuiet();   // the receipt survives even a kill mid-apply

            // i4 (take-five repair): ARM THE WATCHDOG BEFORE THE FIRST FIREWALL CALL. If anything
            // in the apply wedges, IsolationMaintenance self-lifts at the D1 window even though
            // _state.Isolated was never set — live rules can never outlive their watchdog again.
            _isolationApplyStartedUtc = DateTime.UtcNow;
            BeginIsolationApply();
            try { ok = IsolationManager.Apply(ManagementPlaneEndpoints(), captured, out receipt); }
            catch (Exception ex) { ok = false; receipt = "apply error: " + ex.Message; }
            finally
            {
                if (ok) _state.Isolated = true;
                _isolationApplyInFlight = false;
            }

            if (!ok)
            {
                _state.IsolationCapturedOutbound = "";   // Apply already rolled back + restored
                SaveStateQuiet();
                Log.Warn("host_isolate did NOT isolate: " + receipt);
                return new JobResult
                {
                    Success = false, ExitCode = 1,
                    Output = "host_isolate refused/failed — the host was NOT isolated and no firewall state lingers. " + receipt,
                };
            }

            var now = DateTime.UtcNow.ToString("o");
            _state.IsolationSinceUtc = now;
            _state.IsolationLastPortalContactUtc = now;   // this job itself arrived via the portal
            bool rtUp = false;
            try { rtUp = _rt != null && _rt.IsConnected; } catch { }
            if (rtUp) _state.IsolationLastRtContactUtc = now;
            SaveStateQuiet();
            Log.Warn("HOST ISOLATED (governed job). Reason: " + (reason == "" ? "(none given)" : reason));
            return new JobResult { Success = true, ExitCode = 0, Output = "isolated: " + receipt };
        }

        /// <summary>
        /// job_type host_isolate_lift: delete the group, nothing else — the provable
        /// byte-identical lift (design §4). Idempotent: lifting a non-isolated host is a
        /// truthful no-op (0 removed, 0 residual).
        /// </summary>
        private JobResult RunHostIsolateLift(string payload)
        {
            var reason = IsolationManager.ParseReason(payload);
            string receipt;
            bool ok;
            var captured = IsolationManager.ParseOutboundActions(_state.IsolationCapturedOutbound);
            try { ok = IsolationManager.Remove(out receipt, captured); }
            catch (Exception ex) { ok = false; receipt = "remove error: " + ex.Message; }

            if (!ok)
            {
                Log.Warn("host_isolate_lift FAILED: " + receipt);
                return new JobResult
                {
                    Success = false, ExitCode = 1,
                    Output = "host_isolate_lift failed — isolation state was NOT cleared. " + receipt,
                };
            }

            var wasIsolated = _state.Isolated;
            _state.Isolated = false;
            _state.IsolationSinceUtc = "";
            _state.IsolationCapturedOutbound = "";
            SaveStateQuiet();
            Log.Warn("Host isolation LIFTED (governed job" + (wasIsolated ? "" : "; was not isolated") + "). Reason: " + (reason == "" ? "(none given)" : reason));
            return new JobResult { Success = true, ExitCode = 0, Output = "lifted: " + receipt };
        }

        /// <summary>
        /// The while-isolated maintenance cadence, run EVERY loop iteration — including the
        /// iterations where the heartbeat failed, because that is exactly the dead-man case.
        /// Order is deliberate: record contacts → dead-man (self-reversal only ever REDUCES
        /// control, design §6.2) → external-removal watch → D4 re-resolve. The ONLY agent-
        /// initiated firewall change in existence happens here, and it is a lift.
        /// </summary>
        private void IsolationMaintenance(bool portalContactThisCycle)
        {
            if (!_state.Isolated)
            {
                // i4 (take-five repair) — the two not-isolated failure modes, both fail OPEN
                // (connectivity beats containment when state and reality disagree):
                //
                // (a) WEDGED APPLY: an apply in flight older than the D1 window. The rules may
                //     be live with no persisted state behind them — self-lift and report.
                if (_isolationApplyInFlight
                    && DateTime.UtcNow - _isolationApplyStartedUtc >= TimeSpan.FromMinutes(IsolationManager.DeadManWindowMinutes))
                {
                    string wreceipt;
                    var wcaptured = IsolationManager.ParseOutboundActions(_state.IsolationCapturedOutbound);
                    try { IsolationManager.Remove(out wreceipt, wcaptured); }
                    catch (Exception ex) { wreceipt = "remove error: " + ex.Message; }
                    _isolationApplyInFlight = false;
                    _state.IsolationCapturedOutbound = "";
                    _state.IsolationEvent = "self_lift_apply_wedged";
                    SaveStateQuiet();
                    Log.Warn("Isolation apply WEDGED past the " + IsolationManager.DeadManWindowMinutes
                           + "-minute window; self-lift (" + wreceipt + "). Reporting self_lift_apply_wedged.");
                    PushHeartbeatQuiet();
                    return;
                }
                //
                // (b) ORPHANED STATE: the group exists but no state and no apply says it should
                //     (crash/kill mid-apply, state wipe, tamper-by-creation) — OR a captured
                //     profile flip lingers with no isolation behind it (i5: a kill between the
                //     flip and the state write leaves profiles default-denied with no rules).
                //     Swept at startup and on a slow cadence; two agreeing sightings required
                //     for the rules because GroupPresent answers TRUE on a COM hiccup (right
                //     for the tamper watch, wrong for fail-open removal).
                var onow = DateTime.UtcNow;
                if ((onow - _lastOrphanCheck).TotalMinutes >= IsolationManager.OrphanCheckMinutes)
                {
                    _lastOrphanCheck = onow;
                    if (!_isolationApplyInFlight
                        && (OrphanedRulesPresent() || _state.IsolationCapturedOutbound.Length > 0))
                    {
                        string oreceipt;
                        var ocaptured = IsolationManager.ParseOutboundActions(_state.IsolationCapturedOutbound);
                        try { IsolationManager.Remove(out oreceipt, ocaptured); }
                        catch (Exception ex) { oreceipt = "remove error: " + ex.Message; }
                        _state.IsolationCapturedOutbound = "";
                        _state.IsolationEvent = "self_lift_orphan_rules";
                        SaveStateQuiet();
                        Log.Warn("Orphaned isolation state found with NO matching isolation (crash/tamper). Removed fail-open ("
                               + oreceipt + "). Reporting self_lift_orphan_rules.");
                        PushHeartbeatQuiet();
                    }
                }
                return;
            }
            var now = DateTime.UtcNow;

            // Contact ledger (D1 clock inputs), persisted.
            bool ledgerChanged = false;
            if (portalContactThisCycle)
            {
                _state.IsolationLastPortalContactUtc = now.ToString("o");
                ledgerChanged = true;
            }
            try
            {
                if (_rt != null && _rt.IsConnected)
                {
                    _state.IsolationLastRtContactUtc = now.ToString("o");
                    ledgerChanged = true;
                }
            }
            catch { }

            // §6.2 DEAD-MAN (D1, ruled 15 minutes): neither portal nor RT reachable for the full
            // continuous window → SELF-LIFT and report the transition on the next contact (or
            // immediately, if the lift restored the channel). Checked before everything else.
            if (IsolationManager.DeadManDue(_state.IsolationLastPortalContactUtc,
                                            _state.IsolationLastRtContactUtc,
                                            _state.IsolationSinceUtc, now))
            {
                string receipt;
                var dcaptured = IsolationManager.ParseOutboundActions(_state.IsolationCapturedOutbound);
                try { IsolationManager.Remove(out receipt, dcaptured); }
                catch (Exception ex) { receipt = "remove error: " + ex.Message; }
                _state.Isolated = false;
                _state.IsolationSinceUtc = "";
                _state.IsolationCapturedOutbound = "";
                _state.IsolationEvent = "self_lift_deadman";
                SaveStateQuiet();
                Log.Warn("Isolation DEAD-MAN self-lift: " + IsolationManager.DeadManWindowMinutes
                       + " continuous minutes without portal/RT contact (" + receipt + "). Reporting self_lift_deadman.");
                PushHeartbeatQuiet();   // deliver isolated=0 + the event now, if the lift restored the channel
                return;
            }

            if ((now - _lastIsoReconcile).TotalMinutes >= IsolationManager.ReResolveMinutes)
            {
                _lastIsoReconcile = now;

                // External-removal watch (design §6.3 / §2.3): state says isolated but the group
                // is GONE without a portal lift job → break-glass or tamper. A COM hiccup answers
                // "present" inside GroupPresent, so a flaky firewall API never fabricates this.
                // i5: restore the captured profile defaults too — break-glass deletes rules, and
                // without this the host would stay default-denied behind an empty group.
                if (!IsolationManager.GroupPresent())
                {
                    var xcaptured = IsolationManager.ParseOutboundActions(_state.IsolationCapturedOutbound);
                    if (xcaptured.Count > 0)
                    {
                        string xreceipt;
                        try { IsolationManager.Remove(out xreceipt, xcaptured); }
                        catch (Exception ex) { Log.Warn("External-lift profile restore error: " + ex.Message); }
                    }
                    _state.Isolated = false;
                    _state.IsolationSinceUtc = "";
                    _state.IsolationCapturedOutbound = "";
                    _state.IsolationEvent = "lift_external";
                    SaveStateQuiet();
                    Log.Warn("Isolation rules are GONE while state said isolated (break-glass/tamper). Reporting lift_external.");
                    PushHeartbeatQuiet();
                    return;
                }

                // D4: re-resolve the management plane; rewrite allow entries ONLY when an
                // answer moved. Failures keep the current pins (logged, never fatal).
                string note;
                bool moved;
                try { moved = IsolationManager.Reconcile(ManagementPlaneEndpoints(), out note); }
                catch (Exception ex) { moved = false; note = "error: " + ex.Message; }
                if (note.StartsWith("error", StringComparison.OrdinalIgnoreCase))
                    Log.Warn("Isolation re-resolve failed (current pins stay in force): " + note);
                else if (moved)
                    Log.Info("Isolation allowlist re-pinned (D4): " + note);
            }

            if (ledgerChanged) SaveStateQuiet();
        }

        /// <summary>
        /// Fail-open orphan detector (i4): GroupPresent answers TRUE on a COM hiccup by design
        /// (a flaky firewall API must never fabricate a tamper signal) — but for fail-OPEN
        /// removal that bias is wrong, so require two agreeing sightings a few seconds apart.
        /// </summary>
        private bool OrphanedRulesPresent()
        {
            if (!IsolationManager.GroupPresent()) return false;
            Thread.Sleep(TimeSpan.FromSeconds(3));
            return IsolationManager.GroupPresent();
        }

        /// <summary>
        /// REPORT-OR-ROLLBACK (i4 take-five repair): a host_isolate apply succeeded but the
        /// receipt could not reach the portal. Give the channel one bounded chance (15 s + one
        /// heartbeat); if the portal is still unreachable the isolation ROLLS ITSELF BACK — a
        /// host we cannot talk to is never left isolated (the D1 philosophy, applied to the
        /// commit boundary). The apply's own §6.5 post-write probes make this rare; this is the
        /// end-to-end backstop for "probes passed but the real channel is dead". Runs on the
        /// IsolationOp background thread; bounded at well under the D1 window.
        /// </summary>
        private void ConfirmIsolationOrLift()
        {
            if (!_state.Isolated) return;
            Thread.Sleep(TimeSpan.FromSeconds(15));
            try { Heartbeat(); return; }   // the channel is alive: keep isolation; the receipt rides a later contact
            catch { }
            string receipt;
            var captured = IsolationManager.ParseOutboundActions(_state.IsolationCapturedOutbound);
            try { IsolationManager.Remove(out receipt, captured); }
            catch (Exception ex) { receipt = "remove error: " + ex.Message; }
            _state.Isolated = false;
            _state.IsolationSinceUtc = "";
            _state.IsolationCapturedOutbound = "";
            _state.IsolationEvent = "self_lift_unreportable";
            SaveStateQuiet();
            Log.Warn("Isolation SELF-LIFT (unreportable): the portal stayed unreachable after a successful apply ("
                   + receipt + "). Reporting self_lift_unreportable.");
            PushHeartbeatQuiet();
        }

        private void SendInventory()
        {
            try
            {
                _api.Post("/api/inventory.php", Inventory.Collect());
                _lastInventory = DateTime.UtcNow;
                Log.Info("Inventory uploaded.");
            }
            catch (Exception ex)
            {
                Log.Warn("Inventory upload failed: " + RuntimeDiagnostics.DescribeException(ex));
            }
        }

        private void StartPatchScan()
        {
            if (_patchScanBusy) return;
            _patchScanBusy = true;
            _state.PatchLastScanAtUtc = DateTime.UtcNow.ToString("o");
            SaveStateQuiet();
            BackgroundWork.Start("PatchScan", () =>
            {
                JobRunner.ExecGate.Wait();
                try
                {
                    var result = PatchManager.ScanAndReport();
                    if (result.Success) Log.Info(result.Output);
                    else Log.Warn(result.Output);
                }
                catch (Exception ex) { Log.Warn("Patch scan/report failed: " + ex.Message); }
                finally { JobRunner.ExecGate.Release(); _patchScanBusy = false; }
            });
        }

        private void StartWingetScan()
        {
            if (_wingetScanBusy) return;
            _wingetScanBusy = true;
            _state.WingetLastScanAtUtc = DateTime.UtcNow.ToString("o");
            SaveStateQuiet();
            BackgroundWork.Start("WingetScan", () =>
            {
                JobRunner.ExecGate.Wait();
                try
                {
                    var result = WingetManager.ScanAndReport();
                    if (result.Success) Log.Info(result.Output);
                    else Log.Warn(result.Output);
                }
                catch (Exception ex) { Log.Warn("winget scan/report failed: " + ex.Message); }
                finally { JobRunner.ExecGate.Release(); _wingetScanBusy = false; }
            });
        }

        /// <summary>
        /// job_type bitdefender_install: exchange the one-shot ticket for the private installation
        /// link, prove the downloaded file, run it silently, and report a bounded outcome.
        ///
        /// The link is held in one local variable for the length of one download and is never
        /// logged, never written to state, and never placed in the job result. Every string this
        /// method reports is a code from the closed vocabulary the portal accepts.
        ///
        /// This method cannot succeed a deployment. The portal decides that from GravityZone's own
        /// evidence; the best outcome reportable here is "the installer ran and exited cleanly".
        /// </summary>
        private JobResult RunBitdefenderInstall(int jobId, string payload)
        {
            var plan = BitdefenderInstaller.ParsePayload(payload);
            if (plan == null)
                return BitdefenderOutcome(jobId, "unknown_error", null, false, "Invalid bitdefender_install payload.");

            // Idempotent by design: an endpoint that already runs Bitdefender is reported, never
            // reinstalled over. This is checked on the machine itself, not inferred from the portal.
            string installedVersion;
            if (BitdefenderInstaller.DetectInstalled(out installedVersion))
            {
                return BitdefenderOutcome(jobId, "already_installed", null, false,
                    "Bitdefender Endpoint Security Tools is already installed; nothing was changed.");
            }

            var competing = SecurityProductPreflight.Detect();
            Log.Info("Bitdefender preflight: " + SecurityProductPreflight.Describe(competing));

            var scratch = BitdefenderInstaller.ScratchDirectory(plan.DeploymentId);
            try
            {
                System.IO.Directory.CreateDirectory(scratch);

                string link = FetchBitdefenderLink(() => FetchBitdefenderLink(jobId, plan.Ticket),
                    stage => ReportBitdefenderStage(jobId, stage));
                if (string.IsNullOrEmpty(link))
                    return BitdefenderOutcome(jobId, "link_unavailable", null, false,
                        "The portal did not provide an authorized installation link.");

                // The downloader stub identifies its package from its own file name; it is kept
                // exactly (validated shape, decoded once, no separators) and never logged.
                string installerFileName = BitdefenderInstaller.InstallerFileName(link);
                if (installerFileName == null)
                    return BitdefenderOutcome(jobId, "link_unavailable", null, false,
                        "The installation link did not name a GravityZone downloader package.");
                string installerPath = System.IO.Path.Combine(scratch, installerFileName);

                string downloadOutcome;
                bool downloaded = BitdefenderInstaller.Download(link, installerPath, out downloadOutcome);
                link = null; // the link's job is done; drop the only reference immediately
                if (!downloaded)
                    return BitdefenderOutcome(jobId, downloadOutcome, null, false, "The installer could not be downloaded.");

                // Authenticode chain AND Bitdefender publisher. Neither alone is sufficient.
                var trust = BitdefenderInstallerTrust.Verify(installerPath);
                if (!trust.Success)
                {
                    Log.Warn("Bitdefender installer refused — " + trust.SafeSummary());
                    return BitdefenderOutcome(jobId, trust.OutcomeCode, null, false,
                        "The downloaded installer failed verification and was not run. " + trust.SafeSummary());
                }
                ReportBitdefenderStage(jobId, "verified");

                ReportBitdefenderStage(jobId, "installing");
                int exitCode = BitdefenderInstaller.RunSilently(installerPath);
                bool rebootPending = BitdefenderInstaller.RebootPending();
                var outcome = BitdefenderInstaller.ClassifyExit(exitCode, rebootPending);
                return BitdefenderOutcome(jobId, outcome, exitCode, rebootPending,
                    BitdefenderInstaller.Describe(trust, exitCode, rebootPending));
            }
            finally
            {
                BitdefenderInstaller.Cleanup(scratch);
            }
        }

        // Exchange the ticket before reporting the download stage.
        internal static string FetchBitdefenderLink(Func<string> fetch, Action<string> report)
        {
            var link = fetch();
            if (!string.IsNullOrEmpty(link)) report("downloading");
            return link;
        }

        /// <summary>Exchange the one-shot ticket for the private link. Returns null on any refusal.</summary>
        private string FetchBitdefenderLink(int jobId, string ticket)
        {
            try
            {
                var response = _api.Post("/api/bd_install.php", new Dictionary<string, object>
                {
                    ["job_id"] = jobId,
                    ["action"] = "link",
                    ["ticket"] = ticket,
                });
                if (!IsOk(response)) return null;
                var link = Str(response, "installation_link");
                return BitdefenderInstaller.IsAllowedInstallerUrl(link) ? link : null;
            }
            catch (Exception ex)
            {
                // The exception message can echo the request URI, so only its type is reported.
                Log.Warn("Bitdefender link exchange failed: " + RuntimeDiagnostics.SafeToken(ex.GetType().Name, 80));
                return null;
            }
        }

        /// <summary>Report an intermediate stage. Best-effort: progress reporting never fails a job.</summary>
        private void ReportBitdefenderStage(int jobId, string stage)
        {
            try
            {
                _api.Post("/api/bd_install.php", new Dictionary<string, object>
                {
                    ["job_id"] = jobId,
                    ["action"] = "progress",
                    ["stage"] = stage,
                    ["outcome"] = "ok",
                });
            }
            catch { /* the terminal outcome is what the ledger needs; a missed stage is cosmetic */ }
        }

        /// <summary>Report the terminal outcome to the ledger and build the job result.</summary>
        private JobResult BitdefenderOutcome(int jobId, string outcome, int? exitCode, bool rebootPending, string message)
        {
            var code = BitdefenderInstaller.ClassifyOutcomeCode(outcome);
            try
            {
                var body = new Dictionary<string, object>
                {
                    ["job_id"] = jobId,
                    ["action"] = "progress",
                    ["outcome"] = code,
                };
                if (exitCode.HasValue) body["exit_code"] = exitCode.Value;
                body["reboot_pending"] = rebootPending;
                _api.Post("/api/bd_install.php", body);
            }
            catch { /* the job result below still carries the outcome; the portal reconciles */ }

            bool clean = code == "ok" || code == "already_installed" || code == "reboot_required";
            return new JobResult
            {
                Success = clean,
                ExitCode = exitCode ?? (clean ? 0 : 1),
                // Deliberately NOT a success claim: the portal confirms protection from GravityZone.
                Output = "outcome=" + code + " — " + message,
            };
        }

        private void CompletePolledJob(int jobId, JobResult result, string operation)
        {
            var pending = new PendingResult
            {
                JobId = jobId,
                Status = result.Success ? "done" : "error",
                ExitCode = result.ExitCode,
                Output = result.Output ?? "",
                ProducedTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            };
            _state.EnqueueResult(pending);
            if (TryWriteResultViaRest(pending)) _state.RemoveResult(jobId);
            else Log.Warn(operation + " result is saved locally and will be retried.");
        }

        private bool TryWriteResultViaRest(PendingResult result)
        {
            try
            {
                new ApiClient(_cfg.PortalUrl, _state.AuthToken).Post("/api/jobs.php", new Dictionary<string, object>
                {
                    ["job_id"] = result.JobId,
                    ["status"] = result.Status,
                    ["exit_code"] = result.ExitCode,
                    ["output"] = result.Output ?? "",
                    ["launch"] = result.Launch?.ToWire(),
                });
                return true;
            }
            catch (ApiException ex)
            {
                if (ex.StatusCode >= 400 && ex.StatusCode < 500 && ex.StatusCode != 401) return true;
                Log.Warn("REST job result delivery failed: "
                    + RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
            catch (Exception ex)
            {
                Log.Warn("REST job result delivery failed: "
                    + RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
        }

        private void DrainResultOutboxViaRest()
        {
            foreach (var result in _state.SnapshotOutbox())
                if (TryWriteResultViaRest(result)) _state.RemoveResult(result.JobId);
        }

        public static bool PeriodicScanDue(string lastAtUtc, int intervalHours, DateTime nowUtc)
        {
            if (!DateTime.TryParse(lastAtUtc, null,
                    System.Globalization.DateTimeStyles.RoundtripKind, out var last)) return true;
            return (nowUtc.ToUniversalTime() - last.ToUniversalTime()).TotalHours >= Math.Max(1, intervalHours);
        }

        /// <summary>True when the periodic LAN scan is due (absent/unparseable marker =&gt; due now).</summary>
        private bool LanScanDue()
        {
            DateTime last;
            if (!DateTime.TryParse(_state.LanLastScanAtUtc, null,
                    System.Globalization.DateTimeStyles.RoundtripKind, out last))
                last = DateTime.MinValue;
            return (DateTime.UtcNow - last).TotalHours >= _lanIntervalHours;
        }

        /// <summary>
        /// Kick the periodic LAN sweep on a background thread (RustDesk-setup model): the
        /// marker is stamped BEFORE the thread starts so a crash mid-scan can't retrigger
        /// a sweep every heartbeat, and _lanScanBusy makes overlapping sweeps impossible.
        /// </summary>
        private void StartLanScan()
        {
            if (_lanScanBusy) return;
            _lanScanBusy = true;
            _state.LanLastScanAtUtc = DateTime.UtcNow.ToString("o");
            SaveStateQuiet();
            BackgroundWork.Start("LanScan", () =>
            {
                try { LanScanner.ScanAndReport(false); }
                catch (Exception ex) { Log.Warn("LAN scan/report failed: " + ex.Message); }
                finally { _lanScanBusy = false; }
            });
        }

        /// <summary>
        /// Ensure RustDesk is installed, pointed at our relay, and has a VERIFIED unattended
        /// password. Runs on a background thread (install + service waits can take minutes —
        /// the heartbeat loop must keep breathing) and retries with persisted bounded backoff
        /// until the whole chain succeeds. Ordering is strict: install → relay config → service ready
        /// → generate → apply → verify → current ID read-back → only then report "ok". A
        /// retryable failure persists canonical "degraded" status. A password is retained only
        /// after its own apply verification; relay/key/ID values never enter status detail.
        /// Idempotent: once a password is applied (or grandfathered "legacy"), routine setup
        /// re-runs — service restarts, re-enrolls, agent upgrades — never touch it again;
        /// only the explicit Repair job rotates credentials.
        /// </summary>
        private void TrySetupRustDesk(DateTime nowUtc)
        {
            RustDeskManager rust;
            long generation;
            lock (_rustManagerGate)
            {
                if (_rust == null || _rustSetupBusy) return;
                if (_rustConfigured && nowUtc < _nextRustDeskRevalidationAtUtc) return;
                if (!_rustConfigured && !_state.ShouldAttemptRustDeskProvision(nowUtc)) return;
                if (_rustConfigured)
                {
                    // Expire the cached proof BEFORE queuing live probes. The heartbeat that
                    // just scheduled this pass may have used the prior receipt once, but a
                    // slow/hung optional pass can never stamp it as current forever.
                    var prior = Volatile.Read(ref _rustSnapshot)
                        ?? RustDeskRuntimeSnapshot.Unavailable();
                    Volatile.Write(ref _rustSnapshot, new RustDeskRuntimeSnapshot
                    {
                        Installed = prior.Installed,
                        ExePath = "",
                        DeviceId = "",
                        Version = prior.Version ?? "",
                        ServiceState = "revalidating",
                        ConfigWarnings = new List<string>(),
                    });
                }
                _rustSetupBusy = true;
                rust = _rust;
                generation = _rustManagerGeneration;
            }
            RuntimeDiagnostics.Phase("rustdesk_provisioning_queued");
            try
            {
                BackgroundWork.Start("RustDeskSetup",
                    () =>
                    {
                        if (_runtimeTestHooks == null && !rust.IsInstalled && !FleetInstaller.WaitForCommit(_stop))
                        {
                            RuntimeDiagnostics.Phase("rustdesk_waiting_for_core_commit");
                            return;
                        }
                        string detail;
                        var ok = SetupRustDeskCore(rust, generation, out detail);
                        if (!IsCurrentRustDeskManager(rust, generation))
                        {
                            RuntimeDiagnostics.Phase("rustdesk_provisioning_stale_result_ignored");
                            return;
                        }
                        if (ok)
                        {
                            MarkRustConfigured(rust, generation);
                            RecordRustDeskProvisionSuccess(detail);
                        }
                        else if (detail == "execution_gate_cancelled_service_stopping")
                            RuntimeDiagnostics.Phase("rustdesk_provisioning_cancelled_service_stopping");
                        else
                        {
                            ClearRustConfigured(rust, generation);
                            RecordRustDeskProvisionFailure(detail);
                        }
                    },
                    ex =>
                    {
                        if (IsCurrentRustDeskManager(rust, generation))
                        {
                            ClearRustConfigured(rust, generation);
                            RecordRustDeskProvisionFailure(
                                "setup_exception " + RuntimeDiagnostics.DescribeException(ex));
                        }
                        else
                            RuntimeDiagnostics.Phase("rustdesk_provisioning_stale_exception_ignored");
                    },
                    () =>
                    {
                        try { RefreshRustDeskSnapshot(rust, generation); } catch { }
                        lock (_rustManagerGate) _rustSetupBusy = false;
                        var finished = _runtimeTestHooks?.RustDeskProvisioningFinished;
                        if (finished != null)
                        {
                            try { finished(); }
                            catch (Exception ex)
                            {
                                RuntimeDiagnostics.Phase("rustdesk_test_completion_hook_failed",
                                    RuntimeDiagnostics.DescribeException(ex));
                            }
                        }
                    });
            }
            catch (Exception ex)
            {
                lock (_rustManagerGate) _rustSetupBusy = false;
                if (IsCurrentRustDeskManager(rust, generation))
                {
                    ClearRustConfigured(rust, generation);
                    RecordRustDeskProvisionFailure(
                        "queue_exception " + RuntimeDiagnostics.DescribeException(ex));
                }
            }
        }

        private bool SetupRustDeskCore(RustDeskManager rust, long generation,
            out string outcomeDetail)
        {
            outcomeDetail = "unknown";
            // Single-flight with every other RustDesk/job operation: without the gate, a
            // A scheduled setup retry could run --password (or restart the RustDesk service)
            // concurrently with a repair/update job and each would satisfy the other's
            // verification — persisting a password that is NOT the endpoint's final one.
            var gateAcquired = BackgroundWork.TryAcquire(JobRunner.ExecGate, _stop,
                TimeSpan.FromMinutes(2));
            if (!gateAcquired)
            {
                outcomeDetail = _stop.WaitOne(0)
                    ? "execution_gate_cancelled_service_stopping"
                    : "execution_gate_timeout";
                RuntimeDiagnostics.Phase("rustdesk_execution_gate_unavailable",
                    "outcome=" + outcomeDetail);
                return false;
            }
            try
            {
                if (!IsCurrentRustDeskManager(rust, generation))
                {
                    outcomeDetail = "manager_generation_superseded_before_execution";
                    return false;
                }
                var testSetup = _runtimeTestHooks?.RustDeskSetup;
                if (testSetup != null)
                {
                    var testResult = testSetup();
                    outcomeDetail = string.IsNullOrEmpty(testResult.Value)
                        ? "test_setup_no_detail" : testResult.Value;
                    return testResult.Key;
                }
                var state = _state;
                bool existing = rust.IsInstalled;
                // A pending first setup belongs to our installer. Never use that marker
                // to override an existing password or an explicit repair requirement.
                bool CanConfigure() => state.HasVerifiedRustDeskCredential()
                    || ((state.RustDeskFirstConfiguration || state.RustDeskInstallUnconfirmed)
                        && string.IsNullOrEmpty(state.RustDeskPassword) && !state.RustDeskCredentialNeedsExplicitRepair());
                if (!existing && (state.RustDeskInstallUnconfirmed || state.RustDeskFirstConfiguration))
                {
                    outcomeDetail = "installer_unconfirmed_repair_required";
                    return false;
                }
                rust.CanInstall = () => !_stop.WaitOne(0) && _coreHealthy && state == _state && state.IsEnrolled
                    && IsCurrentRustDeskManager(rust, generation);
                rust.BeforePackageLaunch = () =>
                {
                    if (existing || rust.IsInstalled) return; // A service repair never claims a fresh install.
                    state.RustDeskInstallUnconfirmed = true;
                    state.Save();
                    RuntimeDiagnostics.Phase("rustdesk_package_installing");
                };
                var funnel = _installFunnel;
                var installStarted = funnel == null ? null : System.Diagnostics.Stopwatch.StartNew();
                bool installed = false;
                try
                {
                    // This may start a stopped service, as it always did. It never installs over an existing one.
                    if (!rust.EnsureInstalled())
                    {
                        // Retry a definite non-start or bad exit on the ordinary backoff.
                        // Silence after launch is not evidence that it is safe to run again.
                        var code = rust.LastInstallResult?.OutcomeCode;
                        if (state.RustDeskInstallUnconfirmed && (code == "launch_failed"
                            || code == "launch_denied_or_failed" || code == "installer_bad_exit"))
                        {
                            state.RustDeskInstallUnconfirmed = false;
                            state.Save();
                        }
                        // Without a known password the read-only check below still reports the reason.
                        if (!existing || CanConfigure())
                        {
                            outcomeDetail = state.RustDeskInstallUnconfirmed ? "installer_unconfirmed_repair_required"
                                : rust.LastInstallResult == null ? "install_failed" : rust.LastInstallResult.SafeSummary();
                            return false;
                        }
                    }
                    else installed = true;
                }
                finally
                {
                    if (funnel != null)
                    {
                        var result = rust.LastInstallResult;
                        var deferred = result?.Process?.TimedOut == true || result?.OutcomeCode == "active_or_unknown_session_deferred_installer";
                        funnel.RustDesk(installed ? "completed" : deferred ? "pending" : "failed",
                            result?.Process?.ExitCode ?? (installed ? 0 : -1), installStarted.ElapsedMilliseconds);
                    }
                }
                if (state.RustDeskInstallUnconfirmed)
                {
                    state.RustDeskInstallUnconfirmed = false;
                    state.RustDeskFirstConfiguration = string.IsNullOrEmpty(state.RustDeskPassword)
                        && !state.RustDeskCredentialNeedsExplicitRepair();
                    state.Save();
                }
                if (!IsCurrentRustDeskManager(rust, generation) || state != _state) return false;
                if (!CanConfigure())
                {
                    // Keep the review reason even when relay verification fails first.
                    var current = rust.ReadExistingRelay();
                    var verified = rust.VerifyProvisioningReadiness(current, credentialReady: false, recoverMissingId: false);
                    var review = state.RustDeskProvisionStatus == AgentState.RustDeskProvisionLegacyStatus
                        ? LegacyPasswordReview : "unmanaged_password_unknown ";
                    outcomeDetail = review + verified.SafeSummary();
                    return false;
                }
                // Verified clients share the session-aware relay repair with first setup.
                if (state.RustDeskFirstConfiguration) RuntimeDiagnostics.Phase("rustdesk_package_configuring");
                var relay = rust.ApplyRelayConfig();
                if (relay == null || !relay.Success)
                {
                    outcomeDetail = relay == null
                        ? "relay_apply_returned_no_result"
                        : relay.SafeSummary();
                    return false;
                }

                // Already provisioned (or grandfathered from a pre-1.6.0 agent): the password
                // is NEVER touched here — that is the no-rotation guarantee for
                // check-ins/restarts/upgrades. Full success still requires a CURRENT readable
                // device ID after relay/service verification. The manager makes at most one
                // bounded, session-safe service restart when an otherwise-ready client has no ID.
                if (_state.RustDeskCredentialNeedsExplicitRepair())
                {
                    // A pre-verification credential is intentionally retained, but it is not
                    // proof. Routine background work must neither rotate it nor promote it to
                    // ok; an explicit credential Repair is the only authorized transition.
                    var legacyReadiness = rust.VerifyProvisioningReadiness(
                        relay, credentialReady: false);
                    outcomeDetail = legacyReadiness == null
                        ? "credential_requires_explicit_repair readiness_returned_no_result"
                        : legacyReadiness.SafeSummary();
                    return false;
                }

                if (_state.HasVerifiedRustDeskCredential())
                {
                    var readiness = rust.VerifyProvisioningReadiness(relay, credentialReady: true);
                    if (readiness == null || !readiness.Success)
                    {
                        outcomeDetail = readiness == null
                            ? "provisioning_readiness_returned_no_result"
                            : readiness.SafeSummary();
                        return false;
                    }
                    outcomeDetail = readiness.SafeSummary();
                    return true;
                }

                var pw = RustDeskManager.GeneratePassword();
                // Crash marker: if we die between the daemon taking the password and the
                // success Save below, NormalizeLoaded sees "applying" and re-provisions
                // instead of trusting a possibly-stale credential.
                string intentFailure;
                if (!TryPersistRustDeskPasswordApplyIntent(
                        explicitRepair: false, out intentFailure))
                {
                    outcomeDetail = intentFailure;
                    return false;
                }

                string detail;
                if (rust.TryApplyPassword(pw, out detail))
                {
                    // The credential itself is now verified. Persist it even if the final ID
                    // gate is temporarily degraded so retries never rotate a working password.
                    _state.RustDeskFirstConfiguration = false;
                    _state.RustDeskPassword = pw;
                    _state.RustDeskPasswordApplied = true;
                    var readiness = rust.VerifyProvisioningReadiness(relay, credentialReady: true);
                    if (readiness == null || !readiness.Success)
                    {
                        outcomeDetail = readiness == null
                            ? "provisioning_readiness_returned_no_result"
                            : readiness.SafeSummary();
                        _state.RustDeskProvisionStatus = AgentState.RustDeskProvisionDegradedStatus;
                        _state.RustDeskProvisionDetail = outcomeDetail;
                        _state.RustDeskProvisionAtUtc = DateTime.UtcNow.ToString("o");
                        _state.Save();
                        return false;
                    }
                    _state.RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus;
                    _state.RustDeskProvisionDetail = readiness.SafeSummary();
                    _state.RustDeskProvisionAtUtc = DateTime.UtcNow.ToString("o");
                    _state.Save();
                    Log.Info("RustDesk is ready for remote support; local gates and private-server reachability are verified.");
                    outcomeDetail = readiness.SafeSummary();
                    return true;
                }
                else
                {
                    var applyResult = rust.LastPasswordApplyResult;
                    _state.RustDeskPasswordApplied = false;
                    _state.RustDeskProvisionStatus = applyResult != null
                            && applyResult.MutationMayHaveOccurred
                        ? AgentState.RustDeskProvisionRepairRequiredStatus
                        : AgentState.RustDeskProvisionDegradedStatus;
                    _state.RustDeskProvisionDetail = detail;
                    _state.RustDeskProvisionAtUtc = DateTime.UtcNow.ToString("o");
                    _state.Save();   // password NOT persisted, NOT reported
                    outcomeDetail = detail;
                    return false;
                }
            }
            finally { JobRunner.ExecGate.Release(); }
        }

        private void RecordRustDeskProvisionSuccess(string detail)
        {
            _state.ResetRustDeskProvisionBackoff();
            if (_state.RustDeskProvisionStatus != AgentState.RustDeskProvisionOkStatus
                && _state.HasVerifiedRustDeskCredential())
                _state.RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus;
            _state.RustDeskProvisionDetail = string.IsNullOrEmpty(detail) ? "ready" : detail;
            _state.RustDeskProvisionAtUtc = DateTime.UtcNow.ToString("o");
            SaveStateQuiet();
            RuntimeDiagnostics.Phase("rustdesk_provisioning_succeeded");
        }

        private void RecordRustDeskProvisionFailure(string detail)
        {
            var delay = _state.ApplyRustDeskProvisionFailure(DateTime.UtcNow);
            // "legacy" is a distinct, known-unverified credential state rather than a
            // verified credential that temporarily degraded. Preserve that sentinel so a
            // routine retry can never fall through to generating/rotating a password.
            if (!_state.RustDeskCredentialNeedsExplicitRepair())
                _state.RustDeskProvisionStatus = AgentState.RustDeskProvisionDegradedStatus;
            _state.RustDeskProvisionDetail = string.IsNullOrEmpty(detail) ? "optional provisioning failed" : detail;
            _state.RustDeskProvisionAtUtc = DateTime.UtcNow.ToString("o");
            SaveStateQuiet();
            RuntimeDiagnostics.Phase("rustdesk_provisioning_failed",
                "retry_seconds=" + (long)delay.TotalSeconds
                + " failures=" + _state.RustDeskProvisionFailureCount);
            Log.Warn("RustDesk remote support is degraded; core Milepost telemetry remains active. "
                + "Retry is scheduled with bounded backoff.");
        }

        /// <summary>
        /// Mark setup complete ONLY when this run's manager is still the live one — a
        /// re-enroll may have swapped _rust (new relay settings) mid-run, and setting the
        /// flag then would permanently skip applying the new configuration.
        /// </summary>
        private void MarkRustConfigured(RustDeskManager rust, long generation)
        {
            var nextValidation = RuntimeUtcNow().Add(RustDeskRevalidationInterval);
            lock (_rustManagerGate)
            {
                if (CanCommitRustDeskManagerGeneration(_rustManagerGeneration, generation,
                        ReferenceEquals(rust, _rust)))
                {
                    _rustConfigured = true;
                    _nextRustDeskRevalidationAtUtc = nextValidation;
                }
            }
        }

        private void ClearRustConfigured(RustDeskManager rust, long generation)
        {
            lock (_rustManagerGate)
            {
                if (CanCommitRustDeskManagerGeneration(_rustManagerGeneration, generation,
                        ReferenceEquals(rust, _rust)))
                {
                    _rustConfigured = false;
                    _nextRustDeskRevalidationAtUtc = DateTime.MinValue;
                }
            }
        }

        /// <summary>
        /// Persist the pre-mutation password receipt. This write is deliberately NOT best-effort:
        /// without it, a power/process loss after --password could reboot into disk state that
        /// still reports the old credential as verified. Every in-memory field is restored when
        /// the durable marker cannot be written, and callers must abort before touching RustDesk.
        /// </summary>
        private bool TryPersistRustDeskPasswordApplyIntent(
            bool explicitRepair, out string failureDetail)
        {
            failureDetail = "";
            var priorPassword = _state.RustDeskPassword;
            var priorApplied = _state.RustDeskPasswordApplied;
            var priorStatus = _state.RustDeskProvisionStatus;
            var priorDetail = _state.RustDeskProvisionDetail;
            var priorAt = _state.RustDeskProvisionAtUtc;
            _state.RustDeskProvisionStatus = explicitRepair
                ? AgentState.RustDeskProvisionRepairApplyingStatus
                : "applying";
            _state.RustDeskProvisionDetail = "password apply intent persisted before endpoint mutation";
            _state.RustDeskProvisionAtUtc = DateTime.UtcNow.ToString("o");
            try
            {
                // Save twice intentionally. Save() atomically replaces the primary while
                // retaining the former primary as state.json.bak; the second committed write
                // makes BOTH recovery candidates carry "applying". Otherwise a corrupt primary
                // after endpoint mutation could fall back to an old verified credential.
                _state.Save();
                _state.Save();
                RuntimeDiagnostics.Phase("rustdesk_password_apply_intent_persisted");
                return true;
            }
            catch (Exception ex)
            {
                _state.RustDeskPassword = priorPassword;
                _state.RustDeskPasswordApplied = priorApplied;
                _state.RustDeskProvisionStatus = priorStatus;
                _state.RustDeskProvisionDetail = priorDetail;
                _state.RustDeskProvisionAtUtc = priorAt;
                failureDetail = "password_apply_intent_persist_failed "
                    + RuntimeDiagnostics.DescribeException(ex);
                RuntimeDiagnostics.Phase("rustdesk_password_apply_intent_persist_failed",
                    RuntimeDiagnostics.DescribeException(ex));
                return false;
            }
        }

        /// <summary>Persist state without letting an IO hiccup abort the caller (logged instead).</summary>
        private void SaveStateQuiet()
        {
            try { _state.Save(); }
            catch (Exception ex) { Log.Warn("state.json save failed (will retry on next save): "
                + RuntimeDiagnostics.DescribeException(ex)); }
        }

        /// <summary>
        /// Admin-triggered "Repair RustDesk credentials" (job_type rustdesk_refresh):
        /// generate a NEW password → apply → verify → persist → push an immediate check-in
        /// so the portal row updates atomically with a verified value. A password-apply
        /// failure after command launch marks the old credential unverified because the endpoint
        /// may have changed. If the password applies but final ID or endpoint-reachability
        /// gates fail, retain that verified credential and report degraded.
        /// </summary>
        private JobResult RepairRustDeskCredentials()
        {
            EnsureRustDeskManager();
            long generation;
            var rust = SnapshotRustDeskManager(out generation);
            bool existing = rust != null && rust.IsInstalled;
            if (rust == null || !rust.EnsureInstalled(repairMissingService: true))
                return new JobResult
                {
                    Success = false,
                    ExitCode = 1,
                    Output = "RustDesk is not ready on this endpoint; optional repair remains retryable."
                };

            // A repair that had to restore a missing service stops there. Do not
            // replace the existing password as a side effect of service recovery.
            if (existing && rust.LastInstallResult?.OutcomeCode == "installed_running")
                return new JobResult
                {
                    Success = true,
                    ExitCode = 0,
                    Output = "RustDesk service restored and running. Credentials were left unchanged."
                };

            var relay = rust.ApplyRelayConfig();
            if (relay == null || !relay.Success)
                return new JobResult
                {
                    Success = false,
                    ExitCode = 1,
                    Output = "RustDesk private relay verification failed: "
                        + (relay == null ? "no result" : relay.SafeSummary())
                };

            var pw = RustDeskManager.GeneratePassword();
            // Crash marker (see SetupRustDeskCore): if we die mid-apply the endpoint's real
            // password is unknown — NormalizeLoaded re-provisions instead of trusting state.
            var priorPassword = _state.RustDeskPassword;
            var priorApplied = _state.RustDeskPasswordApplied;
            var priorStatus = _state.RustDeskProvisionStatus;
            var priorDetail = _state.RustDeskProvisionDetail;
            var priorAt = _state.RustDeskProvisionAtUtc;
            string intentFailure;
            if (!TryPersistRustDeskPasswordApplyIntent(
                    explicitRepair: true, out intentFailure))
            {
                return new JobResult
                {
                    Success = false,
                    ExitCode = 1,
                    Output = "Credential repair was not started because its safety receipt "
                        + "could not be persisted. Nothing changed; retry later.",
                };
            }

            string detail;
            if (!rust.TryApplyPassword(pw, out detail))
            {
                var applyResult = rust.LastPasswordApplyResult;
                var mutationUncertain = applyResult != null
                    && applyResult.MutationMayHaveOccurred;
                if (mutationUncertain)
                {
                    // Once a command may have reached the daemon, failure is not proof that the
                    // endpoint kept the old value. Retain it only as a recovery reference and
                    // require another explicit Repair; periodic work may not rotate/promote it.
                    _state.RustDeskPassword = priorPassword;
                    _state.RustDeskPasswordApplied = false;
                    _state.RustDeskProvisionStatus =
                        AgentState.RustDeskProvisionRepairRequiredStatus;
                    _state.RustDeskProvisionDetail = "repair: " + detail;
                    _state.RustDeskProvisionAtUtc = DateTime.UtcNow.ToString("o");
                }
                else
                {
                    // Service/executable refusal before command launch cannot have changed the
                    // endpoint. Restore the prior proof byte-for-byte.
                    _state.RustDeskPassword = priorPassword;
                    _state.RustDeskPasswordApplied = priorApplied;
                    _state.RustDeskProvisionStatus = priorStatus;
                    _state.RustDeskProvisionDetail = priorDetail;
                    _state.RustDeskProvisionAtUtc = priorAt;
                }
                SaveStateQuiet();
                Log.Warn("RustDesk credential repair FAILED (" + detail + ").");
                return new JobResult
                {
                    Success = false, ExitCode = 1,
                    Output = mutationUncertain
                        ? "Credential repair could not be verified after the command may have reached the endpoint. The prior stored value is unverified and will not be reported; run Repair again."
                        : "Credential repair stopped before the password command could mutate the endpoint. The prior verified credential remains unchanged."
                };
            }

            _state.RustDeskPassword = pw;
            _state.RustDeskPasswordApplied = true;
            var readiness = rust.VerifyProvisioningReadiness(relay, credentialReady: true);
            if (readiness == null || !readiness.Success)
            {
                _state.RustDeskProvisionStatus = AgentState.RustDeskProvisionDegradedStatus;
                _state.RustDeskProvisionDetail = readiness == null
                    ? "repair: provisioning readiness returned no result"
                    : "repair: " + readiness.SafeSummary();
                _state.RustDeskProvisionAtUtc = DateTime.UtcNow.ToString("o");
                SaveStateQuiet();
                RefreshRustDeskSnapshot(rust, generation);
                PushHeartbeatQuiet();
                return new JobResult
                {
                    Success = false,
                    ExitCode = 1,
                    Output = "Credential was verified, but remote support is still degraded: "
                        + (readiness == null ? "no readiness result" : readiness.SafeSummary())
                        + ". The verified credential was retained; retry remains safe."
                };
            }
            _state.RustDeskProvisionStatus = AgentState.RustDeskProvisionOkStatus;
            _state.RustDeskProvisionDetail = "repair: " + readiness.SafeSummary();
            _state.RustDeskProvisionAtUtc = DateTime.UtcNow.ToString("o");
            SaveStateQuiet();   // even if this write hiccups, the heartbeat below delivers the verified value
            MarkRustConfigured(rust, generation);
            Log.Info("RustDesk credentials repaired and verified.");
            RefreshRustDeskSnapshot(rust, generation);
            PushHeartbeatQuiet();   // deliver the new credential + status now
            return new JobResult
            {
                Success = true,
                ExitCode = 0,
                Output = "New permanent password applied; relay, service, credential, and device ID are verified. The portal credential updates on this check-in."
            };
        }

        /// <summary>
        /// Controlled RustDesk upgrade (job_type rustdesk_update). Payload JSON:
        /// {"version":"x.y.z","url":"https://…","sha256":"…"} — minted by the portal from the
        /// admin-approved config pin. Hash-verified, session-aware, credential-preserving;
        /// fails honestly when the installed version doesn't match afterwards.
        /// </summary>
        private JobResult RunRustDeskUpdate(string payload)
        {
            EnsureRustDeskManager();
            long generation;
            var rust = SnapshotRustDeskManager(out generation);
            if (rust == null)
                return new JobResult { Success = false, ExitCode = 1, Output = "RustDesk manager is unavailable." };
            string version = "", url = "", sha = "";
            try
            {
                var d = new System.Web.Script.Serialization.JavaScriptSerializer()
                            .Deserialize<Dictionary<string, object>>(payload ?? "");
                version = Str(d, "version"); url = Str(d, "url"); sha = Str(d, "sha256");
            }
            catch { }
            if (version == "" || url == "" || sha == "")
                return new JobResult { Success = false, ExitCode = 1, Output = "Invalid rustdesk_update payload (version/url/sha256 required)." };

            // Honest no-op BEFORE the backoff check: re-queuing an update to a version the
            // endpoint already runs must report success, not "backing off".
            if (RustDeskManager.VersionsEqual(rust.InstalledVersion(), version))
                return new JobResult { Success = true, ExitCode = 0, Output = "RustDesk is already at " + version + " — nothing to do." };

            if (_state.ShouldSkipRustDeskUpdate(version, TimeSpan.FromHours(2)))
                return new JobResult { Success = false, ExitCode = 1, Output = "Update to " + version + " was already attempted recently — backing off. Check the last attempt's result." };
            _state.RecordRustDeskUpdateAttempt(version);

            string detail;
            bool ok, postponed;
            _lastRustDeskId = rust.GetId();                     // snapshot for heartbeats during the swap
            _lastRustDeskVersion = rust.InstalledVersion();
            _rustUpdateBusy = true;                              // heartbeats must not spawn rustdesk.exe now
            try { ok = rust.TryUpdate(url, sha, version, out detail, out postponed); }
            finally { _rustUpdateBusy = false; }
            if (postponed)
            {
                // A session gate fired: nothing was touched, so a later retry must not be
                // blocked by the same-target backoff recorded above.
                _state.ClearRustDeskUpdateAttempt();
            }
            _state.RustDeskUpdateStatus = ok ? "ok" : (postponed ? "postponed" : "failed");
            _state.RustDeskUpdateDetail = detail;
            _state.RustDeskUpdateAtUtc = DateTime.UtcNow.ToString("o");
            SaveStateQuiet();
            RefreshRustDeskSnapshot(rust, generation);
            Log.Info("RustDesk update " + (ok ? "succeeded" : (postponed ? "postponed" : "failed")) + ": " + detail);
            return new JobResult { Success = ok, ExitCode = ok ? 0 : 1, Output = "RustDesk update: " + detail + " (credentials and ID are preserved; the password is never changed by updates)." };
        }

        /* ---------- system helpers ---------- */

        private static string OsName()
        {
            try
            {
                foreach (ManagementObject os in new ManagementObjectSearcher(
                             "SELECT Caption FROM Win32_OperatingSystem").Get())
                    return os["Caption"]?.ToString()?.Trim() ?? "Windows";
            }
            catch { }
            return "Windows";
        }

        private static string OsVersion()
        {
            try
            {
                foreach (ManagementObject os in new ManagementObjectSearcher(
                             "SELECT Version FROM Win32_OperatingSystem").Get())
                {
                    var v = os["Version"]?.ToString()?.Trim();
                    if (!string.IsNullOrEmpty(v)) return v;
                }
            }
            catch { }
            return Environment.OSVersion.Version.ToString();
        }

        private static string LoggedInUser()
        {
            try
            {
                foreach (ManagementObject cs in new ManagementObjectSearcher(
                             "SELECT UserName FROM Win32_ComputerSystem").Get())
                {
                    var u = cs["UserName"]?.ToString();
                    if (!string.IsNullOrEmpty(u)) return u;
                }
            }
            catch { }
            return "";
        }

        internal static string LocalIp()   // internal: LanScanner prefers the subnet containing this IP
        {
            try
            {
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, 0))
                {
                    s.Connect("8.8.8.8", 65530);
                    return ((IPEndPoint)s.LocalEndPoint).Address.ToString();
                }
            }
            catch
            {
                try { return Dns.GetHostAddresses(Dns.GetHostName())
                        .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)?.ToString() ?? ""; }
                catch { return ""; }
            }
        }

        /* ---------- response parsing helpers ---------- */

        private void ReportInstallHeartbeat(Dictionary<string,object> response)
        {
            var funnel = _installFunnel;
            if (funnel != null && response != null && response.TryGetValue("ok", out var value) && value is bool ok && ok)
                funnel.Heartbeat();
        }

        private static bool IsOk(Dictionary<string, object> r) =>
            r != null && r.ContainsKey("ok") && Convert.ToBoolean(r["ok"]);

        private static string Str(Dictionary<string, object> r, string k) =>
            r != null && r.ContainsKey(k) && r[k] != null ? r[k].ToString() : "";

        private static double Num(Dictionary<string, object> r, string k, double dflt) =>
            r != null && r.ContainsKey(k) && r[k] != null && double.TryParse(r[k].ToString(), out var v) ? v : dflt;
    }

    internal static class DictExtensions
    {
        public static object GetValueOrDefaultSafe(this Dictionary<string, object> d, string key)
            => d != null && d.ContainsKey(key) ? d[key] : null;
    }
}
