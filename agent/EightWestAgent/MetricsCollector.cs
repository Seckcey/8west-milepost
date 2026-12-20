using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Runtime.InteropServices;
using System.Text;

namespace EightWest.Agent
{
    /// <summary>
    /// Samples live telemetry for the real-time channel. Two parts:
    ///
    ///   1. The flat "core" gauges (cpu / mem / system-drive % / uptime / logged-user / net rates)
    ///      that the live dashboard tile and agent_metrics_latest consume — unchanged wire shape,
    ///      so older portals keep working (PHASE1-SPEC §1.3).
    ///
    ///   2. A generic <c>series</c> array (Phase 2) carrying the WIDER metric set as
    ///      { "k":&lt;metric_key&gt;, "i":&lt;instance&gt;, "v":&lt;number&gt; } tuples: per-volume disk
    ///      usage + free space, network throughput, SMART disk health, and temperatures. The RT
    ///      backend forwards this opaquely and the portal appends each tuple to the tall time-series
    ///      store (agent_metric_samples) — so STORING a new metric needs only an entry here (no DB
    ///      schema and no RT-backend change). Surfacing it in the dashboard additionally needs it
    ///      added to metrics_history.php (read) and app.js (render).
    ///
    /// Core gauges are sub-millisecond. Per-volume disk + network are cheap and sampled every frame;
    /// SMART + temperature use WMI (root\WMI) which can be slow/absent, so they are best-effort and
    /// refreshed at most once every <see cref="HealthIntervalSecs"/> (cached between).
    /// </summary>
    public sealed class MetricsCollector : IDisposable
    {
        private const double HealthIntervalSecs = 300; // SMART/temperature refresh cadence

        private PerformanceCounter _cpu;
        private bool _cpuPrimed;
        private bool _disposed;
        private PerformanceCounter _diskRead, _diskWrite;
        private string _loggedUser = "";
        private DateTime _lastUserAt = DateTime.MinValue;

        // Network rate state (delta between samples).
        private DateTime _lastNetAt = DateTime.MinValue;
        private long _lastBytesSent = -1;
        private long _lastBytesRecv = -1;
        private double? _netUpBps;    // bytes/sec; absent until a real rate is available
        private double? _netDownBps;
        private string _lastAdapters = "";

        // SMART/temperature cache (refreshed on HealthIntervalSecs).
        private DateTime _lastHealthAt = DateTime.MinValue;
        private List<Dictionary<string, object>> _healthCache = new List<Dictionary<string, object>>();

        // Phase 2.1: policy-driven Windows-service watch list (heartbeat "monitor_services"
        // directive, already sanitized by ServiceWatch.ParseNames). Volatile reference swap —
        // the heartbeat thread replaces the list; the RT sampling thread only ever reads it.
        private volatile List<string> _watchedServices = new List<string>();

        /// <summary>Replace the watched-service list (empty = monitor nothing).</summary>
        public void SetWatchedServices(List<string> names)
            => _watchedServices = names ?? new List<string>();

        // Smarter Alerts v1: process presence is policy-driven; Event Log error-burst sensing is
        // enabled by default and can be explicitly disabled per effective policy.
        private volatile List<string> _watchedProcesses = new List<string>();
        private volatile EventLogWatch.Directive _eventLogDirective = new EventLogWatch.Directive();
        private volatile Dictionary<string, double> _eventLogCache = new Dictionary<string, double>();
        private DateTime _eventLogNextAt = DateTime.MinValue;

        public void SetWatchedProcesses(List<string> names)
            => _watchedProcesses = names ?? new List<string>();

        public void SetEventLogWatch(EventLogWatch.Directive directive)
        {
            _eventLogDirective = directive ?? new EventLogWatch.Directive();
            if (!_eventLogDirective.Enabled)
            {
                _eventLogCache = new Dictionary<string, double>();
                _eventLogNextAt = DateTime.MinValue;
            }
        }

        // Phase 6.1a: AV/EDR posture sensor (SENSING ONLY). The heartbeat "sensor_av_posture"
        // directive toggles it; WMI is queried at most once per directive interval and the result
        // replays into every frame (the _healthCache pattern). Disabled => cache cleared and zero
        // av_* samples (DEFAULT-OFF by omission). Volatile reference swaps, same as the watch list.
        private volatile bool _avPostureEnabled;
        private volatile int _avPostureIntervalMin = AvPosture.DefaultIntervalMinutes;
        private volatile List<KeyValuePair<string, double>> _avPostureCache = new List<KeyValuePair<string, double>>();
        private DateTime _avPostureNextAt = DateTime.MinValue;

        /// <summary>Apply the heartbeat AV-posture directive (absent/disabled = sample nothing).</summary>
        public void SetAvPosture(bool enabled, int intervalMinutes)
        {
            _avPostureEnabled = enabled;
            _avPostureIntervalMin = intervalMinutes > 0 ? intervalMinutes : AvPosture.DefaultIntervalMinutes;
            if (!enabled)
            {
                _avPostureCache = new List<KeyValuePair<string, double>>();
                _avPostureNextAt = DateTime.MinValue;
            }
        }

        // Phase 6.1b: ransomware canary + write-velocity (SENSING ONLY). The heartbeat
        // "sensor_rw_canary" directive toggles it; the canary pass (plant-once + verify + latch +
        // velocity fold) runs at most once per directive interval and its samples replay into
        // every frame — the exact _avPosture pattern. trip_open rides the directive (D4 latch
        // handshake) and is re-applied every heartbeat. Disabled => watchers torn down, cache
        // cleared, zero rw_* samples (DEFAULT-OFF by omission).
        private volatile bool _rwCanaryEnabled;
        private volatile int _rwCanaryIntervalMin = RwCanary.DefaultIntervalMinutes;
        private volatile bool _rwCanaryTripOpen;
        private volatile string _rwCanarySeed = "";
        private volatile List<KeyValuePair<string, KeyValuePair<string, double>>> _rwCanaryCache =
            new List<KeyValuePair<string, KeyValuePair<string, double>>>();
        private DateTime _rwCanaryNextAt = DateTime.MinValue;

        /// <summary>Apply the heartbeat rw-canary directive (absent/disabled = sample nothing).</summary>
        public void SetRwCanary(bool enabled, int intervalMinutes, bool tripOpen, string deviceSeed)
        {
            _rwCanaryEnabled = enabled;
            _rwCanaryIntervalMin = intervalMinutes > 0 ? intervalMinutes : RwCanary.DefaultIntervalMinutes;
            _rwCanaryTripOpen = tripOpen;
            _rwCanarySeed = deviceSeed ?? "";
            if (!enabled)
            {
                RwCanary.Disable();
                _rwCanaryCache = new List<KeyValuePair<string, KeyValuePair<string, double>>>();
                _rwCanaryNextAt = DateTime.MinValue;
            }
        }

        // Phase 6.2b: USB / removable storage presence sensor (SENSING ONLY). The heartbeat
        // "sensor_usb_storage" directive toggles it; WMI is queried at most once per directive
        // interval and the result replays into every frame — the exact _avPosture pattern.
        // Disabled => cache cleared and no sample (DEFAULT-OFF by omission).
        private volatile bool _usbStorageEnabled;
        private volatile int _usbStorageIntervalMin = UsbStorage.DefaultIntervalMinutes;
        private volatile Tuple<int, string[]> _usbStorageCache;
        private DateTime _usbStorageNextAt = DateTime.MinValue;

        /// <summary>Apply the heartbeat USB-storage directive (absent/disabled = sample nothing).</summary>
        public void SetUsbStorage(bool enabled, int intervalMinutes)
        {
            _usbStorageEnabled = enabled;
            _usbStorageIntervalMin = intervalMinutes > 0 ? intervalMinutes : UsbStorage.DefaultIntervalMinutes;
            if (!enabled)
            {
                _usbStorageCache = null;
                _usbStorageNextAt = DateTime.MinValue;
            }
        }

        public MetricsCollector()
        {
            try
            {
                _diskRead = new PerformanceCounter("PhysicalDisk", "Disk Read Bytes/sec", "_Total", true);
                _diskWrite = new PerformanceCounter("PhysicalDisk", "Disk Write Bytes/sec", "_Total", true);
                _diskRead.NextValue(); _diskWrite.NextValue();
            }
            catch { _diskRead?.Dispose(); _diskWrite?.Dispose(); _diskRead = _diskWrite = null; }
            try
            {
                _cpu = new PerformanceCounter("Processor", "% Processor Time", "_Total", readOnly: true);
                _cpu.NextValue();
                _cpuPrimed = true;
            }
            catch
            {
                _cpu = null;
                _cpuPrimed = false;
            }
        }

        /// <summary>Collect one telemetry snapshot (core fields + the Phase 2 series array).</summary>
        public Dictionary<string, object> Sample()
        {
            var started = Stopwatch.StartNew();
            var sampledAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            // Network first so the flat net_up/net_down fields below reflect this sample.
            var series = new List<Dictionary<string, object>>();
            SampleNetwork(series);
            AddRate(series, "disk_read_bps", _diskRead);
            AddRate(series, "disk_write_bps", _diskWrite);
            var cpu = SampleCpu(); var memory = SampleMemPercent(); var disk = SampleSystemDrivePercent();
            AddDiskSeries(series);
            AddHealthSeries(series);
            AddServiceSeries(series);
            AddProcessSeries(series);
            AddEventLogSeries(series);
            AddAvPostureSeries(series);
            AddRwCanarySeries(series);
            AddUsbStorageSeries(series);
            AddUpdateHealthSeries(series);

            return new Dictionary<string, object>
            {
                ["sampled_at"] = sampledAt,
                ["cpu"] = cpu,
                ["mem"] = memory,
                ["disk_c"] = disk,
                ["uptime_secs"] = SampleUptimeSecs(),
                ["logged_user"] = CachedLoggedUser(),
                // Flat byte-rate fields kept for back-compat; the charted throughput lives in `series`
                // as net_up_kbps / net_down_kbps (kilobits/sec).
                ["net_up"] = _netUpBps,
                ["net_down"] = _netDownBps,
                ["series"] = series,
                ["companion_inventory"] = CompanionInventory.Collect(),
                ["sample_duration_ms"] = started.ElapsedMilliseconds,
            };
        }

        // ── one series tuple: {k,i,v}. Skips non-finite values. ──────────────────────────────
        private static void Add(List<Dictionary<string, object>> s, string key, string instance, double value)
        {
            if (double.IsNaN(value) || double.IsInfinity(value)) return;
            s.Add(new Dictionary<string, object>
            {
                ["k"] = key,
                ["i"] = instance ?? "",
                ["v"] = Math.Round(value, 2),
            });
        }

        private double? SampleCpu()
        {
            try
            {
                if (_cpu != null && _cpuPrimed)
                    return Clamp(_cpu.NextValue(), 0, 100);
            }
            catch { /* fall through to WMI */ }

            try
            {
                foreach (ManagementObject mo in new ManagementObjectSearcher(
                             "SELECT PercentProcessorTime FROM Win32_PerfFormattedData_PerfOS_Processor WHERE Name='_Total'").Get())
                {
                    var v = mo["PercentProcessorTime"];
                    if (v != null) return Clamp(Convert.ToDouble(v), 0, 100);
                }
            }
            catch { }
            return null;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MemoryStatus
        {
            public uint Length, Load;
            public ulong TotalPhysical, AvailablePhysical, TotalPageFile, AvailablePageFile,
                TotalVirtual, AvailableVirtual, AvailableExtendedVirtual;
        }
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);
        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        private static double? SampleMemPercent()
        {
            try
            {
                var m = new MemoryStatus { Length = (uint)Marshal.SizeOf(typeof(MemoryStatus)) };
                if (GlobalMemoryStatusEx(ref m) && m.TotalPhysical > 0)
                    return Math.Round((m.TotalPhysical - m.AvailablePhysical) / (double)m.TotalPhysical * 100, 1);
            }
            catch { }
            return null;
        }

        private static double? SampleSystemDrivePercent()
        {
            try
            {
                var sysRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.System))
                              ?? "C:\\";
                var di = new DriveInfo(sysRoot);
                if (di.IsReady && di.TotalSize > 0)
                {
                    double used = di.TotalSize - di.TotalFreeSpace;
                    return Clamp(used / di.TotalSize * 100.0, 0, 100);
                }
            }
            catch { }
            return null;
        }

        private static void AddRate(List<Dictionary<string, object>> series, string key, PerformanceCounter counter)
        {
            try { if (counter != null) { var value = counter.NextValue(); if (value >= 0) Add(series, key, "", value); } }
            catch { /* Missing counters are unavailable, never manufactured zero readings. */ }
        }

        private string CachedLoggedUser()
        {
            if ((DateTime.UtcNow - _lastUserAt).TotalSeconds >= 60)
            { _loggedUser = SampleLoggedUser(); _lastUserAt = DateTime.UtcNow; }
            return _loggedUser;
        }

        // Append metrics for one ready fixed volume from a drive snapshot.
        internal static void AddDiskSeries(List<Dictionary<string, object>> series, string name,
            DriveType type, bool ready, long size, long free)
        {
            throw new NotImplementedException("AddDiskSeries");
        }

        // Per-volume disk: usage % + free GB for every fixed, ready drive (instance = "C:", "D:", …).
        private static void AddDiskSeries(List<Dictionary<string, object>> series)
        {
            try
            {
                foreach (var di in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (di.DriveType != DriveType.Fixed || !di.IsReady || di.TotalSize <= 0) continue;
                        var letter = (di.Name ?? "").TrimEnd('\\'); // "C:\" -> "C:"
                        if (letter.Length == 0) continue;
                        double usedPct = (di.TotalSize - di.TotalFreeSpace) / (double)di.TotalSize * 100.0;
                        double freeGb = di.TotalFreeSpace / 1073741824.0;
                        Add(series, "disk_pct", letter, Clamp(usedPct, 0, 100));
                        Add(series, "disk_free_gb", letter, freeGb);
                    }
                    catch { /* skip this volume */ }
                }
            }
            catch { }
        }

        // Network throughput across all up, non-loopback/tunnel interfaces. Rates are derived from
        // the byte-counter delta since the previous sample; the first sample establishes a baseline.
        private void SampleNetwork(List<Dictionary<string, object>> series)
        {
            long sent = 0, recv = 0;
            bool any = false;
            // Windows commonly surfaces the SAME physical link through several NetworkInterface
            // objects (Wi-Fi Direct / virtual adapters) that all mirror identical byte counters —
            // naively summing every "Up" interface multiplies real throughput several-fold. Dedupe
            // by the (sent,received) counter signature so a mirrored link is counted once; the many
            // idle virtual NICs collapse to a single 0/0 entry and contribute nothing.
            var seen = new HashSet<string>();
            var adapters = new List<string>();
            _netUpBps = _netDownBps = null;
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    try
                    {
                        if (ni.OperationalStatus != OperationalStatus.Up) continue;
                        if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                            ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                        var s = ni.GetIPv4Statistics();
                        if (!seen.Add(s.BytesSent + "|" + s.BytesReceived)) continue; // mirrored/duplicate adapter
                        sent += s.BytesSent;
                        recv += s.BytesReceived;
                        adapters.Add(ni.Id);
                        any = true;
                    }
                    catch { /* skip this NIC */ }
                }
            }
            catch { any = false; }

            var now = DateTime.UtcNow;
            adapters.Sort(StringComparer.Ordinal);
            var identity = string.Join("|", adapters);
            if (any && identity == _lastAdapters && _lastBytesSent >= 0 && _lastNetAt != DateTime.MinValue)
            {
                double elapsed = (now - _lastNetAt).TotalSeconds;
                if (elapsed > 0)
                {
                    double upBps = (sent - _lastBytesSent) / elapsed;
                    double downBps = (recv - _lastBytesRecv) / elapsed;
                    if (upBps >= 0 && downBps >= 0)
                    {
                    _netUpBps = upBps;
                    _netDownBps = downBps;
                    // kilobits/sec for the chart (bytes/sec * 8 / 1000).
                    Add(series, "net_up_kbps", "", upBps * 8.0 / 1000.0);
                    Add(series, "net_down_kbps", "", downBps * 8.0 / 1000.0);
                    }
                }
            }
            if (any)
            {
                _lastBytesSent = sent;
                _lastBytesRecv = recv;
                _lastNetAt = now;
                _lastAdapters = identity;
            }
            else { _lastBytesSent = _lastBytesRecv = -1; _lastNetAt = DateTime.MinValue; _lastAdapters = ""; }
        }

        // SMART disk health (1 = healthy, 0 = failure predicted) + temperatures (°C). WMI root\WMI is
        // slow and frequently unavailable (VMs, servers without thermal sensors), so this is throttled
        // and best-effort: the cached result is reused between refreshes and may legitimately be empty.
        private void AddHealthSeries(List<Dictionary<string, object>> series)
        {
            var now = DateTime.UtcNow;
            if (_lastHealthAt == DateTime.MinValue || (now - _lastHealthAt).TotalSeconds >= HealthIntervalSecs)
            {
                var fresh = new List<Dictionary<string, object>>();

                // SMART failure prediction per physical disk.
                try
                {
                    foreach (ManagementObject mo in new ManagementObjectSearcher(
                                 @"root\WMI", "SELECT InstanceName, PredictFailure FROM MSStorageDriver_FailurePredictStatus").Get())
                    {
                        try
                        {
                            bool predictFail = Convert.ToBoolean(mo["PredictFailure"]);
                            var inst = Sanitize((mo["InstanceName"] as string) ?? "disk");
                            Add(fresh, "disk_health", inst, predictFail ? 0.0 : 1.0);
                        }
                        catch { }
                    }
                }
                catch { /* SMART namespace unavailable */ }

                // Thermal-zone temperatures (tenths of Kelvin → °C).
                try
                {
                    int zone = 0;
                    foreach (ManagementObject mo in new ManagementObjectSearcher(
                                 @"root\WMI", "SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature").Get())
                    {
                        try
                        {
                            double tenthsK = Convert.ToDouble(mo["CurrentTemperature"]);
                            double c = tenthsK / 10.0 - 273.15;
                            if (c > -50 && c < 150) Add(fresh, "temp_c", zone.ToString(), c);
                        }
                        catch { }
                        zone++;
                    }
                }
                catch { /* no thermal sensors exposed */ }

                _healthCache = fresh;
                _lastHealthAt = now;
            }

            // Replay the cache into this frame's series (instances/keys already validated above).
            foreach (var d in _healthCache) series.Add(d);
        }

        // Phase 2.1: watched Windows services → svc_running 1/0 per service (instance = the
        // sanitized service name). A watched service that does not exist reports 0 — it is not
        // running, and "watched but missing" is exactly the condition an operator wants to see.
        // ServiceController status queries are cheap; the list is capped by ServiceWatch.
        private void AddServiceSeries(List<Dictionary<string, object>> series)
        {
            var watch = _watchedServices;
            if (watch == null || watch.Count == 0) return;
            foreach (var name in watch)
            {
                double running = 0.0;
                try
                {
                    using (var sc = new ServiceController(name))
                        running = sc.Status == ServiceControllerStatus.Running ? 1.0 : 0.0;
                }
                catch { /* missing/inaccessible service => 0 (not running) */ }
                Add(series, "svc_running", name, running);
            }
        }

        private void AddProcessSeries(List<Dictionary<string, object>> series)
        {
            var watch = _watchedProcesses;
            if (watch == null || watch.Count == 0) return;
            foreach (var name in watch)
                Add(series, "proc_running", name, ProcessWatch.IsRunning(name) ? 1.0 : 0.0);
        }

        private void AddEventLogSeries(List<Dictionary<string, object>> series)
        {
            var directive = _eventLogDirective;
            if (directive == null || !directive.Enabled) return;
            var now = DateTime.UtcNow;
            if (now >= _eventLogNextAt)
            {
                _eventLogCache = EventLogWatch.SampleErrorCounts(
                    directive.Logs,
                    now.AddMinutes(-directive.IntervalMinutes));
                _eventLogNextAt = now.AddMinutes(directive.IntervalMinutes);
            }
            foreach (var row in _eventLogCache)
                Add(series, "eventlog_error_count", row.Key, row.Value);
        }

        // Phase 6.1a: AV/EDR posture (SENSING ONLY). Replays the cached AvPosture samples into
        // every frame; refreshes via one read-only WMI round trip at the directive's cadence.
        // AvPosture.Sample() never throws and may legitimately return an empty list (third-party
        // AV active, or Defender's WMI surface unreadable — the honest blank, spec §4). The
        // product identity rides the metric INSTANCE label (the ServiceWatch trick).
        private void AddAvPostureSeries(List<Dictionary<string, object>> series)
        {
            if (!_avPostureEnabled) return;
            var now = DateTime.UtcNow;
            if (now >= _avPostureNextAt)
            {
                _avPostureCache = AvPosture.Sample();
                _avPostureNextAt = now.AddMinutes(_avPostureIntervalMin);
            }
            foreach (var kv in _avPostureCache)
                Add(series, kv.Key, AvPosture.DefenderInstance, kv.Value);
        }

        // Phase 6.1b: ransomware canary + write-velocity (SENSING ONLY). Runs the canary pass at
        // the directive cadence and replays its samples into every frame. RwCanary.SamplePass()
        // never throws and may return fewer samples than volumes (no velocity rate on a too-short
        // window; no canaries on a volume with no user trees — honest blanks, never fabricated).
        // The volume root rides the metric INSTANCE label ("C:") — never a file path.
        private void AddRwCanarySeries(List<Dictionary<string, object>> series)
        {
            if (!_rwCanaryEnabled) return;
            var now = DateTime.UtcNow;
            if (now >= _rwCanaryNextAt)
            {
                string stateDir = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "8WestIT", "Agent");
                _rwCanaryCache = RwCanary.SamplePass(_rwCanaryTripOpen, _rwCanarySeed, stateDir);
                _rwCanaryNextAt = now.AddMinutes(_rwCanaryIntervalMin);
            }
            foreach (var kv in _rwCanaryCache)
                Add(series, kv.Key, kv.Value.Key, kv.Value.Value);
        }

        // Phase 6.2b: USB / removable storage presence (SENSING ONLY). Replays the cached count
        // into every frame; refreshes via one read-only WMI round trip at the directive's cadence.
        // UsbStorage.Sample() never throws; a null result (any enumeration failure) is an honest
        // blank and emits NO sample, while a successful zero-device enumeration reports 0. Model
        // names are never sent anywhere — endpoint-only, the same as RwCanary's on-disk canary
        // map — they go to the local agent log only, never onto the wire.
        private void AddUsbStorageSeries(List<Dictionary<string, object>> series)
        {
            if (!_usbStorageEnabled) return;
            var now = DateTime.UtcNow;
            if (now >= _usbStorageNextAt)
            {
                _usbStorageCache = UsbStorage.Sample(true);
                _usbStorageNextAt = now.AddMinutes(_usbStorageIntervalMin);
                if (_usbStorageCache != null && _usbStorageCache.Item2.Length > 0)
                {
                    try
                    {
                        Log.Info("UsbStorage: " + _usbStorageCache.Item1 + " removable/external storage device(s) present: "
                                 + string.Join(", ", _usbStorageCache.Item2));
                    }
                    catch { }
                }
            }
            if (_usbStorageCache != null)
                Add(series, "usb_storage_present", "", _usbStorageCache.Item1);
        }

        // F6 (2026-08-05): self-update health. The agent used to record that it had LAUNCHED an
        // upgrade and then never look again — so when the one-shot task silently never ran (the
        // battery-condition defect), the portal showed "update pending" forever and nothing,
        // anywhere, said the install had failed. This gauge closes that: 1 once a launched upgrade
        // has had its grace window and the agent is STILL on the old version, 0 while healthy or
        // still in flight, and OMITTED entirely when there is nothing to report (no attempt on
        // record, or an unreadable timestamp) — the platform's honest-blank rule. No instance
        // label: this is a per-device fact, not a per-volume or per-service one.
        private void AddUpdateHealthSeries(List<Dictionary<string, object>> series)
        {
            try
            {
                if (!_updateHealthEnabled) return;      // auto-update off locally => nothing to report
                var st = _updateState;
                if (st == null) return;
                int? v = Updater.UpdateStallState(Worker.Version, st.LastUpdateAttemptVersion,
                                                  st.LastUpdateAttemptAtUtc, DateTime.UtcNow, Updater.StallGrace);
                if (v.HasValue) Add(series, "agent_update_stalled", "", v.Value);
            }
            catch { /* best-effort: telemetry must never break the snapshot */ }
        }

        private volatile bool _updateHealthEnabled;
        private volatile AgentState _updateState;

        /// <summary>Give the collector what it needs to report self-update health (F6).</summary>
        public void SetUpdateHealth(bool autoUpdateEnabled, AgentState state)
        {
            _updateHealthEnabled = autoUpdateEnabled;
            _updateState = state;
        }

        private static long SampleUptimeSecs()
        {
            try { return (long)(GetTickCount64() / 1000); } catch { }
            try
            {
                foreach (ManagementObject os in new ManagementObjectSearcher(
                             "SELECT LastBootUpTime FROM Win32_OperatingSystem").Get())
                {
                    var raw = os["LastBootUpTime"]?.ToString();
                    if (!string.IsNullOrEmpty(raw))
                    {
                        var boot = ManagementDateTimeConverter.ToDateTime(raw);
                        var secs = (long)(DateTime.Now - boot).TotalSeconds;
                        if (secs > 0) return secs;
                    }
                }
            }
            catch { }
            try { return Math.Max(0, Environment.TickCount / 1000); } catch { return 0; }
        }

        private static string SampleLoggedUser()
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

        // Keep instance strings to a safe charset/length so the portal stores them verbatim and the
        // dashboard can render them without escaping surprises (defense in depth; the portal also
        // validates on ingest).
        private static string Sanitize(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var sb = new StringBuilder(Math.Min(s.Length, 64));
            foreach (var ch in s)
            {
                if (sb.Length >= 64) break;
                // Map backslash (common in WMI instance names like "SCSI\Disk&Ven_...") to '_' so the
                // value matches the portal's accepted charset [A-Za-z0-9 :._-] EXACTLY. If we emitted a
                // backslash the portal would silently strip it, losing instance identity.
                if (ch == '\\') sb.Append('_');
                else if (char.IsLetterOrDigit(ch) || ch == ' ' || ch == ':' || ch == '.' || ch == '_' || ch == '-')
                    sb.Append(ch);
            }
            return sb.ToString().Trim();
        }

        private static double Clamp(double v, double lo, double hi)
            => v < lo ? lo : (v > hi ? hi : v);

        private static double Round(double v) => Math.Round(v, 1);

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { _cpu?.Dispose(); } catch { }
            try { _diskRead?.Dispose(); _diskWrite?.Dispose(); } catch { }
            _cpu = null;
        }
    }
}
