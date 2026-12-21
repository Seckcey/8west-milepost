using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Endpoint;

namespace EightWest.Agent
{
    // A serializer DTO. Restored state controls retries, never file identity or readiness.
    public sealed class ModuleStatus
    {
        public string Name { get; set; }
        public string Version { get; set; }
        public string Sha256 { get; set; }
        public long Bytes { get; set; }
        public string State { get; set; }
        public string Error { get; set; }
        public int Percent { get; set; }
        public int Failures { get; set; }
        public int IntegrityFailures { get; set; }
        public long NextTicks { get; set; }
        internal bool Matches(ModulePin pin) => Name == pin.Name && Version == pin.Version && Bytes == pin.Size && Sha256 == pin.Sha256;
        internal static ModuleStatus For(ModulePin pin) => new ModuleStatus { Name = pin.Name, Version = pin.Version,
            Bytes = pin.Size, Sha256 = pin.Sha256, State = "absent", Error = "" };
        internal ModuleStatus Copy() => (ModuleStatus)MemberwiseClone();
        internal object Wire() => new { name = Name, version = Version, state = State, error = Error, pct = Percent };
    }

    internal sealed class ModuleFetcher
    {
        private readonly object gate = new object();
        private readonly AgentState state;
        private readonly ModuleStore store;
        private readonly ModuleTransfer transfer;
        private readonly Func<ModulePin, long, ModuleResponse> request;
        private readonly Func<bool> rustBusy;
        private readonly Func<DateTime> now;
        private readonly WaitHandle stop;
        private readonly AutoResetEvent wake = new AutoResetEvent(false);
        private readonly TaskCompletionSource<bool> cleaned = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Random random = new Random();
        private readonly List<ModuleStatus> rows = new List<ModuleStatus>();
        private readonly Dictionary<string, ModuleImage> leases = new Dictionary<string, ModuleImage>();
        private ModulePin[] pending = Array.Empty<ModulePin>();
        private ModulePin[] lastPlan;
        private long lastChangeTicks;
        private int generation, persistedGeneration;
        private int cleanedGeneration = -1;
        private DateTime? healthy;
        private bool cancelled, rejected, dirty;
        internal Task StartupCleanup => cleaned.Task;
        internal Action<bool,long,long> InstallResult { get; set; }
        private System.Diagnostics.Stopwatch installClock;
        internal static object[] Absent() => ModulePins.Current.Select(p => ModuleStatus.For(p).Wire()).ToArray();

        internal ModuleFetcher(AgentState state, ModuleStore store, Func<ModulePin, long, ModuleResponse> request,
            Func<bool> rustBusy, WaitHandle stop, Func<DateTime> now = null)
        {
            this.state = state; this.store = store; this.request = request; this.rustBusy = rustBusy;
            this.stop = stop; this.now = now ?? (() => DateTime.UtcNow); transfer = new ModuleTransfer(store, now: this.now);
            lastPlan = RestorePending(state.PendingModules);
            var currentTime = this.now();
            lastChangeTicks = Math.Max(0, Math.Min(state.LastModulePlanChangeTicks, currentTime.Ticks));
            foreach (var saved in state.ModuleStates ?? Array.Empty<ModuleStatus>())
            {
                if (saved == null || !HasRetry(saved)) continue;
                ModulePin pin;
                try { pin = ModulePins.FromDirective(saved.Name, saved.Version, saved.Bytes, saved.Sha256); }
                catch (InvalidDataException) { dirty = true; continue; }
                if (rows.Any(r => r.Matches(pin))) { dirty = true; continue; }
                var row = ModuleStatus.For(pin);
                row.Failures = Math.Max(0, saved.Failures); row.IntegrityFailures = Math.Max(0, saved.IntegrityFailures);
                row.NextTicks = Math.Min(saved.NextTicks, currentTime.AddDays(1).Ticks);
                if (row.NextTicks > currentTime.Ticks && RetryErrors.Contains(saved.Error))
                { row.State = "failed"; row.Error = saved.Error; }
                rows.Add(row);
            }
            SelectRows();
        }
        private static bool HasRetry(ModuleStatus row) => row.Failures > 0 || row.IntegrityFailures > 0 || row.NextTicks > 0;
        private static readonly string[] RetryErrors = { "network", "http", "io", "range", "disk_space", "not_published", "hash_mismatch", "size_mismatch", "busy" };
        private static ModulePin[] RestorePending(ModuleStatus[] saved)
        {
            try
            {
                if (saved?.Length != ModulePins.Current.Count) return Array.Empty<ModulePin>();
                var pins = saved.Select(p => ModulePins.FromDirective(p.Name, p.Version, p.Bytes, p.Sha256)).ToArray();
                return pins.Select(p => p.Name).Distinct().Count() == pins.Length ? pins : Array.Empty<ModulePin>();
            }
            catch { return Array.Empty<ModulePin>(); }
        }
        private static bool IsOwn(ModulePin pin) => ModulePins.Current.Any(p => p.Name == pin.Name && p.Version == pin.Version && p.SameContent(pin));
        private static ModulePin[] WithOwn(ModulePin[] plan) => ModulePins.Current.Concat(plan.Where(p => !IsOwn(p))).ToArray();
        private ModulePin[] Wanted() => WithOwn(pending);
        private void SelectRows()
        {
            // A saved plan keeps its retry history while it awaits a fresh offer.
            var want = WithOwn(lastPlan);
            var cutoff = now().Ticks - TimeSpan.FromDays(7).Ticks;
            var inactive = rows.Where(row => !want.Any(row.Matches)).ToArray();
            var keep = inactive.Where(row => HasRetry(row) && row.NextTicks >= cutoff)
                .OrderByDescending(row => row.NextTicks).Take(4).ToArray();
            foreach (var row in inactive)
                if (!keep.Contains(row)) { rows.Remove(row); dirty = true; }
            foreach (var pin in Wanted()) if (!rows.Any(row => row.Matches(pin))) rows.Add(ModuleStatus.For(pin));
        }
        private static string Id(ModulePin pin) => pin.Name + "/" + pin.Version + "/" +
            pin.Size.ToString(CultureInfo.InvariantCulture) + "/" + pin.Sha256;
        internal void Start()
        {
            var thread = new Thread(Run) { IsBackground = true, Name = "Milepost modules", Priority = ThreadPriority.BelowNormal };
            thread.Start();
        }
        internal void Stop() { lock (gate) { cancelled = true; wake.Set(); } }
        private bool Stopped() { lock (gate) return cancelled || stop.WaitOne(0); }
        internal void CoreHealthy(DateTime when)
        { lock (gate) { if (!healthy.HasValue) { healthy = when; wake.Set(); } } }
        internal static bool StartDue(DateTime first, DateTime when, bool rustEnded) => rustEnded || when - first >= TimeSpan.FromMinutes(5);
        internal void BadImage(string path)
        {
            if (!string.Equals(path, ModulePins.Execution.StorePath(store.Install), StringComparison.OrdinalIgnoreCase)) return;
            lock (gate)
            {
                rejected = true;
                wake.Set();
            }
        }
        internal void SetPending(ModulePin[] plan)
        {
            lock (gate)
            {
                bool same = lastPlan.Select(Id).SequenceEqual(plan.Select(Id));
                bool costly = plan.Any(p => !IsOwn(p));
                if (same && pending.Select(Id).SequenceEqual(plan.Select(Id))) return;
                var ticks = now().Ticks;
                if (costly && !same && lastChangeTicks != 0 && ticks - lastChangeTicks < TimeSpan.FromHours(6).Ticks) return;
                if (costly && (!same || lastChangeTicks == 0)) lastChangeTicks = ticks;
                lastPlan = pending = (ModulePin[])plan.Clone();
                generation++; dirty = true;
                SelectRows();
                wake.Set();
            }
        }
        internal bool Ready(ModulePin[] plan)
        {
            bool Verified() => plan.Length == ModulePins.Current.Count && pending.Select(Id).SequenceEqual(plan.Select(Id))
                && (generation == persistedGeneration || plan.All(IsOwn))
                && plan.All(pin => leases.ContainsKey(Id(pin)) && rows.Any(r => r.Matches(pin) && r.State == "ready"));
            lock (gate) if (!Verified()) return false;
            try
            {
                foreach (var pin in plan) using (store.Open(pin, false)) { }
                lock (gate) return Verified();
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }
        internal object[] Heartbeat()
        {
            lock (gate)
                return ModulePins.Current.Select(own =>
                {
                    var current = rows.First(r => r.Matches(own));
                    var candidate = pending.FirstOrDefault(p => p.Name == own.Name && p.Version != own.Version);
                    var next = candidate == null ? null : rows.First(r => r.Matches(candidate));
                    return (next != null && current.State == "ready" && next.State != "ready" ? next : current).Wire();
                }).ToArray();
        }
        internal static TimeSpan Delay(string error, int count, int retryAfter, int jitter)
        {
            if (error == "busy") return TimeSpan.FromSeconds(Math.Max(60, Math.Min(900, retryAfter)) + Math.Max(0, Math.Min(60, jitter)));
            bool integrity = error == "hash_mismatch" || error == "size_mismatch";
            return TimeSpan.FromMinutes(Math.Min(integrity ? 1440 : 360, (integrity ? 60 : 5) * (1 << Math.Min(10, Math.Max(0, count - 1)))));
        }
        private void Progress(ModulePin pin, string phase, int pct)
        {
            lock (gate)
            {
                var r = rows.FirstOrDefault(row => row.Matches(pin));
                if (r != null) { r.State = phase; r.Percent = Math.Max(0, Math.Min(100, pct)); r.Error = ""; }
            }
        }
        private bool Fail(ModulePin pin, ModuleFailure error)
        {
            lock (gate)
            {
                var r = rows.FirstOrDefault(row => row.Matches(pin));
                if (r == null) return false;
                bool blocked = error.Message == "store_acl" || error.Message == "store_content";
                if (blocked && r.State == "blocked" && r.Error == error.Message && r.NextTicks == 0) return false;
                r.State = blocked ? "blocked" : "failed"; r.Error = error.Message; r.Percent = 0;
                if (blocked) r.NextTicks = 0;
                else if (!error.LocalDamage)
                {
                    bool slow = error.Message == "size_mismatch" || error.Message == "hash_mismatch";
                    if (slow) r.IntegrityFailures = Math.Min(r.IntegrityFailures, 29) + 1;
                    else if (error.Message != "busy") r.Failures = Math.Min(r.Failures, 29) + 1;
                    r.NextTicks = now().Add(Delay(error.Message, slow ? r.IntegrityFailures : r.Failures, error.RetryAfter, random.Next(61))).Ticks;
                }
                dirty = true;
                return true;
            }
        }
        internal void Persist()
        {
            ModuleStatus[] current, next;
            int revision;
            long lastChange;
            lock (gate)
            {
                SelectRows();
                if (!dirty) return;
                current = rows.Select(r => r.Copy()).ToArray(); next = lastPlan.Select(ModuleStatus.For).ToArray();
                lastChange = lastChangeTicks; revision = generation; dirty = false;
            }
            try
            {
                state.SaveModules(current, next, lastChange);
                lock (gate) persistedGeneration = revision;
            }
            catch { lock (gate) dirty = true; }
        }
        private void Run()
        {
            try
            {
                ModulePin[] initial; int initialRevision;
                lock (gate) { initial = WithOwn(lastPlan); initialRevision = generation; }
                try { Cleanup(initial); cleanedGeneration = initialRevision; } catch { /* Recheck each protected store before use. */ }
                finally { cleaned.TrySetResult(true); }
                bool due = false;
                while (!Stopped())
                {
                    try
                    {
                        DateTime? first; lock (gate) first = healthy;
                        if (!due && first.HasValue) due = StartDue(first.Value, now(), !rustBusy());
                        if (due) Cycle();
                        Persist();
                    }
                    catch { RecordWorkerFailure(); }
                    if (WaitHandle.WaitAny(new[] { stop, wake }, due ? 5000 : 1000) == 0) break;
                }
            }
            catch (Exception) { RecordWorkerFailure(); }
            finally
            {
                cleaned.TrySetResult(true);
                lock (gate) { foreach (var lease in leases.Values) lease.Dispose(); leases.Clear(); }
            }
        }
        private void RecordWorkerFailure()
        {
            ModulePin[] want;
            lock (gate) want = Wanted();
            foreach (var pin in want) Fail(pin, new ModuleFailure("io"));
            Persist();
            RuntimeDiagnostics.Phase("module_fetch_failed", "io");
        }
        internal void Cycle()
        {
            if (InstallResult != null && installClock == null) installClock = System.Diagnostics.Stopwatch.StartNew();
            ModulePin[] want, keep; int revision; bool drop;
            lock (gate) { want = Wanted(); keep = WithOwn(lastPlan); revision = generation; drop = rejected; rejected = false; }
            // Checkpoint on the fetch thread before spending bandwidth on a new
            // plan. The updater and heartbeat never wait for this disk write.
            Persist();
            if (cleanedGeneration != revision)
            {
                lock (gate) foreach (var id in leases.Keys.Except(want.Select(Id)).ToArray()) DropLease(id);
                try { Cleanup(keep); cleanedGeneration = revision; }
                catch (IOException) { /* Retry pruning. Each module must still check its own ancestors. */ }
                catch (UnauthorizedAccessException) { /* Leave the inaccessible tree intact. */ }
            }
            foreach (var pin in want)
            {
                if (Stopped()) return;
                long? headerLength = null;
                try
                {
                    if (drop && pin == ModulePins.Execution) RecheckRejected(pin);
                    bool delayed, integrityDelay;
                    lock (gate)
                    {
                        if (generation != revision) return;
                        if (persistedGeneration != revision && !ModulePins.Current.Contains(pin)) continue;
                        var row = rows.First(r => r.Matches(pin));
                        delayed = row.NextTicks > now().Ticks;
                        integrityDelay = row.Error == "hash_mismatch" || row.Error == "size_mismatch";
                    }
                    if (delayed)
                    {
                        // Backoff governs transfers. A new folder protection failure must
                        // still reach the next heartbeat without waiting for a download.
                        try { using (store.Open(pin, false)) { } }
                        catch (FileNotFoundException) { }
                        catch (DirectoryNotFoundException) { }
                        if (!integrityDelay || !(File.Exists(pin.StorePath(store.Install)) ||
                            (ModulePins.Current.Contains(pin) && File.Exists(pin.BundledPath(store.Install))))) continue;
                    }
                    bool held; lock (gate) held = leases.ContainsKey(Id(pin));
                    if (!held)
                    {
                        ModuleResponse Request(long offset)
                        {
                            var response = request(pin, offset);
                            headerLength = response.Length;
                            return response;
                        }
                        if (!transfer.Ensure(pin, Request, (phase, pct) => Progress(pin, phase, pct),
                            () => Stopped() || Volatile.Read(ref generation) != revision, allowDownload: !delayed)) continue;
                    }
                    ModuleImage lease = null;
                    if (held) { using (store.Open(pin, false)) { } }
                    else lease = ModuleImage.OpenVerified(pin.StorePath(store.Install), pin.Size, pin.Sha256,
                        checkedDirectories: store.Open(pin, false));
                    lock (gate)
                    {
                        if (generation != revision) { lease?.Dispose(); return; }
                        if (lease != null) leases.Add(Id(pin), lease);
                        var r = rows.First(row => row.Matches(pin));
                        if (r.State != "ready" || r.Error != "") dirty = true;
                        r.State = "ready"; r.Error = ""; r.Percent = 100; r.NextTicks = 0; r.Failures = r.IntegrityFailures = 0;
                    }
                }
                catch (OperationCanceledException) { return; }
                catch (Exception e)
                {
                    lock (gate) DropLease(Id(pin));
                    var failure = e as ModuleFailure ?? new ModuleFailure("io");
                    if (Fail(pin, failure))
                    {
                        var detail = pin.Name + " " + failure.Message;
                        if (headerLength.HasValue) detail += " content_length=" + headerLength.Value.ToString(CultureInfo.InvariantCulture);
                        RuntimeDiagnostics.Phase("module_fetch_failed", detail);
                    }
                }
                ReportInstallResult();
                Persist();
            }
        }
        private void ReportInstallResult()
        {
            var report = InstallResult;
            if (report == null) return;
            bool ready;
            long bytes;
            lock (gate)
            {
                ready = ModulePins.Current.All(p => leases.ContainsKey(Id(p)));
                if (!ready && !ModulePins.Current.Any(p => rows.Any(r => r.Matches(p) && r.State == "blocked"))) return;
                bytes = ModulePins.Current.Where(p => leases.ContainsKey(Id(p))).Sum(p => p.Size);
                InstallResult = null;
            }
            try { report(ready, bytes, installClock.ElapsedMilliseconds); } catch { }
        }
        private void DropLease(string id)
        { if (leases.TryGetValue(id, out var file)) { leases.Remove(id); file.Dispose(); } }
        private void RecheckRejected(ModulePin pin)
        {
            // A lease already proves this identity and prevents replacement. A
            // delayed hint must never remove a good file installed in the meantime.
            lock (gate) if (leases.ContainsKey(Id(pin))) return;
            string path = pin.StorePath(store.Install);
            if (!File.Exists(path)) return;
            using (store.Open(pin, false))
            {
                try { using (ModuleImage.OpenVerified(path, pin.Size, pin.Sha256)) { } }
                catch (InvalidDataException error)
                {
                    store.RemoveEntry(path);
                    throw new ModuleFailure(error);
                }
            }
        }
        internal void Cleanup(ModulePin[] want)
        {
            if (!Directory.Exists(store.Root)) return;
            var keepDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var keepFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Exception incomplete = null;
            foreach (var pin in want.Concat(new[] { RustDeskManager.Package }))
            {
                string file = pin.StorePath(store.Install), dir = Path.GetDirectoryName(file);
                keepFiles.Add(file); keepFiles.Add(file + ".part"); keepDirs.Add(dir); keepDirs.Add(Path.GetDirectoryName(dir));
            }
            void Visit(string dir)
            {
                using (store.OpenTree(dir, false))
                    foreach (string child in Directory.EnumerateFileSystemEntries(dir))
                    {
                        try
                        {
                            if (keepFiles.Contains(child)) continue;
                            if (keepDirs.Contains(child))
                            {
                                if ((File.GetAttributes(child) & FileAttributes.ReparsePoint) == 0) Visit(child);
                            }
                            else store.RemoveEntry(child);
                        }
                        catch (Exception e) when (e is IOException || e is UnauthorizedAccessException)
                        { if (incomplete == null) incomplete = e; }
                    }
            }
            Visit(store.Root);
            if (incomplete != null) throw new IOException("module_cleanup_incomplete", incomplete);
        }
    }
}
