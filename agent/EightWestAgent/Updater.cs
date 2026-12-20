using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Xml;
using EightWest.Endpoint;

namespace EightWest.Agent
{
    public static class Updater
    {
        private static readonly TimeSpan BackoffWindow = TimeSpan.FromHours(6);
        private static readonly TimeSpan VerifyBackoffBase = TimeSpan.FromMinutes(5);
        public static readonly TimeSpan StallGrace = TimeSpan.FromMinutes(30);

        public static void MaybeUpdate(Dictionary<string, object> directive, Config cfg, AgentState state) => MaybeUpdate(directive, cfg, state, false);

        public static void MaybeUpdate(Dictionary<string, object> directive, Config cfg, AgentState state, bool restartsHeld)
        {
            try
            {
                if (state == null || cfg == null) return;
                if (state.ActiveUpdateSession == null) state.ActiveUpdateSession = new UpdateSession(new Operations(cfg, state));
                state.ActiveUpdateSession.Answer(Offer(directive, cfg), restartsHeld);
            }
            catch { Log.Warn("The agent could not read the update offer."); }
        }

        internal static UpdateOffer Offer(Dictionary<string,object> directive, Config cfg)
        {
            if (!cfg.AutoUpdateEnabledFlag || directive == null) return null;
            string Field(string name) => directive.TryGetValue(name, out var value) ? value as string : null;
            var target = Field("target_version");
            if (!UpdateGuards.IsVersionUpgrade(Worker.Version, target)) return null;
            var result = new UpdateOffer { Target = target, Key = target, Directive = directive };
            if (!directive.TryGetValue("package", out var value) || !(value is Dictionary<string,object> package))
            { result.MissingPackage = true; return result; }
            var url = Field("url");
            string sha = Field("sha256");
            var catalog = package.TryGetValue("catalog_sha256", out var hash) ? hash as string : null;
            result.Invalid = !UpdateGuards.IsAllowedUpdateUrl(url, cfg.PortalUrl) || sha?.Length != 64 || catalog?.Length != 64;
            if (!result.Invalid) result.Key = target + "/" + sha + "/" + catalog;
            return result;
        }

        internal sealed class Operations : IUpdateOperations
        {
            private readonly AgentState state;
            private readonly Config cfg;
            private readonly Func<bool> enabled;
            private readonly Func<string, TaskInfo> query;
            private readonly Func<TimeSpan> elapsed;
            private string lastMissingTarget, preparedDigest;
            private TimeSpan nextMissingLog;
            private DateTime nextSweep;
            private bool previousPending;

            internal Operations(Config cfg, AgentState state, Func<bool> enabled = null, Func<string, TaskInfo> query = null,
                Func<TimeSpan> elapsed = null)
            {
                this.cfg = cfg;
                this.state = state;
                this.enabled = enabled ?? (() => Config.Load().AutoUpdateEnabledFlag);
                this.query = query;
                var timer = Stopwatch.StartNew();
                this.elapsed = elapsed ?? (() => timer.Elapsed);
            }

            public bool Enabled() => enabled();

            public void Maintain(string current)
            {
                previousPending = Reconcile(state, DateTime.UtcNow, query);
                var day = DateTime.UtcNow.Date;
                if (day < nextSweep) return;
                nextSweep = day.AddDays(1);
                try { PackageCache.Daily(state, current, previousPending); }
                catch (UpdateFailure failure) { Log.Warn(failure.Message); }
                catch { Log.Warn("The installer cache could not be checked. The agent will retry at the next daily check."); }
            }

            public bool Allowed(UpdateOffer offer)
            {
                var target = offer.Target;
                if (offer.MissingPackage)
                {
                    var changed = lastMissingTarget != target;
                    lastMissingTarget = target;
                    var time = elapsed();
                    if (changed && time >= nextMissingLog)
                    {
                        nextMissingLog = time + TimeSpan.FromHours(1);
                        Log.Info("Update " + target + " has no package and was skipped.");
                    }
                    return false;
                }
                if (previousPending || state.ShouldSkipUpdateForBackoff(target, BackoffWindow)
                    || state.ShouldSkipUpdateForVerifyBackoff(VerifyBackoffBase, BackoffWindow)) return false;
                try
                {
                    if (offer.Invalid) throw new InvalidDataException();
                    if (WindowsPackageUpdate.Core(offer.Directive))
                        offer.Modules = WindowsPackageUpdate.CoreModules(offer.Directive, cfg.PortalUrl);
                    else if (!WindowsPackageUpdate.IsValid(offer.Directive, cfg.PortalUrl)) throw new InvalidDataException();
                }
                catch (Exception)
                {
                    state.ActiveModuleFetcher?.SetPending(Array.Empty<ModulePin>());
                    Log.Warn("The update offer has invalid package details.");
                    state.RecordVerifyFailure();
                    return false;
                }
                try
                {
                    var task = query != null ? query(SystemTask.Update) : SystemTask.Query(SystemTask.Update, _ => false);
                    return !task.ActiveSystemTask;
                }
                catch { return true; } // Registration checks the name again before it can start an installer.
            }

            public bool ModulesReady(UpdateOffer offer)
            {
                var modules = state.ActiveModuleFetcher;
                modules?.SetPending(offer.Modules ?? Array.Empty<ModulePin>());
                // CoreModules returns the compiled pin instances in canonical order for unchanged modules.
                // A core-only fix must be able to repair a failing module downloader.
                return offer.Modules == null || offer.Modules.SequenceEqual(ModulePins.Current)
                    || (modules != null && modules.Ready(offer.Modules));
            }

            public string Prepare(UpdateOffer offer, CancellationToken stop, Action<string> created)
            {
                preparedDigest = offer.Directive["sha256"] as string;
                return WindowsPackageUpdate.Prepare(offer.Directive, cfg.PortalUrl, state.AuthToken, stop, created);
            }
            public bool Enter() => JobRunner.ExecGate.Wait(0);
            public void Leave() => JobRunner.ExecGate.Release();
            public void Verify(UpdateOffer offer, string msi, Action launch) => WindowsPackageUpdate.WithVerifiedMedia(offer.Directive, msi, launch);
            private bool sessionDeferred;
            public bool RestartsHeld() => state.HasPendingTokenSave() || state.FronteraBusy?.Invoke() == true
                || !FleetInstaller.RemoteIdle();
            public void Record(UpdateOffer offer, string directory)
            {
                state.OfferedInstallerSha256 = preparedDigest;
                state.RecordUpdateAttempt(offer.Target, directory);
            }
            public TaskStart RunTask(string msi, Func<bool> expired)
            {
                // Record closed admission to new attempts. Check once more for a launch
                // that entered the broker between verification and recording the task.
                if (RestartsHeld())
                {
                    sessionDeferred = true;
                    return TaskStart.NotStarted;
                }
                var result = SystemTask.TryRegisterAndRun(SystemTask.Update, BuildUpgradeTaskXml(msi), out var error, expired);
                if (expired()) return TaskStart.Unknown;
                if (result == TaskStart.Started)
                {
                    state.ResetVerifyFailure();
                    Log.Info("The installer task started.");
                }
                else if (result == TaskStart.Unknown) Log.Warn("The installer start is unknown. The agent kept the files and will check the task again. " + error);
                else Log.Warn("The installer task did not start. " + error);
                return result;
            }
            public void CleanUnstarted(string directory)
            {
                try { Delete(directory); }
                finally { state.FinishUpdate(false); }
            }
            public void Failed()
            {
                if (sessionDeferred) { sessionDeferred = false; return; }
                if (FronteraTunnelWire.IsDigest(preparedDigest)) state.FailedInstallerSha256 = preparedDigest;
                state.RecordVerifyFailure();
            }
            public void Delete(string directory) => PackageCache.DeleteAttempt(directory);
        }

        public static string BuildUpgradeTaskXml(string msi)
        {
            PackageCache.RequireMediaPath(msi);
            return SystemTask.Definition("msiexec.exe", "/i \"" + msi + "\" /qn /norestart");
        }

        private static bool MatchesTask(string msi, string definition)
        {
            var xml = new XmlDocument { XmlResolver = null };
            xml.LoadXml(definition);
            var ns = new XmlNamespaceManager(xml.NameTable);
            ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
            var actions = xml.SelectNodes("/t:Task/t:Actions/*", ns);
            var exec = actions.Count == 1 ? actions[0].SelectSingleNode("self::t:Exec", ns) : null;
            return exec != null && string.Equals(exec.SelectSingleNode("t:Command", ns)?.InnerText,
                Path.Combine(Environment.SystemDirectory, "msiexec.exe"), StringComparison.OrdinalIgnoreCase)
                && exec.SelectSingleNode("t:Arguments", ns)?.InnerText == "/i \"" + msi + "\" /qn /norestart";
        }

        internal static bool HasFinishedResult(TaskInfo info, bool matches, DateTime attempted) =>
            matches && info.Exists && info.Idle && info.HasRunSince(attempted);

        internal static bool Reconcile(AgentState state, DateTime now, Func<string, TaskInfo> query = null,
            Func<string, string, int, bool> write = null, Func<string, bool> deleteTask = null, Action<string> deleteMedia = null)
        {
            var dir = state?.LaunchedUpdateDirectory;
            if (string.IsNullOrEmpty(dir)) return false;
            try
            {
                string target = state.LastUpdateAttemptVersion, stamp = state.LastUpdateAttemptAtUtc;
                var msi = Path.Combine(dir, "download.msi");
                PackageCache.RequireMediaPath(msi);
                if (!Version.TryParse(target, out var version) || !DateTime.TryParseExact(stamp, "o",
                    CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var when) || when.Kind != DateTimeKind.Utc || when - now > TimeSpan.FromDays(1))
                    throw new InvalidDataException();
                var start = state.UpdateWindowStart(when, now);
                bool withinDay = now - start < TimeSpan.FromDays(1);
                TaskInfo task;
                try
                {
                    task = query != null ? query(SystemTask.Update) : SystemTask.Query(SystemTask.Update, xml => MatchesTask(msi, xml));
                }
                catch (XmlException) { throw; }
                catch
                {
                    if (withinDay) return true;
                    Log.Warn("Task Scheduler could not report the installer result within 24 hours.");
                    state.ClearUnusableUpdate();
                    return false;
                }
                bool ours = task.Exists && task.SystemPrincipal && MatchesTask(msi, task.Definition);
                if (ours && (task.State == SchedulerState.Queued || task.State == SchedulerState.Running))
                {
                    if (withinDay) return true;
                    Log.Warn("The installer task has no result after 24 hours.");
                }
                // A run of this exact, freshly registered package may also have the corrected clock.
                var earliestRun = start < when ? start.AddDays(-1) : when;
                if (!HasFinishedResult(task, ours, earliestRun))
                {
                    Log.Warn("The update record has no matching finished installer. Clearing the record.");
                    state.ClearUnusableUpdate();
                    return false;
                }
                int code = task.LastResult;
                try
                {
                    if (!(write ?? CompanionUpdateResult.Write)(target, stamp, code))
                        Log.Info("The installer receipt already exists or could not be saved. Installer exit code " + code + ".");
                }
                catch { Log.Warn("The installer receipt could not be saved. Installer exit code " + code + "."); }
                bool promoted = Version.Parse(Worker.Version) >= version;
                if (promoted) state.FailedInstallerSha256 = "";
                else if (code != 0 && code != 3010 && code != 1618 && FronteraTunnelWire.IsDigest(state.OfferedInstallerSha256)
                    && !FleetInstaller.WasDeferred(target, when))
                    state.FailedInstallerSha256 = state.OfferedInstallerSha256;
                try { state.FinishUpdate(promoted, promoted ? (DateTime?)null : now); }
                catch
                {
                    Log.Warn("The installer outcome could not be saved. The agent will check the finished task again.");
                    return false;
                }
                state.ResetVerifyFailure();
                if (!promoted && code != 0 && code != 3010)
                {
                    try { (deleteMedia ?? PackageCache.DeleteAttempt)(dir); }
                    catch { Log.Warn("The failed installer files could not be removed. The cache will be checked again."); }
                }
                if (!(deleteTask ?? SystemTask.TryDelete)(SystemTask.Update)) Log.Warn("The finished installer task could not be removed.");
            }
            catch
            {
                Log.Warn("The installer record could not be read or finished. Clearing it without removing any package files.");
                state.ClearUnusableUpdate();
            }
            return false;
        }

        public static int? UpdateStallState(string currentVersion, string attemptVersion,
                                            string attemptAtUtc, DateTime nowUtc, TimeSpan grace)
        {
            if (string.IsNullOrEmpty(attemptVersion)) return null;
            if (!UpdateGuards.IsVersionUpgrade(currentVersion, attemptVersion)) return 0;
            if (!DateTime.TryParse(attemptAtUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at)) return null;
            return (nowUtc - at.ToUniversalTime()) >= grace ? 1 : 0;
        }
    }
}
