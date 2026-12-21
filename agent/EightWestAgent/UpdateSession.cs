using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Endpoint;

namespace EightWest.Agent
{
    internal sealed class UpdateOffer
    {
        internal string Target, Key;
        internal Dictionary<string,object> Directive;
        internal ModulePin[] Modules;
        internal bool Invalid, MissingPackage;

        // Compare only the inputs used to validate and launch. This runs on the download worker.
        internal bool SameInputs(UpdateOffer other)
        {
            if (ReferenceEquals(this, other)) return true;
            foreach (var field in new[] { "url", "variant", "package", "authenticode" })
            {
                Directive.TryGetValue(field, out var value);
                other.Directive.TryGetValue(field, out var newer);
                if (!SameValue(value, newer)) return false;
            }
            return true;
        }

        private static bool SameValue(object value, object newer)
        {
            if (ReferenceEquals(value, newer)) return true;
            if (value is Dictionary<string,object> fields && newer is Dictionary<string,object> next)
                return fields.Count == next.Count && fields.All(f => next.TryGetValue(f.Key, out var v) && SameValue(f.Value, v));
            if (value is IList list && newer is IList nextList)
            {
                if (list.Count != nextList.Count) return false;
                for (int i = 0; i < list.Count; i++) if (!SameValue(list[i], nextList[i])) return false;
                return true;
            }
            return Equals(value, newer);
        }
    }

    internal interface IUpdateOperations
    {
        void Maintain(string current);
        bool Enabled();
        bool Allowed(UpdateOffer offer);
        bool ModulesReady(UpdateOffer offer);
        string Prepare(UpdateOffer offer, CancellationToken stop, Action<string> created);
        bool Enter();
        void Leave();
        void Verify(UpdateOffer offer, string msi, Action install);
        bool RestartsHeld();
        void Record(UpdateOffer offer, string directory);
        TaskStart RunTask(string msi, Func<bool> expired);
        void CleanUnstarted(string directory);
        void Failed();
        void Delete(string directory);
    }

    // The heartbeat only publishes the latest answer. A single worker owns all files and task I/O.
    internal sealed class UpdateSession
    {
        private readonly IUpdateOperations ops;
        private readonly Func<DateTime> now;
        private readonly TimeSpan launchLimit;
        private readonly object sync = new object();
        private UpdateOffer latest;
        private long revision;
        private bool held, stopped, pending, answered;
        private Timer daily, expiry;
        private Task worker;
        private CancellationTokenSource preparing;

        // Idle has no active offer. Preparing has an offer. Ready also has its verified MSI.
        private UpdateOffer active;
        private long activeRevision;
        private string directory, msi;
        private DateTime readyAt;

        internal UpdateSession(IUpdateOperations ops, Func<DateTime> now = null, TimeSpan? launchLimit = null)
        {
            this.ops = ops;
            this.now = now ?? (() => DateTime.UtcNow);
            this.launchLimit = launchLimit ?? TimeSpan.FromMinutes(5);
        }

        internal void Answer(UpdateOffer offer, bool restartsHeld)
        {
            lock (sync)
            {
                if (stopped) return;
                if (latest?.Key != offer?.Key || latest?.Invalid != offer?.Invalid)
                {
                    revision++;
                    var cancel = preparing;
                    if (cancel != null) Task.Run(() => Cancel(cancel));
                }
                latest = offer;
                held = restartsHeld;
                answered = true;
                if (daily == null) daily = new Timer(MaintenanceDue, null, TimeSpan.FromDays(1), TimeSpan.FromDays(1));
                Wake();
            }
        }

        private void MaintenanceDue(object unused)
        {
            lock (sync) { if (!stopped) Wake(); }
        }

        private void Wake()
        {
            pending = true;
            if (worker == null) worker = Task.Run((Action)Drain);
        }

        private static void Cancel(CancellationTokenSource source)
        { try { source?.Cancel(); } catch (ObjectDisposedException) { } }

        internal void Stop()
        {
            Task finish;
            CancellationTokenSource cancel;
            lock (sync)
            {
                stopped = true;
                daily?.Dispose();
                expiry?.Dispose();
                latest = null;
                revision++;
                cancel = preparing;
                Wake();
                finish = worker;
            }
            Cancel(cancel);
            finish.Wait(TimeSpan.FromSeconds(5));
        }

        internal bool Quiet { get { lock (sync) return worker == null; } }

        private bool CurrentForLaunch(UpdateOffer verified, long seen)
        {
            while (true)
            {
                UpdateOffer candidate;
                lock (sync)
                {
                    if (revision != seen || stopped || held) return false;
                    candidate = latest;
                }
                if (!verified.SameInputs(candidate)) return false;
                lock (sync)
                {
                    if (revision != seen || stopped || held) return false;
                    if (ReferenceEquals(candidate, latest)) return true;
                }
            }
        }

        private void Drain()
        {
            while (true)
            {
                UpdateOffer offer;
                long seen;
                bool stopping, received;
                lock (sync)
                {
                    if (!pending) { worker = null; return; }
                    pending = false;
                    received = answered;
                    answered = false;
                    offer = latest;
                    seen = revision;
                    stopping = stopped;
                }
                try
                {
                    bool expired = msi != null && now() - readyAt >= TimeSpan.FromDays(1);
                    if (active != null && (activeRevision != seen || !active.SameInputs(offer) || expired))
                    {
                        Log.Info(expired ? "The prepared update expired after 24 hours." : UpdateFailure.Cancelled);
                        Discard(false);
                        if (activeRevision == seen) continue;
                    }
                    if (stopping) continue;
                    ops.Maintain(directory);
                    if (!received || offer == null) continue;
                    if (!ops.Enabled())
                    {
                        if (active != null) Log.Info("The update was cancelled because automatic updates were turned off.");
                        Discard(false);
                        continue;
                    }
                    if (!ops.Allowed(offer)) { Discard(false); continue; }
                    if (active == null)
                    {
                        if (!ops.ModulesReady(offer)) continue;
                        active = offer;
                        activeRevision = seen;
                        using (var source = new CancellationTokenSource())
                        {
                            lock (sync)
                            {
                                if (revision != seen || stopped) { pending = true; continue; }
                                preparing = source;
                            }
                            try { msi = ops.Prepare(offer, source.Token, path => directory = path); }
                            finally { lock (sync) preparing = null; }
                        }
                        readyAt = now();
                        lock (sync)
                        {
                            if (!stopped)
                            {
                                expiry?.Dispose();
                                expiry = new Timer(MaintenanceDue, null, TimeSpan.FromDays(1), Timeout.InfiniteTimeSpan);
                            }
                        }
                    }
                    lock (sync)
                    {
                        if (revision != seen || held || stopped) continue;
                    }
                    TryLaunch(offer, seen);
                }
                catch (Exception ex)
                {
                    bool cancelled;
                    lock (sync) cancelled = stopped || revision != seen;
                    Log.Warn(cancelled ? UpdateFailure.Cancelled : UpdateFailure.Explain(ex));
                    try { Discard(!cancelled); } catch { Log.Warn("The agent could not remove the unfinished update files."); }
                }
            }
        }

        private void TryLaunch(UpdateOffer offer, long seen)
        {
            var media = msi;
            var source = directory;
            var clock = Stopwatch.StartNew();
            if (!ops.Enter()) return;
            int deadlinePassed = 0;
            bool Expired() => Volatile.Read(ref deadlinePassed) != 0 || clock.Elapsed >= launchLimit;
            // Only the verified worker or the deadline can claim this attempt.
            int admitted = 0;
            TaskStart? Submit()
            {
                if (Expired() || ops.RestartsHeld()) return null;
                if (!ops.ModulesReady(offer)) throw new UpdateFailure("The required modules changed.");
                TaskStart? start = null;
                bool recorded = false;
                try
                {
                    ops.Verify(offer, media, () =>
                    {
                        if (!ops.Enabled()) throw new UpdateFailure("Automatic updates were turned off.");
                        if (ops.RestartsHeld() || !CurrentForLaunch(offer, seen) || Expired()
                            || Interlocked.CompareExchange(ref admitted, 1, 0) != 0) return;
                        ops.Record(offer, source);
                        recorded = true;
                        start = Expired() ? TaskStart.Unknown : ops.RunTask(media, Expired);
                    });
                }
                catch (Exception) when (recorded)
                {
                    Log.Warn("The installer start could not be confirmed. Its files were kept.");
                    return TaskStart.Unknown;
                }
                return start;
            }

            TaskStart? result;
            bool timedOutBeforeAdmission = false;
            try
            {
                // The worker owns the file holds. A stalled Windows call cannot keep the job gate.
                var submission = Task.Factory.StartNew(Submit, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                var remaining = launchLimit - clock.Elapsed;
                bool completed;
                try { completed = submission.Wait(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero); }
                catch (AggregateException) { completed = true; } // GetResult below preserves the original exception.
                if (completed && !Expired()) result = submission.GetAwaiter().GetResult();
                else
                {
                    Volatile.Write(ref deadlinePassed, 1);
                    timedOutBeforeAdmission = Interlocked.CompareExchange(ref admitted, 2, 0) == 0;
                    result = TaskStart.Unknown;
                    submission.ContinueWith(t => { var ignored = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                }
            }
            finally { ops.Leave(); }
            if (!result.HasValue) return;
            lock (sync) { expiry?.Dispose(); expiry = null; }
            active = null;
            msi = directory = null;
            if (deadlinePassed != 0)
            {
                // Before admission no task could have received this path. Save only the target wait.
                if (timedOutBeforeAdmission) ops.Record(offer, "");
                Log.Warn("The installer start exceeded its time limit. Its files were kept.");
            }
            if (result == TaskStart.NotStarted)
            {
                try { ops.Failed(); }
                finally { ops.CleanUnstarted(source); }
            }
        }

        private void Discard(bool recordFailure = true)
        {
            if (active == null) return;
            lock (sync)
            {
                expiry?.Dispose();
                expiry = null;
                recordFailure &= !stopped;
            }
            var path = directory;
            active = null;
            msi = directory = null;
            try { if (recordFailure) ops.Failed(); }
            finally { if (path != null) ops.Delete(path); }
        }
    }
}
