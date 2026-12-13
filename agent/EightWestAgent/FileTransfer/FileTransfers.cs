using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using static EightWest.Agent.FileTransferRules;

namespace EightWest.Agent
{
    internal static class FileTransfers
    {
        private static readonly object Gate = AgentState.FileGate;
        private static readonly SemaphoreSlim Slot = new SemaphoreSlim(1, 1);
        private static readonly Dictionary<ActiveFileTransfer, CancellationTokenSource> Running =
            new Dictionary<ActiveFileTransfer, CancellationTokenSource>();
        private static AgentState _state;
        private static ActiveFileTransfer _latest;
        private static bool _stopping;
        private static readonly long MarkerLifetime = TimeSpan.FromDays(3).Ticks;

        private static bool Trim(AgentState state)
        {
            var markers = state.FileTransfers;
            long now = DateTime.UtcNow.Ticks;
            bool changed = markers.RemoveAll(m => m == null) != 0;
            foreach (var marker in markers.ToArray())
            {
                if (marker.CreatedUtcTicks == 0 || marker.CreatedUtcTicks > now) { marker.CreatedUtcTicks = now; changed = true; }
                if (marker.CreatedUtcTicks > now - MarkerLifetime) continue;
                Drop(marker);
            }
            if (markers.Count > 8)
                foreach (var marker in markers.OrderBy(m => m.CreatedUtcTicks).Take(markers.Count - 8).ToArray())
                    Drop(marker);
            return changed;

            void Drop(ActiveFileTransfer marker)
            {
                markers.Remove(marker);
                changed = true;
                Log.Warn($"File transfer marker dropped job={marker.JobId}");
            }
        }

        internal static void StartupRecover(AgentState state, Func<ITransferApi> api)
        {
            lock (Gate)
            {
                _state = state;
                _stopping = false;
                bool changed = Trim(state);
                foreach (var marker in state.FileTransfers)
                {
                    if (marker == null || Running.ContainsKey(marker)) continue;
                    if (marker.PendingOutput == null) Interrupted(marker);
                }
                if (changed || state.FileTransfers.Count != 0) Save(state);
            }
            if (Slot.Wait(0))
            {
                try { FileTransferFolder.PurgeStaging(); }
                catch { Log.Warn("File transfer staging cleanup failed."); }
                finally { Slot.Release(); }
            }
            RetryPendingResult(state, api);
        }

        internal static void RetryPendingResult(AgentState state, Func<ITransferApi> api)
        {
            lock (Gate)
            {
                if (_stopping || state != _state) return;
                if (Trim(state)) Save(state);
                foreach (var marker in state.FileTransfers)
                    if (marker?.PendingOutput != null && !Running.ContainsKey(marker))
                        Start(marker, stop => Deliver(marker, state, api, stop));
            }
        }

        internal static void Begin(int id, string type, string payload, AgentState state, Func<ITransferApi> api)
        {
            lock (Gate)
            {
                if (_stopping || state != _state || state.FileTransfers.Any(m => m?.JobId == id)) return;
                if (_latest != null && (_latest.PendingOutput == null || _latest.Publishing) && Running.TryGetValue(_latest, out var previous))
                    Cancel(previous);
                var marker = new ActiveFileTransfer { JobId = id, Type = type, CreatedUtcTicks = DateTime.UtcNow.Ticks };
                _latest = marker;
                state.FileTransfers.Add(marker);
                Trim(state);
                bool saved = Save(state);
                Start(marker, stop => {
                    var clock = new TransferClock();
                    Log.Info($"File transfer start job={id} direction={type}");
                    var result = saved ? Execute(marker, payload, api, stop, clock)
                        : TransferResult.Failed(type == "file_push" ? "write_failed" : "upload_failed");
                    lock (Gate)
                    {
                        if (state != _state || !state.FileTransfers.Contains(marker)) return;
                        marker.PendingOutput = result.Output;
                        marker.PendingOk = result.Success;
                        marker.Published = result.Published;
                        marker.Publishing = false;
                        Save(state);
                    }
                    int status = Deliver(marker, state, api, stop);
                    string outcome = status >= 200 && status < 300 ? "accepted"
                        : TerminalRefusal(status) ? "refused" : "pending";
                    Log.Info($"File transfer end job={id} direction={type} bytes={result.Bytes} "
                        + $"outcome={outcome} reason={result.Reason ?? "none"} code={result.Code} http={status} ms={(long)clock.Elapsed.TotalMilliseconds}");
                });
            }
        }

        private static TransferResult Execute(ActiveFileTransfer marker, string payload, Func<ITransferApi> api,
            CancellationToken stop, TransferClock clock)
        {
            try
            {
                if (!Slot.Wait(15000, stop)) return TransferResult.Failed("timed_out");
                try
                {
                    lock (Gate)
                        if (_stopping || marker != _latest) return TransferResult.Failed("timed_out");
                    stop.ThrowIfCancellationRequested();
                    if (marker.Type == "file_push")
                        return TryParsePush(payload, out var push, out var reason)
                            ? FileTransferJob.RunPush(push, marker.JobId, api(), stop, clock,
                                (identity, output) => PreparePublication(marker, identity, output), state: _state)
                            : TransferResult.Failed(reason);
                    return TryParsePull(payload, out var pull)
                        ? FileTransferJob.RunPull(pull, marker.JobId, api(), stop, clock) : TransferResult.Failed("protected_path");
                }
                finally { Slot.Release(); }
            }
            catch (OperationCanceledException) { return TransferResult.Failed("timed_out"); }
            catch { return TransferResult.Failed(marker.Type == "file_push" ? "download_failed" : "upload_failed"); }
        }

        private static void PreparePublication(ActiveFileTransfer marker, PublishedFile identity, string output)
        {
            lock (Gate)
            {
                if (_stopping || marker != _latest || !_state.FileTransfers.Contains(marker))
                    throw new FileTransferRefused("timed_out");
                marker.Published = identity;
                marker.PendingOutput = output;
                marker.PendingOk = true;
                marker.Publishing = true;
                if (!Save(_state)) throw new FileTransferRefused("write_failed");
            }
        }

        private static void Interrupted(ActiveFileTransfer marker)
        {
            marker.Published = null;
            marker.PendingOutput = Failure(marker.Type == "file_push" ? "download_failed" : "upload_failed");
            marker.PendingOk = false;
        }

        private static bool TerminalRefusal(int status) => status >= 400 && status < 500 && status != 408 && status != 429;

        private static int Deliver(ActiveFileTransfer marker, AgentState state, Func<ITransferApi> api, CancellationToken stop)
        {
            bool Pending()
            {
                lock (Gate) return state == _state && state.FileTransfers.Contains(marker)
                    && marker.CreatedUtcTicks > DateTime.UtcNow.Ticks - MarkerLifetime;
            }
            if (!Pending()) return 0;
            if (marker.Publishing)
            {
                // A crash can fall on either side of the rename. An inaccessible file proves neither.
                bool published;
                try { published = FileTransferFolder.MatchPublished(marker.Published, state: state); }
                catch { return 0; }
                lock (Gate)
                {
                    if (!Pending()) return 0;
                    if (!published) Interrupted(marker);
                    marker.Publishing = false;
                    Save(state);
                }
            }
            int status = marker.DeleteStatus;
            if (status != 404 && status != 410)
            {
                try
                {
                    using (var budget = stop.IsCancellationRequested ? new CancellationTokenSource(3000) : null)
                        status = api().PostTransferResult(marker.JobId, marker.PendingOk, marker.PendingOutput, budget?.Token ?? stop);
                }
                catch { return 0; }
            }
            if ((status == 404 || status == 410) && marker.Type == "file_push" && marker.PendingOk && marker.Published != null)
            {
                lock (Gate)
                {
                    if (!Pending()) return 0;
                    marker.DeleteStatus = status;
                    Save(state);
                }
                bool deleted = false, modified = false;
                try { deleted = FileTransferFolder.DeletePublished(marker.Published, Pending, () => modified = true, state); }
                catch { return 0; }
                finally
                {
                    Log.Info(modified ? $"File transfer job={marker.JobId} kept modified file"
                        : $"File transfer job={marker.JobId} http={status} deleted={deleted}");
                }
            }
            if (status >= 200 && status < 300 || TerminalRefusal(status))
            {
                lock (Gate)
                {
                    if (state == _state && state.FileTransfers.Remove(marker)) Save(state);
                }
            }
            return status;
        }

        private static bool Save(AgentState state)
        {
            try { state.Save(); return true; }
            catch { Log.Warn("File transfer marker save failed."); return false; }
        }

        private static void Start(ActiveFileTransfer marker, Action<CancellationToken> action)
        {
            var cancel = new CancellationTokenSource();
            Running.Add(marker, cancel);
            try
            {
                BackgroundWork.Start("FileTransferJob", () => action(cancel.Token), onFinally: () => Finish(marker, cancel));
            }
            catch
            {
                if (marker.PendingOutput == null) Interrupted(marker);
                Finish(marker, cancel);
            }
        }

        private static void Finish(ActiveFileTransfer marker, CancellationTokenSource cancel)
        {
            lock (Gate)
            {
                Running.Remove(marker);
                if (_latest == marker) _latest = null;
                cancel.Dispose();
                Monitor.PulseAll(Gate);
            }
        }

        private static void Cancel(CancellationTokenSource cancel)
        {
            // Aborting a request can block. Keep it off the polling and service-control threads.
            Task.Run(() => { try { cancel.Cancel(); } catch { } });
        }

        internal static bool WaitForIdle(int milliseconds)
        {
            var elapsed = Stopwatch.StartNew();
            lock (Gate)
            {
                while (Running.Count > 0)
                {
                    int remaining = milliseconds - (int)elapsed.ElapsedMilliseconds;
                    if (remaining <= 0 || !Monitor.Wait(Gate, remaining)) return false;
                }
                return true;
            }
        }

        internal static void Stop()
        {
            lock (Gate)
            {
                _stopping = true;
                foreach (var cancel in Running.Values) Cancel(cancel);
            }
            WaitForIdle(4000);
        }
    }
}
