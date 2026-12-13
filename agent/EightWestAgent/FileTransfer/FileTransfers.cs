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

        internal static void StartupRecover(AgentState state, Func<ITransferApi> api)
        {
            lock (Gate)
            {
                _state = state;
                _stopping = false;
                foreach (var marker in state.FileTransfers)
                {
                    if (marker == null || Running.ContainsKey(marker)) continue;
                    if (marker.Publishing)
                    {
                        // A crash can fall on either side of the atomic rename.
                        bool published;
                        try { published = FileTransferFolder.MatchPublished(marker.Published); }
                        catch { published = false; }
                        if (!published) Interrupted(marker);
                        marker.Publishing = false;
                    }
                    if (marker.PendingOutput == null) Interrupted(marker);
                }
                if (state.FileTransfers.Count != 0) Save(state);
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
                var marker = new ActiveFileTransfer { JobId = id, Type = type };
                _latest = marker;
                state.FileTransfers.Add(marker);
                bool saved = Save(state);
                Start(marker, stop => {
                    var clock = new TransferClock();
                    Log.Info($"File transfer start job={id} direction={type}");
                    var result = saved ? Execute(marker, payload, api, stop, clock)
                        : TransferResult.Failed(type == "file_push" ? "write_failed" : "upload_failed");
                    lock (Gate)
                    {
                        if (state != _state) return;
                        marker.PendingOutput = result.Output;
                        marker.PendingOk = result.Success;
                        marker.Published = result.Published;
                        marker.Publishing = false;
                        Save(state);
                    }
                    int status = Deliver(marker, state, api, stop);
                    string outcome = status >= 200 && status < 300 ? "accepted"
                        : status >= 400 && status < 500 ? "refused" : "pending";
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
                                (identity, output) => PreparePublication(marker, identity, output))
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
                if (_stopping || marker != _latest) throw new FileTransferRefused("timed_out");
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

        private static int Deliver(ActiveFileTransfer marker, AgentState state, Func<ITransferApi> api, CancellationToken stop)
        {
            int status;
            try
            {
                using (var budget = stop.IsCancellationRequested ? new CancellationTokenSource(3000) : null)
                    status = api().PostTransferResult(marker.JobId, marker.PendingOk, marker.PendingOutput, budget?.Token ?? stop);
            }
            catch { return 0; }
            if (status == 404 || status == 410)
            {
                if (marker.Type == "file_push" && marker.PendingOk && marker.Published != null)
                {
                    bool deleted;
                    try { deleted = FileTransferFolder.DeletePublished(marker.Published); }
                    catch { deleted = false; }
                    Log.Info($"File transfer job={marker.JobId} http={status} deleted={deleted}");
                }
            }
            if (status >= 200 && status < 300 || status >= 400 && status < 500)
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
