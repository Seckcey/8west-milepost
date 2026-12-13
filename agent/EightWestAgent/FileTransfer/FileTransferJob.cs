using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using static EightWest.Agent.FileTransferRules;
using static EightWest.Agent.FileTransferFolder;

namespace EightWest.Agent
{
    internal interface ITransferClock
    {
        TimeSpan Elapsed { get; }
        void Wait(int seconds, CancellationToken stop);
    }

    internal sealed class TransferClock : ITransferClock
    {
        private readonly Stopwatch _timer = Stopwatch.StartNew();
        public TimeSpan Elapsed => _timer.Elapsed;
        public void Wait(int seconds, CancellationToken stop)
        {
            if (stop.WaitHandle.WaitOne(TimeSpan.FromSeconds(seconds))) stop.ThrowIfCancellationRequested();
        }
    }

    internal sealed class TransferResult : JobResult
    {
        internal PublishedFile Published;
        internal long Bytes;
        internal string Reason;
        internal int Code;

        internal static TransferResult Failed(string reason, int code = 0) => new TransferResult {
            Reason = reason, Code = code, ExitCode = 1, Output = Failure(reason)
        };
    }

    internal static class FileTransferJob
    {
        internal sealed class Progress : IDisposable
        {
            private readonly ITransferClock _clock;
            private readonly CancellationTokenSource _deadline;
            private TimeSpan _last;
            private int _backoff;
            private readonly TimeSpan _localLimit;
            private readonly FileTransferSource.PushWatchdog _watch;
            internal CancellationToken Token { get; }

            internal Progress(ITransferClock clock, CancellationToken stop, TimeSpan? localLimit = null, bool push = false)
            {
                _clock = clock;
                _deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                Token = _deadline.Token;
                _localLimit = localLimit ?? TimeSpan.FromSeconds(60);
                if (push) _watch = new FileTransferSource.PushWatchdog(Token);
                Commit();
            }

            internal void Local()
            {
                Arm(_localLimit);
                _watch?.Enable(true);
            }

            internal void Save()
            {
                FinishIo();
                Arm(_localLimit);
            }

            internal void FinishIo() => _watch?.Enable(false);

            internal void NetworkWait()
            {
                FinishIo();
                Arm(TimeSpan.FromMinutes(20));
            }

            private void Arm(TimeSpan limit)
            {
                var remaining = TimeSpan.FromMinutes(20) - (_clock.Elapsed - _last);
                if (Token.IsCancellationRequested || remaining <= TimeSpan.Zero) throw new FileTransferRefused("timed_out");
                _deadline.CancelAfter(remaining < limit ? remaining : limit);
            }

            internal void Commit()
            {
                FinishIo();
                _last = _clock.Elapsed;
                _deadline.CancelAfter(TimeSpan.FromMinutes(20));
                _backoff = 2;
            }

            internal void Check()
            {
                if (Token.IsCancellationRequested || _clock.Elapsed - _last >= TimeSpan.FromMinutes(20))
                    throw new FileTransferRefused("timed_out");
            }

            internal void Retry(int status = 0, int after = 0)
            {
                Check();
                if (status == 429) _clock.Wait(Math.Min(30, Math.Max(1, after)), Token);
                else
                {
                    _clock.Wait(_backoff, Token);
                    _backoff = Math.Min(60, 2 * _backoff);
                }
                Check();
            }

            public void Dispose()
            {
                _watch?.Dispose();
                _deadline.Dispose();
            }
        }

        private static bool Transient(int status) => status == 0 || status == 429 || status >= 500 && status < 600;
        private static bool Network(Exception e) => e is WebException || e is IOException;
        private static string Hex(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();

        internal static TransferResult RunPush(PushRequest request, int jobId, ITransferApi api, CancellationToken stop,
            ITransferClock clock, Action<PublishedFile, string> prepare = null, TimeSpan? localLimit = null,
            Action afterRename = null, AgentState state = null)
        {
            try
            {
                using (var progress = new Progress(clock, stop, localLimit, push: true))
                {
                    try { return Push(progress); }
                    catch (Exception) when (progress.Token.IsCancellationRequested) { return TransferResult.Failed("timed_out"); }
                }
            }
            catch (FileTransferRefused e) { return TransferResult.Failed(e.Reason, e.Code); }
            catch (OperationCanceledException) { return TransferResult.Failed("timed_out"); }
            catch (Exception e)
            {
                var error = WriteError(e);
                return TransferResult.Failed(error.Reason, error.Code);
            }

            TransferResult Push(Progress progress)
            {
                progress.Local();
                using var stage = PrepareStaging();
                progress.Local();
                using (var send = PrepareSendDirectory(state, progress.Save))
                {
                    progress.Local();
                    if (!HasSpace(request.Bytes)) throw new FileTransferRefused("no_space");
                    progress.Local();
                    PurgeStaging(stage.Path);
                    for (int attempt = 0; ; attempt++)
                    {
                        progress.Local();
                        using (var part = CreatePart(stage.Path, jobId))
                        {
                            var handle = part.SafeFileHandle;
                            bool published = false;
                            try
                            {
                                if (!Download(request, jobId, api, progress, part, out bool resumed))
                                {
                                    if (resumed && attempt == 0) continue;
                                    throw new FileTransferRefused("hash_mismatch");
                                }
                                progress.Local();
                                MarkFromInternet(handle);
                                progress.Local();
                                var output = SuccessPush(request.Bytes, request.Sha256, request.Name);
                                var receipt = Publish(part, send, request.Name, identity => {
                                    progress.Save();
                                    prepare?.Invoke(identity, output);
                                }, check: progress.Local, renamed: progress.FinishIo);
                                published = true;
                                afterRename?.Invoke();
                                return new TransferResult {
                                    Success = true, Bytes = request.Bytes, Published = receipt,
                                    Output = output
                                };
                            }
                            finally
                            {
                                progress.FinishIo();
                                if (!published) Discard(handle);
                            }
                        }
                    }
                }
            }
        }

        private static bool Download(PushRequest request, int jobId, ITransferApi api, Progress progress,
            FileStream part, out bool resumed)
        {
            var buffer = new byte[ChunkBytes];
            long offset = 0;
            resumed = false;
            progress.NetworkWait();
            using (var hash = SHA256.Create())
            {
                do
                {
                    progress.Check();
                    resumed |= offset > 0;
                    try
                    {
                        using (var response = api.OpenTransferContent(jobId, offset, progress.Token))
                        {
                            int status = response.Status;
                            if (Transient(status))
                            {
                                progress.Retry(status, response.RetryAfter);
                                continue;
                            }
                            if (status == 410) throw new FileTransferRefused("hash_mismatch", status);
                            if (response.Length != request.Bytes - offset || (offset == 0
                                ? status != 200 || response.Range != null
                                : status != 206 || response.Range != "bytes " + offset + "-" + (request.Bytes - 1) + "/" + request.Bytes))
                                throw new FileTransferRefused("download_failed", status);
                            while (offset < request.Bytes)
                            {
                                progress.Check();
                                int n = response.Stream.Read(buffer, 0, (int)Math.Min(buffer.Length, request.Bytes - offset));
                                if (n == 0) throw new EndOfStreamException();
                                progress.Local();
                                try { part.Write(buffer, 0, n); }
                                catch (IOException e) { throw WriteError(e); }
                                hash.TransformBlock(buffer, 0, n, null, 0);
                                offset += n;
                                progress.Commit();
                            }
                            if (response.Stream.ReadByte() != -1) throw new FileTransferRefused("download_failed", status);
                            break;
                        }
                    }
                    catch (Exception e) when (Network(e)) { progress.Retry(); }
                } while (true);
                progress.Local();
                hash.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                part.Flush(true);
                progress.Local();
                part.Position = 0;
                using (var verify = SHA256.Create())
                    return part.Length == request.Bytes && Hex(verify.ComputeHash(part)) == request.Sha256
                        && Hex(hash.Hash) == request.Sha256;
            }
        }

        internal static TransferResult RunPull(PullRequest request, int jobId, ITransferApi api, CancellationToken stop,
            ITransferClock clock)
        {
            try
            {
                using (var progress = new Progress(clock, stop))
                using (var source = FileTransferSource.Open(request.Path, MaxBytes, new WindowsFileProbe(),
                    TimeSpan.FromSeconds(30), progress.Token))
                using (var hash = SHA256.Create())
                {
                    long offset = 0;
                    var buffer = new byte[ChunkBytes];
                    while (offset < source.Length)
                    {
                        progress.Check();
                        int count = source.Read(buffer, buffer.Length);
                        hash.TransformBlock(buffer, 0, count, null, 0);
                        Upload(progress, offset, count, () => api.PostTransferChunk(jobId, offset, buffer, count, progress.Token));
                        offset += count;
                        progress.Commit();
                    }
                    hash.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                    string sha = Hex(hash.Hash);
                    source.RecheckIdentity();
                    Upload(progress, offset, 0, () => api.PostTransferFinal(jobId, offset, sha, progress.Token));
                    return new TransferResult {
                        Success = true, Bytes = offset, Output = SuccessPull(offset, sha, Path.GetFileName(request.Path))
                    };
                }
            }
            catch (FileTransferRefused e) { return TransferResult.Failed(e.Reason, e.Code); }
            catch (OperationCanceledException) { return TransferResult.Failed("timed_out"); }
            catch { return TransferResult.Failed("upload_failed"); }
        }

        private static void Upload(Progress progress, long offset, int count, Func<UploadReply> post)
        {
            while (true)
            {
                progress.Check();
                UploadReply reply;
                try { reply = post(); }
                catch (Exception e) when (Network(e)) { progress.Retry(); continue; }
                if (reply.Status == 410) throw new FileTransferRefused("hash_mismatch", 410);
                if ((reply.Status == 200 || reply.Status == 409 && count > 0) && reply.Bytes == offset + count) return;
                if (Transient(reply.Status) || reply.Status == 409 && count > 0 && reply.Bytes == offset)
                    progress.Retry(reply.Status, reply.RetryAfter);
                else throw new FileTransferRefused("upload_failed", reply.Status);
            }
        }
    }
}
