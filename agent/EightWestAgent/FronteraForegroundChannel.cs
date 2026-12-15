using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;
using Foreground = EightWest.Agent.FronteraTunnelForeground;

namespace EightWest.Agent
{
    internal sealed class FronteraForegroundChannel : IDisposable
    {
        private readonly object _gate = new object();
        private readonly Stream _pipe;
        private readonly FronteraPipeReader _parser;
        private readonly Func<bool> _current, _verifyMessage;
        private readonly Func<byte[], bool> _receiveStop;
        private readonly Func<long> _now;
        private readonly SemaphoreSlim _write = new SemaphoreSlim(1, 1);
        private readonly TaskCompletionSource<bool> _ackSettled = Signal<bool>();
        private TaskCompletionSource<byte[]> _reply;
        private Task _reader = Task.CompletedTask;
        private string _stopNonce;
        private long _ackUntil;
        private bool _closed, _ackStarted;

        internal FronteraForegroundChannel(Stream pipe, FronteraPipeReader parser, Func<bool> current, Func<bool> verifyMessage,
            Func<byte[], bool> receiveStop, Func<long> now)
        { _pipe = pipe; _parser = parser; _current = current; _verifyMessage = verifyMessage; _receiveStop = receiveStop; _now = now; }

        internal void Start() { lock (_gate) _reader = Task.Run(ReadAsync); }
        internal bool Alive { get { lock (_gate) return !_closed; } }

        private async Task ReadAsync()
        {
            try
            {
                while (Alive)
                {
                    var bytes = await _parser.ReadAsync(Foreground.MaximumFrame, CancellationToken.None).ConfigureAwait(false);
                    if (!Foreground.TryDecode(bytes, out var frame) || !_verifyMessage()) break;
                    TaskCompletionSource<byte[]> outstanding;
                    lock (_gate)
                    {
                        if (_closed || _stopNonce != null) break;
                        outstanding = _reply;
                        _reply = null;
                        if (frame.Type == Foreground.Kind.Stop) _stopNonce = frame.Nonce;
                    }
                    if (frame.Type == Foreground.Kind.Stop)
                    {
                        // Stop can arrive between requests, or overtake an outstanding reply.
                        // Mark the acknowledgment pending before the owner schedules its drain.
                        bool accepted = false;
                        try { accepted = _receiveStop(bytes); }
                        finally { outstanding?.TrySetResult(null); }
                        if (!accepted) break;
                        // Closing a Windows pipe immediately after WriteAsync can discard unread
                        // bytes. Give the helper its acknowledgment window to consume and close.
                        if (await _ackSettled.Task.ConfigureAwait(false))
                        using (var deadline = Deadline(Interlocked.Read(ref _ackUntil), _now, CancellationToken.None))
                        using (deadline.Token.Register(Dispose))
                            await _parser.ReadAsync(Foreground.MaximumFrame, deadline.Token).ConfigureAwait(false);
                        break;
                    }
                    if (outstanding == null) break;
                    outstanding.TrySetResult(bytes);
                }
            }
            catch (Exception) { /* Revoke the link on EOF, malformed data or a failed peer check. */ }
            finally { Dispose(); }
        }

        internal async Task<byte[]> ExchangeAsync(byte[] request, CancellationToken cancellation)
        {
            if (!Foreground.TryDecode(request, out var frame)
                || (frame.Type != Foreground.Kind.Hello && frame.Type != Foreground.Kind.Check
                    && frame.Type != Foreground.Kind.Prepare)) return null;
            var expected = Signal<byte[]>();
            lock (_gate)
            {
                if (_closed || _reply != null || _stopNonce != null) return null;
                _reply = expected;
            }
            bool accepted = false;
            try
            {
                using (cancellation.Register(() => CancelExchange(expected)))
                {
                    await _write.WaitAsync(cancellation).ConfigureAwait(false);
                    try
                    {
                        if (!CanWrite(stop: false) || !_current() || cancellation.IsCancellationRequested) return null;
                        await _pipe.WriteAsync(request, 0, request.Length, cancellation).ConfigureAwait(false);
                    }
                    finally { _write.Release(); }
                    if (cancellation.IsCancellationRequested) return null;
                    var reply = await expected.Task.ConfigureAwait(false);
                    if (!Foreground.TryDecode(reply, out var response) || response.Nonce != frame.Nonce
                        || !AllowedReply(frame.Type, response.Type) || !CanWrite(stop: false) || !_current()) return null;
                    accepted = true;
                    return reply;
                }
            }
            catch (Exception) { return null; }
            finally
            {
                if (!accepted) CancelExchange(expected);
            }
        }

        // The panel-only executable never receives material to open media or reports prepared keys.
        private static bool AllowedReply(Foreground.Kind sent, Foreground.Kind received)
            => (sent == Foreground.Kind.Hello && received == Foreground.Kind.HelloAck)
                || (sent == Foreground.Kind.Check && (received == Foreground.Kind.Visible || received == Foreground.Kind.Pending))
                || (sent == Foreground.Kind.Prepare && received == Foreground.Kind.PrepareAck);

        private void CancelExchange(TaskCompletionSource<byte[]> expected)
        {
            expected.TrySetResult(null);
            Close(preserveStop: true);
        }

        private bool CanWrite(bool stop)
        { lock (_gate) return !_closed && (stop ? _stopNonce != null : _stopNonce == null); }

        internal async Task AckAsync(byte[] response, long until, CancellationToken cancellation)
        {
            if (!Foreground.TryDecode(response, out var frame) || frame.Type != Foreground.Kind.StopAck) return;
            lock (_gate)
            {
                if (_closed || frame.Nonce != _stopNonce || _ackStarted) return;
                _ackStarted = true;
                Interlocked.Exchange(ref _ackUntil, until);
            }
            var committed = false;
            try
            {
                using (var deadline = Deadline(until, _now, cancellation))
                using (deadline.Token.Register(Dispose))
                {
                    await _write.WaitAsync(deadline.Token).ConfigureAwait(false);
                    try
                    {
                        if (!CanWrite(stop: true) || !_current() || deadline.IsCancellationRequested || _now() >= until) return;
                        await _pipe.WriteAsync(response, 0, response.Length, deadline.Token).ConfigureAwait(false);
                        committed = !deadline.IsCancellationRequested && _now() < until;
                    }
                    finally { _write.Release(); }
                }
            }
            catch (Exception) { /* A local ACK needs a completed write within its deadline. */ }
            finally { _ackSettled.TrySetResult(committed); }
        }

        internal async Task<bool> CloseAndSettleAsync(long until, CancellationToken cancellation)
        {
            // Claim closure atomically with the check for a newly received STOP.
            bool pending = !Close(preserveStop: true);
            using (var deadline = Deadline(until, _now, cancellation))
            {
                var expired = Task.Delay(Timeout.Infinite, deadline.Token);
                Task reader;
                lock (_gate) reader = _reader;
                try
                {
                    if (pending && await Task.WhenAny(_ackSettled.Task, expired).ConfigureAwait(false) == _ackSettled.Task
                        && await _ackSettled.Task.ConfigureAwait(false))
                        await Task.WhenAny(reader, expired).ConfigureAwait(false);
                    Dispose();
                    if (await Task.WhenAny(reader, expired).ConfigureAwait(false) != reader) return false;
                    await _write.WaitAsync(deadline.Token).ConfigureAwait(false);
                    _write.Release();
                    return !deadline.IsCancellationRequested && _now() < until;
                }
                catch (OperationCanceledException) { return false; }
                finally { deadline.Cancel(); }
            }
        }

        internal static CancellationTokenSource Deadline(long until, Func<long> now, CancellationToken cancellation)
        {
            var source = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            var left = until - now();
            if (left <= 0) source.Cancel();
            else source.CancelAfter((int)Math.Min(left, int.MaxValue));
            return source;
        }

        public void Dispose() => Close(preserveStop: false);

        private bool Close(bool preserveStop)
        {
            TaskCompletionSource<byte[]> outstanding;
            lock (_gate)
            {
                if (_closed) return true;
                if (preserveStop && _stopNonce != null) return false;
                _closed = true;
                outstanding = _reply;
                _reply = null;
            }
            outstanding?.TrySetResult(null);
            _ackSettled.TrySetResult(false);
            _pipe.Dispose();
            return true;
        }

        private static TaskCompletionSource<T> Signal<T>() => new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
