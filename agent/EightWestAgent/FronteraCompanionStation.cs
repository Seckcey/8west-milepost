using System;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;
using Protocol = EightWest.FronteraLocal.FronteraCompanionProtocol;
using Windows = EightWest.Agent.FronteraTunnelWindows;

namespace EightWest.Agent
{
    internal sealed class FronteraCompanionStation : IDisposable
    {
        private readonly Windows.Listener _listener;
        private readonly Func<long> _now;
        private readonly Func<bool> _offer;
        private readonly SemaphoreSlim _exchange = new SemaphoreSlim(1, 1);
        private long _freshThrough;
        private int _ended;

        internal FronteraCompanionStation(Windows.Listener listener, Func<long> now, Func<bool> offer)
        { _listener = listener; _now = now; _offer = offer; }

        internal Windows.ConsoleLogon Console => _listener.Console;
        internal bool StaffMediaReady => IsReady && Volatile.Read(ref _peer)?.StaffMedia == true;
        internal bool IsReady => Volatile.Read(ref _ended) == 0 && _now() < Interlocked.Read(ref _freshThrough);

        internal async Task RunAsync(CancellationToken stopped)
        {
            try
            {
                using (var cutoff = CancellationTokenSource.CreateLinkedTokenSource(stopped))
                using (cutoff.Token.Register(Dispose))
                {
                    cutoff.CancelAfter(Protocol.Startup);
                    await _listener.AcceptAsync(cutoff.Token).ConfigureAwait(false);
                    using (var peer = _listener.Authenticate(FronteraInstalledImages.Companion, cutoff.Token))
                    {
                        if (peer == null) return;
                        var reader = new FronteraPipeReader(_listener.Stream);
                        while (Volatile.Read(ref _ended) == 0 && !cutoff.IsCancellationRequested && _offer())
                        {
                            await _exchange.WaitAsync(cutoff.Token).ConfigureAwait(false);
                            try
                            {
                                if (Volatile.Read(ref _ended) != 0 || !_offer() || !peer.IsCurrent) return;
                                var nonce = Protocol.NewNonce();
                                var sent = _now();
                                await Protocol.WriteLine(_listener.Stream, Protocol.Check(nonce), cutoff.Token).ConfigureAwait(false);
                                var line = await reader.ReadLineAsync(cutoff.Token).ConfigureAwait(false);
                                if (line != Protocol.Ready(nonce) || !peer.VerifyMessage() || !_offer()) return;

                                var through = sent + Protocol.Freshness;
                                var left = through - _now();
                                if (left <= 0 || cutoff.IsCancellationRequested) return;
                                cutoff.CancelAfter((int)left);
                                _peer = peer;
                                _reader = reader;
                                Interlocked.Exchange(ref _freshThrough, through);
                            }
                            finally { _exchange.Release(); }
                            await Task.Delay(Protocol.Pulse, cutoff.Token).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch (Exception) { /* This local, optional availability link fails closed. */ }
            finally { Dispose(); }
        }

        // The exchange lock covers both the peer and parser while the station owns them.
        private Windows.Peer _peer;
        private FronteraPipeReader _reader;

        internal async Task<TResult> PresentAsync<TCandidate, TResult>(string nonce, string attempt, string rendezvous,
            Func<bool> dispatched, Func<uint, CancellationToken, Task<TCandidate>> authenticate,
            Func<TCandidate, Func<bool>, TResult> publish, CancellationToken cancellation)
            where TCandidate : class where TResult : class
        {
            try
            {
                await _exchange.WaitAsync(cancellation).ConfigureAwait(false);
                Task<string> companionEnded = null;
                try
                {
                    if (!IsReady || !_offer() || cancellation.IsCancellationRequested || !_peer.IsCurrent) return null;
                    using (cancellation.Register(Dispose))
                    {
                        if (!dispatched() || cancellation.IsCancellationRequested) return null;
                        await Protocol.WriteLine(_listener.Stream, Protocol.Present(nonce, attempt, rendezvous), cancellation)
                            .ConfigureAwait(false);
                        var line = await _reader.ReadLineAsync(cancellation).ConfigureAwait(false);
                        if (!Protocol.TryReadSpawned(line, nonce, out var pid) || !_peer.VerifyMessage()) return null;
                        companionEnded = _reader.ReadLineAsync(cancellation);
                        return await FronteraCompanionHandoff.CompleteAsync(companionEnded, token => authenticate(pid, token), publish,
                            () => IsReady && _offer() && _peer.IsCurrent, cancellation).ConfigureAwait(false);
                    }
                }
                finally
                {
                    Dispose();
                    if (companionEnded != null)
                        try { await companionEnded.ConfigureAwait(false); }
                        catch (Exception) { /* A read ending with the connection cannot extend this handoff. */ }
                    _exchange.Release();
                }
            }
            catch (Exception) { return null; }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _ended, 1) == 0) _listener.Dispose();
        }
    }
}
