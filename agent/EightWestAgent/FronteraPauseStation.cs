using System;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;
using Windows = EightWest.Agent.FronteraTunnelWindows;

namespace EightWest.Agent
{
    // Lets the Companion of whoever is signed in at this computer read and change the pause. One request for each connection,
    // from the verified installed program only. The setting itself holds without any of this.
    internal sealed class FronteraPauseStation : IDisposable
    {
        private const int RequestMilliseconds = 5000, RetryMilliseconds = 30_000;
        private readonly FronteraPauseSetting _setting;
        private readonly FronteraWake _wake = new FronteraWake();
        private readonly CancellationTokenSource _shutdown = new CancellationTokenSource();

        internal FronteraPauseStation(FronteraPauseSetting setting)
        {
            _setting = setting;
            _ = Task.Run(RunAsync);
        }

        // Somebody signed in, locked, unlocked or left.
        internal void Signal() => _wake.Signal();

        internal static string Answer(FronteraPauseSetting setting, FronteraPauseRequest request)
        {
            var now = request.Kind == FronteraPauseRequestKind.Pause ? setting.Pause()
                : request.Kind == FronteraPauseRequestKind.Resume ? setting.Resume(request.Seen) : setting.Read();
            return FronteraPauseProtocol.State(request.Nonce, now.Paused, now.Revision, now.Saved);
        }

        private async Task RunAsync()
        {
            var stopped = _shutdown.Token;
            try
            {
                while (!stopped.IsCancellationRequested)
                {
                    var served = false;
                    try { served = await ServeAsync(stopped).ConfigureAwait(false); }
                    catch (Exception) { /* One connection failed. The setting and the next connection are not affected. */ }
                    // Without an unlocked desktop nobody can ask. Windows gives a signal when that changes.
                    if (!served) await _wake.WaitAsync(RetryMilliseconds, stopped).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
        }

        private async Task<bool> ServeAsync(CancellationToken stopped)
        {
            using (var listener = Windows.Listen(FronteraPauseProtocol.Pipe))
            using (var cutoff = CancellationTokenSource.CreateLinkedTokenSource(stopped))
            {
                if (listener == null) return false;
                using (cutoff.Token.Register(listener.Dispose)) // This is what ends a pending wait, never a token of its own.
                {
                    var connected = listener.AcceptAsync(cutoff.Token);
                    while (!connected.IsCompleted)
                    {
                        using (var waiting = CancellationTokenSource.CreateLinkedTokenSource(stopped))
                        {
                            await Task.WhenAny(connected, _wake.WaitAsync(RetryMilliseconds, waiting.Token)).ConfigureAwait(false);
                            waiting.Cancel();
                        }
                        if (connected.IsCompleted || listener.ConsoleCurrent) continue;
                        cutoff.Cancel(); // The pipe was made for somebody who is not there any more.
                        try { await connected.ConfigureAwait(false); }
                        catch (Exception) { /* It was ended here. */ }
                        return true;
                    }
                    await connected.ConfigureAwait(false);
                    cutoff.CancelAfter(RequestMilliseconds);
                    using (var peer = listener.Authenticate(FronteraInstalledImages.Companion, cutoff.Token))
                    {
                        if (peer == null) return false;
                        var reader = new FronteraPipeReader(listener.Stream);
                        var line = await reader.ReadLineAsync(CancellationToken.None).ConfigureAwait(false);
                        if (!FronteraPauseProtocol.TryReadRequest(line, out var request) || !peer.VerifyMessage()) return false;
                        await FronteraCompanionProtocol.WriteLine(listener.Stream, Answer(_setting, request), CancellationToken.None).ConfigureAwait(false);
                        // Companion closes its side once it has read the answer. Closing first could lose it.
                        await reader.ReadLineAsync(CancellationToken.None).ConfigureAwait(false);
                        return true;
                    }
                }
            }
        }

        public void Dispose()
        {
            try { _shutdown.Cancel(); }
            catch (AggregateException) { /* A pipe that was closing already. */ }
        }
    }
}
