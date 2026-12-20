using System;
using System.Collections.Generic;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;
using Protocol = EightWest.FronteraLocal.FronteraCompanionProtocol;

namespace EightWest.Desktop
{
    internal sealed class FronteraAvailability : IDisposable
    {
        private readonly FronteraAvailabilityWindows _windows = new FronteraAvailabilityWindows();
        private readonly CancellationTokenSource _shutdown = new CancellationTokenSource();
        private readonly Dictionary<string, long> _consumed = new Dictionary<string, long>(StringComparer.Ordinal);
        private readonly object _gate = new object();
        private CancellationTokenSource _window;
        private long _trayThrough, _generation, _agentThrough;
        private int _suspended, _closed, _childActive, _answered;
        private readonly FronteraPauseChoice _pause;
        private readonly SemaphoreSlim _pauseWake = new SemaphoreSlim(0, 1);

        internal FronteraAvailability()
        {
            _pause = new FronteraPauseChoice(AskAgentAsync, Withdraw);
            _ = Task.Run(RunAsync);
            _ = Task.Run(RunPauseAsync);
        }

        internal bool Paused => _pause.Paused;
        internal string Status => FronteraTrayWords.Status(Volatile.Read(ref _childActive) != 0 || FronteraAvailabilityWindows.ConsolePanelVisible(), _pause.Status,
            Eligible() && FronteraAvailabilityWindows.Now() < Interlocked.Read(ref _agentThrough), Volatile.Read(ref _answered) != 0);

        internal void SetPaused(bool value)
        {
            _pause.Choose(value);
            CheckPause();
        }

        // Also when the menu opens, because the Agent keeps the setting and somebody else may have changed it.
        internal void CheckPause()
        {
            try { _pauseWake.Release(); }
            catch (SemaphoreFullException) { /* It is already on its way. */ }
        }

        private async Task RunPauseAsync()
        {
            try
            {
                while (true)
                {
                    var answered = await _pause.SyncAsync(_shutdown.Token).ConfigureAwait(false);
                    Volatile.Write(ref _answered, answered ? 1 : 0);
                    await _pauseWake.WaitAsync(_pause.Waiting || !answered ? 2000 : 60_000, _shutdown.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        }

        private static async Task<string> AskAgentAsync(string line, CancellationToken cancellation)
        {
            try
            {
                using (var cutoff = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
                using (var peer = new FronteraAvailabilityWindows.Peer(FronteraPauseProtocol.Pipe))
                using (cutoff.Token.Register(peer.Stream.Dispose))
                {
                    cutoff.CancelAfter(Protocol.Startup);
                    peer.Verify();
                    await Protocol.WriteLine(peer.Stream, line, CancellationToken.None).ConfigureAwait(false);
                    var answer = await new FronteraPipeReader(peer.Stream).ReadLineAsync(CancellationToken.None).ConfigureAwait(false);
                    peer.Verify();
                    return answer;
                }
            }
            catch (Exception) when (!cancellation.IsCancellationRequested) { return null; }
        }

        internal void SetSuspended(bool value)
        {
            if (Interlocked.Exchange(ref _suspended, value ? 1 : 0) == 0 && value) ConsoleChanged();
        }

        internal void ConsoleChanged()
        {
            Interlocked.Exchange(ref _trayThrough, 0);
            Withdraw();
        }

        internal void TrayAlive(bool working)
        {
            var previous = Interlocked.Exchange(ref _trayThrough, working ? FronteraAvailabilityWindows.Now() + 2500 : 0);
            if (!working && previous != 0) Withdraw();
        }

        private bool Eligible() => Volatile.Read(ref _closed) == 0 && !Paused && Volatile.Read(ref _suspended) == 0
            && FronteraAvailabilityWindows.Now() < Interlocked.Read(ref _trayThrough);

        private void Withdraw()
        {
            Interlocked.Exchange(ref _agentThrough, 0);
            Interlocked.Increment(ref _generation);
            CancellationTokenSource current;
            lock (_gate) current = _window;
            if (current != null) CancelOffUi(current);
        }

        private static void CancelOffUi(CancellationTokenSource source) => ThreadPool.QueueUserWorkItem(_ =>
        {
            try { source.Cancel(); }
            catch (ObjectDisposedException) { }
            catch (AggregateException) { }
        });

        private async Task RunAsync()
        {
            try
            {
                while (!_shutdown.IsCancellationRequested)
                {
                    if (Eligible()) await CheckWindowAsync().ConfigureAwait(false);
                    await Task.Delay(1000, _shutdown.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            finally { _shutdown.Dispose(); }
        }

        private async Task CheckWindowAsync()
        {
            FronteraAvailabilityWindows.Child child = null;
            try
            {
                using (var cutoff = CancellationTokenSource.CreateLinkedTokenSource(_shutdown.Token))
                {
                    long entered;
                    lock (_gate) { _window = cutoff; entered = Interlocked.Read(ref _generation); }
                    try
                    {
                        bool Current() => !cutoff.IsCancellationRequested && Eligible()
                            && entered == Interlocked.Read(ref _generation);
                        if (!Current() || !FronteraInstalledImages.Match(typeof(FronteraAvailability).Assembly.Location,
                            FronteraInstalledImages.Companion) || !_windows.Healthy()) return;
                        var until = FronteraAvailabilityWindows.Now() + Protocol.Startup;
                        cutoff.CancelAfter(Protocol.Startup);
                        using (var peer = new FronteraAvailabilityWindows.Peer())
                        using (cutoff.Token.Register(peer.Stream.Dispose))
                        using (var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query | TokenAccessLevels.Duplicate))
                        using (var images = FronteraInstalledImages.Pin(identity.AccessToken))
                        {
                            var reader = new FronteraPipeReader(peer.Stream);
                            var used = new HashSet<string>(StringComparer.Ordinal);
                            bool ready = false;
                            bool Admitted() => Current() && FronteraAvailabilityWindows.Now() < until && _windows.Healthy();
                            while (Admitted())
                            {
                                peer.Verify();
                                var line = await reader.ReadLineAsync(cutoff.Token).ConfigureAwait(false);
                                if (!Protocol.TryReadRequest(line, out var nonce, out var attempt, out var rendezvous)
                                    || used.Count >= 1024 || !used.Add(nonce) || !Admitted()) return;
                                peer.Verify();
                                if (attempt != null)
                                {
                                    if (!ready || !Consume(nonce, attempt, rendezvous)) return;
                                    child = FronteraAvailabilityWindows.Launch(images, attempt, rendezvous, Admitted);
                                    if (child == null) return;
                                    Volatile.Write(ref _childActive, 1);
                                    if (!child.Ordinary || !Admitted()) return;
                                    peer.Verify();
                                    await Protocol.WriteLine(peer.Stream, Protocol.Spawned(nonce, child.Pid), cutoff.Token)
                                        .ConfigureAwait(false);
                                    // Keep the verified connection until Agent finishes the helper handoff and closes its side.
                                    await reader.ReadLineAsync(cutoff.Token).ConfigureAwait(false);
                                    return;
                                }

                                var verifiedAt = FronteraAvailabilityWindows.Now();
                                await Protocol.WriteLine(peer.Stream, Protocol.Ready(nonce), cutoff.Token).ConfigureAwait(false);
                                if (!Admitted()) return;
                                ready = true;
                                until = verifiedAt + Protocol.Freshness;
                                Interlocked.Exchange(ref _agentThrough, until);
                                var remaining = until - FronteraAvailabilityWindows.Now();
                                if (remaining <= 0) return;
                                cutoff.CancelAfter((int)remaining);
                            }
                        }
                    }
                    finally
                    {
                        Interlocked.Exchange(ref _agentThrough, 0);
                        lock (_gate) _window = null;
                    }
                }
            }
            catch (Exception) { /* An optional local availability failure cannot affect other Companion work. */ }
            finally
            {
                // Even a lost SPAWNED receipt cannot turn one request into a second process.
                if (child != null)
                {
                    try { using (child) await child.WaitForExitAsync(_shutdown.Token).ConfigureAwait(false); }
                    finally { Volatile.Write(ref _childActive, 0); }
                }
            }
        }

        private bool Consume(string nonce, string attempt, string rendezvous)
        {
            var now = FronteraAvailabilityWindows.Now();
            var expired = new List<string>();
            foreach (var value in _consumed) if (now >= value.Value) expired.Add(value.Key);
            foreach (var value in expired) _consumed.Remove(value);
            if (_consumed.Count > 765 || _consumed.ContainsKey(nonce) || _consumed.ContainsKey(attempt)
                || _consumed.ContainsKey(rendezvous)) return false;
            var expires = now + 30 * 60_000;
            _consumed.Add(nonce, expires);
            _consumed.Add(attempt, expires);
            _consumed.Add(rendezvous, expires);
            return true;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            Withdraw();
            CancelOffUi(_shutdown);
        }
    }
}
