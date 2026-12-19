using System;
using System.Threading;
using System.Threading.Tasks;
using ConsoleState = EightWest.Agent.FronteraTunnelWindows.ConsoleState;

namespace EightWest.Agent
{
    // One pending wake per consumer, including when a change arrives just before a wait.
    // Never run the consumer's I/O on a Windows service callback.
    internal sealed class FronteraWake
    {
        private readonly SemaphoreSlim _pending = new SemaphoreSlim(0, 1);

        internal void Signal()
        {
            if (_pending.CurrentCount != 0) return;
            try { _pending.Release(); }
            catch (SemaphoreFullException) { /* a concurrent signal already queued the check */ }
        }

        internal Task<bool> WaitAsync(int delay, CancellationToken cancellation = default)
            => _pending.WaitAsync(delay, cancellation);
    }

    // This monitor reports physical console state only. It never starts a session,
    // establishes readiness, or changes the agent's permission to share a desktop.
    internal sealed class FronteraConsoleMonitor
    {
        private const int RefreshMs = 6000;
        private readonly FronteraWake _wake = new FronteraWake();
        private FronteraTunnelOffer _reported;
        private long _last;

        internal void Signal() => _wake.Signal();

        internal bool Due(FronteraTunnelOffer offer, long now, bool locked)
        {
            if (!locked || offer == null || !offer.IsFreshAt(now))
            {
                _reported = null;
                return false;
            }
            if (_reported != null && _reported.IsCurrent(offer, now) && now - _last < RefreshMs) return false;
            _reported = offer;
            _last = now;
            return true;
        }

        // A burst of notifications or a slow report must not postpone the next refresh.
        internal int NextCheck(long now) => _reported == null ? 1000
            : (int)Math.Max(1, RefreshMs - Math.Max(0, now - _last));

        internal async Task ObserveAsync(Func<FronteraTunnelOffer> authority, Func<FronteraTunnelRunTime> time,
            Func<ConsoleState> read, Action<FronteraTunnelOffer, CancellationToken, Func<bool>> report,
            CancellationToken cancellation)
        {
            while (!cancellation.IsCancellationRequested)
            {
                int delay = 1000; // retry transient failures independently of sharing and Stop
                try
                {
                    var offer = authority();
                    if (offer == null)
                    {
                        _reported = null;
                        delay = Timeout.Infinite;
                    }
                    else
                    {
                        var state = read();
                        if (Due(offer, time().Elapsed, state == ConsoleState.Locked))
                            report(offer, cancellation, () => !cancellation.IsCancellationRequested
                                && read() == ConsoleState.Locked && offer.IsCurrent(authority(), time().Elapsed));
                        if (state != ConsoleState.Unknown) delay = NextCheck(time().Elapsed);
                    }
                }
                catch (Exception) { /* An unavailable diagnostic cannot retire a valid session. */ }
                try { await _wake.WaitAsync(delay, cancellation).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }
    }
}
