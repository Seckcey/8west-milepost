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

    // Collects facts on its own schedule: at a steady pace, and at once after Windows reports a change. Facts that a change
    // overtook while they were collected are thrown away. Not used in production until the Agent owns these attempts.
    internal sealed class FronteraConsoleSampler
    {
        private readonly FronteraWake _wake = new FronteraWake();
        private readonly long _paceMs, _staleMs;
        private long _changes;
        private Accepted _accepted;

        private sealed class Accepted { internal long Changes, Time; }

        internal FronteraConsoleSampler(long paceMs, long staleMs)
        {
            _paceMs = paceMs;
            _staleMs = staleMs;
        }

        // Safe on a Windows callback. A burst causes one new look, and every signal still counts as a change.
        internal void Signal()
        {
            Interlocked.Increment(ref _changes);
            _wake.Signal();
        }

        // Ask right before relying on what was last accepted. False from the moment Windows reports a change, and when the facts
        // are too old, also while the next look hangs. Safe from any thread.
        internal bool IsCurrent(long now)
        {
            var accepted = Volatile.Read(ref _accepted);
            return accepted != null && accepted.Changes == Interlocked.Read(ref _changes) && now >= accepted.Time && now - accepted.Time < _staleMs;
        }

        // Accepts null when there are no facts to rely on: a failed look, or changes that never leave one intact.
        internal async Task RunAsync<T>(Func<T> read, Action<T> accept, Func<long> now, CancellationToken cancellation) where T : class
        {
            var last = now();
            try
            {
                while (!cancellation.IsCancellationRequested)
                {
                    var changes = Interlocked.Read(ref _changes);
                    var began = now();
                    T facts = null;
                    var failed = false;
                    try { facts = read(); }
                    catch (Exception) { failed = true; }
                    if (cancellation.IsCancellationRequested) return;
                    var finished = now();
                    var intact = Interlocked.Read(ref _changes) == changes && finished >= began && finished - began < _staleMs;
                    if (failed || intact || finished < last || finished - last >= _staleMs)
                    {
                        last = now();
                        accept(intact ? facts : null);
                        Volatile.Write(ref _accepted, intact && facts != null ? new Accepted { Changes = changes, Time = began } : null);
                    }
                    try { await _wake.WaitAsync((int)_paceMs, cancellation).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return; }
                }
            }
            finally { Volatile.Write(ref _accepted, null); }
        }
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
