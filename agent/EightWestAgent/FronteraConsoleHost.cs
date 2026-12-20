using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Foreground = EightWest.Agent.FronteraTunnelForeground;

namespace EightWest.Agent
{
    // Puts attempts that follow the Windows screen behind the scheduler that already runs the desktop ones. One at a time. It
    // needs nobody at the computer and no Companion. Where Stop works is decided for each screen, never here.
    internal sealed class FronteraConsoleHost : IFronteraTunnelForegroundHost, IFronteraEpochHost, IDisposable
    {
        private readonly object _gate = new object();
        private readonly FronteraPeerGate _peers = new FronteraPeerGate();
        private readonly Func<bool> _installed;
        private readonly Func<byte[], string, IFronteraPeerPort> _port;
        private readonly Func<FronteraForegroundEpochBinding, IFronteraConsoleScreens> _screens;
        private readonly FronteraInputRecovery _recovery;
        private readonly Action<string> _note;
        private FronteraForegroundEpochBinding _epoch, _leaving, _lastBinding;
        private FronteraConsoleAttempt _attempt;
        private readonly Func<string> _qualify;
        private bool _lastHadMedia, _lastConfirmed, _closed;
        // What became of the last attempts, for a scheduler that asks late. Nobody else knows that any more.
        private readonly List<(FronteraForegroundEpochBinding Binding, string Attempt, FronteraTunnelRunDrain Drain)> _ended = new List<(FronteraForegroundEpochBinding, string, FronteraTunnelRunDrain)>();

        /// <param name="installed">The reviewed peer and helper are installed and unchanged.</param>
        /// <param name="port">A new peer for this launch ID, of exactly the approved installation.</param>
        /// <param name="qualify">Checks all of that again and says which installation it is, or null. It takes a moment.</param>
        /// <param name="recovery">Where it is written down that a session may have left a key down. Without it nobody can type.</param>

        /// <param name="note">One line for the log about each attempt that is over, see FronteraEndReport.</param>
        internal FronteraConsoleHost(Func<bool> installed, Func<byte[], string, IFronteraPeerPort> port, Func<FronteraForegroundEpochBinding, IFronteraConsoleScreens> screens, Func<string> qualify = null, FronteraInputRecovery recovery = null, Action<string> note = null)
        {
            _note = note;
            _qualify = qualify;
            _recovery = recovery;
            _installed = installed;
            _port = port;
            _screens = screens;
        }

        public bool TrustedHelperInstalled { get { lock (_gate) if (_closed) return false; return _installed(); } }
        public bool StopVisible => true; // Always in Milepost. A desktop needs its own panel as well, see FronteraConsoleObserver.
        public bool SignedCleanupSupported => true;
        internal string LastEnd { get; private set; }

        // Whether a session is on its way, going on, or not cleared away yet. It is cleared away once its processes and its pictures are
        // gone. A key that it may have left down keeps nobody out, see FronteraConsoleAttempt.MayType.
        internal FronteraOccupancy Occupancy
        {
            get
            {
                FronteraConsoleAttempt attempt;
                lock (_gate) attempt = _attempt;
                return attempt?.Occupancy ?? FronteraOccupancy.None;
            }
        }

        public void SignalConsoleChange()
        {
            FronteraConsoleAttempt attempt;
            lock (_gate) attempt = _attempt;
            attempt?.ScreenChanged();
        }

        public Foreground.Peer ReadPeer()
        {
            FronteraConsoleAttempt attempt;
            lock (_gate) attempt = _attempt;
            return attempt?.ReadPeer() ?? default;
        }

        public bool AttachEpoch(FronteraForegroundEpochBinding binding)
        {
            if (binding == null) throw new ArgumentNullException(nameof(binding));
            lock (_gate)
            {
                if (_closed || _attempt != null) return false;
                _epoch = binding;
                _leaving = null;
                return true;
            }
        }

        public bool DetachEpoch(FronteraForegroundEpochBinding binding)
        {
            lock (_gate)
            {
                if (binding == null || !ReferenceEquals(_epoch, binding)) return false;
                if (_attempt != null) { _leaving = binding; return false; }
                _epoch = null;
                return true;
            }
        }

        public bool HasPendingObservation(FronteraForegroundEpochBinding binding)
        {
            lock (_gate) return binding != null && _attempt != null && ReferenceEquals(_attempt.Binding, binding) && _attempt.HadMedia;
        }

        public bool TryGetLastStopOutcome(FronteraForegroundEpochBinding binding, out bool hadMedia, out bool confirmed)
        {
            lock (_gate)
            {
                hadMedia = confirmed = false;
                if (binding == null) return false;
                if (_attempt != null && ReferenceEquals(_attempt.Binding, binding)) { hadMedia = _attempt.HadMedia; return hadMedia; } // Not settled, so not confirmed.
                if (!ReferenceEquals(_lastBinding, binding)) return false;
                hadMedia = _lastHadMedia;
                confirmed = _lastConfirmed;
                return true;
            }
        }

        public async Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation)
        {
            var found = _qualify == null ? null : await Task.Run(_qualify).ConfigureAwait(false);
            FronteraConsoleAttempt started;
            lock (_gate)
            {
                if (_closed || _epoch == null || _attempt != null || !_epoch.HasVerifiedStopVerifier || !_installed()) return null;
                if (_qualify != null && (found == null || found != _epoch.Candidate)) return null; // Only what was approved, and as it is now.
                var approved = _epoch.Candidate;
                _attempt = started = new FronteraConsoleAttempt(attempt, _epoch, launch => _port(launch, approved), _screens(_epoch), _peers, _recovery);
            }
            _ = started.Completion.ContinueWith(_ => Ended(started), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
            return await started.PresentAsync(presentBy, launchUntil, cancellation).ConfigureAwait(false);
        }

        private void Ended(FronteraConsoleAttempt attempt)
        {
            lock (_gate)
            {
                if (!ReferenceEquals(_attempt, attempt)) return;
                _attempt = null;
                _lastBinding = attempt.Binding;
                _lastHadMedia = attempt.HadMedia;
                _lastConfirmed = attempt.Confirmed;
                LastEnd = attempt.End;
                _ended.Add((attempt.Binding, attempt.Attempt, attempt.Drain));
                if (_ended.Count > 16) _ended.RemoveAt(0); // The scheduler asks about the last one only, and it does so before the next one begins.
                if (_leaving != null && ReferenceEquals(_epoch, _leaving)) _epoch = null;
                _leaving = null;
            }
            try { _note?.Invoke(attempt.Report); }
            catch (Exception) { /* Only a log line. */ }
            try { attempt.Binding.WakeScheduler(); }

            catch (Exception) { /* The scheduler looks again by itself. */ }
        }

        public Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation)
        {
            FronteraConsoleAttempt attempt;
            lock (_gate) attempt = _attempt;
            return attempt?.ExchangeAsync(request, cancellation) ?? Task.FromResult<byte[]>(null);
        }

        // Nothing here asks for a Stop with a frame, so there is nothing to acknowledge.
        public Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation) => Task.CompletedTask;

        public Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation)
        {
            FronteraConsoleAttempt active;
            lock (_gate)
            {
                active = _attempt;
                // Also while the next one runs. Only an attempt that never got this far has nothing to give back.
                for (var at = _ended.Count - 1; at >= 0; at--) if (_ended[at].Attempt == attempt) return Task.FromResult(_ended[at].Drain);
            }
            if (active == null) return Task.FromResult(new FronteraTunnelRunDrain(true, true, true));
            return active.Attempt == attempt ? active.DrainAsync(until, cancellation) : Task.FromResult(default(FronteraTunnelRunDrain));
        }

        public void Dispose()
        {
            lock (_gate) _closed = true; // A running attempt is ended by its run, and settles by itself.
        }
    }
}
