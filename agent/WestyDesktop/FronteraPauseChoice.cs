using System;
using System.Threading;
using System.Threading.Tasks;
using EightWest.FronteraLocal;

namespace EightWest.Desktop
{
    // What the menu of the tray icon says about Frontera.
    internal static class FronteraTrayWords
    {
        internal const string Pause = "Pause new Frontera sessions", Resume = "Allow Frontera sessions again";

        /// <param name="panel">A support session is open on this desktop. Both kinds have a panel with Stop then, and nothing in this
        /// menu ends them.</param>
        /// <param name="pause">What there is to say about a pause, or null.</param>
        /// <param name="ready">The Agent could open an attended session right now.</param>
        /// <param name="answered">The Agent has answered, and new sessions are not paused. On a PC whose sessions follow the Windows screen
        /// it needs nothing from here, so that is all that can be known about it.</param>
        internal static string Status(bool panel, string pause, bool ready, bool answered)
            => panel ? "Frontera: Support session open. To end it, press Stop on its panel."
                : pause ?? (ready ? "Frontera: Ready" : answered ? "Frontera: New sessions allowed" : "Frontera: Not ready");
    }

    // Companion's side of "Pause new Frontera sessions". The Agent keeps the setting. A pause works here at once and is repeated
    // until the Agent has it. A resume works only when the Agent says so.
    internal sealed class FronteraPauseChoice
    {
        private enum Wish { None, Pause, Resume }

        private readonly object _gate = new object();
        private readonly Func<string, CancellationToken, Task<string>> _ask;
        private readonly Action _paused;
        private Wish _wish;
        private long _press, _seen;
        private bool _isPaused, _unsaved;

        /// <param name="ask">Sends one line to the verified Agent and returns its answer, or null.</param>
        /// <param name="paused">Called whenever sharing has to be withdrawn here.</param>
        internal FronteraPauseChoice(Func<string, CancellationToken, Task<string>> ask, Action paused)
        {
            _ask = ask;
            _paused = paused;
        }

        internal bool Paused { get { lock (_gate) return _isPaused; } }
        internal bool Waiting { get { lock (_gate) return _wish != Wish.None; } }
        internal string Status
        {
            get
            {
                lock (_gate)
                    return _wish == Wish.Pause ? "Frontera: Pausing" : _wish == Wish.Resume ? "Frontera: Resuming"
                        : !_isPaused ? null : _unsaved ? "Frontera: Paused until restart" : "Frontera: Paused";
            }
        }

        internal void Choose(bool pause)
        {
            lock (_gate)
            {
                _press++;
                _wish = pause ? Wish.Pause : Wish.Resume;
                if (pause) _isPaused = true;
            }
            if (pause) _paused();
        }

        // Tells the Agent what was chosen, or asks what holds. False when the Agent did not answer.
        internal async Task<bool> SyncAsync(CancellationToken cancellation)
        {
            Wish wish;
            long press, seen;
            lock (_gate) { wish = _wish; press = _press; seen = _seen; }
            var nonce = FronteraCompanionProtocol.NewNonce();
            var line = await _ask(wish == Wish.Pause ? FronteraPauseProtocol.Pause(nonce)
                : wish == Wish.Resume ? FronteraPauseProtocol.Resume(nonce, seen) : FronteraPauseProtocol.Status(nonce), cancellation).ConfigureAwait(false);
            if (!FronteraPauseProtocol.TryReadState(line, nonce, out var paused, out var revision, out var saved)) return false;
            bool withdraw;
            lock (_gate)
            {
                _seen = revision;
                if (_press != press) return true; // Pressed again meanwhile. The next call carries that.
                // A resume that was refused is over too. There is a newer pause, or it could not be saved, and the person sees that.
                _wish = Wish.None;
                _unsaved = !saved;
                withdraw = paused && !_isPaused;
                _isPaused = paused;
            }
            if (withdraw) _paused();
            return true;
        }
    }
}
