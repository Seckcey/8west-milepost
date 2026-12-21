using System;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent
{
    // Why a new session that follows the Windows screen may begin right now, or why not.
    internal enum FronteraReadinessState { Checking, Paused, Prelogon, Locked, Ordinary, Unverified, Remote, Multiple, Unavailable, Starting, Active, Cleanup }

    internal enum FronteraOccupancy { None, Starting, Active, Cleanup }

    // One answer, as it was at one moment. Nothing about who is signed in is in here, because this one leaves the PC.
    internal sealed class FronteraReadiness
    {
        internal readonly FronteraReadinessState State;
        internal readonly long AdmissionRevision;
        internal readonly FronteraPauseState Pause;
        internal readonly string Candidate; // The verified installation, or null.
        private readonly bool _desktop;

        internal FronteraReadiness(FronteraReadinessState state, long admissionRevision, FronteraPauseState pause, string candidate, bool desktop = false)
        {
            _desktop = desktop;
            State = state;
            AdmissionRevision = admissionRevision;
            Pause = pause;
            Candidate = candidate;
        }

        internal bool Ready => Admits(State, _desktop);

        // An open desktop only where the installed parts and this PC are qualified for it.
        internal static bool Admits(FronteraReadinessState state, bool desktop)
            => state == FronteraReadinessState.Prelogon || state == FronteraReadinessState.Locked || (state == FronteraReadinessState.Ordinary && desktop);

        // As Milepost hears it. An open desktop has two words, because only one of them lets a session begin.
        internal string Word => State == FronteraReadinessState.Ordinary && Ready ? "desktop" : State.ToString().ToLowerInvariant();
    }

    // Decides whether new sessions may begin. It needs no Companion, nobody at the PC and no picture. The number goes up with
    // everything that matters, so a session that was asked for under an earlier number can never begin, also when everything looks
    // the same again. A running session asks for its own authority elsewhere and never here.
    internal sealed class FronteraReadinessRule
    {
        private readonly object _gate = new object();
        private readonly Func<long> _now;
        private readonly Func<FronteraPauseState> _pause;
        private readonly Func<string> _candidate;
        private readonly Func<FronteraOccupancy> _occupancy;
        private readonly Func<Func<bool>, bool> _hold;
        private readonly Func<bool> _desktop;
        private long _changes, _revision = 1;
        private FronteraSessionFacts _facts; // The last ones, while they count.
        private long _since;
        private bool _confirmed;
        private Key _last;

        // Everything that a session which begins now rests on.
        private struct Key
        {
            internal FronteraReadinessState State;
            internal FronteraSessionFacts Facts;
            internal FronteraPauseState Setting; // What was decided with. Only its number is compared.
            internal long Pause, Changes;
            internal string Candidate;
            internal bool Desktop;
        }

        /// <param name="pause">The setting of this computer. Null when it is missing, and that counts as a pause.</param>
        /// <param name="candidate">The digest of the installed parts when all of them were verified, or null.</param>
        /// <param name="hold">Runs something while nobody can change the pause setting.</param>
        /// <param name="desktop">Sessions may also begin on an open desktop: the installed helper is qualified for that, and Windows asks
        /// for approvals somewhere else, see FronteraTunnelWindows.ApprovalsAreSeparate. The person there must not run everything with
        /// extra rights either, which is looked at with everything else. Without it they may not. A session that runs
        /// goes on either way. Asked often, so it has to answer at once.</param>
        internal FronteraReadinessRule(Func<long> now, Func<FronteraPauseState> pause, Func<string> candidate, Func<FronteraOccupancy> occupancy, Func<Func<bool>, bool> hold = null, Func<bool> desktop = null)
        {
            _hold = hold ?? (action => action());
            _desktop = desktop ?? (() => false);
            _now = now;
            _pause = pause;
            _candidate = candidate;
            _occupancy = occupancy;
            _last = new Key { State = FronteraReadinessState.Checking };
        }

        // Ask before Windows is looked at, and give the answer back with what was seen.
        internal long Begin() { lock (_gate) return _changes; }

        // Null when the look failed. False when something had happened meanwhile. Then it says nothing.
        internal bool Accept(long changes, FronteraSessionFacts facts)
        {
            lock (_gate)
            {
                if (changes != _changes) return false;
                if (_facts != null && _now() - _facts.Time > FronteraConsoleObserver.StaleMs) Lapse(); // This look took too long. Nobody knew anything for a moment, also when nobody asked.
                if (facts == null)
                {
                    _facts = null;
                    _confirmed = false;
                }
                else if (_facts == null || !facts.Equals(_facts) || facts.Lock != _facts.Lock || facts.Time < _facts.Time)
                {
                    // Something else, or a gap in which anything could have happened. It begins again.
                    _since = facts.Time;
                    _confirmed = false;
                    _facts = facts;
                    _changes++;
                }
                else
                {
                    if (facts.Time - _since >= FronteraConsoleObserver.SampleMs) _confirmed = true;
                    _facts = facts;
                }
                Judge();
                return true;
            }
        }

        // Windows reported a change. Nothing from before it counts.
        internal void Invalidate()
        {
            lock (_gate)
            {
                _changes++;
                _facts = null;
                _confirmed = false;
                Judge();
            }
        }

        // The number under which a session may begin now, or null. A session that has been asked for keeps asking until it has begun.
        // So this says nothing about that session itself, only about everything else.
        internal long? Admission()
        {
            lock (_gate)
            {
                var now = Judge();
                return FronteraReadiness.Admits(now.State, now.Desktop) ? _revision : (long?)null;
            }
        }

        // Begins a session under the number that it was asked for, or not at all. A pause or a change that Windows reports comes before
        // this or after it, never in the middle: one that was already told always wins.
        internal bool Commit(long revision, Func<bool> begin)
        {
            lock (_gate) return _hold(() => Admission() == revision && begin());
        }

        internal FronteraReadiness Read()
        {
            FronteraOccupancy occupied;
            try { occupied = _occupancy(); }
            catch (Exception) { occupied = FronteraOccupancy.Cleanup; } // Nobody can say that nothing is left.
            lock (_gate)
            {
                var now = Judge();
                var state = occupied == FronteraOccupancy.Starting ? FronteraReadinessState.Starting : occupied == FronteraOccupancy.Active ? FronteraReadinessState.Active
                    : occupied == FronteraOccupancy.Cleanup ? FronteraReadinessState.Cleanup : now.State;
                return new FronteraReadiness(state, _revision, now.Setting, now.Candidate, now.Desktop);
            }
        }

        // Under the lock. What holds now. Whatever is different from the last time takes a new number.
        private Key Judge()
        {
            var pause = ReadPause();
            string candidate;
            try { candidate = _candidate(); }
            catch (Exception) { candidate = null; }
            bool desktop;
            try { desktop = candidate != null && _facts?.Ordinary == true && _desktop(); }
            catch (Exception) { desktop = false; }
            var key = new Key { Desktop = desktop, Setting = pause, Pause = pause?.Revision ?? -1, Candidate = candidate, Changes = _changes, Facts = _facts };
            key.State = candidate == null ? FronteraReadinessState.Unavailable : pause == null || pause.Paused ? FronteraReadinessState.Paused : Seen();
            var same = key.State == _last.State && key.Pause == _last.Pause && key.Candidate == _last.Candidate && key.Desktop == _last.Desktop && key.Changes == _last.Changes;
            if (!same && _revision != long.MaxValue) _revision++;
            _last = key;
            return _revision == long.MaxValue ? new Key { State = FronteraReadinessState.Unavailable, Setting = pause } : key; // There is no number left for another session.
        }

        private FronteraReadinessState Seen()
        {
            if (_facts == null) return FronteraReadinessState.Checking;
            var age = _now() - _facts.Time;
            if (age < 0 || age > FronteraConsoleObserver.StaleMs) // Also while a question to Windows hangs.
            {
                Lapse();
                return FronteraReadinessState.Unverified;
            }
            if (!_confirmed) return FronteraReadinessState.Checking;
            switch (_facts.Presence)
            {
                case FronteraConsolePresence.Remote: return FronteraReadinessState.Remote;
                case FronteraConsolePresence.Transition: return FronteraReadinessState.Checking;
                case FronteraConsolePresence.Physical: break;
                default: return FronteraReadinessState.Unverified;
            }
            switch (_facts.Status)
            {
                case FronteraLogonStatus.Competing: return FronteraReadinessState.Multiple;
                case FronteraLogonStatus.VerifiedPrelogon: return FronteraReadinessState.Prelogon;
                case FronteraLogonStatus.VerifiedInteractive:
                    return _facts.Lock == FronteraConsoleLock.Locked ? FronteraReadinessState.Locked : _facts.Lock == FronteraConsoleLock.Unlocked ? FronteraReadinessState.Ordinary : FronteraReadinessState.Unverified;
                default: return FronteraReadinessState.Unverified;
            }
        }

        private void Lapse()
        {
            _facts = null;
            _confirmed = false;
            _changes++;
        }

        private FronteraPauseState ReadPause()
        {
            try { return _pause(); }
            catch (Exception) { return null; }
        }
    }

    // Looks at the Windows session ten times a second and whenever Windows reports a change, and says when the answer is another one.
    internal sealed class FronteraConsoleReadiness : IDisposable
    {
        private readonly Func<long> _now;
        private readonly Func<FronteraSessionEvidence> _read;
        private readonly Action _changed;
        private readonly FronteraWake _wake = new FronteraWake();
        private readonly CancellationTokenSource _over = new CancellationTokenSource();
        private long _sequence, _told = -1;
        private FronteraReadinessState _toldState;

        internal FronteraReadinessRule Rule { get; }

        /// <param name="changed">There is another answer. Called from one thread at a time, and it has to return soon.</param>
        internal FronteraConsoleReadiness(Func<long> now, Func<FronteraSessionEvidence> read, FronteraReadinessRule rule, Action changed)
        {
            _now = now;
            _read = read;
            _changed = changed;
            Rule = rule;
        }

        internal void Start()
        {
            _ = Task.Run(LookAsync);
            _ = Task.Run(TellAsync);
        }

        // Safe on a Windows callback.
        internal void Invalidate()
        {
            Rule.Invalidate();
            _wake.Signal();
        }

        private async Task LookAsync()
        {
            while (!_over.IsCancellationRequested)
            {
                var changes = Rule.Begin();
                FronteraSessionFacts facts = null;
                var began = _now();
                try { facts = FronteraSessionFacts.Classify(Interlocked.Increment(ref _sequence), began, _read()); }
                catch (Exception) { /* A failed look says nothing. */ }
                if (!Rule.Accept(changes, facts)) continue; // Something happened meanwhile. Look again at once.
                try { await _wake.WaitAsync((int)FronteraConsoleObserver.SampleMs, _over.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }

        // On its own, so that an answer that ends by itself is told also while a question to Windows hangs.
        private async Task TellAsync()
        {
            while (!_over.IsCancellationRequested)
            {
                var now = Rule.Read();
                if (now.AdmissionRevision != _told || now.State != _toldState)
                {
                    _told = now.AdmissionRevision;
                    _toldState = now.State;
                    try { _changed(); }
                    catch (Exception) { /* Whoever reads it sees it at the next look. */ }
                }
                try { await Task.Delay((int)FronteraConsoleObserver.SampleMs / 2, _over.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }

        public void Dispose() => FronteraTunnelRun.CancelQuietly(_over);
    }
}
