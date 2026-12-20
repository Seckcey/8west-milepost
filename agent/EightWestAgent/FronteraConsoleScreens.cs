using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Op = EightWest.Agent.FronteraHelperOp;

namespace EightWest.Agent
{
    // One running helper, already verified. Nobody else has its pipe.
    internal interface IFronteraHelperProcess : IDisposable
    {
        uint ProcessId { get; }
        bool SupportsPanelPosition { get; }
        Stream Pipe { get; }
        // Puts the memory and one end of a new pipe into the helper. Once. False when Windows refused any of it.
        bool Share(out ulong section, out ulong channel, out ulong cancel, out ulong inputCancel, out uint bytes);
        // From now on this helper wakes no display any more. It counts before this returns, whatever is still on its way to the helper.
        void CancelWake();
        // The same for typing and clicking. It begins like this, and only AllowInput takes it back.
        void CancelInput();
        // Only after the helper has accounted for the last withdrawal, and only for a screen that was allowed anew.
        void AllowInput();
        // Puts the same memory, for reading only, and the other end into the peer. Once, and only right before the peer is told,
        // because nobody else could close them there. False when Windows refused, and then nothing of it is left there.
        bool Give(uint peer, out ulong section, out ulong channel);
        // The peer never gets them. The helper then knows that nobody is there.
        void Withhold();
        Task<bool> WaitForExitAsync(int milliseconds);
        // Ends exactly this process.
        void Terminate();
    }

    // What one new helper has to be. It never changes, and whatever has happened since then makes the helper worthless.
    internal sealed class FronteraHelperLaunch
    {
        internal readonly uint Number, Session;
        internal readonly FronteraLogonIdentity Logon; // For the ordinary desktop: whose helper this is, and nobody else's. Null for the lock and sign-in screens.
        internal readonly byte[] Link;
        internal readonly long Changes; // What had been seen when this was decided.

        internal FronteraHelperLaunch(uint number, uint session, FronteraLogonIdentity logon, byte[] link, long changes)
        {
            Number = number;
            Session = session;
            Logon = logon;
            Link = link;
            Changes = changes;
        }

        internal bool Ordinary => Logon != null;
    }

    internal interface IFronteraHelperLauncher
    {
        // Starts and verifies one helper. Null when that failed, and then nothing of it is left or it is followed to its end in there.
        Task<IFronteraHelperProcess> StartAsync(FronteraHelperLaunch launch);
    }

    // The Windows side of one attempt. It looks at the session itself, gets a helper for what only a process inside can see,
    // and puts both together. A helper gets leave from here and from nowhere else, and it is never used again after any doubt
    // about what it gave back. One helper at a time.
    internal sealed class FronteraConsoleScreens : IFronteraConsoleScreens
    {
        internal const int PaceMs = 100, ExitMs = 2600, StartMs = 5000, RetryMs = 1000, WakeMs = 2000;
        internal const int MissedMs = 1000; // A helper went without a word. Windows has this long to say that its screen has gone as well.
        internal const int AccountMs = FronteraConsoleAttempt.SettleMs; // What was held is let go within this time, or nobody believes it. The end of a process may take longer.

        private readonly object _gate = new object();
        private readonly Func<long> _now;
        private readonly Func<FronteraSessionEvidence> _session;
        private readonly IFronteraHelperLauncher _launcher;
        private readonly Func<FronteraDisplayState> _display;
        private readonly Func<bool> _approvals;
        private readonly Action<string> _note;
        private readonly FronteraConsoleObserver _observer = new FronteraConsoleObserver();
        private readonly FronteraWake _wake = new FronteraWake();
        private readonly TaskCompletionSource<bool> _stopped = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private Action _fresh = () => { }, _doubt = () => { }, _localStop = () => { };
        private uint _peer, _lastNumber;
        private Helper _helper; // The one in use, or on its way in or out.
        private Helper _offered;
        private FronteraGoneHelper _gone;
        private FronteraScreenLook _look;
        private Secure _secure;
        private bool _settling, _disposed, _started;
        private bool? _apart; // Windows asks for approvals on a desktop of its own. Null before the first look. Without that an open desktop is never shown.
        private bool _over; // The Stop panel on the open desktop has ended this attempt, the helper there was lost, or a key may have stayed down. Nothing begins again.
        private long _changes; // How often something was reported that ends whatever was known.
        private FronteraDisplayState _shown = FronteraDisplayState.Unknown;
        private bool _asleep; // It was off, and nobody has said since then that it is on.
        private FronteraSessionFacts _facts; // The last ones, to notice a change before anything else.
        private bool _wakeSpent; // Once for each attempt, whatever became of it and whichever helper did it.
        private long _wokenAt, _authority;
        private Task _noting = Task.CompletedTask;
        private bool _allClean = true, _allReleased = true, _keysDoubted; // Over all helpers of this attempt.
        private bool _keysOpen; // One went with the screen that it served, before it could say what it held. The next one looks whether anything is down.
        private Helper _missed; // That one, until it is certain that its screen has gone.
        private string _why;
        // For the line about the end: what Windows said last, and whether it has ever named another sign-in than the attempt's own.
        private FronteraSessionEvidence _evidence;
        private FronteraObservationReason _observed;
        private FronteraLogonIdentity _person;
        // An unlock replaces the panel process. Remember only this attempt's last proven position for this sign-in.
        private FronteraLogonIdentity _panelOwner;
        private uint _panelPosition;
        private bool _otherAuthentication, _otherLogon;
        private string _windows; // As it was at the end.
        private readonly TaskCompletionSource<bool> _allGone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private long _sequence, _startAfter, _settleBy = long.MaxValue; // After that, no word about keys makes a Stop clean.
        private ulong _keysAccountedAt;

        // Everything that one look rests on. It never changes, and a newer look never lends it anything.
        private sealed class Basis
        {
            internal long Changes;
            internal uint Helper, Page;
            internal FronteraSurfaceFacts Surface;
        }

        // A locked or sign-in screen, proven just now. The page on it may be compared, and its display may be woken. It says nothing
        // about whether anybody may see it.
        private sealed class Secure
        {
            internal long At, Changes;
            internal uint Helper;
            internal FronteraSurfaceFacts Surface;
            internal bool Prelogon;
            internal bool Page => Surface.Desktop == FronteraConsoleDesktop.Winlogon;
        }

        private sealed class Helper
        {
            internal uint Number, Session;
            internal uint PanelPosition;
            internal FronteraLogonIdentity Logon; // Of an ordinary helper: the person whose open desktop it shows. Null for the lock and sign-in screens.
            internal bool Ordinary => Logon != null;
            internal long Changes;             // What was known when it was decided on.
            internal bool Overtaken;           // Something else was seen while it was starting.
            internal bool Planned;             // It leaves because Windows shows the other kind of screen now. Nothing is wrong with it.
            internal bool Prelogon, Ready, Leaving, Finished;
            internal bool Given;               // The peer has its two handles.
            internal bool Doubted, KeysDoubted; // An account was incomplete or did not fit. No later one takes that back.
            internal bool InputOpen;           // The event that ends input is not signaled now.
            internal bool MayType;             // Leave to type or click has been on its way to it.
            internal bool KeysOwed;            // The same since its last account. Only the next one can say that nothing is held.
            internal bool Busy;                // Something to do has been on its way to it since its last account.
            internal readonly FronteraKeysWatch Keys = new FronteraKeysWatch(); // Whether anything is down, as it sees that itself.
            internal bool Keep;                // It was asked to keep the display on, until then.
            internal long KeepUntil;
            internal bool Waking;              // It may be waking the display right now.
            internal readonly List<FronteraScreenStamp> Stamps = new List<FronteraScreenStamp>(); // What it got leave for since its last account.
            internal uint Compared, ComparedBefore; // How many comparisons it has told, and how many by its last account.
            internal readonly byte[] Link = FronteraPeerRecord.Random(16), PeerLink = FronteraPeerRecord.Random(16);
            internal IFronteraHelperProcess Process;
            internal ulong Section, Channel, Cancel, InputCancel;
            internal uint Bytes;
            internal readonly LinkedList<FronteraHelperMessage> Queue = new LinkedList<FronteraHelperMessage>();
            internal readonly FronteraWake Outgoing = new FronteraWake();
            internal readonly Dictionary<ulong, FronteraLayoutIdentity> Displays = new Dictionary<ulong, FronteraLayoutIdentity>();
            internal FronteraSurfaceFacts Surface;
            internal ulong PanelAt;            // The last proof of its panel on the helper's own clock. The surface has it on this one.
            internal long UsedSurface;
            internal readonly Queue<FronteraPageEvidence> Pages = new Queue<FronteraPageEvidence>();
            internal FronteraPageEvidence Page;
            internal long RestartedPage, HeardPage;
            internal ulong Revision, Awaiting; // The last number used, and the withdrawal that is not answered yet.
            internal ulong Withdrawn;          // The last withdrawal. Other words can have followed it.
            internal long AwaitingSince;
            internal bool Viewing, Active; // Somebody may see it; it may look at all.
            internal bool EverActive;      // Without any leave, and without a word about the display, it has done nothing and owes no account.
            internal FronteraHelperMessage LastAccount;
            internal readonly TaskCompletionSource<bool> Over = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        /// <param name="display">What Windows says about the display. Null when nobody can say.</param>
        /// <param name="note">One line for the log. Never anything about what a screen shows or who is on it.</param>
        /// <param name="approvals">Windows asks for approvals on a desktop of its own. Null for this computer's own setting.</param>
        internal FronteraConsoleScreens(Func<long> now, Func<FronteraSessionEvidence> session, IFronteraHelperLauncher launcher, Func<FronteraDisplayState> display = null, Action<string> note = null,
            Func<bool> approvals = null)
        {
            _approvals = approvals ?? FronteraTunnelWindows.ApprovalsAreSeparate;
            _display = display ?? (() => FronteraDisplayState.Unknown);
            _note = note ?? (_ => { });
            _now = now;
            _session = session;
            _launcher = launcher;
        }

        // Under the lock. The log gets its lines in order, but never while this is locked: whoever writes them may have a lock as well.
        private void Note(string line) => _noting = _noting.ContinueWith(_ => { try { _note(line); } catch (Exception) { /* Only a log line. */ } }, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);

        public void Start(uint peer, Action fresh, Action doubt, Action localStop)
        {
            lock (_gate)
            {
                if (_started || _disposed) return;
                _started = true;
                _peer = peer;
                _fresh = fresh;
                _doubt = doubt;
                _localStop = localStop;
            }
            _ = Task.Run(ObserveAsync);
        }

        public FronteraScreenLook Look() { lock (_gate) return _look; }

        public FronteraScreenHelper TakeHelper()
        {
            lock (_gate)
            {
                var helper = _offered;
                _offered = null;
                if (helper == null || helper.Leaving || _gone.Number != 0) return null;
                helper.Given = helper.Process.Give(_peer, out var section, out var channel);
                if (helper.Given) return new FronteraScreenHelper(helper.Number, helper.Process.ProcessId, section, helper.Bytes, channel, helper.PeerLink);
                Leave(helper);
                return null;
            }
        }

        public FronteraGoneHelper TakeGoneHelper()
        {
            lock (_gate)
            {
                var gone = _gone;
                _gone = default;
                return gone;
            }
        }

        // ---- leave

        public void Permit(FronteraScreenStamp stamp, FronteraScreenLook look, long authority, FronteraInputAuthority input)
        {
            lock (_gate)
            {
                _authority = authority;
                var helper = _helper;
                var basis = look?.Basis as Basis;
                if (_settling || basis == null || look.Seen.Kind > FronteraScreenKind.Ordinary || !ReferenceEquals(look, _look) || !Usable(helper) || helper.Number != basis.Helper || basis.Changes != _changes || _asleep || _display() != _shown || !Same(helper.Surface, basis.Surface)) return;
                if (basis.Page != 0 && (helper.Page?.Revision != basis.Page || helper.Pages.Any(news => news.Comparison != FronteraPageComparison.Same))) return; // The page has changed meanwhile.
                if (helper.Ordinary && !Apart()) { Forget(); _wake.Signal(); return; } // The setting can change while somebody is looking.
                if (input.Control && _keysOpen) return; // See FronteraScreenLook.KeysOpen. Whoever asks for that has not looked at it.
                if (_now() < look.At || !Until(Math.Min(authority, look.At + FronteraConsoleObserver.StaleMs), out var end))
                {
                    if (helper.Viewing) Withdraw(helper);
                    return;
                }
                helper.Viewing = helper.Active = helper.EverActive = true;
                if (input.Control && !helper.InputOpen) // Nothing is owed from before, see Usable. Without the leave below it still types nothing.
                {
                    helper.InputOpen = true;
                    helper.Process.AllowInput();
                }
                if (!helper.Ordinary) KeepOn(helper, true); // An open desktop goes to sleep as its own settings say.
                Post(helper, new FronteraHelperMessage(Op.Permit)
                {
                    Revision = ++helper.Revision, Look = (ulong)basis.Surface.Sequence, At = end, Generation = stamp.Generation, Mapping = stamp.Mapping, Context = look.Seen.Context, Layout = look.Seen.Layout,
                    PageRevision = basis.Page, Kind = look.Seen.Kind, Prelogon = look.Seen.Prelogon, Control = input.Control, ManifestDigest = input.ManifestDigest, ViewerSign = input.ViewerSign,
                });
            }
        }

        public void Compare(long authority)
        {
            lock (_gate)
            {
                _authority = authority;
                var helper = _helper;
                var secure = _secure;
                if (_settling || secure == null || !Usable(helper) || helper.Number != secure.Helper || secure.Changes != _changes || _display() != _shown || !Same(helper.Surface, secure.Surface)) return;
                if (_now() < secure.At || !Until(Math.Min(authority, secure.At + FronteraConsoleObserver.StaleMs), out var end))
                {
                    if (helper.Viewing) Withdraw(helper);
                    return;
                }
                if (_shown == FronteraDisplayState.Off) { Wake(helper, secure, end); return; }
                if (_asleep) return; // Dimmed or unknown after it was off. Only a display that is certainly on counts.
                KeepOn(helper, true);
                if (helper.Viewing || !secure.Page) return;
                helper.Active = helper.EverActive = true;
                Post(helper, new FronteraHelperMessage(Op.Permit) { Revision = ++helper.Revision, Look = (ulong)secure.Surface.Sequence, At = end, Kind = FronteraScreenKind.SignIn, Prelogon = secure.Prelogon });
            }
        }

        // Under the lock. While the display is off, Windows draws too rarely for any picture to be recent enough.
        private void Wake(Helper helper, Secure secure, ulong end)
        {
            if (_wakeSpent) return;
            _wakeSpent = true; // Before it is asked for. Nobody finds out afterwards that it happened twice.
            _wokenAt = _now();
            Note("The display is off. Helper " + helper.Number + " wakes it.");
            helper.Waking = helper.EverActive = true;
            Post(helper, new FronteraHelperMessage(Op.Wake) { Revision = ++helper.Revision, Look = (ulong)secure.Surface.Sequence, At = end, Session = secure.Surface.Session, Prelogon = secure.Prelogon });
        }

        private static bool Usable(Helper helper) => helper != null && helper.Ready && !helper.Leaving && helper.Awaiting == 0 && helper.Surface != null;

        private static bool Same(FronteraSurfaceFacts left, FronteraSurfaceFacts right)
            => left.Session == right.Session && left.Desktop == right.Desktop && left.UiAccess == right.UiAccess && left.Ordinary == right.Ordinary && left.Panel == right.Panel && left.Layout != null && left.Layout.Equals(right.Layout);

        // The same moment on the clock that the helper has. False when it has passed.
        private bool Until(long point, out ulong end)
        {
            var shared = FronteraSharedClock.Now; // Before the other clock, see FronteraSharedClock.At.
            var now = _now();
            end = FronteraSharedClock.At(shared, now, point);
            return point > now;
        }

        // Comparing may go on, because nobody sees anything of it.
        public void Revoke()
        {
            lock (_gate) if (_helper != null && _helper.Viewing) Withdraw(_helper);
        }

        public void Invalidate()
        {
            lock (_gate) Forget();
            _wake.Signal();
        }

        public void End()
        {
            lock (_gate)
            {
                Remember();
                _settling = true; // From here on nothing is allowed, and no other helper is started.
                if (_helper != null) Quietly(() => _helper.Process?.CancelWake());
                if (_helper != null) Quietly(() => _helper.Process?.CancelInput());
                _authority = 0;
                _offered = null;
                Forget();
                var helper = _helper;
                if (helper == null || !helper.Keep || !helper.Ready || helper.Leaving) return;
                helper.Keep = false;
                Until(_now() + 1000, out var end);
                Post(helper, new FronteraHelperMessage(Op.Keep) { Revision = ++helper.Revision, On = false, At = end });
            }
        }

        // Under the lock. Nothing that was known counts any more, also when everything looks the same again.
        private void Forget()
        {
            _changes++;
            _look = null;
            _secure = null;
            _observer.Interrupt();
            _helper?.Keys.Forget();
            if (_helper != null && (_helper.Active || _helper.Waking)) Withdraw(_helper);
        }

        // Under the lock. The helper gets no new leave before it has said what came back.
        private void Withdraw(Helper helper)
        {
            helper.InputOpen = false;
            Quietly(() => helper.Process?.CancelInput()); // Whatever it was told, and whatever is still on its way to it.
            if (helper.Waking || _settling) Quietly(() => helper.Process?.CancelWake()); // There is only one wake, so nothing else is lost.
            helper.Viewing = helper.Active = false;
            if (!helper.Ready || helper.Awaiting != 0) return;
            helper.Awaiting = helper.Withdrawn = ++helper.Revision;
            helper.AwaitingSince = _now();
            Post(helper, new FronteraHelperMessage(Op.Revoke) { Revision = helper.Revision });
        }

        // A withdrawal overtakes every leave that has not left yet.
        private static void Post(Helper helper, FronteraHelperMessage message)
        {
            if (message.Op == Op.Revoke || message.Op == Op.Finish)
                for (var node = helper.Queue.First; node != null;)
                {
                    var next = node.Next;
                    if (node.Value.Op == Op.Permit || node.Value.Op == Op.Wake) helper.Queue.Remove(node);
                    node = next;
                }
            helper.Queue.AddLast(message);
            helper.Outgoing.Signal();
        }

        // ---- looking

        private async Task ObserveAsync()
        {
            while (true)
            {
                lock (_gate) if (_disposed) return;
                try { if (!Observe()) return; }
                catch (Exception) { Doubt(); } // A failed look. The next one may work, and until then nothing is allowed.
                await _wake.WaitAsync(PaceMs).ConfigureAwait(false);
            }
        }

        private void Doubt()
        {
            lock (_gate) Forget();
            _doubt();
        }

        // False once the attempt has to end.
        private bool Observe()
        {
            long changes;
            lock (_gate) changes = _changes;
            var began = _now();
            var evidence = _session();
            var facts = FronteraSessionFacts.Classify(Interlocked.Increment(ref _sequence), began, evidence);
            lock (_gate)
            {
                _evidence = evidence;
                if (_person != null && evidence?.Logon != null)
                {
                    _otherAuthentication |= !evidence.Logon.SameAuthentication(_person);
                    _otherLogon |= !evidence.Logon.SameLogonSid(_person);
                }
            }
            var shown = _display();
            if (Turned(shown, facts, Apart())) { _doubt(); _wake.Signal(); return true; }
            FronteraObservationResult result;
            FronteraScreenLook before, after;
            lock (_gate)
            {
                if (_changes != changes) { _wake.Signal(); return true; } // All of this is from before something happened.
                before = _look;
                if (_wokenAt != 0 && _now() - _wokenAt > WakeMs) { _wokenAt = 0; Note("The display did not wake. It is not tried again."); }
                var helper = _helper;
                var usable = helper != null && helper.Ready && !helper.Leaving && helper.Surface != null ? helper : null;
                // The helper looks at its own pace. Its next look is worth a moment, and an old one is worth nothing.
                if (usable != null && usable.Surface.Sequence == usable.UsedSurface && began - usable.Surface.Time < 2 * PaceMs) return true;
                if (usable != null)
                {
                    usable.UsedSurface = usable.Surface.Sequence;
                    while (usable.Pages.Count > 1 && usable.Pages.Peek().Comparison == FronteraPageComparison.Same) usable.Pages.Dequeue(); // Every change is heard, also when there was more news after it.
                    if (usable.Pages.Count != 0) usable.Page = usable.Pages.Dequeue();
                }
                result = _observer.Observe(_now(), facts, usable?.Number ?? 0, usable?.Surface, usable?.Page);
                var seen = result.Observation;
                _observed = result.Reason;
                if (result.Disposition == FronteraObservationDisposition.End) Remember();
                var proven = seen.Session != 0 && seen.Verified && result.Disposition != FronteraObservationDisposition.End;
                if (proven && seen.Logon != 0 && _person == null) _person = facts.Logon;
                var locked = proven && (seen.Prelogon || seen.Lock == FronteraConsoleLock.Locked);
                var known = usable == null ? facts.Time : Math.Min(facts.Time, usable.Surface.Time);
                if (seen.Coverage == FronteraStopCoverage.LocalVerified) known = Math.Min(known, usable.Surface.PanelTime);
                _secure = locked && usable != null && !usable.Ordinary && FronteraConsoleObserver.Protected(facts, usable.Surface.Desktop) && usable.Surface.Session == seen.Session && usable.Surface.Layout?.IsValid == true && !usable.Surface.UiAccess
                    ? new Secure { At = known, Changes = _changes, Helper = usable.Number, Surface = usable.Surface, Prelogon = seen.Prelogon } : null;
                var page = seen.Kind == FronteraScreenKind.SignIn ? usable?.Page : null;
                var basis = usable == null ? null : new Basis { Changes = _changes, Helper = usable.Number, Surface = usable.Surface, Page = page?.Revision ?? 0 };
                var mixed = seen.Kind == FronteraScreenKind.Ordinary && _apart != true; // An approval could be asked for right there.
                var disposition = (_asleep || mixed) && result.Disposition == FronteraObservationDisposition.Current ? FronteraObservationDisposition.Suspend : result.Disposition;
                // The page may be older than everything else, see PageStaleMs. Whoever uses this look goes on counting 250 ms.
                if (page != null) known = Math.Min(known, page.Time + FronteraConsoleObserver.PageStaleMs - FronteraConsoleObserver.StaleMs);
                var clear = usable?.Keys.Clear(_now()) == true;
                if (clear && _keysOpen)
                {
                    _keysOpen = false;
                    _keysAccountedAt = FronteraSharedClock.Now;
                    Note("Helper " + usable.Number + " has seen that no key is down.");
                }
                after = _look = new FronteraScreenLook(disposition, seen, known, basis, mixed && result.Reason == FronteraObservationReason.None ? FronteraObservationReason.LocalApproval : result.Reason,
                    facts.Logon?.Number ?? 0, clear, _keysOpen, proven ? evidence.After : null);
                if (helper?.KeysOwed == true && !helper.KeysDoubted && helper.Awaiting != 0 && TooLate(helper)) DoubtKeys(helper);
                if (_missed != null && !_settling && IsOpen(facts)) WentWithItsPage(_missed);
                if (proven) Tend(seen, facts);
                if (usable != null && result.Reason == FronteraObservationReason.Page) StartPageAgain(usable);
                if (usable != null && usable.Active && disposition != FronteraObservationDisposition.Current && (_secure == null || !_secure.Page || _asleep)) Withdraw(usable); // Not even to be compared.
                if (proven) KeepOn(usable, locked);
            }
            if (result.Disposition == FronteraObservationDisposition.End) { _doubt(); return false; }
            var goesOn = after.Disposition == FronteraObservationDisposition.Current && (before?.Disposition != FronteraObservationDisposition.Current || after.Seen.Equals(before.Seen));
            if (goesOn || before?.Disposition != FronteraObservationDisposition.Current) _fresh(); else _doubt();
            return true;
        }

        // Something new about the session, or a display that has just gone off or on, ends everything that was known. It counts at once,
        // also while the helper has nothing new to say. Looking begins again after that.
        private bool Turned(FronteraDisplayState shown, FronteraSessionFacts facts, bool apart)
        {
            lock (_gate)
            {
                var other = _facts != null && (!facts.Equals(_facts) || facts.Lock != _facts.Lock); // Equal facts are about the same person, locked or not.
                _facts = facts;
                if (_apart != null && _apart != apart) // Either way. An open desktop begins again with new proofs.
                {
                    Note(apart ? "Windows asks for approvals on its own desktop again." : "Windows does not ask for approvals on its own desktop. An open desktop is not shown.");
                    other = true;
                }
                _apart = apart;
                if (shown == _shown)
                {
                    if (other) Forget();
                    return other;
                }
                Note("The display is " + shown.ToString().ToLowerInvariant() + (_wokenAt != 0 && shown == FronteraDisplayState.On ? ", " + (_now() - _wokenAt) + " ms after it was woken." : "."));
                if (shown == FronteraDisplayState.On) _wokenAt = 0;
                _asleep = shown == FronteraDisplayState.Off || (_asleep && shown != FronteraDisplayState.On);
                _shown = shown;
                Forget();
                KeepOn(_helper, null);
                return true;
            }
        }

        // A setting that cannot be read is not supported either.
        private bool Apart()
        {
            try { return _approvals(); }
            catch (Exception) { return false; }
        }

        // Under the lock. While somebody may look, the display does not go to sleep again. That is taken back only for a reason, not
        // for a moment of doubt, because a display that has waited long enough would go off at once.
        private void KeepOn(Helper helper, bool? locked)
        {
            if (helper == null || !helper.Ready || helper.Leaving) return;
            var now = _now();
            var live = now < _authority && !_asleep && !_settling;
            if (helper.Keep && now >= helper.KeepUntil) helper.Keep = false; // It has ended over there as well.
            if (locked == true && live && _shown != FronteraDisplayState.Unknown)
            {
                if (helper.Keep && _authority < helper.KeepUntil + 500) return; // Asked again only when that gives it more time.
                helper.Keep = helper.EverActive = true;
                helper.KeepUntil = _authority;
            }
            else if (helper.Keep && (_asleep || locked == false)) helper.Keep = false;
            else return;
            Until(helper.Keep ? helper.KeepUntil : now + 1000, out var end);
            Post(helper, new FronteraHelperMessage(Op.Keep) { Revision = ++helper.Revision, On = helper.Keep, At = end });
        }

        // Under the lock. The right helper for what is proven now. The lock and sign-in screens have one kind, and somebody's open desktop
        // the other, which runs as that person. One has ended for certain before the next one begins, so there are never two.
        private void Tend(FronteraConsoleObservation seen, FronteraSessionFacts facts)
        {
            if (_settling || _disposed || _over || _missed != null) return;
            var helper = _helper;
            var open = IsOpen(facts);
            var closed = seen.Prelogon || seen.Lock == FronteraConsoleLock.Locked;
            if (helper == null)
            {
                if (!closed && !(open && _apart == true)) return;
                if (_gone.Number != 0 || _lastNumber == uint.MaxValue || _now() < _startAfter) return; // The peer has to hear about the last one first.
                _helper = helper = new Helper { Number = ++_lastNumber, Session = seen.Session, Prelogon = seen.Prelogon, Logon = open ? facts.Logon : null, Changes = _changes };
                if (helper.Ordinary && helper.Logon.Equals(_panelOwner)) helper.PanelPosition = _panelPosition;
                _ = Task.Run(() => LiveAsync(helper));
            }
            else if (helper.Session != seen.Session || (helper.Prelogon && seen.Logon != 0) || (helper.Ordinary ? closed : open)) // Never carried over into somebody's session.
            {
                helper.Planned |= !helper.Leaving;
                Leave(helper);
            }
            else if (helper.Awaiting != 0 && TooLate(helper)) Leave(helper);
        }

        // Somebody has signed in, and the PC is not locked.
        private static bool IsOpen(FronteraSessionFacts facts) => facts.Status == FronteraLogonStatus.VerifiedInteractive && facts.Lock == FronteraConsoleLock.Unlocked && facts.Logon != null;

        // Under the lock. The helper of the sign-in page went without a word. When Windows goes on to the desktop, it went with its page,
        // and that is a change like any other. Otherwise it was lost, and nobody can say what it held. That is decided in time also
        // when Windows does not answer.
        private void Miss(Helper helper)
        {
            Forget(); // Whatever it was allowed ends now, and not only when this is decided.
            _keysOpen = true;
            _missed = helper;
            if (helper.Planned) { WentWithItsPage(helper); return; } // Windows has said so already.
            _ = Task.Run(async () =>
            {
                await Task.Delay(MissedMs).ConfigureAwait(false);
                lock (_gate)
                {
                    if (!ReferenceEquals(_missed, helper)) return;
                    _missed = null;
                    DoubtKeys(helper);
                }
            });
        }

        private void WentWithItsPage(Helper helper)
        {
            _missed = null;
            Note("Helper " + helper.Number + " went with the sign-in page. Nobody types before somebody has seen that no key is down.");
        }

        // Under the lock. Without a trustworthy comparison the page needs a new first picture, and that needs everything back first.
        private void StartPageAgain(Helper helper)
        {
            var page = helper.Page;
            if (page == null || !helper.Active || helper.Awaiting != 0 || page.Sequence <= helper.RestartedPage || page.Comparison == FronteraPageComparison.Changed) return;
            helper.RestartedPage = page.Sequence;
            Withdraw(helper);
        }

        // ---- one helper's life

        private async Task LiveAsync(Helper helper)
        {
            try
            {
                var starting = _launcher.StartAsync(new FronteraHelperLaunch(helper.Number, helper.Session, helper.Logon, helper.Link, helper.Changes));
                helper.Process = await starting.ConfigureAwait(false);
                bool wanted;
                lock (_gate)
                {
                    helper.Overtaken = helper.Ordinary && helper.Changes != _changes; // It was for a desktop of before that. Also when it looks the same again.
                    wanted = !helper.Leaving && !_settling && !helper.Overtaken; // Starting takes a while, and much can have happened.
                }
                if (helper.Process != null && wanted) await TalkAsync(helper).ConfigureAwait(false);
            }
            catch (Exception) { /* It is ended below, whatever it was. */ }
            await EndAsync(helper).ConfigureAwait(false);
        }

        private async Task TalkAsync(Helper helper)
        {
            if (!helper.Process.Share(out helper.Section, out helper.Channel, out helper.Cancel, out helper.InputCancel, out helper.Bytes)) return;
            var channel = new FronteraHelperChannel(helper.Process.Pipe, helper.Link);
            await channel.SendAsync(new FronteraHelperMessage(Op.Open)
            {
                Helper = helper.Number, PeerLink = helper.PeerLink, Section = helper.Section, SectionBytes = helper.Bytes, Channel = helper.Channel, Cancel = helper.Cancel,
                Role = helper.Ordinary ? FronteraHelperRole.Ordinary : FronteraHelperRole.Protected, Session = helper.Session, InputCancel = helper.InputCancel,
                // Only a marked helper understands the optional word. Its presence also tells the helper
                // this Agent can read a position on Look. The first Open requests the usual one-third height.
                PanelPosition = helper.Ordinary && helper.Process.SupportsPanelPosition
                    ? (helper.PanelPosition == 0 ? 1000001u : helper.PanelPosition) : 0u,
            }).ConfigureAwait(false);
            var sending = Task.Run(() => SendAsync(helper, channel));
            var limit = Task.Delay(StartMs);
            var first = channel.ReceiveAsync();
            if (await Task.WhenAny(first, limit).ConfigureAwait(false) != first) return;
            if ((await first.ConfigureAwait(false))?.Op != Op.Ready) return;
            lock (_gate)
            {
                helper.Ready = true;
                if (!helper.Leaving) _offered = helper;
            }
            _wake.Signal();
            while (await channel.ReceiveAsync().ConfigureAwait(false) is FronteraHelperMessage message) Hear(helper, message);
            lock (_gate) helper.Finished = true;
        }

        private async Task SendAsync(Helper helper, FronteraHelperChannel channel)
        {
            while (true)
            {
                FronteraHelperMessage next = null;
                lock (_gate)
                {
                    if (helper.Over.Task.IsCompleted) return;
                    if (helper.Queue.First != null) {
                        next = helper.Queue.First.Value;
                        helper.Queue.RemoveFirst();
                        if (next.Control) helper.MayType = helper.KeysOwed = true; // Before it leaves. Whatever happens now, this helper may have typed.
                        if (next.Op == Op.Permit || next.Op == Op.Wake) helper.Busy = true;
                        if (next.Op == Op.Permit && next.Mapping != 0) // Only what really goes out. A withdrawal can have removed others.
                        {
                            var stamp = new FronteraScreenStamp(next.Generation, next.Mapping);
                            if (helper.Stamps.Count == 0 || !helper.Stamps[helper.Stamps.Count - 1].Equals(stamp)) helper.Stamps.Add(stamp);
                        }
                    }
                }
                if (next == null) { await helper.Outgoing.WaitAsync(Timeout.Infinite).ConfigureAwait(false); continue; }
                try { await channel.SendAsync(next).ConfigureAwait(false); }
                catch (Exception) { helper.Process.Terminate(); return; } // Then the reader hears it too.
                if (next.Op == Op.Finish) return;
            }
        }

        private void Hear(Helper helper, FronteraHelperMessage message)
        {
            var now = _now(); // Before the shared clock. Then time that passes in between only makes things older.
            var shared = FronteraSharedClock.Now;
            long At(ulong point) => point <= shared ? now - (long)((shared - point) / 1000) - 1 : throw new InvalidDataException("A helper looked in the future.");
            bool doubted = false, over = false;
            lock (_gate)
            {
                switch (message.Op)
                {
                    case Op.Look:
                        var surface = new FronteraSurfaceFacts((long)message.Look, At(message.At), message.Session, helper.Number, message.Desktop, message.Display, message.UiAccess,
                            helper.Ordinary, message.Panel, (long)message.PanelSequence, PanelTime(helper, message, At));
                        if (helper.Surface != null && (surface.Sequence <= helper.Surface.Sequence || surface.Time < helper.Surface.Time - 1)) throw new InvalidDataException("A helper repeated a look.");
                        // The panel is not proven any more. That counts before anybody looks again.
                        if (helper.Surface?.Panel == FronteraPanelState.Visible && surface.Panel != FronteraPanelState.Visible) { Forget(); doubted = true; }
                        if (helper.Ordinary && helper.Process.SupportsPanelPosition && message.Session == helper.Session && message.Panel == FronteraPanelState.Visible && message.PanelPosition != 0)
                        {
                            _panelOwner = helper.Logon;
                            _panelPosition = message.PanelPosition;
                        }
                        helper.Surface = surface;
                        helper.Keys.Hear(surface, message.Keys);
                        helper.Displays[message.Look] = message.Display;
                        helper.Displays.Remove(message.Look - 16);
                        break;
                    case Op.Page:
                        if (!helper.Displays.TryGetValue(message.Look, out var display) || helper.Pages.Count >= 32) throw new InvalidDataException("A helper compared something else.");
                        helper.HeardPage = (long)message.Sequence;
                        helper.Compared++;
                        helper.Pages.Enqueue(new FronteraPageEvidence((long)message.Sequence, At(message.At), helper.Session, helper.Number, display, message.PageRevision, message.Comparison));
                        break;
                    case Op.Account: HearAccount(helper, message, shared); break;
                    case Op.Display:
                        if (message.Woken != FronteraWakeResult.None) { helper.Waking = false; Note("Waking the display: " + message.Woken + "."); }
                        else if (!message.On && helper.Keep) { helper.Keep = false; Note("The display is not being kept on any more."); }
                        break;
                    case Op.PanelEnd:
                        if (!helper.Ordinary || message.Helper != helper.Number) throw new InvalidDataException("This helper has no panel.");
                        Note("The Stop panel of helper " + helper.Number + " has ended: " + message.PanelReason + ".");
                        // Whoever pressed Stop or closed the panel is always heard, up to the helper's last word. Anything else says
                        // nothing once the helper is on its way out, because the desktop goes away before it does.
                        if (helper.Leaving && message.PanelReason != FronteraPanelEnd.Stop && message.PanelReason != FronteraPanelEnd.Closed) break;
                        over = End(helper, message.PanelReason == FronteraPanelEnd.Covered ? "panel_covered_timeout" : "panel_" + message.PanelReason.ToString().ToLowerInvariant());
                        break;
                }
            }
            if (doubted) _doubt();
            if (over) _localStop();
            _wake.Signal();
        }

        // Under the lock. Without the panel or the helper of an open desktop there is nothing to go on with. True the first time.
        private bool End(Helper helper, string why)
        {
            if (_over) return false;
            Remember();
            _over = true;
            _why = why;
            Forget();
            Leave(helper);
            return true;
        }

        // Under the lock. Nobody knows whether a key or a button is still down, and no later word changes that. Another screen could get
        // what was meant for this one, so the attempt ends here, unconfirmed.
        private void DoubtKeys(Helper helper)
        {
            helper.KeysDoubted = _keysDoubted = true;
            _allReleased = false;
            if (_settling || !End(helper, "input_unsettled")) return;
            Note("Helper " + helper.Number + " cannot say that every key was let go.");
            var stop = _localStop;
            _ = Task.Run(() => stop()); // Never from in here. It comes back for the end of everything.
        }

        // When the panel was proven, on this clock. One proof is one moment, however often it is named, and they only go forward.
        private static long PanelTime(Helper helper, FronteraHelperMessage look, Func<ulong, long> at)
        {
            var last = helper.Surface;
            if (helper.Ordinary == (look.Panel == FronteraPanelState.None)) throw new InvalidDataException("A helper is not what it was started as.");
            if (look.PanelSequence == 0) return last == null || last.PanelSequence == 0 ? 0 : throw new InvalidDataException("A helper took back a proof.");
            if (last != null && (ulong)last.PanelSequence == look.PanelSequence) return look.PanelAt == helper.PanelAt ? last.PanelTime : throw new InvalidDataException("A helper changed a proof.");
            if (look.PanelAt < helper.PanelAt || (last != null && look.PanelSequence < (ulong)last.PanelSequence)) throw new InvalidDataException("A helper went back to an earlier proof.");
            helper.PanelAt = look.PanelAt;
            return Math.Max(at(look.PanelAt), last?.PanelTime ?? 0);
        }

        // Under the lock. Every account has to answer the withdrawal that is open, and to follow from the one before and from what this
        // helper was allowed. One that does not, or that names something missing, is never made good by a later one.
        private void HearAccount(Helper helper, FronteraHelperMessage account, ulong heard)
        {
            if (helper.Awaiting == 0 || account.Revision != helper.Awaiting) throw new InvalidDataException("A helper gave an account that nobody asked for.");
            var last = helper.LastAccount;
            // What it gave out since then has to be of a screen that it got leave for since then. Without anything new it names the same
            // screen as before, or one that it got leave for and never gave out.
            var stamp = new FronteraScreenStamp(account.Generation, account.Mapping);
            var earlier = last == null ? default : new FronteraScreenStamp(last.Generation, last.Mapping);
            var before = last?.Publication ?? 0;
            var current = helper.Stamps.Contains(stamp);
            var taken = (long)account.Capture - (last?.Capture ?? 0); // Since the last account, at which nothing was left of anything.
            var keys = account.InputsReleased && KeysFit(helper, last, account);
            var fits = (account.Publication == before ? current || stamp.Equals(earlier) : current && account.Publication > before)
                && taken >= helper.Compared - helper.ComparedBefore && taken >= (long)account.Publication - before;
            helper.LastAccount = account;
            helper.Stamps.Clear();
            helper.ComparedBefore = helper.Compared;
            helper.Waking = helper.Busy = false;
            helper.Awaiting = 0;
            helper.Page = null;
            _observer.ForgetPage();
            helper.Pages.Clear(); // All of that was compared with a first picture that is gone now.
            helper.RestartedPage = helper.HeardPage;
            if (keys && helper.KeysOwed) { helper.KeysOwed = false; _keysAccountedAt = heard; }
            if (fits && keys && account.EverythingBack) return;
            if (!(fits && keys && Back(helper, account))) helper.Doubted = true;
            Leave(helper);
            if (!keys) DoubtKeys(helper);
        }

        // What this helper had is back, as far as it counts after its end. One that may type on the sign-in page asks Windows what has the
        // keyboard, and that question can hang. It is of no more use then and is replaced, but it holds no key, no picture and no memory
        // of anybody else, and the question ends with its process. Nothing else may be missing.
        private static bool Back(Helper helper, FronteraHelperMessage account)
            => account.EverythingBack || (helper.MayType && !helper.Ordinary && account.InputsReleased && account.PrivateWiped && account.SharedReturned);

        // Saying that everything is released is not enough. The helper's own numbers have to say the same, and in time: nothing is
        // held, every event that Windows was asked for has an end, and nothing counts backwards. One that was never allowed to type
        // has no numbers at all.
        private bool KeysFit(Helper helper, FronteraHelperMessage last, FronteraHelperMessage account)
        {
            if (!helper.MayType) return account.LastDispatch == 0 && account.Started == 0 && account.Ended == 0 && account.Held == 0 && !account.DeliveryDoubted;
            return account.Held == 0 && !account.DeliveryDoubted && account.Started == account.Ended && account.Started <= account.LastDispatch
                && account.LastDispatch >= (last?.LastDispatch ?? 0) && account.Started >= (last?.Started ?? 0) && (!helper.KeysOwed || !TooLate(helper));
        }

        private bool TooLate(Helper helper) => _now() > Math.Min(helper.AwaitingSince + AccountMs, _settleBy);

        // Under the lock. It gets nothing to do any more, and what it has is asked for once.
        private void Leave(Helper helper)
        {
            if (helper.Leaving) return;
            helper.Leaving = true;
            if (ReferenceEquals(_offered, helper)) _offered = null;
            if (!helper.Given) Quietly(() => helper.Process?.Withhold());
            if (helper.Ready && helper.Awaiting == 0) Withdraw(helper);
            Post(helper, new FronteraHelperMessage(Op.Finish));
            _ = Task.Run(async () =>
            {
                // The peer may still have a picture to give back. After that it is ended by force, which proves nothing but its end.
                if (await Task.WhenAny(helper.Over.Task, Task.Delay(ExitMs)).ConfigureAwait(false) != helper.Over.Task) Quietly(() => helper.Process?.Terminate());
            });
        }

        private async Task EndAsync(Helper helper)
        {
            var process = helper.Process;
            bool lost = false, alone;
            lock (_gate)
            {
                alone = !helper.Leaving; // Nobody has asked it to end.
                if (helper.Ordinary && helper.Ready && alone) lost = End(helper, "helper_lost"); // Its Stop panel went with it.
            }
            if (lost) _localStop();
            if (process != null)
            {
                lock (_gate) helper.Leaving = true;
                if (!await Exited(process, helper.Finished ? 1000 : 0).ConfigureAwait(false))
                    while (true)
                    {
                        Quietly(process.Terminate);
                        if (await Exited(process, 1000).ConfigureAwait(false)) break; // However long Windows takes.
                    }
                Quietly(process.Dispose);
            }
            lock (_gate)
            {
                helper.Leaving = true;
                // Its end proves that its own memory is gone. Whether everything came back before that, only its last account says.
                var account = helper.LastAccount;
                // One that goes by itself cannot say its last word. Without anything new to do since its account, nothing is missing.
                var finished = helper.Finished || (alone && !helper.Ordinary && !helper.Busy);
                var answered = finished && helper.Awaiting == 0 && account != null && account.Revision == helper.Withdrawn;
                if (helper.Doubted || (helper.EverActive && !(answered && Back(helper, account)))) _allClean = false;
                // Its end says nothing about keys, because Windows keeps one down for a program that is gone.
                if (helper.KeysOwed && !helper.KeysDoubted)
                {
                    if (helper.Ordinary || finished || _settling || _over || !(alone || helper.Planned)) DoubtKeys(helper);
                    else Miss(helper);
                }
                if (helper.EverActive && !(answered && account.InputsReleased)) _allReleased = false;
                if (_look?.Seen.Helper == helper.Number) _look = null;
                _secure = null;
                if (!helper.Ready && !helper.Overtaken && !helper.Planned) _startAfter = _now() + RetryMs; // It never worked. Trying again at once would only do the same.
                // The helper of an open desktop that leaves without a complete account ends the attempt. Somebody's desktop was shown, and nobody
                // can say what is left of that. So no other helper follows, and the result above stays as it is.
                var complete = finished && !helper.Doubted && !helper.KeysDoubted && (!helper.EverActive || (answered && Back(helper, account)));
                lost = helper.Ordinary && helper.Ready && !complete && !_over && !_settling;
                if (lost) { Remember(); _over = true; _why = "helper_unsettled"; Note("Helper " + helper.Number + " left the open desktop without a complete account."); }
                if (ReferenceEquals(_helper, helper)) _helper = null;
                if (ReferenceEquals(_offered, helper)) _offered = null;
                // Only one that the peer can have heard of. Another one follows only when this one has said itself that it left nothing. On
                // the lock and sign-in screens that is enough. An open desktop has to be left for a reason, because its Stop goes as well.
                if (helper.Given) _gone = new FronteraGoneHelper(helper.Number, (helper.Planned || !helper.Ordinary) && !_over && complete);
                helper.Over.TrySetResult(true);
                if (_disposed) _allGone.TrySetResult(!_keysDoubted && !_keysOpen);
            }
            helper.Outgoing.Signal();
            _doubt();
            if (lost) _localStop();
            _wake.Signal();
        }

        private static async Task<bool> Exited(IFronteraHelperProcess process, int milliseconds)
        {
            try { return await process.WaitForExitAsync(milliseconds).ConfigureAwait(false); }
            catch (Exception) { await Task.Delay(200).ConfigureAwait(false); return false; }
        }

        // ---- the end

        public async Task<FronteraTunnelRunDrain> SettleAsync(long until)
        {
            Helper last;
            lock (_gate)
            {
                _settling = true;
                _settleBy = until;
                last = _helper;
                if (last != null) Leave(last);
            }
            if (last != null) await Task.WhenAny(last.Over.Task, Task.Delay((int)Math.Max(0, Math.Min(until - _now(), ExitMs + 500)))).ConfigureAwait(false);
            lock (_gate)
            {
                var over = last == null || last.Over.Task.IsCompleted;
                return new FronteraTunnelRunDrain(over && _allClean, over && _allReleased, over && _allClean);
            }
        }

        public Task<bool> Gone => _allGone.Task;
        public ulong KeysAccountedAt { get { lock (_gate) return _keysAccountedAt; } }
        public string Why { get { lock (_gate) return _why; } }
        public string Windows { get { lock (_gate) return _windows ?? Said(); } }
        // Under the lock, at whatever ends the attempt first. Windows goes on changing after that.
        private void Remember() => _windows = _windows ?? Said();
        private string Said() => FronteraEndReport.Windows(_observed, _evidence, _otherAuthentication, _otherLogon);

        public void Dispose()
        {
            Helper last;
            lock (_gate)
            {
                _settling = _disposed = true;
                last = _helper;
                if (last == null) _allGone.TrySetResult(!_keysDoubted && !_keysOpen); // No other one is started any more.
            }
            _wake.Signal();
            Quietly(() => last?.Process?.Terminate()); // LiveAsync follows it to its end.
        }

        private static void Quietly(Action action)
        {
            try { action(); }
            catch (Exception) { /* One part that fails to close never keeps the others open. */ }
        }
    }
}
