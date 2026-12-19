using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Op = EightWest.Agent.FronteraHelperOp;

namespace EightWest.Agent
{
    // One running helper, already verified. Nobody else has its pipe.
    internal interface IFronteraHelperProcess : IDisposable
    {
        uint ProcessId { get; }
        Stream Pipe { get; }
        // Puts the memory and one end of a new pipe into the helper, and the same memory for reading only and the other end into
        // the peer. Once. False when Windows refused any of it.
        bool Share(uint peer, out FronteraHelperShare share);
        Task<bool> WaitForExitAsync(int milliseconds);
        // Ends exactly this process.
        void Terminate();
    }

    internal sealed class FronteraHelperShare
    {
        internal ulong HelperSection, HelperChannel, PeerSection, PeerChannel;
        internal uint Bytes;
    }

    internal interface IFronteraHelperLauncher
    {
        // Starts and verifies one helper in this session. Null when that failed, and then nothing of it is left or it is followed to
        // its end in there.
        Task<IFronteraHelperProcess> StartAsync(uint session, byte[] link);
    }

    // The Windows side of one attempt. It looks at the session itself, gets a helper for what only a process inside can see,
    // and puts both together. A helper gets leave from here and from nowhere else, and it is never used again after any doubt
    // about what it gave back. One helper at a time.
    internal sealed class FronteraConsoleScreens : IFronteraConsoleScreens
    {
        internal const int PaceMs = 100, AccountMs = 2600, ExitMs = 2500, StartMs = 5000, RetryMs = 1000;

        private readonly object _gate = new object();
        private readonly Func<long> _now;
        private readonly Func<FronteraSessionEvidence> _session;
        private readonly IFronteraHelperLauncher _launcher;
        private readonly FronteraConsoleObserver _observer = new FronteraConsoleObserver();
        private readonly FronteraWake _wake = new FronteraWake();
        private readonly TaskCompletionSource<bool> _stopped = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private Action _fresh = () => { }, _doubt = () => { };
        private uint _peer, _lastNumber;
        private Helper _helper; // The one in use, or on its way in or out.
        private Helper _offered;
        private uint _gone;
        private FronteraScreenLook _look;
        private bool _comparable, _settling, _disposed, _started;
        private bool _allClean = true, _allReleased = true; // Over all helpers of this attempt.
        private long _sequence, _startAfter;

        private sealed class Helper
        {
            internal uint Number, Session;
            internal bool Prelogon, Ready, Leaving, Finished;
            internal readonly byte[] Link = FronteraPeerRecord.Random(16), PeerLink = FronteraPeerRecord.Random(16);
            internal IFronteraHelperProcess Process;
            internal FronteraHelperShare Share;
            internal readonly LinkedList<FronteraHelperMessage> Queue = new LinkedList<FronteraHelperMessage>();
            internal readonly FronteraWake Outgoing = new FronteraWake();
            internal readonly Dictionary<ulong, FronteraLayoutIdentity> Displays = new Dictionary<ulong, FronteraLayoutIdentity>();
            internal FronteraSurfaceFacts Surface;
            internal long UsedSurface;
            internal readonly Queue<FronteraPageEvidence> Pages = new Queue<FronteraPageEvidence>();
            internal FronteraPageEvidence Page;
            internal long RestartedPage, HeardPage;
            internal ulong Revision, Awaiting; // The last number used, and the withdrawal that is not answered yet.
            internal long AwaitingSince;
            internal bool Viewing, Active; // Somebody may see it; it may look at all.
            internal bool EverActive;      // Without any leave it has looked at nothing and owes no account.
            internal FronteraHelperMessage LastAccount;
            internal readonly TaskCompletionSource<bool> Over = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        internal FronteraConsoleScreens(Func<long> now, Func<FronteraSessionEvidence> session, IFronteraHelperLauncher launcher)
        {
            _now = now;
            _session = session;
            _launcher = launcher;
        }

        public void Start(uint peer, Action fresh, Action doubt)
        {
            lock (_gate)
            {
                if (_started || _disposed) return;
                _started = true;
                _peer = peer;
                _fresh = fresh;
                _doubt = doubt;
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
                return helper == null || helper.Leaving || _gone != 0 ? null
                    : new FronteraScreenHelper(helper.Number, helper.Process.ProcessId, helper.Share.PeerSection, helper.Share.Bytes, helper.Share.PeerChannel, helper.PeerLink);
            }
        }

        public uint TakeGone()
        {
            lock (_gate)
            {
                var gone = _gone;
                _gone = 0;
                return gone;
            }
        }

        // ---- leave

        public void Permit(FronteraScreenStamp stamp, FronteraConsoleObservation seen, long until) => Allow(stamp, seen.Helper, seen.Context, seen.Layout, until, viewing: true);

        // The page has to be compared all the time, also while nobody may see it. Only a sign-in page, never another secure screen.
        public void Compare(long until)
        {
            lock (_gate) if (!_comparable || _helper == null || _helper.Viewing) return;
            Allow(default, 0, 0, 0, until, viewing: false);
        }

        private void Allow(FronteraScreenStamp stamp, uint number, uint context, uint layout, long until, bool viewing)
        {
            lock (_gate)
            {
                var helper = _helper;
                if (helper == null || !helper.Ready || helper.Leaving || helper.Awaiting != 0 || helper.Surface == null || (viewing && number != helper.Number)) return;
                var shared = FronteraSharedClock.Now; // Before the other clock, see FronteraSharedClock.At.
                helper.Viewing = viewing;
                helper.Active = helper.EverActive = true;
                Post(helper, new FronteraHelperMessage(Op.Permit)
                {
                    Revision = ++helper.Revision, Look = (ulong)helper.Surface.Sequence, At = FronteraSharedClock.At(shared, _now(), until),
                    Generation = stamp.Generation, Mapping = stamp.Mapping, Context = context, Layout = layout,
                });
            }
        }

        // Comparing may go on, because nobody sees anything of it.
        public void Revoke()
        {
            lock (_gate) if (_helper != null && _helper.Viewing) Withdraw(_helper);
        }

        // Under the lock. The helper gets no new leave before it has said what came back.
        private void Withdraw(Helper helper)
        {
            helper.Viewing = helper.Active = false;
            if (!helper.Ready || helper.Awaiting != 0) return;
            helper.Awaiting = ++helper.Revision;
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
                    if (node.Value.Op == Op.Permit) helper.Queue.Remove(node);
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
            lock (_gate) { _look = null; _comparable = false; }
            _doubt();
        }

        // False once the attempt has to end.
        private bool Observe()
        {
            var began = _now();
            var facts = FronteraSessionFacts.Classify(Interlocked.Increment(ref _sequence), began, _session());
            FronteraObservationResult result;
            FronteraScreenLook before, after;
            lock (_gate)
            {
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
                result = _observer.Observe(_now(), facts, usable?.Number ?? 0, usable?.Surface, usable?.Page, localStop: false);
                before = _look;
                after = _look = new FronteraScreenLook(result.Disposition, result.Observation, usable == null ? facts.Time : Math.Min(facts.Time, usable.Surface.Time));
                var proven = result.Observation.Session != 0 && result.Observation.Verified;
                _comparable = proven && result.Disposition != FronteraObservationDisposition.End && (result.Observation.Prelogon || result.Observation.Lock == FronteraConsoleLock.Locked);
                if (result.Disposition != FronteraObservationDisposition.End && proven) Tend(result.Observation);
                if (usable != null && result.Reason == FronteraObservationReason.Page) StartPageAgain(usable);
            }
            if (result.Disposition == FronteraObservationDisposition.End) { _doubt(); return false; }
            var goesOn = after.Disposition == FronteraObservationDisposition.Current && (before?.Disposition != FronteraObservationDisposition.Current || after.Seen.Equals(before.Seen));
            if (goesOn || before?.Disposition != FronteraObservationDisposition.Current) _fresh(); else _doubt();
            return true;
        }

        // Under the lock. The right helper for what is proven now.
        private void Tend(FronteraConsoleObservation seen)
        {
            if (_settling || _disposed) return;
            var helper = _helper;
            if (helper == null)
            {
                if (_gone != 0 || _lastNumber == uint.MaxValue || _now() < _startAfter) return; // The peer has to hear about the last one first.
                _helper = helper = new Helper { Number = ++_lastNumber, Session = seen.Session, Prelogon = seen.Prelogon };
                _ = Task.Run(() => LiveAsync(helper));
            }
            else if (helper.Session != seen.Session || (helper.Prelogon && seen.Logon != 0)) Leave(helper); // Never carried over into somebody's session.
            else if (helper.Awaiting != 0 && _now() - helper.AwaitingSince > AccountMs) Leave(helper);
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
                var starting = _launcher.StartAsync(helper.Session, helper.Link);
                helper.Process = await starting.ConfigureAwait(false);
                if (helper.Process != null) await TalkAsync(helper).ConfigureAwait(false);
            }
            catch (Exception) { /* It is ended below, whatever it was. */ }
            await EndAsync(helper).ConfigureAwait(false);
        }

        private async Task TalkAsync(Helper helper)
        {
            if (!helper.Process.Share(_peer, out helper.Share)) return;
            var channel = new FronteraHelperChannel(helper.Process.Pipe, helper.Link);
            await channel.SendAsync(new FronteraHelperMessage(Op.Open)
            {
                Helper = helper.Number, PeerLink = helper.PeerLink, Section = helper.Share.HelperSection, SectionBytes = helper.Share.Bytes, Channel = helper.Share.HelperChannel,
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
                    if (helper.Queue.First != null) { next = helper.Queue.First.Value; helper.Queue.RemoveFirst(); }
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
            lock (_gate)
            {
                switch (message.Op)
                {
                    case Op.Look:
                        var surface = new FronteraSurfaceFacts((long)message.Look, At(message.At), message.Session, helper.Number, message.Desktop, message.Display, message.UiAccess);
                        if (helper.Surface != null && (surface.Sequence <= helper.Surface.Sequence || surface.Time < helper.Surface.Time - 1)) throw new InvalidDataException("A helper repeated a look.");
                        helper.Surface = surface;
                        helper.Displays[message.Look] = message.Display;
                        helper.Displays.Remove(message.Look - 16);
                        break;
                    case Op.Page:
                        if (!helper.Displays.TryGetValue(message.Look, out var display) || helper.Pages.Count >= 32) throw new InvalidDataException("A helper compared something else.");
                        helper.HeardPage = (long)message.Sequence;
                        helper.Pages.Enqueue(new FronteraPageEvidence((long)message.Sequence, At(message.At), helper.Session, helper.Number, display, message.PageRevision, message.Comparison));
                        break;
                    case Op.Account:
                        helper.LastAccount = message;
                        if (message.Revision != helper.Awaiting) break; // For one before. The last one is still to come.
                        helper.Awaiting = 0;
                        helper.Pages.Clear(); // All of that was compared with a first picture that is gone now.
                        helper.RestartedPage = helper.HeardPage;
                        if (!message.EverythingBack) Leave(helper);
                        break;
                }
            }
            _wake.Signal();
        }

        // Under the lock. It gets nothing to do any more, and what it has is asked for once.
        private void Leave(Helper helper)
        {
            if (helper.Leaving) return;
            helper.Leaving = true;
            if (ReferenceEquals(_offered, helper)) _offered = null;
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
                var answered = helper.Finished && helper.Awaiting == 0 && account != null && account.Revision == helper.Revision;
                if (helper.EverActive && !(answered && account.WorkSettled && account.PrivateWiped && account.SharedReturned)) _allClean = false;
                if (helper.EverActive && !(answered && account.InputsReleased)) _allReleased = false;
                if (!helper.Ready) _startAfter = _now() + RetryMs; // It never worked. Trying again at once would only do the same.
                if (ReferenceEquals(_helper, helper)) _helper = null;
                if (ReferenceEquals(_offered, helper)) _offered = null;
                if (helper.Share != null) _gone = helper.Number; // Only one that the peer can have heard of.
                helper.Over.TrySetResult(true);
            }
            helper.Outgoing.Signal();
            _doubt();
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

        public void Dispose()
        {
            Helper last;
            lock (_gate)
            {
                _settling = _disposed = true;
                last = _helper;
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
