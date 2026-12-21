using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using State = EightWest.Agent.FronteraReadinessState;

// When a new session may begin, by the table in Astra's review 22. Made-up facts and a made-up clock, apart from the loop at the end.
internal static class FronteraReadinessTests
{
    private static int _checks;

    internal static int Run()
    {
        _checks = 0;
        Table();
        Evidence();
        Numbers();
        Pause();
        Occupied();
        Committing();
        Approvals();
        OpenDesktop();
        Loop().GetAwaiter().GetResult();
        return _checks;
    }

    private static void Check(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera readiness: " + what);
        Interlocked.Increment(ref _checks);
    }

    private static readonly FronteraLogonIdentity Anna = new FronteraLogonIdentity(2, "S-1-5-21-1", "logon1", 11), Ben = new FronteraLogonIdentity(2, "S-1-5-21-2", "logon2", 12);

    private sealed class World
    {
        internal long Now = 10_000;
        internal FronteraPauseState Setting = new FronteraPauseState(false, 4, true);
        internal string Candidate = "c1";
        internal FronteraOccupancy Occupied;
        internal bool Breaks, Desktop, DesktopBreaks, Elevated;
        internal readonly FronteraReadinessRule Rule;
        private long _sequence;

        internal World()
        {
            Rule = new FronteraReadinessRule(() => Now, () => Breaks ? throw new InvalidOperationException() : Setting, () => Breaks ? throw new InvalidOperationException() : Candidate, () => Breaks ? throw new InvalidOperationException() : Occupied,
                desktop: () => DesktopBreaks ? throw new InvalidOperationException() : Desktop);
        }
        internal FronteraSessionFacts Facts(FronteraLogonStatus status = FronteraLogonStatus.VerifiedInteractive, FronteraConsoleLock locked = FronteraConsoleLock.Locked, FronteraLogonIdentity who = null,
            FronteraConsolePresence presence = FronteraConsolePresence.Physical)
            => new FronteraSessionFacts(++_sequence, Now, presence == FronteraConsolePresence.Physical ? 2u : 0, presence, locked, status, status == FronteraLogonStatus.VerifiedInteractive ? who ?? Anna : null, !Elevated);
        internal FronteraSessionFacts FactsAt(long time) => new FronteraSessionFacts(++_sequence, time, 2, FronteraConsolePresence.Physical, FronteraConsoleLock.Locked, FronteraLogonStatus.VerifiedInteractive, Anna);
        // Looks at the same thing for a while, ten times a second.
        internal World See(Func<FronteraSessionFacts> what, int looks = 3)
        {
            for (var look = 0; look < looks; look++) { Now += 100; Check(Rule.Accept(Rule.Begin(), what()), "a look counts"); }
            return this;
        }
        internal World Locked(int looks = 3) => See(() => Facts(), looks);
    }

    private static void Table()
    {
        foreach (var (status, locked, presence, expected) in new[]
        {
            (FronteraLogonStatus.VerifiedPrelogon, FronteraConsoleLock.Unknown, FronteraConsolePresence.Physical, State.Prelogon),
            (FronteraLogonStatus.VerifiedPrelogon, FronteraConsoleLock.Locked, FronteraConsolePresence.Physical, State.Prelogon),
            (FronteraLogonStatus.VerifiedInteractive, FronteraConsoleLock.Locked, FronteraConsolePresence.Physical, State.Locked),
            (FronteraLogonStatus.VerifiedInteractive, FronteraConsoleLock.Unlocked, FronteraConsolePresence.Physical, State.Ordinary),
            (FronteraLogonStatus.VerifiedInteractive, FronteraConsoleLock.Unknown, FronteraConsolePresence.Physical, State.Unverified),
            (FronteraLogonStatus.Unknown, FronteraConsoleLock.Locked, FronteraConsolePresence.Physical, State.Unverified),
            (FronteraLogonStatus.Competing, FronteraConsoleLock.Locked, FronteraConsolePresence.Physical, State.Multiple),
            (FronteraLogonStatus.Unknown, FronteraConsoleLock.Unknown, FronteraConsolePresence.Remote, State.Remote),
            (FronteraLogonStatus.Unknown, FronteraConsoleLock.Unknown, FronteraConsolePresence.Transition, State.Checking),
            (FronteraLogonStatus.Unknown, FronteraConsoleLock.Unknown, FronteraConsolePresence.Unknown, State.Unverified),
        })
        {
            var world = new World();
            Check(world.Rule.Read().State == State.Checking && world.Rule.Admission() == null, "nothing is known at first");
            world.See(() => world.Facts(status, locked, presence: presence));
            var read = world.Rule.Read();
            Check(read.State == expected && read.Word == expected.ToString().ToLowerInvariant(), status + " " + locked + " " + presence + " is " + read.State);
            Check(world.Rule.Admission().HasValue == (expected == State.Prelogon || expected == State.Locked) && read.Ready == world.Rule.Admission().HasValue, "only a locked PC or one where nobody has signed in is ready");
            if (read.Ready) Check(world.Rule.Admission() == read.AdmissionRevision, "under the number that is told");
            world.Candidate = null;
            Check(world.Rule.Read().State == State.Unavailable && world.Rule.Admission() == null, "never without verified parts");
            world.Candidate = "c1";
            world.Setting = new FronteraPauseState(true, 5, true);
            Check(world.Rule.Read().State == State.Paused && world.Rule.Admission() == null, "nor while paused, whatever Windows shows");
            world.Breaks = true;
            Check(world.Rule.Admission() == null && world.Rule.Read().State == State.Cleanup, "nor when nobody can tell");
        }
    }

    // An open desktop, once the installed parts and this PC are qualified for it.
    private static void OpenDesktop()
    {
        World Open(bool qualified) { var made = new World { Desktop = qualified }; return made.See(() => made.Facts(locked: FronteraConsoleLock.Unlocked)); }
        var off = Open(false);
        Check(off.Rule.Read().State == State.Ordinary && !off.Rule.Read().Ready && off.Rule.Admission() == null, "an open desktop is not ready by itself");
        Check(off.Rule.Read().Word == "ordinary" && !new FronteraConsoleReport(off.Rule.Read().Word, 1).Admits, "and Milepost hears that");
        var world = Open(true);
        var read = world.Rule.Read();
        Check(read.State == State.Ordinary && read.Ready && world.Rule.Admission() == read.AdmissionRevision, "a qualified one is");
        Check(read.Word == "desktop" && new FronteraConsoleReport(read.Word, 1).Admits, "and Milepost hears another word");
        world.Desktop = false;
        Check(world.Rule.Admission() == null && !world.Rule.Read().Ready, "until it is not any more");
        world.Desktop = true;
        Check(world.Rule.Admission() > read.AdmissionRevision, "and after that under a new number");
        world.Elevated = true;
        world.See(() => world.Facts(locked: FronteraConsoleLock.Unlocked));
        Check(world.Rule.Read().State == State.Ordinary && world.Rule.Admission() == null && !world.Rule.Read().Ready, "a person whose programs all have extra rights cannot have a helper, so nobody is invited");
        world.See(() => world.Facts(locked: FronteraConsoleLock.Locked));
        Check(world.Rule.Admission() != null, "the lock screen does not need that");
        world.Elevated = false;
        world.See(() => world.Facts(locked: FronteraConsoleLock.Unlocked));
        Check(world.Rule.Admission() != null, "and it counts again once it fits");
        world.DesktopBreaks = true;
        Check(world.Rule.Admission() == null, "nobody can tell");
        world.DesktopBreaks = false;
        world.Candidate = null;
        Check(world.Rule.Admission() == null && world.Rule.Read().State == State.Unavailable, "nor without verified parts");
        world.Candidate = "c1";
        world.Setting = new FronteraPauseState(true, 5, true);
        Check(world.Rule.Admission() == null, "nor while paused");
        foreach (var (status, locked, presence) in new[]
        {
            (FronteraLogonStatus.VerifiedInteractive, FronteraConsoleLock.Unknown, FronteraConsolePresence.Physical), (FronteraLogonStatus.Unknown, FronteraConsoleLock.Unlocked, FronteraConsolePresence.Physical),
            (FronteraLogonStatus.Competing, FronteraConsoleLock.Unlocked, FronteraConsolePresence.Physical), (FronteraLogonStatus.Unknown, FronteraConsoleLock.Unlocked, FronteraConsolePresence.Remote),
        })
        {
            world = new World { Desktop = true };
            world.See(() => world.Facts(status, locked, presence: presence));
            Check(world.Rule.Admission() == null && !world.Rule.Read().Ready, "and nothing else than a verified open desktop: " + status + " " + locked + " " + presence);
        }
        world = Open(true);
        var before = world.Rule.Admission();
        world.See(() => world.Facts(locked: FronteraConsoleLock.Locked));
        Check(before != null && world.Rule.Admission() > before, "locking it takes a new number");
        world.Occupied = FronteraOccupancy.Active;
        Check(!world.Rule.Read().Ready, "and a running session leaves no room for another one");
    }

    // Where Windows asks for an administrator's approval. An open desktop is only supported when that is always somewhere else.
    private static void Approvals()
    {
        Check(FronteraTunnelWindows.ApprovalsAreSeparate(1, 1, null) && FronteraTunnelWindows.ApprovalsAreSeparate(1, 1, 0), "the secure desktop, as Windows comes");
        foreach (var (enabled, secure, toggle) in new (object, object, object)[] { (0, 1, 0), (1, 0, 0), (1, 1, 1), (null, 1, 0), (1, null, 0), (null, null, null), ("1", 1, 0), (1, 2, 0), (1, 1, "0"), (1L, 1, 0) })
            Check(!FronteraTunnelWindows.ApprovalsAreSeparate(enabled, secure, toggle), $"anything else is refused: {enabled} {secure} {toggle}");
    }

    private static void Evidence()
    {
        var world = new World();
        world.Locked(1);
        Check(world.Rule.Admission() == null && world.Rule.Read().State == State.Checking, "one look is none");
        world.Now += 99;
        world.Rule.Accept(world.Rule.Begin(), world.Facts());
        Check(world.Rule.Admission() == null, "two that are too close are none either");
        world.Now += 1;
        world.Rule.Accept(world.Rule.Begin(), world.Facts());
        Check(world.Rule.Admission() != null, "two that agree, a tenth of a second apart, are enough");

        world.Now += 250;
        Check(world.Rule.Admission() != null, "they count for a quarter of a second");
        world.Now += 1;
        Check(world.Rule.Admission() == null && world.Rule.Read().State != State.Locked, "and not longer, also while Windows does not answer");
        world.Locked(1);
        Check(world.Rule.Admission() == null, "after that it begins again");
        world.Locked(1);
        Check(world.Rule.Admission() != null, "with two new looks");

        var began = world.Rule.Begin();
        world.Rule.Invalidate();
        Check(world.Rule.Admission() == null, "a change that Windows reports counts at once");
        Check(!world.Rule.Accept(began, world.Facts()) && world.Rule.Admission() == null, "a look that began before it says nothing");
        world.Locked(2);
        Check(world.Rule.Admission() != null, "two after it do");
        world.Now += 100;
        world.Rule.Accept(world.Rule.Begin(), null);
        Check(world.Rule.Admission() == null, "a look that failed ends it");
        world.Locked(2).Now -= 150;
        Check(world.Rule.Admission() == null, "so does a clock that goes back");
    }

    private static void Numbers()
    {
        foreach (var (what, change) in new (string, Action<World>)[]
        {
            ("somebody unlocks it and locks it again", it => { it.See(() => it.Facts(locked: FronteraConsoleLock.Unlocked), 1); it.Locked(); }),
            ("somebody else is signed in, and then the first one again", it => { it.See(() => it.Facts(who: Ben), 1); it.Locked(); }),
            ("Windows reports something, and all looks the same", it => { it.Rule.Invalidate(); it.Locked(); }),
            ("nobody looked for a while, and nobody asked meanwhile", it => { it.Now += 400; it.Locked(); }),
            ("Windows took too long to answer, and nobody asked meanwhile", it => { it.Now += 150; var began = it.Rule.Begin(); var facts = it.Facts(); it.Now += 110; it.Rule.Accept(began, facts); it.Locked(); }),
            ("a pause and a resume that nobody saw", it => { it.Setting = new FronteraPauseState(false, 6, true); it.Locked(); }),
            ("other parts were installed", it => { it.Candidate = "c2"; it.Locked(); }),
            ("parts were replaced and put back", it => { it.Candidate = null; it.Rule.Read(); it.Candidate = "c1"; it.Locked(); }),
        })
        {
            var world = new World().Locked();
            var before = world.Rule.Admission();
            Check(before.HasValue, "ready");
            for (var look = 0; look < 30; look++) { world.Locked(1); Check(world.Rule.Admission() == before && world.Rule.Read().AdmissionRevision == before, "looking again and again changes no number"); }
            change(world);
            Check(world.Rule.Admission() > before, "what was asked for before cannot begin after this: " + what);
        }
    }

    private static void Pause()
    {
        var world = new World().Locked();
        var before = world.Rule.Admission();
        world.Setting = new FronteraPauseState(true, 5, false);
        Check(world.Rule.Admission() == null && !world.Rule.Read().Pause.Saved, "a pause counts at once, also when it could not be saved");
        world.Setting = new FronteraPauseState(false, 6, true);
        world.Locked(1);
        Check(world.Rule.Admission() > before, "a resume is a new beginning, and Windows was watched all the while");
        world.Setting = null;
        Check(world.Rule.Admission() == null && world.Rule.Read().State == State.Paused, "a setting that is missing is a pause");

        // It is paused in the middle of an answer. The answer is of one moment, and the next one says so under a new number.
        var asked = 0;
        var paused = new FronteraPauseState(true, 8, true);
        var now = 10_000L;
        var rule = new FronteraReadinessRule(() => now, () => ++asked == 1 ? new FronteraPauseState(false, 7, true) : paused, () => "c1", () => FronteraOccupancy.None);
        for (var look = 0; look < 3; look++) { now += 100; asked = 0; rule.Accept(rule.Begin(), world.FactsAt(now)); }
        asked = 0;
        var during = rule.Read();
        Check(during.State == State.Locked && !during.Pause.Paused && during.Pause.Revision == 7, "an answer never contradicts itself");
        var after = rule.Read();
        Check(after.State == State.Paused && after.Pause.Paused && after.AdmissionRevision > during.AdmissionRevision, "and the next one has the pause");
    }

    private static void Occupied()
    {
        var world = new World().Locked();
        var asked = world.Rule.Admission();
        foreach (var (occupied, expected) in new[] { (FronteraOccupancy.Starting, State.Starting), (FronteraOccupancy.Active, State.Active), (FronteraOccupancy.Cleanup, State.Cleanup) })
        {
            world.Occupied = occupied;
            world.Locked(1);
            Check(world.Rule.Read().State == expected && !world.Rule.Read().Ready, "one at a time: " + expected);
            Check(world.Rule.Admission() == asked, "the one that was asked for is not in its own way");
        }
        world.See(() => world.Facts(locked: FronteraConsoleLock.Unlocked));
        Check(world.Rule.Admission() == null && world.Rule.Read().State == State.Cleanup, "what Windows shows still counts for the next one");
        world.Occupied = FronteraOccupancy.None;
        Check(world.Rule.Read().State == State.Ordinary, "which hears why it has to wait");
    }

    private sealed class NoStore : IFronteraPauseStore
    {
        public byte[] Read() => null;
        public void Write(byte[] content) { }
    }

    // Beginning and whatever forbids it happen one after the other, in either order. Nothing fits in between.
    private static void Committing()
    {
        foreach (var what in new[] { "a pause", "a change that Windows reports" })
        {
            var world = new World();
            var setting = new FronteraPauseSetting(new NoStore(), null);
            var rule = new FronteraReadinessRule(() => world.Now, setting.Read, () => "c1", () => FronteraOccupancy.None, setting.Hold);
            void Forbid() { if (what == "a pause") setting.Pause(); else rule.Invalidate(); }
            void See() { for (var look = 0; look < 3; look++) { world.Now += 100; rule.Accept(rule.Begin(), world.FactsAt(world.Now)); } }
            See();
            var asked = rule.Admission().Value;
            Check(!rule.Commit(asked + 1, () => throw new InvalidOperationException()), "only under its own number");
            Check(!rule.Commit(asked, () => false), "and only when the rest agrees");

            Task late = null;
            var begun = rule.Commit(asked, () =>
            {
                late = Task.Run((Action)Forbid);
                Check(!late.Wait(100), what + " waits until the session has begun");
                return true;
            });
            Check(begun && late.Wait(5000) && rule.Admission() == null, "and counts for the next one");

            if (what == "a pause") setting.Resume(setting.Read().Revision);
            See();
            asked = rule.Admission().Value;
            Forbid();
            Check(!rule.Commit(asked, () => throw new InvalidOperationException()), what + " that came first always wins");
        }
    }

    private static async Task Loop()
    {
        var clock = Stopwatch.StartNew();
        var hangs = false;
        var locked = 0;
        var told = new List<State>();
        var rule = new FronteraReadinessRule(() => clock.ElapsedMilliseconds, () => new FronteraPauseState(false, 1, true), () => "c", () => FronteraOccupancy.None);
        FronteraSessionEvidence Read()
        {
            while (Volatile.Read(ref hangs)) Thread.Sleep(5);
            var list = new[] { new FronteraSessionEntry(2, FronteraSessionEntry.Active, true) };
            return new FronteraSessionEvidence { ConsoleBefore = 2, ConsoleAfter = 2, InfoSession = 2, Protocol = 0, State = FronteraSessionEntry.Active, LockFlag = Volatile.Read(ref locked), InfoHasUser = true, Before = list, After = list, Token = FronteraTokenStatus.Present, Logon = Anna };
        }
        async Task Until(Func<bool> reached, string what)
        {
            for (var began = Stopwatch.StartNew(); !reached(); await Task.Delay(5).ConfigureAwait(false)) if (began.ElapsedMilliseconds > 5000) throw new TimeoutException("Frontera readiness: never happened: " + what + ", " + rule.Read().State);
            Check(true, what);
        }
        using (var readiness = new FronteraConsoleReadiness(() => clock.ElapsedMilliseconds, Read, rule, () => { lock (told) told.Add(rule.Read().State); }))
        {
            readiness.Start();
            await Until(() => rule.Admission().HasValue, "a locked PC becomes ready").ConfigureAwait(false);
            await Until(() => { lock (told) return told.Contains(State.Locked); }, "and that is told").ConfigureAwait(false);
            int count;
            lock (told) count = told.Count;
            await Task.Delay(500).ConfigureAwait(false);
            lock (told) Check(told.Count == count, "once");
            Volatile.Write(ref hangs, true);
            var began = Stopwatch.StartNew();
            await Until(() => { lock (told) return told.Last() != State.Locked; }, "a question that hangs ends it, and that is told too").ConfigureAwait(false);
            Check(began.ElapsedMilliseconds < 700, "soon, not after " + began.ElapsedMilliseconds);
            Volatile.Write(ref hangs, false);
            await Until(() => rule.Admission().HasValue, "then it goes on").ConfigureAwait(false);
            Volatile.Write(ref locked, 1);
            readiness.Invalidate();
            Check(rule.Admission() == null, "a change counts before this returns");
            await Until(() => rule.Read().State == State.Ordinary, "an open desktop is told as one").ConfigureAwait(false);
        }
    }
}
