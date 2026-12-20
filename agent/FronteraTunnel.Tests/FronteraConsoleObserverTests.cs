using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Comparison = EightWest.Agent.FronteraPageComparison;
using Desktop = EightWest.Agent.FronteraConsoleDesktop;
using Disposition = EightWest.Agent.FronteraObservationDisposition;
using Kind = EightWest.Agent.FronteraScreenKind;
using Lock = EightWest.Agent.FronteraConsoleLock;
using Presence = EightWest.Agent.FronteraConsolePresence;
using Reason = EightWest.Agent.FronteraObservationReason;
using Status = EightWest.Agent.FronteraLogonStatus;

// Made-up facts only, apart from one passive look at this PC's own sessions that prints nothing.
internal static class FronteraConsoleObserverTests
{
    // Frontera's native test reads the same cases.
    private const string SharedSha256 = "0992c69103139328de4e4524413e0a5396274c1c6f4a45090fb9d46ce37572c9";
    private static int _checks;

    internal static int RunPlayed()
    {
        _checks = 0;
        SharedCases();
        Evidence();
        FirstSignIn();
        Identities();
        Ambiguous();
        Layouts();
        Pages();
        Timing();
        Panels();
        Machine();
        return _checks;
    }

    internal static int Run()
    {
        RunPlayed();
        Sampling().GetAwaiter().GetResult();
        ThisPc();
        return _checks;
    }

    // Prints what the Agent can prove on this PC right now. Needs LocalSystem to read a sign-in.
    internal static void Live()
    {
        var raw = FronteraTunnelWindows.ReadPhysicalSnapshot();
        var facts = FronteraSessionFacts.Classify(1, 1, raw);
        string List(IReadOnlyList<FronteraSessionEntry> list) => list == null ? "none" : string.Join(",", list.Select(entry => $"{entry.Session}:{entry.State}:{(entry.HasUser ? "user" : "-")}"));
        Console.WriteLine($"presence={facts.Presence} lock={facts.Lock} signin={facts.Status}");
        Console.WriteLine($"console={raw.ConsoleBefore},{raw.ConsoleAfter} protocol={raw.Protocol} info={raw.InfoSession}:{raw.State}:{(raw.InfoHasUser ? "user" : "-")} "
            + $"token={raw.Token} complete={raw.Logon?.IsComplete} before={List(raw.Before)} after={List(raw.After)}");
    }

    private static readonly FronteraLogonIdentity Anna = new FronteraLogonIdentity(2, "user-a", "logon-a", 11);
    internal static readonly FronteraLogonIdentity Ben = new FronteraLogonIdentity(2, "user-b", "logon-b", 12);
    private static readonly FronteraLayoutIdentity Screen = Layout();

    internal static FronteraLayoutIdentity Layout(uint target = 4, string monitor = "monitor-a", uint width = 1920, uint height = 1080, uint rotation = 1, uint dpi = 96)
        => new FronteraLayoutIdentity(9, 0, target, monitor, 0, 0, width, height, rotation, dpi);

    // One attempt with a clock. Each setting stays until a test changes it.
    internal sealed class Rig
    {
        internal readonly FronteraConsoleObserver Observer;
        internal long Now = 1000;
        internal uint Session = 2, Helper = 5;
        internal Presence Presence = Presence.Physical;
        internal Lock Lock = Lock.Locked;
        internal Status Status = Status.VerifiedInteractive;
        internal FronteraLogonIdentity Logon = Anna;
        internal Desktop Desktop = Desktop.Winlogon;
        internal FronteraLayoutIdentity Layout = Screen;
        internal bool Stop, HasSurface = true, UiAccess;
        internal uint? SurfaceHelper;
        internal bool? Ordinary; // Whose helper it is. By itself always the right one.
        internal FronteraPanelState? Panel; // Instead of what Stop says.
        internal long PanelAge;
        internal FronteraPageEvidence Page;
        internal FronteraObservationResult Last;
        private long _sequence, _surface, _page;
        private uint _numbering;

        internal Rig(uint lastContext = 0) { Observer = new FronteraConsoleObserver(lastContext); }

        internal FronteraSessionFacts Facts(long? sequence = null, long? time = null) => new FronteraSessionFacts(sequence ?? ++_sequence, time ?? Now,
            Presence == Presence.Physical ? Session : 0, Presence, Lock, Status, Status == Status.VerifiedInteractive ? Logon : null);
        internal FronteraSurfaceFacts Surface(long? sequence = null, long? time = null)
        {
            if (!HasSurface) return null;
            var number = sequence ?? Next();
            var ordinary = Ordinary ?? (Lock == Lock.Unlocked && Status == Status.VerifiedInteractive);
            var panel = !ordinary ? FronteraPanelState.None : Panel ?? (Stop ? FronteraPanelState.Visible : FronteraPanelState.Starting);
            return new FronteraSurfaceFacts(number, time ?? Now, Session, SurfaceHelper ?? Helper, Desktop, Layout, UiAccess, ordinary, panel, number, Now - PanelAge);
        }

        // Each helper counts its own reports from one, as the real ones do.
        private long Next()
        {
            if (_numbering != Helper) { _numbering = Helper; _surface = _page = 0; }
            return ++_surface;
        }

        internal FronteraObservationResult Sample(int after = 100)
        {
            Now += after;
            if (Page != null && Page.Helper == Helper && Page.Time < Now - 100) Page = new FronteraPageEvidence(++_page, Now, Session, Helper, Layout, Page.Revision, Comparison.Same);
            var session = Facts();
            return Last = Observer.Observe(Now, session, Helper, Surface(), Page);
        }

        // Enough samples for anything that can be admitted to be admitted.
        internal FronteraObservationResult Settle()
        {
            for (var round = 0; round < 5; round++) Sample();
            return Last;
        }

        internal void Report(uint revision, Comparison comparison, int later = 100) => Page = new FronteraPageEvidence(++_page, Now + later, Session, Helper, Layout, revision, comparison);
        internal uint Context => Last.Observation.Context;
    }

    private static void SharedCases()
    {
        var text = File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixtures", "observation-v1.txt"), Encoding.UTF8).Replace("\r\n", "\n");
        using (var sha = SHA256.Create())
            Check(BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(text))).Replace("-", "").ToLowerInvariant() == SharedSha256, "the shared cases are the agreed copy");
        var cases = 0;
        foreach (var words in text.Split('\n').Where(line => line.StartsWith("case ", StringComparison.Ordinal)).Select(line => line.Split(' ')))
        {
            var name = words[4].ToLowerInvariant();
            var rig = new Rig
            {
                Lock = words[2] == "locked" ? Lock.Locked : words[2] == "unlocked" ? Lock.Unlocked : Lock.Unknown,
                Status = words[3] == "interactive" ? Status.VerifiedInteractive : words[3] == "prelogon" ? Status.VerifiedPrelogon : Status.Unknown,
                Desktop = words[5] != "yes" ? Desktop.Other : name == "default" ? Desktop.Default : name == "winlogon" ? Desktop.Winlogon : Desktop.Other,
                Stop = words[7] == "yes",
                Ordinary = words[2] == "unlocked" && words[3] == "interactive" && words[5] == "yes" && name == "default", // Only that screen is the ordinary helper's.
            };
            rig.Sample();
            rig.Sample();
            if (words[6] != "none") rig.Report(1, words[6] == "initial" ? Comparison.Initial : Comparison.Indeterminate);
            for (var round = 0; round < 2; round++) rig.Sample();
            var seen = rig.Last;
            Check(seen.Observation.Kind.ToString() == words[8] && seen.Disposition.ToString() == words[9] && seen.Reason.ToString() == words[10],
                $"{words[1]} (got {seen.Observation.Kind} {seen.Disposition} {seen.Reason})");
            Check(seen.Disposition != Disposition.Current || FronteraConsoleContract.CoverageAllows(seen.Observation.Kind, seen.Observation.Coverage), words[1] + " has a Stop");
            cases++;
        }
        Check(cases >= 20, "the shared cases were read");
    }

    private static FronteraSessionEvidence Raw(Action<FronteraSessionEvidence> change = null)
    {
        var list = new[] { new FronteraSessionEntry(0, 4, false), new FronteraSessionEntry(2, 0, true) };
        var raw = new FronteraSessionEvidence
        {
            ConsoleBefore = 2, ConsoleAfter = 2, InfoSession = 2, Protocol = 0, State = 0, LockFlag = 0, InfoHasUser = true,
            Before = list, After = list, Token = FronteraTokenStatus.Present, Logon = Anna,
        };
        change?.Invoke(raw);
        return raw;
    }

    private static FronteraSessionEvidence Nobody(Action<FronteraSessionEvidence> change = null) => Raw(raw =>
    {
        raw.Before = raw.After = new[] { new FronteraSessionEntry(0, 4, false), new FronteraSessionEntry(2, 1, false), new FronteraSessionEntry(65536, 6, false) };
        raw.State = 1;
        raw.InfoHasUser = false;
        raw.Token = FronteraTokenStatus.None;
        raw.Logon = null;
        change?.Invoke(raw);
    });

    private static void Evidence()
    {
        void Is(FronteraSessionEvidence raw, Presence presence, Status status, string what)
        {
            var facts = FronteraSessionFacts.Classify(1, 1, raw);
            Check(facts.Presence == presence && facts.Status == status && facts.Logon == null == (status != Status.VerifiedInteractive)
                && facts.Session != 0 == (presence == Presence.Physical), $"{what} (got {facts.Presence} {facts.Status})");
        }
        FronteraSessionEntry[] With(params FronteraSessionEntry[] more) => new[] { new FronteraSessionEntry(0, 4, false) }.Concat(more).ToArray();
        var console = new FronteraSessionEntry(2, 0, true);
        var empty = new FronteraSessionEntry(2, 1, false);

        Is(Raw(), Presence.Physical, Status.VerifiedInteractive, "a signed-in console");
        Is(Nobody(), Presence.Physical, Status.VerifiedPrelogon, "a console before anyone signs in");
        Check(FronteraSessionFacts.Classify(1, 1, Raw()).Lock == Lock.Locked && FronteraSessionFacts.Classify(1, 1, Raw(raw => raw.LockFlag = 1)).Lock == Lock.Unlocked
            && FronteraSessionFacts.Classify(1, 1, Raw(raw => raw.LockFlag = -1)).Lock == Lock.Unknown
            && FronteraSessionFacts.Classify(1, 1, Raw(raw => raw.InfoSession = 3)).Lock == Lock.Unknown, "zero is locked, one is unlocked and the rest is unknown");

        Is(null, Presence.Unknown, Status.Unknown, "no evidence");
        Is(Raw(raw => raw.ConsoleBefore = raw.ConsoleAfter = uint.MaxValue), Presence.Transition, Status.Unknown, "no console session");
        Is(Raw(raw => raw.ConsoleAfter = 3), Presence.Transition, Status.Unknown, "a console that moved while we looked");
        Is(Raw(raw => raw.Protocol = 2), Presence.Remote, Status.Unknown, "Remote Desktop on the console");
        Is(Raw(raw => raw.Protocol = -1), Presence.Unknown, Status.Unknown, "an unreadable protocol");

        foreach (var nobody in new[] { false, true })
        {
            Func<Action<FronteraSessionEvidence>, FronteraSessionEvidence> make = nobody ? Nobody : (Func<Action<FronteraSessionEvidence>, FronteraSessionEvidence>)Raw;
            var own = nobody ? empty : console;
            var who = nobody ? " before anyone signs in" : " while someone is signed in";
            Is(make(raw => raw.Before = null), Presence.Physical, Status.Unknown, "a failed first list" + who);
            Is(make(raw => raw.After = null), Presence.Physical, Status.Unknown, "a failed second list" + who);
            Is(make(raw => raw.After = With(own, new FronteraSessionEntry(3, 4, false))), Presence.Physical, Status.Unknown, "lists that differ" + who);
            Is(make(raw => raw.Before = raw.After = With()), Presence.Physical, Status.Unknown, "a list without the console" + who);
            Is(make(raw => raw.InfoSession = 7), Presence.Physical, Status.Unknown, "information about another session" + who);
            Is(make(raw => raw.InfoHasUser = !raw.InfoHasUser), Presence.Physical, Status.Unknown, "sources that disagree about a user" + who);
            Is(make(raw => raw.State = 5), Presence.Physical, Status.Unknown, "sources that disagree about the state" + who);
            Is(make(raw => raw.Token = FronteraTokenStatus.Failed), Presence.Physical, Status.Unknown, "a failed identity lookup" + who);
            Is(make(raw => raw.Before = raw.After = With(own, new FronteraSessionEntry(3, 0, true))), Presence.Physical, Status.Competing, "someone active in another session" + who);
        }
        Is(Nobody(raw => raw.Before = raw.After = With(empty, new FronteraSessionEntry(1, 4, true))), Presence.Physical, Status.Unknown, "a disconnected user is not nobody");
        Is(Nobody(raw => { raw.Before = raw.After = With(new FronteraSessionEntry(2, 1, true)); raw.InfoHasUser = true; }), Presence.Physical, Status.Unknown,
            "a Web Sign-in account on the sign-in page is not nobody");
        Is(Raw(raw => raw.Before = raw.After = With(console, new FronteraSessionEntry(1, 4, true))), Presence.Physical, Status.VerifiedInteractive, "a disconnected user does not compete with the person here");
        Is(Raw(raw => raw.Logon = new FronteraLogonIdentity(3, "user-a", "logon-a", 11)), Presence.Physical, Status.Unknown, "a sign-in from another session");
        foreach (var partial in new[] { new FronteraLogonIdentity(2, "", "logon-a", 11), new FronteraLogonIdentity(2, "user-a", null, 11), new FronteraLogonIdentity(2, "user-a", "logon-a", 0), null })
            Is(Raw(raw => raw.Logon = partial), Presence.Physical, Status.Unknown, "an incomplete sign-in");
    }

    private static void FirstSignIn()
    {
        foreach (var moved in new[] { false, true })
        {
            var rig = new Rig { Status = Status.VerifiedPrelogon, Lock = Lock.Unknown };
            var page = rig.Settle();
            Check(page.Disposition == Disposition.Current && page.Observation.Kind == Kind.SignIn && page.Observation.Prelogon && page.Observation.Logon == 0, "the first sign-in page");
            rig.Status = Status.VerifiedInteractive;
            rig.Lock = Lock.Unlocked;
            rig.HasSurface = false;
            rig.Helper = 0;
            if (moved) { rig.Session = 3; rig.Logon = new FronteraLogonIdentity(3, "user-a", "logon-a", 11); }
            Check(rig.Sample().Reason == Reason.Settling && rig.Last.Observation.Session == 0, "a new sign-in is not believed at once");
            var waiting = rig.Settle();
            Check(waiting.Disposition == Disposition.Suspend && waiting.Observation.Logon == 1 && waiting.Observation.Session == rig.Session
                && waiting.Observation.Kind == Kind.Unknown && waiting.Observation.Helper == 0, "the person stays known while no helper is ready");
            rig.HasSurface = true;
            rig.Helper = 6;
            rig.Desktop = Desktop.Default;
            rig.Stop = true;
            Check(rig.Settle().Observation.Kind == Kind.Ordinary && rig.Last.Observation.Logon == 1 && rig.Last.Disposition == Disposition.Current, "then the desktop, with the same number");
        }
    }

    private static void Identities()
    {
        var rig = new Rig();
        rig.Settle();
        rig.Logon = new FronteraLogonIdentity(2, "user-a", "logon-a", 11);
        Check(rig.Sample().Disposition == Disposition.Current && rig.Last.Observation.Logon == 1, "the same sign-in keeps its number");
        foreach (var next in new[] { new FronteraLogonIdentity(2, "user-a", "logon-a", 99), Ben, new FronteraLogonIdentity(3, "user-a", "logon-a", 11) })
        {
            rig = new Rig();
            rig.Settle();
            rig.Logon = next;
            rig.Session = next.Session;
            Check(rig.Sample().Disposition == Disposition.Suspend, "another sign-in suspends at once");
            Check(rig.Sample().Disposition == Disposition.End && rig.Last.Reason == Reason.IdentityChanged && rig.Last.Observation.Logon == 2, "and ends when confirmed, also for the same person");
            rig.Logon = Anna;
            rig.Session = 2;
            Check(rig.Settle().Disposition == Disposition.End, "for good");
        }
        foreach (var (change, reason) in new (Action<Rig>, Reason)[]
        {
            (it => it.Presence = Presence.Remote, Reason.RemoteSession), (it => it.Status = Status.Competing, Reason.Competing), (it => it.Status = Status.VerifiedPrelogon, Reason.SignedOut),
        })
        {
            rig = new Rig();
            rig.Settle();
            change(rig);
            Check(rig.Sample().Disposition == Disposition.Suspend && rig.Last.Observation.Console, "one sample only suspends");
            rig.Presence = Presence.Physical;
            rig.Status = Status.VerifiedInteractive;
            Check(rig.Settle().Disposition == Disposition.Current, "and a single odd sample passes");
            change(rig);
            rig.Sample();
            Check(rig.Sample().Disposition == Disposition.End && rig.Last.Reason == reason && rig.Last.Observation.Console == (reason != Reason.RemoteSession), "two end it: " + reason);
        }
        rig = new Rig();
        rig.Settle();
        rig.Presence = Presence.Transition;
        Check(rig.Settle().Disposition == Disposition.Suspend && rig.Last.Reason == Reason.NoConsole && rig.Last.Observation.Console && rig.Last.Observation.Session == 0, "a console in transition only waits");
        rig.Presence = Presence.Physical;
        Check(rig.Settle().Disposition == Disposition.Current && rig.Last.Observation.Logon == 1 && rig.Context == 2, "and returns as the same person on a page of its own");
        rig.Status = Status.Unknown;
        Check(rig.Sample().Disposition == Disposition.Suspend && rig.Sample().Reason == Reason.Unverified && rig.Last.Observation.Logon == 0, "an unreadable sign-in is not kept alive");
    }

    // While somebody signs in, Windows can give no token, lists that do not agree, or no console, for a moment or for longer. That takes
    // everything away at once and ends nothing. The sign-in that was there before has to be seen twice again, and then there is a new
    // screen. What is certain ends the attempt as ever, also right after such a moment.
    private static void Ambiguous()
    {
        var unclear = new (string What, Action<Rig> Change)[]
        {
            ("a missing token, or lists that do not agree", it => it.Status = Status.Unknown), ("a console in transition", it => it.Presence = Presence.Transition), ("nobody who can tell", it => it.Presence = Presence.Unknown),
        };
        void Back(Rig it) { it.Presence = Presence.Physical; it.Status = Status.VerifiedInteractive; it.Logon = Anna; }
        foreach (var (what, change) in unclear)
            foreach (var samples in new[] { 1, 2, 3, 10, 100 })
            {
                var rig = new Rig();
                rig.Settle();
                var context = rig.Context;
                change(rig);
                for (var sample = 0; sample < samples; sample++)
                    Check(rig.Sample().Disposition == Disposition.Suspend && rig.Last.Observation.Kind == Kind.Unknown && rig.Last.Observation.Logon == 0 && rig.Last.Observation.Helper == 0, what + " allows nothing and ends nothing");
                Back(rig);
                Check(rig.Sample().Disposition == Disposition.Suspend, "one look at the old sign-in is not enough");
                Check(rig.Sample(99).Reason == Reason.Settling && rig.Last.Observation.Session == 0 && rig.Sample(1).Observation.Session == 2, "nor are two that are closer than 100 ms");
                Check(rig.Settle().Disposition == Disposition.Current && rig.Last.Observation.Logon == 1 && rig.Context > context, "then it goes on as the same person, with a new page");

                foreach (var (next, reason) in new (Action<Rig>, Reason)[] { (it => it.Logon = new FronteraLogonIdentity(2, "user-a", "logon-a", 99), Reason.IdentityChanged), (it => it.Logon = Ben, Reason.IdentityChanged),
                    (it => it.Status = Status.Competing, Reason.Competing), (it => it.Status = Status.VerifiedPrelogon, Reason.SignedOut) })
                {
                    rig = new Rig();
                    rig.Settle();
                    change(rig);
                    for (var sample = 0; sample < samples; sample++) rig.Sample();
                    Back(rig);
                    next(rig);
                    Check(rig.Sample().Disposition == Disposition.Suspend && rig.Sample().Disposition == Disposition.End && rig.Last.Reason == reason, "and whoever is certain then is judged as ever: " + reason);
                }
            }

        // All of it in one sign-in, and then the desktop.
        var hello = new Rig();
        Check(hello.Settle().Observation.Kind == Kind.SignIn, "the sign-in page");
        for (var round = 0; round < 3; round++)
            foreach (var (what, change) in unclear)
            {
                Back(hello);
                change(hello);
                Check(hello.Sample().Disposition == Disposition.Suspend && hello.Sample().Disposition == Disposition.Suspend, what + " in between");
            }
        Back(hello);
        hello.Lock = Lock.Unlocked;
        hello.Desktop = Desktop.Default;
        hello.Helper = 6;
        hello.Stop = true;
        Check(hello.Settle().Disposition == Disposition.Current && hello.Last.Observation.Kind == Kind.Ordinary && hello.Last.Observation.Logon == 1, "the desktop of the same person");
    }

    private static void Layouts()
    {
        foreach (var other in new[] { Layout(target: 5), Layout(monitor: "monitor-b"), Layout(rotation: 3), Layout(dpi: 144), Layout(width: 1080, height: 1920, rotation: 2) })
        {
            var rig = new Rig { Desktop = Desktop.Default };
            Check(rig.Settle().Observation.Layout == 1, "the first display");
            rig.Layout = other;
            Check(rig.Sample().Disposition == Disposition.Suspend && rig.Last.Observation.Layout == 0, "another display suspends at once, also with the same size");
            Check(rig.Settle().Disposition == Disposition.Current && rig.Last.Observation.Layout == 2, "and gets its own number");
            rig.Layout = Screen;
            Check(rig.Settle().Observation.Layout == 3, "that is never used again");
        }
        foreach (var bad in new[] { null, Layout(width: 0), Layout(height: 0), Layout(width: 100000), Layout(monitor: ""), Layout(rotation: 0), Layout(rotation: 5), Layout(dpi: 0) })
        {
            var rig = new Rig();
            rig.Settle();
            rig.Layout = bad;
            Check(rig.Sample().Reason == Reason.Display && rig.Settle().Observation.Kind == Kind.Unknown && rig.Last.Observation.Logon == 1, "an unusable display, or several, suspends");
        }
    }

    private static void Pages()
    {
        var rig = new Rig();
        rig.Settle();
        Check(rig.Context == 1, "a page gets a number before its first picture");
        rig.Report(1, Comparison.Initial);
        Check(rig.Sample().Disposition == Disposition.Current && rig.Context == 1, "its first picture keeps it");
        for (var round = 0; round < 20; round++) Check(rig.Sample().Disposition == Disposition.Current && rig.Context == 1, "typing that shows only as dots keeps it");

        // The page silently goes back to another account, and then to the first one again.
        rig.Report(2, Comparison.Changed);
        Check(rig.Sample().Disposition == Disposition.Suspend && rig.Last.Reason == Reason.Page && rig.Context == 0 && rig.Last.Observation.Logon == 1, "another account suspends at once");
        Check(rig.Sample().Reason == Reason.Settling, "until the new page is confirmed");
        Check(rig.Sample().Disposition == Disposition.Current && rig.Context == 2, "with a number of its own");
        rig.Report(3, Comparison.Changed);
        rig.Sample();
        Check(rig.Settle().Disposition == Disposition.Current && rig.Context == 3, "the first account again is a third page");
        rig.Report(4, Comparison.Changed);
        rig.Sample();
        rig.Report(5, Comparison.Changed);
        Check(rig.Sample().Reason == Reason.Page && rig.Settle().Observation.Context == 4, "a page that keeps changing is admitted once it rests");

        rig.Report(5, Comparison.Indeterminate);
        Check(rig.Sample().Reason == Reason.Page && rig.Context == 0, "an unclear comparison suspends at once");
        rig.Report(5, Comparison.Same);
        Check(rig.Settle().Reason == Reason.Page, "and cannot be taken back");
        rig.Report(6, Comparison.Initial);
        Check(rig.Settle().Disposition == Disposition.Current && rig.Context == 5, "only a new first picture starts again");

        foreach (var (revision, comparison) in new[] { (6u, Comparison.Initial), (7u, Comparison.Initial), (7u, Comparison.Same), (5u, Comparison.Same), (6u, Comparison.Changed), (5u, Comparison.Changed), (0u, Comparison.Changed) })
        {
            rig = new Rig();
            rig.Settle();
            rig.Report(6, Comparison.Initial);
            rig.Settle();
            rig.Report(revision, comparison);
            Check(rig.Sample().Reason == Reason.Page && rig.Settle().Reason == Reason.Page, $"a contradictory report is doubt: {revision} {comparison}");
        }

        rig = new Rig();
        rig.Settle();
        rig.Report(1, Comparison.Initial);
        rig.Settle();
        var kept = rig.Page;
        rig.Page = null;
        Check(rig.Settle().Reason == Reason.Page, "silence after a first picture is doubt");
        rig = new Rig();
        rig.Settle();
        rig.Report(1, Comparison.Initial);
        rig.Sample();
        for (var age = 125; age <= 1000; age += 125)
        {
            rig.Now += 125;
            Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), rig.Page).Reason == Reason.None, "a slow PC needs a moment for the next comparison: " + age + " ms");
        }
        rig.Now += 1;
        Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), rig.Page).Reason == Reason.Page, "a comparison that is older than a second is doubt");
        foreach (var late in new[] { 100, 900 }) // However long the last one has been, a page that has changed counts at once.
        {
            rig = new Rig();
            rig.Settle();
            rig.Report(1, Comparison.Initial);
            rig.Sample();
            for (var passed = 100; passed < late; passed += 100) { rig.Now += 100; Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), rig.Page).Reason == Reason.None, "nothing new"); }
            rig.Report(2, Comparison.Changed);
            rig.Now += 100;
            Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), rig.Page).Reason == Reason.Page, "a change suspends at once, also after " + late);
        }
        rig = new Rig(); // Only the comparison may be that old. What Windows and the helper say may not.
        rig.Settle();
        rig.Report(1, Comparison.Initial);
        rig.Sample();
        rig.Now += 100;
        Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(time: rig.Now - 251), rig.Page).Reason == Reason.Stale, "an old look is none, however fresh the page is");
        foreach (var wrong in new[]
        {
            new FronteraPageEvidence(90, 1600, 2, 6, Screen, 1, Comparison.Initial), new FronteraPageEvidence(90, 1600, 3, 5, Screen, 1, Comparison.Initial),
            new FronteraPageEvidence(90, 1600, 2, 5, Layout(target: 5), 1, Comparison.Initial), new FronteraPageEvidence(90, 1700, 2, 5, Screen, 1, Comparison.Initial),
        })
        {
            rig = new Rig();
            rig.Settle();
            rig.Page = wrong;
            Check(rig.Sample().Reason == Reason.Page, "a comparison from elsewhere or from later is doubt");
        }

        rig = new Rig();
        rig.Settle();
        rig.Desktop = Desktop.Default;
        Check(rig.Settle().Observation.Kind == Kind.Locked && rig.Context == 0, "back to the clock");
        rig.Desktop = Desktop.Winlogon;
        Check(rig.Settle().Observation.Kind == Kind.SignIn && rig.Context == 2, "and to the page is a new page");
        rig.Helper = 8;
        Check(rig.Settle().Disposition == Disposition.Current && rig.Context == 3, "another helper starts its own");
        rig.Helper = 5;
        Check(rig.Settle().Disposition == Disposition.Suspend && rig.Last.Reason == Reason.Helper, "and a replaced one never counts again");

        // A replacement counts from one, however long the first helper has been running.
        rig = new Rig();
        rig.Settle();
        rig.Report(1, Comparison.Initial);
        for (var round = 0; round < 10000; round++) rig.Sample();
        Check(rig.Last.Disposition == Disposition.Current && rig.Context == 1, "ten thousand looks on one page");
        var delayed = rig.Surface();
        var delayedPage = rig.Page;
        rig.Helper = 6;
        rig.Page = null;
        rig.Sample();
        rig.Sample();
        Check(rig.Last.Disposition == Disposition.Current && rig.Context == 2, "a replacement is used right away");
        rig.Report(1, Comparison.Initial);
        Check(rig.Sample().Disposition == Disposition.Current && rig.Page.Sequence == 1 && rig.Context == 2, "with a first picture of its own");
        rig.Now += 100;
        Check(rig.Observer.Observe(rig.Now, rig.Facts(), 6, delayed, rig.Page).Reason == Reason.Helper, "a late report from the old helper is refused");
        rig.Page = delayedPage;
        rig.Now += 100;
        Check(rig.Observer.Observe(rig.Now, rig.Facts(), 6, rig.Surface(), rig.Page).Reason == Reason.Page, "and so is its late page");

        // Every field of a report is part of its story. After a contradiction only a first picture with a new revision helps.
        FronteraPageEvidence Report(Rig it, long sequence, uint revision, Comparison comparison, long age = 0, uint session = 2, FronteraLayoutIdentity layout = null)
            => new FronteraPageEvidence(sequence, it.Now - age, session, 5, layout ?? Screen, revision, comparison);
        Reason Look(Rig it, FronteraPageEvidence page, int after = 100)
        {
            it.Now += after;
            return it.Observer.Observe(it.Now, it.Facts(), 5, it.Surface(), page == null ? null : new FronteraPageEvidence(page.Sequence, page.Time + after, page.Session, page.Helper,
                page.Layout, page.Revision, page.Comparison)).Reason;
        }
        foreach (var same in new[] { true, false }) // the same sequence again, or the next one
            foreach (var (what, make) in new (string, Func<Rig, FronteraPageEvidence>)[]
            {
                ("layout", it => Report(it, same ? 2 : 3, 5, Comparison.Same, layout: Layout(target: 5))), ("session", it => Report(it, same ? 2 : 3, 5, Comparison.Same, session: 3)),
                ("comparison", it => Report(it, same ? 2 : 3, 5, Comparison.Indeterminate)), ("rollback", it => Report(it, same ? 2 : 3, 2, Comparison.Same)),
                ("revision", it => Report(it, same ? 2 : 3, 6, Comparison.Same)), ("future", it => Report(it, same ? 2 : 3, 5, Comparison.Same, age: -50)),
                ("past", it => Report(it, same ? 2 : 3, 5, Comparison.Same, age: 150)),
            })
            {
                rig = new Rig();
                rig.Settle();
                Check(Look(rig, Report(rig, 1, 5, Comparison.Initial)) == Reason.None && Look(rig, Report(rig, 2, 5, Comparison.Same)) == Reason.None, "a page is followed");
                Check(Look(rig, make(rig)) == Reason.Page, "a contradicting " + what + " is doubt");
                Check(Look(rig, Report(rig, 4, 5, Comparison.Same)) == Reason.Page && Look(rig, Report(rig, 5, 7, Comparison.Changed)) == Reason.Page, "that no later report takes back: " + what);
                Check(Look(rig, Report(rig, 6, 7, Comparison.Initial)) == Reason.Page && Look(rig, Report(rig, 7, 3, Comparison.Initial)) == Reason.Page, "nor a first picture with a used revision: " + what);
                Check(Look(rig, Report(rig, 8, 8, Comparison.Initial)) == Reason.Settling && Look(rig, Report(rig, 9, 8, Comparison.Same)) == Reason.None, "a new first picture does: " + what);
            }

        // A revision is used up by whoever names it, also by a contradiction. Only the named field differs here.
        foreach (var same in new[] { true, false })
            foreach (var (next, fine) in new[] { (6u, false), (9u, false), (10u, true) })
            {
                rig = new Rig();
                rig.Settle();
                Look(rig, Report(rig, 1, 5, Comparison.Initial));
                var made = rig.Now;
                rig.Now += 100;
                var second = new FronteraPageEvidence(same ? 1 : 2, same ? made : rig.Now, 2, 5, Screen, 9, same ? Comparison.Initial : Comparison.Same);
                Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), second).Reason == Reason.Page, "another revision is a contradiction");
                Check(Look(rig, Report(rig, 3, next, Comparison.Initial)) == (fine ? Reason.Settling : Reason.Page), "right after it, revision " + next + (fine ? " is new" : " is used up"));
            }
        foreach (var change in new Func<FronteraPageEvidence, FronteraPageEvidence>[]
        {
            it => new FronteraPageEvidence(it.Sequence, it.Time, 3, it.Helper, it.Layout, it.Revision, it.Comparison), it => new FronteraPageEvidence(it.Sequence, it.Time, it.Session, it.Helper, Layout(target: 5), it.Revision, it.Comparison),
            it => new FronteraPageEvidence(it.Sequence, it.Time, it.Session, it.Helper, it.Layout, it.Revision - 1, it.Comparison), it => new FronteraPageEvidence(it.Sequence, it.Time, it.Session, it.Helper, it.Layout, it.Revision, Comparison.Same),
            it => new FronteraPageEvidence(it.Sequence, it.Time + 1, it.Session, it.Helper, it.Layout, it.Revision, it.Comparison),
        })
        {
            rig = new Rig();
            rig.Settle();
            rig.Now += 100;
            var first = new FronteraPageEvidence(1, rig.Now, 2, 5, Screen, 5, Comparison.Initial);
            Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), first).Reason == Reason.None, "a first picture");
            rig.Now += 100;
            Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), change(first)).Reason == Reason.Page, "one field that differs under the same number is enough");
            rig.Now += 10;
            Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), first).Reason == Reason.Page, "and the original does not mend it");
        }

        // The comparison has to go on by itself, whatever else is fresh.
        foreach (var gap in new[] { 250, 1000, 1001 })
        {
            rig = new Rig();
            rig.Settle();
            Look(rig, Report(rig, 1, 1, Comparison.Initial));
            var made = rig.Now;
            FronteraPageEvidence At(long sequence, long time, uint revision, Comparison comparison) => new FronteraPageEvidence(sequence, time, 2, 5, Screen, revision, comparison);
            Reason Raw(int after, FronteraPageEvidence page) { rig.Now += after; return rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), page).Reason; }
            for (var passed = 100; passed < gap; passed += 100) Check(Raw(100, At(1, made, 1, Comparison.Initial)) == Reason.None, "a report may be repeated while it is fresh");
            Check(Raw((int)(made + gap - rig.Now), At(2, made + gap, 1, Comparison.Same)) == (gap <= 1000 ? Reason.None : Reason.Page), "the next one must follow within a second, also after " + gap);
            Check(gap <= 1000 || (Raw(100, At(3, rig.Now + 100, 1, Comparison.Same)) == Reason.Page && Raw(100, At(4, rig.Now + 100, 2, Comparison.Initial)) == Reason.Settling), "or the page starts again");
        }

        // The same report may be used again while it is fresh. It cannot change its story.
        foreach (var (change, fine) in new (Func<FronteraPageEvidence, FronteraPageEvidence>, bool)[]
        {
            (it => it, true), (it => new FronteraPageEvidence(it.Sequence, it.Time, it.Session, it.Helper, Layout(), it.Revision, it.Comparison), true),
            (it => new FronteraPageEvidence(it.Sequence, it.Time, it.Session, it.Helper, it.Layout, it.Revision, Comparison.Indeterminate), false),
            (it => new FronteraPageEvidence(it.Sequence, it.Time, it.Session, it.Helper, it.Layout, it.Revision, Comparison.Initial), false),
            (it => new FronteraPageEvidence(it.Sequence, it.Time + 50, it.Session, it.Helper, it.Layout, it.Revision, it.Comparison), false),
            (it => new FronteraPageEvidence(it.Sequence, it.Time, it.Session, it.Helper, it.Layout, it.Revision + 1, it.Comparison), false),
        })
        {
            rig = new Rig();
            rig.Settle();
            rig.Report(1, Comparison.Initial);
            rig.Sample();
            rig.Report(1, Comparison.Same);
            Check(rig.Sample().Disposition == Disposition.Current, "an accepted page report");
            var original = rig.Page;
            rig.Page = change(original);
            Check(rig.Sample().Disposition == (fine ? Disposition.Current : Disposition.Suspend), "the same number with " + (fine ? "the same report" : "another report"));
            rig.Page = original;
            Check(rig.Sample().Disposition == (fine ? Disposition.Current : Disposition.Suspend), "and a contradiction cannot be taken back");
            var latest = rig.Page; // The one that counts by now.
            while (rig.Now - latest.Time < 1000)
            {
                rig.Now = Math.Min(rig.Now + 100, latest.Time + 1000);
                Check((rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), latest).Reason == Reason.None) == fine, "it may be repeated for a second");
            }
            rig.Now += 1;
            Check(rig.Observer.Observe(rig.Now, rig.Facts(), 5, rig.Surface(), latest).Reason == Reason.Page, "repeating an old report does not make it fresh");
            rig.Page = null;
            rig.Report(2, Comparison.Changed);
            Check(fine || rig.Settle().Reason == Reason.Page, "a change says nothing after a contradiction");
            rig.Report(3, Comparison.Initial);
            Check(fine || rig.Settle().Disposition == Disposition.Current, "a new first picture does");
        }

        rig = new Rig(uint.MaxValue - 1);
        Check(rig.Settle().Disposition == Disposition.Current && rig.Context == uint.MaxValue, "the last number can be used");
        rig.Report(1, Comparison.Initial);
        rig.Sample();
        rig.Report(2, Comparison.Changed);
        Check(rig.Settle().Disposition == Disposition.End && rig.Last.Reason == Reason.Exhausted, "and then the attempt ends");
    }

    private static void Timing()
    {
        var rig = new Rig();
        Check(rig.Sample().Reason == Reason.Settling && rig.Sample(99).Reason == Reason.Settling && rig.Last.Observation.Session == 0, "two samples 99 ms apart are not enough");
        Check(rig.Sample(1).Observation.Session == 2 && rig.Last.Reason == Reason.Settling, "100 ms confirms who is here");
        Check(rig.Sample(99).Reason == Reason.Settling && rig.Sample(1).Disposition == Disposition.Current, "and 100 ms more what is shown");

        foreach (var (what, act) in new (string, Func<Rig, FronteraObservationResult>)[]
        {
            ("old session facts", it => it.Observer.Observe(it.Now, it.Facts(time: it.Now - 251), 5, it.Surface(), null)),
            ("session facts from the future", it => it.Observer.Observe(it.Now, it.Facts(time: it.Now + 1), 5, it.Surface(), null)),
            ("session facts that were replaced", it => it.Observer.Observe(it.Now, it.Facts(sequence: 5), 5, it.Surface(sequence: 99), null)),
            ("missing session facts", it => it.Observer.Observe(it.Now, null, 5, it.Surface(), null)),
            ("old surface facts", it => it.Observer.Observe(it.Now, it.Facts(), 5, it.Surface(time: it.Now - 251), null)),
            ("surface facts that were replaced", it => it.Observer.Observe(it.Now, it.Facts(), 5, it.Surface(sequence: 5), null)),
        })
        {
            rig = new Rig();
            Check(rig.Settle().Disposition == Disposition.Current, "a page is current");
            rig.Now += 100;
            var seen = act(rig);
            Check(seen.Disposition == Disposition.Suspend && seen.Reason == Reason.Stale, what + " suspend");
            Check(rig.Sample().Disposition == Disposition.Suspend && rig.Settle().Disposition == Disposition.Current, "and need new agreement");
        }
        rig = new Rig();
        rig.Settle();
        Check(rig.Observer.Observe(rig.Now + 250, rig.Facts(), 5, rig.Surface(), null).Disposition == Disposition.Current, "250 ms old still counts");

        foreach (var gap in new[] { 250, 251, 5000 })
        {
            rig = new Rig();
            rig.Settle();
            rig.Sample(gap);
            Check(rig.Last.Disposition == (gap == 250 ? Disposition.Current : Disposition.Suspend), "agreement does not survive a gap of " + gap);
            Check(gap == 250 || (rig.Last.Observation.Session == 0 && rig.Sample().Reason == Reason.Settling && rig.Sample().Disposition == Disposition.Current), "and is made again from fresh samples");
        }

        rig = new Rig();
        rig.Settle();
        rig.Now -= 300;
        Check(rig.Sample().Reason == Reason.Clock && rig.Last.Observation.Session == 0, "a clock that goes back suspends");
        rig.Now += 300;
        Check(rig.Settle().Disposition == Disposition.Current && rig.Context == 2, "and everything is confirmed again");

        foreach (var change in new Action<Rig>[] { it => it.SurfaceHelper = 4, it => it.HasSurface = false, it => it.UiAccess = true, it => it.Helper = 0 })
        {
            rig = new Rig();
            rig.Settle();
            change(rig);
            Check(rig.Sample().Reason == Reason.Helper && rig.Last.Observation.Logon == 1 && rig.Last.Observation.Helper == 0, "facts from a wrong, missing or privileged helper suspend");
        }
        rig = new Rig { Lock = Lock.Unlocked, Desktop = Desktop.Default, Stop = true };
        rig.Settle();
        rig.Panel = FronteraPanelState.Lost;
        Check(rig.Sample().Reason == Reason.LocalStop && rig.Last.Observation.Kind == Kind.Ordinary && rig.Last.Observation.Coverage == FronteraStopCoverage.None, "a lost Stop panel is reported at once");
    }

    // The ordinary desktop: only with its own helper, and only while that one's Stop panel is proven.
    private static void Panels()
    {
        Rig Open() => new Rig { Lock = Lock.Unlocked, Desktop = Desktop.Default, Stop = true };
        var rig = Open();
        Check(rig.Settle().Disposition == Disposition.Current && rig.Last.Observation.Coverage == FronteraStopCoverage.LocalVerified, "an open desktop with a proven panel");

        rig = Open();
        rig.Stop = false;
        Check(rig.Settle().Reason == Reason.LocalStop && rig.Last.Disposition == Disposition.Suspend && rig.Last.Observation.Coverage == FronteraStopCoverage.None, "without one nothing is shown, and it is never Milepost's Stop instead");
        rig.Stop = true;
        Check(rig.Sample().Disposition == Disposition.Suspend, "one proof is none");
        Check(rig.Sample(99).Disposition == Disposition.Suspend, "nor are two that are too close");
        Check(rig.Sample(1).Disposition == Disposition.Current, "two that are 100 ms apart are enough");
        rig.Stop = false;
        Check(rig.Sample().Reason == Reason.LocalStop && rig.Last.Disposition == Disposition.Suspend && rig.Last.Observation.Kind == Kind.Unknown && rig.Last.Observation.Logon == 1, "a doubt suspends at once, and does not end it");
        rig.Stop = true;
        Check(rig.Sample().Disposition == Disposition.Suspend && rig.Settle().Disposition == Disposition.Current, "it needs two new proofs after that");

        foreach (var (age, fine) in new[] { (250, true), (251, false), (-1, false) })
        {
            rig = Open();
            rig.Settle();
            rig.PanelAge = 125;
            Check(rig.Sample(125).Disposition == Disposition.Current, "everything else is looked at all the while");
            rig.PanelAge = age;
            Check((rig.Sample(Math.Max(age, 125) - 125).Disposition == Disposition.Current) == fine && (fine || rig.Last.Reason == Reason.LocalStop), "a proof of " + age + " ms ago");
        }
        rig = Open();
        rig.Settle();
        FronteraSurfaceFacts Shown(long number, long panel, long at) => new FronteraSurfaceFacts(number, rig.Now, 2, 5, Desktop.Default, Screen, false, true, FronteraPanelState.Visible, panel, at);
        FronteraObservationResult See(long panel, long at, int after = 100) { rig.Now += after; return rig.Observer.Observe(rig.Now, rig.Facts(), 5, Shown(rig.Now, panel, at), null); }
        Check(See(50, rig.Now + 100).Disposition == Disposition.Current, "proofs count up");
        var made = rig.Now;
        Check(See(50, made).Disposition == Disposition.Current, "one that is said again is still the same");
        Check(See(50, made + 100).Reason == Reason.LocalStop, "but it does not get younger by that");
        Check(See(49, rig.Now + 100).Reason == Reason.LocalStop, "and an earlier one never counts again");

        // Who may show what.
        rig = Open();
        rig.Ordinary = false;
        Check(rig.Settle().Reason == Reason.Helper && rig.Last.Disposition == Disposition.Suspend && rig.Last.Observation.Logon == 1, "the helper for the lock screen never shows an open desktop");
        foreach (var desktop in new[] { Desktop.Default, Desktop.Winlogon })
        {
            rig = new Rig { Desktop = desktop, Ordinary = true, Stop = true };
            Check(rig.Settle().Reason == Reason.Helper && rig.Last.Disposition == Disposition.Suspend, "nor the one for the desktop a lock screen");
        }
        rig = Open();
        rig.Settle();
        rig.Desktop = Desktop.Other;
        Check(rig.Settle().Reason == Reason.LocalApproval && rig.Last.Disposition == Disposition.Suspend && rig.Last.Observation.Logon == 1, "a desktop that Windows hides from it is a prompt for somebody there");
        rig.Desktop = Desktop.Default;
        Check(rig.Sample().Disposition == Disposition.Suspend && rig.Settle().Disposition == Disposition.Current, "and after that everything is confirmed again");

        rig = Open();
        rig.Settle();
        rig.Panel = FronteraPanelState.Lost;
        Check(rig.Sample().Disposition == Disposition.End && rig.Last.Reason == Reason.LocalStop, "a panel that is lost ends it");
        rig.Panel = null;
        Check(rig.Settle().Disposition == Disposition.End, "for good");
        rig = Open();
        rig.Panel = FronteraPanelState.Lost;
        rig.Sample();
        rig.Sample();
        Check(rig.Sample().Disposition == Disposition.End && rig.Last.Reason == Reason.LocalStop, "also one that was lost before it was ever proven");
        rig = Open();
        rig.Settle();
        rig.Lock = Lock.Locked;
        rig.Ordinary = true;
        rig.Panel = FronteraPanelState.Lost;
        Check(rig.Settle().Disposition == Disposition.Suspend, "what becomes of the panel of a PC that is locked by now is no Stop");
        rig = Open();
        rig.Settle();
        rig.Helper = 6;
        rig.Stop = false;
        Check(rig.Settle().Observation.Coverage == FronteraStopCoverage.None && rig.Last.Reason == Reason.LocalStop, "another helper needs a panel of its own");
        rig.Stop = true;
        Check(rig.Settle().Disposition == Disposition.Current, "and counts its own proofs from one");
    }

    // The observer drives the accepted state machine: no picture or input may follow a page that changed.
    private static void Machine()
    {
        var scope = new FronteraConsoleScope("attempt", "connection", "binding", 1, 100000);
        var rig = new Rig();
        var state = new FronteraConsoleState(scope, rig.Now, 90000);
        Check(state.Authority(rig.Now, scope, true, true), "authority");
        void Step(int samples) { for (var round = 0; round < samples; round++) { var seen = rig.Sample(); state.Observe(rig.Now, scope, seen.Observation); } }
        byte[] Id(byte sequence) => Enumerable.Range(0, 24).Select(at => at == 7 ? sequence : at < 8 ? (byte)0 : (byte)1).ToArray();
        FronteraFrameRef Show(byte sequence)
        {
            Check(state.Screen(rig.Now), "the page may be shown");
            var capture = state.BeginCapture(rig.Now, state.Stamp);
            var frame = new FronteraFrameRef(state.Stamp, Id(sequence));
            Check(state.EndCapture(rig.Now, scope, capture, true) && state.Frame(rig.Now, scope, capture, frame) && state.Ack(rig.Now, frame) && state.Control, "and used");
            return frame;
        }
        Step(1);
        Check(!state.Screen(rig.Now), "nothing is shown before the facts agree");
        Step(4);
        var old = Show(1);
        var key = state.BeginInput(rig.Now, old, 1, 1, FronteraInputEffect.Down, 1);
        Check(key != 0 && state.CompleteInput(rig.Now, scope, key, FronteraInputDelivery.Delivered), "a key is held");
        rig.Report(1, Comparison.Initial);
        Step(1);
        Check(state.Control, "the first picture changes nothing");

        var owed = state.Stamp.Generation;
        var generation = owed;
        rig.Report(2, Comparison.Changed);
        Step(1);
        Check(!state.Control && state.Stamp.Generation > generation && state.BeginInput(rig.Now, old, 2, 2, FronteraInputEffect.Down, 2) == 0 && !state.Ack(rig.Now, old),
            "after the account changes, the old picture takes no key and no late acknowledgment");
        generation = state.Stamp.Generation;
        Step(4);
        Check(!state.Screen(rig.Now), "the held key must be given back first");
        Check(state.Settle(rig.Now, scope, owed, FronteraConsoleOwed.Input, true), "it is");
        var fresh = Show(2);
        Check(state.Stamp.Generation >= generation && state.BeginInput(rig.Now, fresh, 1, 1, FronteraInputEffect.Down, 1) != 0, "and the new page takes new keys");

        rig.Logon = Ben;
        Step(1);
        Check(!state.Control && state.Phase == FronteraConsolePhase.Switching, "another person suspends");
        Step(1);
        Check(state.Reason == FronteraConsoleEnd.IdentityChanged, "and ends the attempt");

        rig = new Rig { Lock = Lock.Unlocked, Desktop = Desktop.Default, Stop = true };
        state = new FronteraConsoleState(scope, rig.Now, 90000);
        Step(5);
        rig.Panel = FronteraPanelState.Lost;
        Step(1);
        Check(state.Reason == FronteraConsoleEnd.PanelLost, "losing the Stop panel on the desktop ends it");
        rig = new Rig { Lock = Lock.Unlocked, Desktop = Desktop.Default, Stop = true };
        state = new FronteraConsoleState(scope, rig.Now, 90000);
        Step(5);
        rig.Presence = Presence.Remote;
        Step(2);
        Check(state.Reason == FronteraConsoleEnd.RemoteSession, "and so does Remote Desktop");
    }

    private static async Task Sampling()
    {
        // A change while facts are collected throws them away and looks again at once.
        var sampler = new FronteraConsoleSampler(FronteraConsoleObserver.SampleMs, FronteraConsoleObserver.StaleMs);
        var clock = Stopwatch.StartNew();
        using (var stop = new CancellationTokenSource())
        {
            int reads = 0, accepted = 0, nothing = 0;
            var times = new List<long>();
            await sampler.RunAsync(() =>
            {
                var read = ++reads;
                if (read == 2) for (var burst = 0; burst < 1000; burst++) sampler.Signal();
                if (read == 4) throw new InvalidOperationException();
                return read.ToString();
            }, value =>
            {
                times.Add(clock.ElapsedMilliseconds);
                if (value == null) nothing++; else { accepted++; Check(value != "2", "facts collected during a change are never used"); }
                if (accepted == 5) stop.Cancel();
            }, () => clock.ElapsedMilliseconds, stop.Token).ConfigureAwait(false);
            Check(reads == 7 && accepted == 5 && nothing == 1, "a burst causes one new look, and a failed look says so");
            Check(times[1] - times[0] >= 60 && times.Last() < 3000, "at the sampling pace");
        }

        // Changes that never stop must not leave old facts standing.
        using (var stop = new CancellationTokenSource())
        {
            var nothing = 0;
            clock.Restart();
            await sampler.RunAsync(() => { sampler.Signal(); Thread.Sleep(5); return "x"; }, value =>
            {
                Check(value == null, "facts that a change overtook are not used");
                nothing++;
                stop.Cancel();
            }, () => clock.ElapsedMilliseconds, stop.Token).ConfigureAwait(false);
            Check(nothing == 1 && clock.ElapsedMilliseconds >= FronteraConsoleObserver.StaleMs && clock.ElapsedMilliseconds < 2000, "an endless burst ends in doubt");
        }

        // What was accepted stops counting at a change, with age, and when sampling ends, also while a look hangs.
        using (var stop = new CancellationTokenSource())
        using (var hang = new ManualResetEventSlim())
        using (var hanging = new ManualResetEventSlim())
        {
            long time = 1000;
            var fresh = new FronteraConsoleSampler(10, FronteraConsoleObserver.StaleMs);
            Check(!fresh.IsCurrent(1000), "nothing counts before the first look");
            var looks = 0;
            var overtaken = true;
            var run = Task.Run(() => fresh.RunAsync(() =>
            {
                if (++looks == 3) { hanging.Set(); hang.Wait(); }
                return "x";
            }, _ => { if (looks == 2) { fresh.Signal(); overtaken = !fresh.IsCurrent(Volatile.Read(ref time)); } }, () => Volatile.Read(ref time), stop.Token));
            hanging.Wait();
            Check(overtaken && !fresh.IsCurrent(1000), "a change between the check and the publication counts");
            hang.Set();
            for (var round = 0; round < 400 && !fresh.IsCurrent(1000); round++) await Task.Delay(5).ConfigureAwait(false);
            Check(fresh.IsCurrent(1000) && fresh.IsCurrent(1249) && !fresh.IsCurrent(1250) && !fresh.IsCurrent(1251) && !fresh.IsCurrent(999), "facts count for 250 ms from the start of the look");
            stop.Cancel();
            await run.ConfigureAwait(false);
            Check(!fresh.IsCurrent(1000), "and not after sampling ended");
        }

        // Cancellation while collecting delivers nothing more.
        using (var stop = new CancellationTokenSource())
        {
            var delivered = 0;
            await sampler.RunAsync(() => { stop.Cancel(); return "x"; }, _ => delivered++, () => clock.ElapsedMilliseconds, stop.Token).ConfigureAwait(false);
            Check(delivered == 0, "a cancelled look is dropped");
        }
    }

    private static void ThisPc()
    {
        for (var round = 0; round < 20; round++) FronteraTunnelWindows.ReadPhysicalSnapshot();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        using (var process = Process.GetCurrentProcess())
        {
            var before = process.HandleCount;
            var memory = process.PrivateMemorySize64;
            for (var round = 0; round < 1000; round++) FronteraTunnelWindows.ReadPhysicalSnapshot();
            GC.Collect();
            GC.WaitForPendingFinalizers();
            process.Refresh();
            Check(process.HandleCount <= before + 5 && process.PrivateMemorySize64 < memory + 16 * 1024 * 1024, "1000 looks leave nothing open");
        }
        var seen = FronteraTunnelWindows.ReadPhysicalSnapshot();
        Check(seen != null && seen.Before != null && seen.Before.Any(entry => entry.Session == 0), "Windows lists its sessions");
        // An ordinary test run may not read a sign-in. That must never look like nobody.
        Check(seen.Token == FronteraTokenStatus.Present || FronteraSessionFacts.Classify(1, 1, seen).Status != Status.VerifiedPrelogon
            || seen.Before.All(entry => !entry.HasUser), "a refused lookup is not an empty PC");
    }

    private static void Check(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera console observation: " + what);
        _checks++;
    }
}
