using System;
using System.Collections.Generic;
using System.Linq;
using EightWest.Agent;
using Comparison = EightWest.Agent.FronteraPageComparison;
using Desktop = EightWest.Agent.FronteraConsoleDesktop;
using End = EightWest.Agent.FronteraConsoleEnd;
using Lock = EightWest.Agent.FronteraConsoleLock;
using Owed = EightWest.Agent.FronteraConsoleOwed;
using Phase = EightWest.Agent.FronteraConsolePhase;
using Presence = EightWest.Agent.FronteraConsolePresence;
using Rig = FronteraConsoleObserverTests.Rig;
using Status = EightWest.Agent.FronteraLogonStatus;

// The Agent's half of the safety matrix: facts about Windows go through the real observer into the real state machine while
// work is in progress. Frontera's safety_tests.cpp has the other half, with real windows. Made-up screens and keys only.
internal static class FronteraConsoleSafetyTests
{
    private static int _checks, _overtaken;

    internal static int Run()
    {
        _checks = _overtaken = 0;
        for (var barrier = 0; barrier < 5; barrier++)
            for (var iteration = 0; iteration < 100; iteration++) Transition(barrier, iteration);
        Check(_overtaken > 0, "pictures were overtaken by a change");
        Identities();
        Stops();
        Mixtures();
        return _checks;
    }

    private static readonly FronteraConsoleScope Scope = new FronteraConsoleScope("attempt", "connection", "binding", 1, 10000000);

    // Counts what reaches each of two made-up screens.
    private sealed class Target { internal int Accepted; internal readonly HashSet<uint> Held = new HashSet<uint>(); }

    private sealed class Attempt
    {
        internal readonly Rig Rig = new Rig();
        internal readonly FronteraConsoleState State;
        internal FronteraFrameRef Shown, Sent, Last;
        private byte _frames;

        internal Attempt(Action<Rig> start = null)
        {
            start?.Invoke(Rig);
            State = new FronteraConsoleState(Scope, Rig.Now, 9000000);
            Require(State.Authority(Rig.Now, Scope, true, true), "authority");
        }

        internal void Look(int samples = 1) { for (var round = 0; round < samples; round++) State.Observe(Rig.Now + 100, Scope, Rig.Sample().Observation); }
        internal FronteraFrameRef Frame()
        {
            var number = ++_frames;
            return Last = new FronteraFrameRef(State.Stamp, Enumerable.Range(0, 24).Select(at => at == 7 ? number : at < 8 ? (byte)0 : (byte)1).ToArray());
        }
        internal bool Publish(out FronteraFrameRef frame)
        {
            var capture = State.BeginCapture(Rig.Now, State.Stamp);
            frame = Frame();
            return State.EndCapture(Rig.Now, Scope, capture, true) && State.Frame(Rig.Now, Scope, capture, frame);
        }
        internal bool Show() => State.Screen(Rig.Now) && Publish(out Shown) && State.Ack(Rig.Now, Shown) && State.Control;
        internal bool GiveBack(uint generation, Owed only, bool complete = true)
        {
            var all = true;
            foreach (var kind in new[] { Owed.Input, Owed.Helper, Owed.Peer, Owed.Viewer })
                if ((only & kind) != 0) all = (kind == Owed.Viewer && complete ? Last != null && State.Cleared(Rig.Now, Last) : State.Settle(Rig.Now, Scope, generation, kind, complete)) && all;
            return all;
        }
    }

    private static void Transition(int barrier, int iteration)
    {
        var what = $"change {barrier}.{iteration}: ";
        var home = new Target();
        var away = new Target();
        var attempt = new Attempt();
        var rig = attempt.Rig;
        var state = attempt.State;
        attempt.Look(4);
        Require(attempt.Show(), what + "the first screen opens");
        uint sequence = 0;
        for (uint slot = 1; slot <= iteration / 3 % 4; slot++)
        {
            var key = state.BeginInput(rig.Now, attempt.Shown, ++sequence, sequence, FronteraInputEffect.Down, slot);
            home.Held.Add(slot);
            Require(key != 0 && state.CompleteInput(rig.Now, Scope, key, FronteraInputDelivery.Delivered), what + "a key is held");
        }
        var stage = iteration / 5 % 4;
        var old = attempt.Shown;
        var generation = state.Stamp.Generation;
        var pending = attempt.Frame();
        uint capture = 0;
        if (stage != 0) capture = state.BeginCapture(rig.Now, state.Stamp);
        if (stage >= 2) state.EndCapture(rig.Now, Scope, capture, true);
        if (stage == 3) state.Frame(rig.Now, Scope, capture, pending);

        // Windows changes first. The Agent learns of it at the next look, at once or after the event was handled.
        var front = home;
        var noticed = false;
        void Notice()
        {
            if (noticed) return;
            noticed = true;
            attempt.Look();
        }
        void At(int here)
        {
            if (here != barrier) return;
            front = away;
            switch (iteration % 5)
            {
                case 0: rig.Report(1, Comparison.Indeterminate); break;
                case 1: rig.Desktop = Desktop.Default; break;
                case 2: rig.Layout = FronteraConsoleObserverTests.Layout(target: 5); break;
                case 3: rig.Helper = 6; break;
                default: rig.Lock = Lock.Unlocked; rig.Desktop = Desktop.Default; rig.Stop = true; break;
            }
            if ((iteration & 1) == 0) Notice();
        }

        var doubted = false;
        At(0);
        var dispatch = state.BeginInput(rig.Now, old, ++sequence, sequence, FronteraInputEffect.Down, 9);
        At(1);
        if (dispatch != 0)
        {
            var delivery = FronteraInputDelivery.Refused;
            if (front == home && state.Control)
            {
                At(2);
                if (front == home && state.Control)
                {
                    At(3);
                    // Addressed to the first screen. If the other one is in front now, nobody can vouch for it.
                    if (front == home) { home.Accepted++; home.Held.Add(9); delivery = FronteraInputDelivery.Delivered; }
                    else { delivery = FronteraInputDelivery.Unknown; doubted = true; }
                    At(4);
                }
            }
            state.CompleteInput(rig.Now, Scope, dispatch, delivery);
        }
        Require(front == away, what + "the barrier was reached");
        if (iteration / 4 % 2 != 0) Notice();
        // The viewer paints what it receives until it is told. The host looks at Windows again before it counts anything.
        if (stage == 3 && !noticed) _overtaken++;
        Notice();
        var counted = stage == 1 ? state.EndCapture(rig.Now, Scope, capture, true) : stage == 2 ? state.Frame(rig.Now, Scope, capture, pending) : stage == 3 && state.Ack(rig.Now, pending);
        Check(!counted, what + "an old picture does not count");
        Check(!state.Control && state.BeginInput(rig.Now, old, 1, 1, FronteraInputEffect.Down, 10) == 0 && !state.Ack(rig.Now, old), what + "the old screen takes nothing more");
        home.Held.Clear(); // Released where they were pressed.
        foreach (var kind in new[] { Owed.Input, Owed.Helper, Owed.Peer, Owed.Viewer }) attempt.GiveBack(generation, kind, kind != Owed.Input || !doubted);
        Check((state.Reason == End.Unsettled) == doubted && away.Accepted == 0, what + "only doubt ends it, and the new screen got nothing");
        if (doubted)
        {
            state.Receipt(rig.Now, Scope, true);
            Check(!state.Confirmed, what + "doubt is never confirmed");
            return;
        }
        if (iteration % 5 == 0) rig.Report(2, Comparison.Initial);
        attempt.Look(3);
        Check(attempt.Show() && state.Stamp.Generation > generation, what + "the new screen opens by itself");
        Check(state.Stop(rig.Now, Scope, End.Stop) && state.Receipt(rig.Now, Scope, true) && state.Confirmed, what + "and stops cleanly");
    }

    private static void Identities()
    {
        var sameAgain = new FronteraLogonIdentity(2, "user-a", "logon-a", 99);
        foreach (var (what, change, end) in new (string, Action<Rig>, End)[]
        {
            ("the same account signing in again", it => it.Logon = sameAgain, End.IdentityChanged), ("another account", it => it.Logon = FronteraConsoleObserverTests.Ben, End.IdentityChanged),
            ("a sign-out", it => it.Status = Status.VerifiedPrelogon, End.SignedOut), ("Remote Desktop", it => it.Presence = Presence.Remote, End.RemoteSession),
            ("a person who cannot be verified", it => it.Status = Status.Unknown, End.None), ("a console in transition", it => it.Presence = Presence.Transition, End.None),
            ("no helper", it => it.Helper = 0, End.None), ("several displays", it => it.Layout = null, End.None),
            ("an approval prompt", it => { it.Lock = Lock.Unlocked; it.Desktop = Desktop.Winlogon; }, End.None),
        })
        {
            var attempt = new Attempt();
            attempt.Look(4);
            Require(attempt.Show() && attempt.Publish(out attempt.Sent), what);
            change(attempt.Rig);
            attempt.Look();
            Check(!attempt.State.Control && !attempt.State.Ack(attempt.Rig.Now, attempt.Sent) && attempt.State.Phase == Phase.Switching, what + " stops everything at once");
            attempt.Look(3);
            Check(attempt.State.Reason == end && !attempt.State.Screen(attempt.Rig.Now), what + " leads to " + end);
        }

        // The first sign-in, with and without a session of its own, and somebody else in between.
        foreach (var moved in new[] { false, true })
            foreach (var other in new[] { false, true })
            {
                var attempt = new Attempt(it => { it.Status = Status.VerifiedPrelogon; it.Lock = Lock.Unknown; });
                attempt.Look(4);
                Require(attempt.Show(), "the first sign-in page");
                var generation = attempt.State.Stamp.Generation;
                var rig = attempt.Rig;
                rig.Status = Status.VerifiedInteractive;
                rig.Lock = Lock.Unlocked;
                rig.Desktop = Desktop.Default;
                rig.Stop = true;
                rig.Helper = 0;
                if (moved) { rig.Session = 3; rig.Logon = new FronteraLogonIdentity(3, "user-a", "logon-a", 11); }
                attempt.Look(4);
                Check(attempt.State.Reason == End.None && !attempt.State.Screen(rig.Now) && attempt.State.Stamp.Generation > generation, "nothing is shown until the person has a helper");
                if (other) { rig.Logon = new FronteraLogonIdentity(rig.Session, "user-b", "logon-b", 12); attempt.Look(3); }
                rig.Helper = 6;
                attempt.Look(4);
                Check(other ? attempt.State.Reason == End.IdentityChanged && !attempt.Show() : attempt.Show(), other ? "somebody else never gets the desktop" : "the same person does");
            }
    }

    // Claims that mix several debts, or name none, settle nothing. Each one is still owed afterwards.
    private static void Mixtures()
    {
        for (var mask = 0; mask < 32; mask++)
        {
            if (mask == 1 || mask == 2 || mask == 4 || mask == 8) continue;
            var attempt = new Attempt();
            var state = attempt.State;
            attempt.Look(4);
            var now = attempt.Rig.Now;
            Require(attempt.Show() && state.BeginInput(now, attempt.Shown, 1, 1, FronteraInputEffect.None, 0) != 0 && attempt.Publish(out attempt.Sent), "a picture is on its way");
            var generation = state.Stamp.Generation;
            state.Stop(now, Scope, End.Stop);
            state.Receipt(now, Scope, true);
            foreach (var complete in new[] { true, false }) Check(!state.Settle(now, Scope, generation, (Owed)mask, complete), "a mixture settles nothing");
            Check(!state.Confirmed && attempt.GiveBack(generation, Owed.Input | Owed.Helper | Owed.Peer | Owed.Viewer) && state.Confirmed, "each one still has to come back");
        }
    }

    // Stop in every phase, with each kind of work still owed.
    private static void Stops()
    {
        foreach (var reason in new[] { End.Stop, End.Revoked })
            for (var phase = 0; phase < 6; phase++)
                foreach (var missing in new[] { Owed.None, Owed.Input, Owed.Helper, Owed.Peer, Owed.Viewer })
                {
                    var attempt = new Attempt();
                    var state = attempt.State;
                    var now = attempt.Rig.Now;
                    var owed = Owed.None;
                    attempt.Look(4);
                    now = attempt.Rig.Now;
                    if (phase == 1) Require(state.Screen(now), "announced");
                    if (phase == 2) { Require(state.Screen(now) && state.BeginCapture(now, state.Stamp) != 0, "being taken"); owed = Owed.Helper; }
                    if (phase == 3) { Require(state.Screen(now) && attempt.Publish(out attempt.Sent), "sent"); owed = Owed.Helper | Owed.Peer | Owed.Viewer; }
                    if (phase >= 4) Require(attempt.Show(), "shown");
                    if (phase == 5) { Require(state.BeginInput(now, attempt.Shown, 1, 1, FronteraInputEffect.Down, 1) != 0, "typed"); owed = Owed.Input; }
                    if (missing != Owed.None && (owed & missing) == 0) continue;
                    var generation = state.Stamp.Generation;
                    Check(state.Stop(now, Scope, reason) && !state.Control && state.Reason == reason, "Stop works in every phase");
                    Check(state.Receipt(now, Scope, true) && state.Confirmed == (owed == Owed.None), "a receipt alone confirms only when nothing is owed");
                    attempt.GiveBack(generation, owed & ~missing);
                    Check(state.Confirmed == (missing == Owed.None), "everything owed must come back");
                    if (missing == Owed.None) continue;
                    attempt.GiveBack(generation, missing, complete: false);
                    attempt.GiveBack(generation, missing);
                    Check(!state.Confirmed, "and a failure cannot be taken back");
                }
    }

    private static void Require(bool passed, string what) { if (!passed) throw new InvalidOperationException("Frontera console safety: " + what); }
    private static void Check(bool passed, string what) { Require(passed, what); _checks++; }
}
