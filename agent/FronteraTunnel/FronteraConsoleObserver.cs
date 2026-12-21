using System;
using System.Collections.Generic;
using System.Linq;

namespace EightWest.Agent
{
    internal enum FronteraConsolePresence { Unknown, Physical, Remote, Transition }
    internal enum FronteraLogonStatus { Unknown, VerifiedPrelogon, VerifiedInteractive, Competing }
    internal enum FronteraTokenStatus { Failed, None, Present }
    internal enum FronteraPageComparison { Indeterminate, Initial, Same, Changed }
    internal enum FronteraObservationDisposition { Current, Suspend, End }

    internal enum FronteraObservationReason
    {
        None, Settling, Stale, Clock, NoConsole, Unverified, Helper, Display, Desktop, LocalApproval, Page, LocalStop,
        RemoteSession, Competing, IdentityChanged, SignedOut, Exhausted,
    }

    // One sign-in as Windows knows it. The same person signing in again gets a new authentication number.
    // Account identifiers stay inside the Agent. Everything else sees only the observer's own number.
    internal sealed class FronteraLogonIdentity : IEquatable<FronteraLogonIdentity>
    {
        private readonly uint _session;
        private readonly string _user, _logon;
        private readonly long _authentication;

        internal uint Session => _session;
        internal bool SameAuthentication(FronteraLogonIdentity other) => _authentication == other._authentication;
        internal bool SameLogonSid(FronteraLogonIdentity other) => _logon == other._logon;
        internal string LogonSid => _logon; // Who may open a helper's pipe.
        internal ulong Number => unchecked((ulong)_authentication); // Windows' own number for this sign-in. It names nobody.

        internal FronteraLogonIdentity(uint session, string user, string logon, long authentication)
        {
            _session = session;
            _user = user;
            _logon = logon;
            _authentication = authentication;
        }

        internal bool IsComplete => _session != 0 && !string.IsNullOrEmpty(_user) && !string.IsNullOrEmpty(_logon) && _authentication != 0;
        public bool Equals(FronteraLogonIdentity other) => other != null && _session == other._session && _user == other._user
            && _logon == other._logon && _authentication == other._authentication;
        public override bool Equals(object other) => Equals(other as FronteraLogonIdentity);
        public override int GetHashCode() => unchecked((int)_session * 397 ^ _authentication.GetHashCode());
    }

    internal readonly struct FronteraSessionEntry : IEquatable<FronteraSessionEntry>
    {
        internal const int Active = 0, Connected = 1, Listening = 6;
        internal readonly uint Session;
        internal readonly int State;
        internal readonly bool HasUser;

        internal FronteraSessionEntry(uint session, int state, bool hasUser) { Session = session; State = state; HasUser = hasUser; }
        public bool Equals(FronteraSessionEntry other) => Session == other.Session && State == other.State && HasUser == other.HasUser;
        public override bool Equals(object other) => other is FronteraSessionEntry entry && Equals(entry);
        public override int GetHashCode() => unchecked((int)Session * 397 ^ State);
    }

    // What Windows said, before any of it is believed. A list is null when Windows could not give all of it.
    internal sealed class FronteraSessionEvidence
    {
        internal uint ConsoleBefore, ConsoleAfter, InfoSession;
        internal int Protocol = -1, State = -1, LockFlag = -1;
        internal bool InfoHasUser;
        internal IReadOnlyList<FronteraSessionEntry> Before, After;
        internal FronteraTokenStatus Token;
        internal FronteraLogonIdentity Logon;
        internal bool Ordinary; // That person's programs run without extra rights, so a helper could be one of them.
    }

    internal sealed class FronteraSessionFacts : IEquatable<FronteraSessionFacts>
    {
        internal readonly long Sequence, Time;
        internal readonly uint Session;
        internal readonly FronteraConsolePresence Presence;
        internal readonly FronteraConsoleLock Lock;
        internal readonly FronteraLogonStatus Status;
        internal readonly FronteraLogonIdentity Logon;
        internal readonly bool Ordinary; // See FronteraSessionEvidence. Only whoever begins a session on an open desktop asks for it.

        internal FronteraSessionFacts(long sequence, long time, uint session, FronteraConsolePresence presence, FronteraConsoleLock locked,
            FronteraLogonStatus status, FronteraLogonIdentity logon, bool ordinary = false)
        {
            Ordinary = ordinary;
            Sequence = sequence;
            Time = time;
            Session = session;
            Presence = presence;
            Lock = locked;
            Status = status;
            Logon = logon;
        }

        // The same console and sign-in. The lock, the sample number and its time may differ.
        public bool Equals(FronteraSessionFacts other) => other != null && Session == other.Session && Presence == other.Presence
            && Status == other.Status && Equals(Logon, other.Logon);
        public override bool Equals(object other) => Equals(other as FronteraSessionFacts);
        public override int GetHashCode() => unchecked((int)Session * 397 ^ (int)Status);

        internal static FronteraSessionFacts Classify(long sequence, long time, FronteraSessionEvidence seen)
        {
            FronteraSessionFacts Of(FronteraConsolePresence presence, uint session = 0, FronteraConsoleLock locked = FronteraConsoleLock.Unknown,
                FronteraLogonStatus status = FronteraLogonStatus.Unknown, FronteraLogonIdentity logon = null)
                => new FronteraSessionFacts(sequence, time, session, presence, locked, status, logon, logon != null && seen.Ordinary);

            if (seen == null) return Of(FronteraConsolePresence.Unknown);
            var console = seen.ConsoleBefore;
            if (console == 0 || console > int.MaxValue || seen.ConsoleAfter != console) return Of(FronteraConsolePresence.Transition);
            if (seen.Protocol != 0) return Of(seen.Protocol > 0 ? FronteraConsolePresence.Remote : FronteraConsolePresence.Unknown);

            var locked = seen.InfoSession != console ? FronteraConsoleLock.Unknown
                : seen.LockFlag == 0 ? FronteraConsoleLock.Locked : seen.LockFlag == 1 ? FronteraConsoleLock.Unlocked : FronteraConsoleLock.Unknown;
            var status = StatusOf(seen, console);
            return Of(FronteraConsolePresence.Physical, console, locked, status, status == FronteraLogonStatus.VerifiedInteractive ? seen.Logon : null);
        }

        private static FronteraLogonStatus StatusOf(FronteraSessionEvidence seen, uint console)
        {
            // Every source must agree. One failed lookup never means that nobody is signed in.
            if (seen.Before == null || seen.After == null || !seen.Before.SequenceEqual(seen.After)) return FronteraLogonStatus.Unknown;
            var own = seen.Before.Where(entry => entry.Session == console).ToArray();
            if (own.Length != 1 || seen.InfoSession != console || own[0].State != seen.State || own[0].HasUser != seen.InfoHasUser)
                return FronteraLogonStatus.Unknown;
            var others = seen.Before.Where(entry => entry.Session != console && entry.HasUser).ToArray();
            if (others.Any(entry => entry.State == FronteraSessionEntry.Active)) return FronteraLogonStatus.Competing;
            if (own[0].HasUser)
                return own[0].State == FronteraSessionEntry.Active && seen.Token == FronteraTokenStatus.Present
                    && seen.Logon != null && seen.Logon.IsComplete && seen.Logon.Session == console
                    ? FronteraLogonStatus.VerifiedInteractive : FronteraLogonStatus.Unknown;
            return own[0].State == FronteraSessionEntry.Connected && seen.Token == FronteraTokenStatus.None && others.Length == 0
                ? FronteraLogonStatus.VerifiedPrelogon : FronteraLogonStatus.Unknown;
        }
    }

    // The one display. Another monitor with the same size is another layout.
    internal sealed class FronteraLayoutIdentity : IEquatable<FronteraLayoutIdentity>
    {
        internal readonly ulong Adapter;
        internal readonly uint Source, Target, Width, Height, Rotation, Dpi;
        internal readonly int Left, Top;
        internal readonly string Monitor;

        internal FronteraLayoutIdentity(ulong adapter, uint source, uint target, string monitor, int left, int top, uint width, uint height, uint rotation, uint dpi)
        {
            Adapter = adapter;
            Source = source;
            Target = target;
            Monitor = monitor;
            Left = left;
            Top = top;
            Width = width;
            Height = height;
            Rotation = rotation;
            Dpi = dpi;
        }

        internal bool IsValid => !string.IsNullOrEmpty(Monitor) && Rotation >= 1 && Rotation <= 4 && Dpi != 0 && FronteraConsoleContract.ValidScreen(Width, Height);
        public bool Equals(FronteraLayoutIdentity other) => other != null && Adapter == other.Adapter && Source == other.Source && Target == other.Target
            && Monitor == other.Monitor && Left == other.Left && Top == other.Top && Width == other.Width && Height == other.Height
            && Rotation == other.Rotation && Dpi == other.Dpi;
        public override bool Equals(object other) => Equals(other as FronteraLayoutIdentity);
        public override int GetHashCode() => unchecked((int)(Width * 397 ^ Height * 31 ^ Target));
    }

    // What one helper saw from inside the session.
    internal sealed class FronteraSurfaceFacts
    {
        internal readonly long Sequence, Time;
        internal readonly uint Session, Helper;
        internal readonly FronteraConsoleDesktop Desktop;
        internal readonly FronteraLayoutIdentity Layout;
        internal readonly bool UiAccess;
        internal readonly bool Ordinary; // The helper of the person who has signed in. Every other one is for the lock and sign-in screens only.
        internal readonly FronteraPanelState Panel; // Its own Stop panel, with the number and the time of the last proof.
        internal readonly long PanelSequence, PanelTime;

        internal FronteraSurfaceFacts(long sequence, long time, uint session, uint helper, FronteraConsoleDesktop desktop, FronteraLayoutIdentity layout, bool uiAccess,
            bool ordinary = false, FronteraPanelState panel = FronteraPanelState.None, long panelSequence = 0, long panelTime = 0)
        {
            Ordinary = ordinary;
            Panel = panel;
            PanelSequence = panelSequence;
            PanelTime = panelTime;
            Sequence = sequence;
            Time = time;
            Session = session;
            Helper = helper;
            Desktop = desktop;
            Layout = layout;
            UiAccess = uiAccess;
        }
    }

    // Whether a helper has seen that no key or button is down in its session. Two looks say so together, at least 100 ms apart, of the
    // same desktop, session and display, and no look in between says anything else. Whatever does begins it again.
    internal sealed class FronteraKeysWatch
    {
        private FronteraSurfaceFacts _last; // Of any kind. It says only that the screen has stayed the same.
        private FronteraSurfaceFacts _first, _clear; // The first and the latest one with a scan that found nothing down.

        // The helper scans at most every 100 ms, and looks more often. A look without a scan says nothing about the keys.
        internal void Hear(FronteraSurfaceFacts look, FronteraKeysDown keys)
        {
            var known = (keys == FronteraKeysDown.None || keys == FronteraKeysDown.NotRead) && look.Desktop != FronteraConsoleDesktop.Other && look.Session != 0 && look.Layout?.IsValid == true;
            if (!known || _last == null || look.Desktop != _last.Desktop || look.Session != _last.Session || !look.Layout.Equals(_last.Layout) || look.Time - _last.Time > FronteraConsoleObserver.StaleMs)
                Forget();
            if (!known) return;
            _last = look;
            if (keys == FronteraKeysDown.NotRead) return;
            _first = _first ?? look;
            _clear = look;
        }

        // Windows reported a change. Nothing from before it counts.
        internal void Forget() => _first = _clear = _last = null;

        internal bool Clear(long now) => _clear != null && _clear.Time - _first.Time >= FronteraConsoleObserver.SampleMs && now - _clear.Time <= FronteraConsoleObserver.StaleMs;
    }

    // The helper's own comparison of the sign-in page with its last picture. The comparison stays in the helper: no account
    // name, no picture and nothing typed is in here. The revision goes up with every change and with every new first picture.
    internal sealed class FronteraPageEvidence : IEquatable<FronteraPageEvidence>
    {
        internal readonly long Sequence, Time;
        internal readonly uint Session, Helper, Revision;
        internal readonly FronteraLayoutIdentity Layout;
        internal readonly FronteraPageComparison Comparison;

        internal FronteraPageEvidence(long sequence, long time, uint session, uint helper, FronteraLayoutIdentity layout, uint revision, FronteraPageComparison comparison)
        {
            Sequence = sequence;
            Time = time;
            Session = session;
            Helper = helper;
            Layout = layout;
            Revision = revision;
            Comparison = comparison;
        }

        public bool Equals(FronteraPageEvidence other) => other != null && Sequence == other.Sequence && Time == other.Time && Session == other.Session
            && Helper == other.Helper && Revision == other.Revision && Comparison == other.Comparison && Equals(Layout, other.Layout);
        public override bool Equals(object other) => Equals(other as FronteraPageEvidence);
        public override int GetHashCode() => unchecked((int)Helper * 397 ^ Sequence.GetHashCode());
    }

    internal sealed class FronteraObservationResult
    {
        internal readonly FronteraObservationDisposition Disposition;
        internal readonly FronteraObservationReason Reason;
        internal readonly FronteraConsoleObservation Observation;

        internal FronteraObservationResult(FronteraObservationDisposition disposition, FronteraObservationReason reason, FronteraConsoleObservation observation)
        {
            Disposition = disposition;
            Reason = reason;
            Observation = observation;
        }
    }

    // Combines separate facts about Windows into one observation for the state machine, for one attempt. Pure: the caller
    // supplies the facts and the time, from one thread. An observation permits nothing by itself. A new state counts after two
    // agreeing samples, and a doubt suspends at once. End tells the caller to end the attempt.
    //
    // It knows that the genuine Windows sign-in page is showing, never whose account is on it. The technician sees that in the
    // picture. The context number changes whenever the page might have, so input can never follow a picture that is gone.
    internal sealed class FronteraConsoleObserver
    {
        internal const long SampleMs = 100, StaleMs = 250;
        internal const long PageStaleMs = 1000; // Comparing the sign-in page takes a slow PC longer than any look. A page that has changed counts at once all the same.

        private readonly Confirmation<FronteraSessionFacts> _identity = new Confirmation<FronteraSessionFacts>();
        private readonly Confirmation<Surface> _surface = new Confirmation<Surface>();
        private FronteraLogonIdentity _logon;
        private FronteraLayoutIdentity _layout;
        private FronteraObservationResult _ended;
        private readonly HashSet<uint> _retired = new HashSet<uint>();
        private FronteraPageEvidence _page;
        private long _now = long.MinValue, _sessionSequence = long.MinValue, _surfaceSequence = long.MinValue;
        private uint _logonNumber, _layoutNumber, _context, _lastContext, _helper, _pageRevision;
        private bool _pageBroken;
        private long _panelSequence, _panelTime; // The last proof of this helper's Stop panel. Zero before the first one.

        /// <param name="lastContext">Tests only: starts the context numbers near their end.</param>
        internal FronteraConsoleObserver(uint lastContext = 0) { _lastContext = lastContext; }

        // Windows reported a change. Nothing from before it counts, also when everything looks the same again.
        internal void Interrupt()
        {
            _identity.Clear();
            Retire();
        }

        // What the page was compared with is gone. Only a new first picture counts.
        internal void ForgetPage() { if (_page != null) _pageBroken = true; }

        /// <param name="helper">The helper instance that the Agent itself is using now, or zero. One that was replaced never counts again.</param>
        /// <param name="page">The helper's latest page comparison, or null before its first picture.</param>
        internal FronteraObservationResult Observe(long now, FronteraSessionFacts session, uint helper, FronteraSurfaceFacts surface, FronteraPageEvidence page)
        {
            if (_ended != null) return _ended;
            if (now < _now) return Unidentified(FronteraObservationReason.Clock);
            _now = now;
            Admit(helper);
            if (session == null || !Fresh(session.Time) || session.Sequence <= _sessionSequence) return Unidentified(FronteraObservationReason.Stale);
            _sessionSequence = session.Sequence;

            if (!_identity.Confirm(session.Time, session)) { Retire(); return Suspend(FronteraObservationReason.Settling, default); }
            switch (session.Presence)
            {
                case FronteraConsolePresence.Remote: return End(FronteraObservationReason.RemoteSession, Observation(false, default, 0));
                case FronteraConsolePresence.Physical: break;
                default: Retire(); return Suspend(FronteraObservationReason.NoConsole, default);
            }
            var known = new Known { Session = session.Session, Lock = session.Lock };
            switch (session.Status)
            {
                case FronteraLogonStatus.Competing:
                    return End(FronteraObservationReason.Competing, Observation(true, known, 0));
                case FronteraLogonStatus.VerifiedInteractive:
                    var first = _logon == null;
                    if (!session.Logon.Equals(_logon)) { _logon = session.Logon; _logonNumber++; }
                    known.Logon = _logonNumber;
                    if (!first && _logonNumber != 1) return End(FronteraObservationReason.IdentityChanged, Observation(true, known, 0));
                    break;
                case FronteraLogonStatus.VerifiedPrelogon:
                    known.Prelogon = true;
                    if (_logon != null) return End(FronteraObservationReason.SignedOut, Observation(true, known, 0));
                    break;
                default:
                    Retire();
                    return Suspend(FronteraObservationReason.Unverified, known);
            }

            // The sign-in is proven from here on, and stays proven when the screen cannot be.
            if (helper == 0 || _retired.Contains(helper) || surface == null || surface.Helper != helper || surface.Session != session.Session || surface.UiAccess)
                return Doubt(FronteraObservationReason.Helper, known);
            if (!Fresh(surface.Time) || surface.Sequence <= _surfaceSequence) return Doubt(FronteraObservationReason.Stale, known);
            _surfaceSequence = surface.Sequence;
            known.Helper = helper;
            if (surface.Layout == null || !surface.Layout.IsValid) return Doubt(FronteraObservationReason.Display, known);

            var kind = Kind(session, surface.Desktop, out var reason);
            // A person's own program cannot name a desktop that Windows keeps from it. On an unlocked PC that is a prompt for somebody there.
            if (kind == FronteraScreenKind.Unknown)
                return Doubt(surface.Ordinary && session.Lock == FronteraConsoleLock.Unlocked && surface.Desktop == FronteraConsoleDesktop.Other ? FronteraObservationReason.LocalApproval : reason, known);
            if (surface.Ordinary != (kind == FronteraScreenKind.Ordinary)) return Doubt(FronteraObservationReason.Helper, known); // The other helper's work.
            if (kind == FronteraScreenKind.SignIn && !SamePage(page, surface)) return Doubt(FronteraObservationReason.Page, known);
            var stop = false;
            var time = surface.Time;
            if (kind == FronteraScreenKind.Ordinary)
            {
                var before = _panelSequence;
                stop = PanelProven(surface);
                if (stop) time = Math.Min(time, surface.PanelTime);
                else if (before != 0 && surface.Panel != FronteraPanelState.Lost) return Doubt(FronteraObservationReason.LocalStop, known); // It can come back, and then it has to be confirmed anew.
            }
            if (!_surface.Confirm(time, new Surface(kind, session.Lock, helper, surface.Layout, stop)) && surface.Panel != FronteraPanelState.Lost)
            {
                _context = 0;
                return Suspend(FronteraObservationReason.Settling, known);
            }

            if (!surface.Layout.Equals(_layout)) { _layout = surface.Layout; _layoutNumber++; }
            if (kind == FronteraScreenKind.SignIn && _context == 0)
            {
                if (_lastContext == uint.MaxValue) return End(FronteraObservationReason.Exhausted, Observation(true, known, 0));
                _context = ++_lastContext;
            }
            // Stop is never assumed. The desktop needs its own verified panel. Only the lock and sign-in screens may rely on Milepost.
            var coverage = kind != FronteraScreenKind.Ordinary ? FronteraStopCoverage.MilepostOnly
                : stop ? FronteraStopCoverage.LocalVerified : FronteraStopCoverage.None;
            var seen = new FronteraConsoleObservation(true, known.Session, known.Lock, known.Logon, known.Prelogon, surface.Desktop, false,
                _context, helper, _layoutNumber, surface.Layout.Width, surface.Layout.Height, coverage);
            if (kind == FronteraScreenKind.Ordinary && surface.Panel == FronteraPanelState.Lost) return End(FronteraObservationReason.LocalStop, seen); // Pressed, covered or broken. There is no other Stop to fall back to.
            return coverage == FronteraStopCoverage.None
                ? new FronteraObservationResult(FronteraObservationDisposition.Suspend, FronteraObservationReason.LocalStop, seen)
                : new FronteraObservationResult(FronteraObservationDisposition.Current, FronteraObservationReason.None, seen);
        }

        // A locked or sign-in screen, by the same rule that decides what may be shown.
        internal static bool Protected(FronteraSessionFacts session, FronteraConsoleDesktop desktop) => Kind(session, desktop, out _) is FronteraScreenKind.SignIn or FronteraScreenKind.Locked;

        private static FronteraScreenKind Kind(FronteraSessionFacts session, FronteraConsoleDesktop desktop, out FronteraObservationReason reason)
        {
            reason = FronteraObservationReason.Desktop;
            var prelogon = session.Status == FronteraLogonStatus.VerifiedPrelogon;
            if (desktop == FronteraConsoleDesktop.Other || (prelogon && desktop != FronteraConsoleDesktop.Winlogon)) return FronteraScreenKind.Unknown;
            if (prelogon) return FronteraScreenKind.SignIn;
            reason = FronteraObservationReason.Unverified;
            if (session.Lock == FronteraConsoleLock.Unknown) return FronteraScreenKind.Unknown;
            var locked = session.Lock == FronteraConsoleLock.Locked;
            if (desktop == FronteraConsoleDesktop.Default) return locked ? FronteraScreenKind.Locked : FronteraScreenKind.Ordinary;
            reason = FronteraObservationReason.LocalApproval; // A UAC prompt or another secure page. The person at the PC answers it.
            return locked ? FronteraScreenKind.SignIn : FronteraScreenKind.Unknown;
        }

        // Each helper numbers its own reports from one.
        private void Admit(uint helper)
        {
            if (helper == _helper) return;
            if (_helper != 0) _retired.Add(_helper);
            _helper = helper;
            _surfaceSequence = long.MinValue;
            _page = null;
            _pageRevision = 0;
            _pageBroken = false;
            _panelSequence = _panelTime = 0;
        }

        // The helper's panel has been proven, not longer ago than anything else may be. Proofs count up, and one number has one time.
        private bool PanelProven(FronteraSurfaceFacts surface)
        {
            if (surface.Panel != FronteraPanelState.Visible || surface.PanelSequence <= 0 || !Fresh(surface.PanelTime) || surface.PanelSequence < _panelSequence || surface.PanelTime < _panelTime
                || (surface.PanelSequence == _panelSequence && surface.PanelTime != _panelTime)) return false;
            _panelSequence = surface.PanelSequence;
            _panelTime = surface.PanelTime;
            return true;
        }

        // True while the page is the one this context was given for. Before a helper's first picture there is nothing to compare.
        // After that, silence is doubt. After a contradiction or a gap, only a new first picture with a new revision counts.
        private bool SamePage(FronteraPageEvidence page, FronteraSurfaceFacts surface)
        {
            var last = _page;
            if (page == null)
            {
                ForgetPage();
                return last == null;
            }
            if (page.Helper != surface.Helper) return false; // Late news from a helper that was replaced.
            if (last != null && page.Sequence < last.Sequence) return false;
            if (last != null && page.Sequence == last.Sequence)
            {
                // One number, one story. Repeating it makes it no younger.
                if (!page.Equals(last) || !Fresh(last.Time, PageStaleMs) || !Fits(page, surface)) _pageBroken = true;
                _pageRevision = Math.Max(_pageRevision, page.Revision);
                return !_pageBroken;
            }

            var first = last == null;
            if (!first && (page.Time < last.Time || page.Time - last.Time > PageStaleMs)) _pageBroken = true;
            var next = page.Revision > _pageRevision;
            var fine = Fresh(page.Time, PageStaleMs) && Fits(page, surface)
                && (page.Comparison == FronteraPageComparison.Initial ? next && (first || _pageBroken)
                    : !first && !_pageBroken && (page.Comparison == FronteraPageComparison.Same ? page.Revision == last.Revision
                        : page.Comparison == FronteraPageComparison.Changed && next));
            _page = page;
            _pageRevision = Math.Max(_pageRevision, page.Revision);
            _pageBroken = !fine;
            return fine && page.Comparison != FronteraPageComparison.Changed; // A change always ends the context, also when the old page returns.
        }

        private static bool Fits(FronteraPageEvidence page, FronteraSurfaceFacts surface) => page.Session == surface.Session && surface.Layout.Equals(page.Layout);

        private bool Fresh(long time, long limit = StaleMs) => time <= _now && _now - time <= limit;

        private void Retire()
        {
            _surface.Clear();
            _context = 0;
        }

        private FronteraObservationResult Unidentified(FronteraObservationReason reason)
        {
            _identity.Clear();
            Retire();
            return Suspend(reason, default);
        }

        private FronteraObservationResult Doubt(FronteraObservationReason reason, Known known)
        {
            Retire();
            return Suspend(reason, known);
        }

        private static FronteraObservationResult Suspend(FronteraObservationReason reason, Known known)
            => new FronteraObservationResult(FronteraObservationDisposition.Suspend, reason, Observation(true, known, known.Helper));

        private FronteraObservationResult End(FronteraObservationReason reason, FronteraConsoleObservation seen)
            => _ended = new FronteraObservationResult(FronteraObservationDisposition.End, reason, seen);

        // Without a screen the state machine sees an unknown one, and shows and accepts nothing.
        private static FronteraConsoleObservation Observation(bool console, Known known, uint helper)
            => new FronteraConsoleObservation(console, known.Session, known.Lock, known.Logon, known.Prelogon, FronteraConsoleDesktop.Other,
                false, 0, helper, 0, 0, 0, FronteraStopCoverage.None);

        private struct Known
        {
            internal uint Session, Logon, Helper;
            internal FronteraConsoleLock Lock;
            internal bool Prelogon;
        }

        private sealed class Surface : IEquatable<Surface>
        {
            private readonly FronteraScreenKind _kind;
            private readonly FronteraConsoleLock _lock;
            private readonly uint _helper;
            private readonly FronteraLayoutIdentity _layout;
            private readonly bool _stop;

            internal Surface(FronteraScreenKind kind, FronteraConsoleLock locked, uint helper, FronteraLayoutIdentity layout, bool stop)
            {
                _stop = stop;
                _kind = kind;
                _lock = locked;
                _helper = helper;
                _layout = layout;
            }

            public bool Equals(Surface other) => other != null && _kind == other._kind && _lock == other._lock && _helper == other._helper && _stop == other._stop && _layout.Equals(other._layout);
            public override bool Equals(object other) => Equals(other as Surface);
            public override int GetHashCode() => unchecked((int)_helper * 397 ^ (int)_kind);
        }

        // Two agreeing samples at least 100 ms apart, without a gap in which anything could have happened.
        private sealed class Confirmation<T> where T : class, IEquatable<T>
        {
            private T _value;
            private long _since, _last;
            private bool _confirmed;

            internal bool Confirm(long time, T value)
            {
                if (_value == null || !_value.Equals(value) || time - _last > StaleMs)
                {
                    _value = value;
                    _since = time;
                    _confirmed = false;
                }
                else if (time - _since >= SampleMs) _confirmed = true;
                _last = time;
                return _confirmed;
            }

            internal void Clear()
            {
                _value = null;
                _confirmed = false;
            }
        }
    }
}
