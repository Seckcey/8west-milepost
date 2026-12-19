using System;
using System.Collections.Generic;

namespace EightWest.Agent
{
    internal enum FronteraConsoleLock { Unknown, Locked, Unlocked }
    internal enum FronteraConsoleDesktop { Other, Default, Winlogon }
    internal enum FronteraConsolePhase { Switching, AwaitFrame, AwaitAck, Controlling, Stopping, Ended }
    internal enum FronteraInputEffect { None, Down, Up, Release }

    internal enum FronteraConsoleEnd
    {
        None, Stop, Revoked, Expired, Clock, Exhausted, Unsettled, FrameTimeout, PictureStale, FirstFrame,
        PanelLost, HelperLost, RemoteSession, SessionReplaced, IdentityChanged, SignedOut,
    }

    internal readonly struct FronteraConsoleObservation : IEquatable<FronteraConsoleObservation>
    {
        internal readonly bool Console, Prelogon, Uac;
        internal readonly uint Session, Logon, Context, Helper, Width, Height;
        internal readonly FronteraConsoleLock Lock;
        internal readonly FronteraConsoleDesktop Desktop;
        internal readonly FronteraStopCoverage Coverage;

        /// <param name="console">The physical console, never RDP.</param>
        /// <param name="logon">The Agent's own number for a verified logon. Never an account name or SID.</param>
        /// <param name="prelogon">Positively verified that nobody is signed in.</param>
        /// <param name="uac">A verified UAC prompt, not only the Winlogon desktop.</param>
        /// <param name="context">Changes when the account shown for sign-in changes.</param>
        internal FronteraConsoleObservation(bool console, uint session, FronteraConsoleLock locked, uint logon, bool prelogon,
            FronteraConsoleDesktop desktop, bool uac, uint context, uint helper, uint width, uint height, FronteraStopCoverage coverage)
        {
            Console = console;
            Session = session;
            Lock = locked;
            Logon = logon;
            Prelogon = prelogon;
            Desktop = desktop;
            Uac = uac;
            Context = context;
            Helper = helper;
            Width = width;
            Height = height;
            Coverage = coverage;
        }

        internal bool Verified => Prelogon != (Logon != 0);

        // The lock screen picture is on the ordinary Default desktop, so the lock state decides, not the desktop name.
        internal FronteraScreenKind Kind
        {
            get
            {
                if (!Console || Session == 0 || Helper == 0 || Width == 0 || Height == 0 || Width > FronteraConsoleContract.MaxDimension
                    || Height > FronteraConsoleContract.MaxDimension || Desktop == FronteraConsoleDesktop.Other || !Verified)
                    return FronteraScreenKind.Unknown;
                if (Prelogon) return FronteraScreenKind.SignIn;
                if (Lock == FronteraConsoleLock.Locked)
                    return Desktop == FronteraConsoleDesktop.Default ? FronteraScreenKind.Locked : FronteraScreenKind.SignIn;
                if (Lock != FronteraConsoleLock.Unlocked) return FronteraScreenKind.Unknown;
                if (Desktop == FronteraConsoleDesktop.Default) return FronteraScreenKind.Ordinary;
                return Uac ? FronteraScreenKind.Uac : FronteraScreenKind.Unknown;
            }
        }

        public bool Equals(FronteraConsoleObservation other)
            => Console == other.Console && Session == other.Session && Lock == other.Lock && Logon == other.Logon
                && Prelogon == other.Prelogon && Desktop == other.Desktop && Uac == other.Uac && Context == other.Context
                && Helper == other.Helper && Width == other.Width && Height == other.Height && Coverage == other.Coverage;

        public override bool Equals(object other) => other is FronteraConsoleObservation seen && Equals(seen);
        public override int GetHashCode() => unchecked((int)(Session * 397 ^ Logon * 31 ^ Helper));
    }

    // Decides when a technician may see and control a Windows screen while the PC moves between its lock
    // screen, sign-in page, desktop and UAC prompt. Pure: the caller supplies verified facts and the time,
    // and calls from one thread. Each screen gets its own generation. Leaving a screen ends its pictures
    // and input for good. Kept in step with Frontera's native/staff_console_state.hpp by the shared cases.
    internal sealed class FronteraConsoleState
    {
        private const long FreshMs = 2000, SettleMs = 2500, ConfirmMs = 3000, OutstandingMs = 3500, VisibleMs = 4000,
            FirstFrameMs = 8000, ObserveMs = 8000;
        private const ulong MaxFrame = 0x1FFFFFFFFFFFFFUL;

        private readonly long _hard;
        private readonly HashSet<uint> _held = new HashSet<uint>();
        private long _now, _grant, _announcedAt, _sentAt, _acknowledgedAt, _stoppedAt, _settleBy;
        private FronteraConsoleObservation? _seen;
        private bool _authority, _receipt, _lost, _anchored, _settling, _settleHeld;
        private uint _session, _logon, _helper, _sessionHelper, _inputSequence, _inputElapsed, _settleGeneration, _settleHelper;
        private ulong _outstanding, _lastFrame, _acknowledged;

        internal FronteraConsolePhase Phase { get; private set; } = FronteraConsolePhase.Switching;
        internal FronteraConsoleEnd Reason { get; private set; }
        internal bool Confirmed { get; private set; }
        internal uint Generation { get; private set; }
        internal uint Mapping { get; private set; }
        internal bool Control => Phase == FronteraConsolePhase.Controlling && _authority;

        // A quiet screen still needs a genuine new capture. Nothing else keeps a picture current.
        internal bool NeedsFrame => Phase == FronteraConsolePhase.AwaitFrame
            || (Phase == FronteraConsolePhase.Controlling && _outstanding == 0 && _now - _sentAt >= FreshMs);

        internal FronteraConsoleState(long now, long hardExpiry, long grantUntil, uint generation = 1, uint mapping = 0)
        {
            _now = now;
            _hard = hardExpiry;
            _grant = grantUntil;
            Generation = generation;
            Mapping = mapping;
        }

        internal bool Observe(long now, FronteraConsoleObservation seen)
        {
            if (!Advance(now)) return false;
            if (_seen.HasValue && _seen.Value.Equals(seen)) return true;
            var end = Identity(seen);
            if (end != FronteraConsoleEnd.None) return Finish(end);
            if (_seen.HasValue)
            {
                var before = _seen.Value;
                if (before.Kind == FronteraScreenKind.Ordinary && seen.Kind == FronteraScreenKind.Ordinary && before.Helper == seen.Helper
                    && before.Coverage == FronteraStopCoverage.LocalVerified && seen.Coverage != FronteraStopCoverage.LocalVerified)
                    return Finish(FronteraConsoleEnd.PanelLost);
                if (!Retire()) return false;
            }
            _seen = seen;
            _helper = seen.Helper;
            if (seen.Session == _session) _sessionHelper = seen.Helper;
            return true;
        }

        internal bool Screen(long now)
        {
            if (!Advance(now) || Phase != FronteraConsolePhase.Switching || !_seen.HasValue || _settling || !_anchored
                || _seen.Value.Session != _session || !FronteraConsoleContract.CoverageAllows(_seen.Value.Kind, _seen.Value.Coverage)) return false;
            if (Mapping == uint.MaxValue) return Finish(FronteraConsoleEnd.Exhausted);
            Mapping++;
            Phase = FronteraConsolePhase.AwaitFrame;
            _announcedAt = _now;
            return true;
        }

        internal bool Frame(long now, ulong sequence, bool fresh)
        {
            if (!Advance(now) || !fresh || _outstanding != 0 || sequence <= _lastFrame || sequence > MaxFrame
                || (Phase != FronteraConsolePhase.AwaitFrame && Phase != FronteraConsolePhase.Controlling)) return false;
            _lastFrame = _outstanding = sequence;
            _sentAt = _now;
            if (Phase == FronteraConsolePhase.AwaitFrame) Phase = FronteraConsolePhase.AwaitAck;
            return true;
        }

        internal bool Ack(long now, uint generation, uint mapping, ulong sequence)
        {
            if (!Advance(now) || _outstanding == 0 || generation != Generation || mapping != Mapping || sequence != _outstanding) return false;
            _acknowledged = sequence;
            _acknowledgedAt = _now;
            _outstanding = 0;
            Phase = FronteraConsolePhase.Controlling;
            return true;
        }

        // A refused event in the current scope also uses up its number, so it cannot be sent again.
        internal bool Input(long now, uint generation, uint mapping, ulong frame, uint sequence, uint elapsed, FronteraInputEffect effect, uint code)
        {
            if (!Advance(now) || Phase != FronteraConsolePhase.Controlling || generation != Generation || mapping != Mapping
                || frame != _acknowledged || sequence <= _inputSequence) return false;
            _inputSequence = sequence;
            if (!_authority || elapsed < _inputElapsed) return false;
            _inputElapsed = elapsed;
            if (effect == FronteraInputEffect.Down) _held.Add(code);
            if (effect == FronteraInputEffect.Up) _held.Remove(code);
            if (effect == FronteraInputEffect.Release) _held.Clear();
            return true;
        }

        internal bool Grant(long now, long until)
        {
            if (!Advance(now) || until < _grant || until > _hard) return false;
            _grant = until;
            return true;
        }

        internal bool Authority(long now, bool verified)
        {
            if (!Advance(now)) return false;
            if (_authority && !verified && Phase != FronteraConsolePhase.Switching && !Retire()) return false;
            _authority = verified;
            return true;
        }

        // Evidence that held input was released and buffers were returned on the screen they belonged to.
        internal bool Settle(long now, uint generation, bool complete)
        {
            var live = Advance(now);
            if (Phase == FronteraConsolePhase.Ended || !_settling || generation != _settleGeneration) return false;
            if (!complete)
            {
                _lost = true;
                if (live) Finish(FronteraConsoleEnd.Unsettled);
                return false;
            }
            _settling = false;
            Conclude();
            return true;
        }

        // The exit of this exact helper is verified. Its buffers are gone. Held input it never released is not.
        internal bool HelperLost(long now, uint helper)
        {
            var live = Advance(now);
            if (Phase == FronteraConsolePhase.Ended || helper == 0) return false;
            var known = false;
            if (_settling && helper == _settleHelper)
            {
                known = true;
                if (_settleHeld) _lost = true;
                else _settling = false;
                if (live && _lost) return Finish(FronteraConsoleEnd.Unsettled);
                Conclude();
            }
            if (!live || !_seen.HasValue || helper != _seen.Value.Helper) return known;
            if (_held.Count != 0)
            {
                _lost = true;
                return Finish(FronteraConsoleEnd.Unsettled);
            }
            _outstanding = 0;
            if (_seen.Value.Kind == FronteraScreenKind.Ordinary) return Finish(FronteraConsoleEnd.HelperLost);
            if (!Retire()) return false;
            _seen = null;
            return true;
        }

        internal bool Stop(long now, FronteraConsoleEnd reason)
        {
            if (!Advance(now) || (reason != FronteraConsoleEnd.Stop && reason != FronteraConsoleEnd.Revoked)) return false;
            Finish(reason);
            return true;
        }

        // A verified signed receipt. It confirms only with complete local settlement inside the time limit.
        internal bool Receipt(long now, bool valid)
        {
            Advance(now);
            if (Phase != FronteraConsolePhase.Stopping || !valid || _now - _stoppedAt >= ConfirmMs) return false;
            _receipt = true;
            Conclude();
            return true;
        }

        internal void Tick(long now) => Advance(now);

        private FronteraConsoleEnd Identity(FronteraConsoleObservation seen)
        {
            if (!seen.Console) return FronteraConsoleEnd.RemoteSession;
            if (!_anchored)
            {
                if (seen.Verified) Anchor(seen);
                return FronteraConsoleEnd.None;
            }
            if (seen.Session == 0) return FronteraConsoleEnd.None; // Windows names no console session while it switches.
            if (seen.Session != _session)
            {
                // Windows can give a first sign-in its own session. Follow it once, into a new helper, and only
                // when this attempt began with nobody signed in. Until then the new session stays hidden.
                if (_logon != 0 || seen.Helper == _sessionHelper) return FronteraConsoleEnd.SessionReplaced;
                if (seen.Verified && seen.Logon != 0 && seen.Lock == FronteraConsoleLock.Unlocked) Anchor(seen);
                return FronteraConsoleEnd.None;
            }
            if (!seen.Verified || seen.Logon == _logon) return FronteraConsoleEnd.None;
            if (_logon == 0)
            {
                Anchor(seen);
                return FronteraConsoleEnd.None;
            }
            return seen.Logon != 0 ? FronteraConsoleEnd.IdentityChanged : FronteraConsoleEnd.SignedOut;
        }

        private void Anchor(FronteraConsoleObservation seen)
        {
            _anchored = true;
            _session = seen.Session;
            _logon = seen.Logon;
        }

        // Returns false once the attempt is stopping or ended.
        private bool Advance(long now)
        {
            if (Phase == FronteraConsolePhase.Ended) return false;
            if (now < _now)
            {
                if (Phase != FronteraConsolePhase.Stopping) return Finish(FronteraConsoleEnd.Clock);
                _lost = true;
                return false;
            }
            _now = now;
            if (Phase == FronteraConsolePhase.Stopping)
            {
                if (_settling && _now >= _settleBy) _lost = true;
                if (_now - _stoppedAt >= ObserveMs) Phase = FronteraConsolePhase.Ended;
                return false;
            }
            if (_now >= _hard || _now >= _grant) return Finish(FronteraConsoleEnd.Expired);
            if (_settling && _now >= _settleBy)
            {
                _lost = true;
                return Finish(FronteraConsoleEnd.Unsettled);
            }
            if (_outstanding != 0 && _now - _sentAt >= OutstandingMs) return Finish(FronteraConsoleEnd.FrameTimeout);
            if (Phase == FronteraConsolePhase.Controlling && _now - _acknowledgedAt >= VisibleMs) return Finish(FronteraConsoleEnd.PictureStale);
            if (Phase == FronteraConsolePhase.AwaitFrame && _now - _announcedAt >= FirstFrameMs) return Finish(FronteraConsoleEnd.FirstFrame);
            return true;
        }

        private void AwaitSettlement()
        {
            if (!_settling && (_outstanding != 0 || _held.Count != 0))
            {
                _settling = true;
                _settleHeld = _held.Count != 0;
                _settleGeneration = Generation;
                _settleHelper = _helper;
                _settleBy = _now + SettleMs;
            }
            _held.Clear();
            _outstanding = _acknowledged = 0;
            _inputSequence = _inputElapsed = 0;
        }

        private bool Retire()
        {
            if (Generation == uint.MaxValue) return Finish(FronteraConsoleEnd.Exhausted);
            AwaitSettlement();
            Generation++;
            Phase = FronteraConsolePhase.Switching;
            return true;
        }

        private bool Finish(FronteraConsoleEnd reason)
        {
            AwaitSettlement();
            Reason = reason;
            Phase = FronteraConsolePhase.Stopping;
            _stoppedAt = _now;
            return false;
        }

        private void Conclude()
        {
            if (Phase != FronteraConsolePhase.Stopping || !_receipt || _settling || _lost || _now - _stoppedAt >= ConfirmMs) return;
            Confirmed = true;
            Phase = FronteraConsolePhase.Ended;
        }
    }
}
