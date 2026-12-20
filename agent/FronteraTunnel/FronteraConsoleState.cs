using System;
using System.Collections.Generic;

namespace EightWest.Agent
{
    internal enum FronteraConsoleLock { Unknown, Locked, Unlocked }
    internal enum FronteraConsoleDesktop { Other, Default, Winlogon }
    internal enum FronteraConsolePhase { Switching, AwaitFrame, AwaitAck, Controlling, Stopping, Ended }
    internal enum FronteraInputEffect { None, Down, Up, Release }
    internal enum FronteraInputDelivery { Delivered, Refused, Unknown }

    internal enum FronteraConsoleEnd
    {
        None, Stop, Revoked, Expired, Clock, Exhausted, Unsettled, FrameTimeout, PictureStale, FirstFrame,
        PanelLost, HelperLost, RemoteSession, SessionReplaced, IdentityChanged, SignedOut,
    }

    // What must be given back before a screen is finished with. Each is proved separately.
    [Flags]
    internal enum FronteraConsoleOwed { None = 0, Input = 1, Helper = 2, Peer = 4, Viewer = 8 }

    // The one attempt that evidence must belong to.
    internal sealed class FronteraConsoleScope
    {
        internal readonly string Attempt, Connection, Binding;
        internal readonly long Enrollment, HardExpiry;

        internal FronteraConsoleScope(string attempt, string connection, string binding, long enrollment, long hardExpiry)
        {
            Attempt = attempt;
            Connection = connection;
            Binding = binding;
            Enrollment = enrollment;
            HardExpiry = hardExpiry;
        }

        internal bool Matches(FronteraConsoleScope other)
            => other != null && Attempt == other.Attempt && Connection == other.Connection && Binding == other.Binding
                && Enrollment == other.Enrollment && HardExpiry == other.HardExpiry;
    }

    internal readonly struct FronteraScreenStamp : IEquatable<FronteraScreenStamp>
    {
        internal readonly uint Generation, Mapping;

        internal FronteraScreenStamp(uint generation, uint mapping)
        {
            Generation = generation;
            Mapping = mapping;
        }

        public bool Equals(FronteraScreenStamp other) => Generation == other.Generation && Mapping == other.Mapping;
        public override bool Equals(object other) => other is FronteraScreenStamp stamp && Equals(stamp);
        public override int GetHashCode() => unchecked((int)(Generation * 397 ^ Mapping));
    }

    // A picture's screen and its full 24-byte identifier. Never the picture itself.
    internal sealed class FronteraFrameRef
    {
        internal readonly FronteraScreenStamp Stamp;
        private readonly byte[] _id;

        internal FronteraFrameRef(FronteraScreenStamp stamp, byte[] id)
        {
            Stamp = stamp;
            _id = (byte[])id?.Clone();
        }

        // Zero when the identifier is not valid.
        internal ulong Sequence => FronteraConsoleContract.FrameSequence(_id);

        internal bool Matches(FronteraFrameRef other)
        {
            if (other?._id == null || _id == null || !Stamp.Equals(other.Stamp) || _id.Length != other._id.Length) return false;
            for (var index = 0; index < _id.Length; index++) if (_id[index] != other._id[index]) return false;
            return true;
        }
    }

    internal readonly struct FronteraConsoleObservation : IEquatable<FronteraConsoleObservation>
    {
        internal readonly bool Console, Prelogon, Uac;
        internal readonly uint Session, Logon, Context, Helper, Layout, Width, Height;
        internal readonly FronteraConsoleLock Lock;
        internal readonly FronteraConsoleDesktop Desktop;
        internal readonly FronteraStopCoverage Coverage;

        /// <param name="console">The physical console, never RDP.</param>
        /// <param name="logon">The Agent's own number for a verified logon. Never an account name or SID.</param>
        /// <param name="prelogon">Positively verified that nobody is signed in.</param>
        /// <param name="uac">A verified UAC prompt, not only the Winlogon desktop.</param>
        /// <param name="context">The sign-in page or prompt as one unbroken picture, never whose account is on it. Zero is not verified.</param>
        /// <param name="layout">The verified monitor, bounds, rotation and scaling. Zero is not verified.</param>
        internal FronteraConsoleObservation(bool console, uint session, FronteraConsoleLock locked, uint logon, bool prelogon,
            FronteraConsoleDesktop desktop, bool uac, uint context, uint helper, uint layout, uint width, uint height, FronteraStopCoverage coverage)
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
            Layout = layout;
            Width = width;
            Height = height;
            Coverage = coverage;
        }

        internal bool Verified => Prelogon != (Logon != 0);

        // The lock screen picture is on the ordinary Default desktop, so the lock state decides, not the desktop name.
        // Facts that contradict each other are unknown.
        internal FronteraScreenKind Kind
        {
            get
            {
                if (!Console || Session == 0 || Helper == 0 || Layout == 0 || !FronteraConsoleContract.ValidScreen(Width, Height)
                    || Desktop == FronteraConsoleDesktop.Other || !Verified) return FronteraScreenKind.Unknown;
                var winlogon = Desktop == FronteraConsoleDesktop.Winlogon;
                if (Uac && (!winlogon || Prelogon || Lock != FronteraConsoleLock.Unlocked)) return FronteraScreenKind.Unknown;
                if (winlogon && Context == 0) return FronteraScreenKind.Unknown;
                if (Prelogon) return winlogon ? FronteraScreenKind.SignIn : FronteraScreenKind.Unknown;
                if (Lock == FronteraConsoleLock.Locked) return winlogon ? FronteraScreenKind.SignIn : FronteraScreenKind.Locked;
                if (Lock != FronteraConsoleLock.Unlocked) return FronteraScreenKind.Unknown;
                if (!winlogon) return FronteraScreenKind.Ordinary;
                return Uac ? FronteraScreenKind.Uac : FronteraScreenKind.Unknown;
            }
        }

        public bool Equals(FronteraConsoleObservation other)
            => Console == other.Console && Session == other.Session && Lock == other.Lock && Logon == other.Logon
                && Prelogon == other.Prelogon && Desktop == other.Desktop && Uac == other.Uac && Context == other.Context
                && Helper == other.Helper && Layout == other.Layout && Width == other.Width && Height == other.Height && Coverage == other.Coverage;

        public override bool Equals(object other) => other is FronteraConsoleObservation seen && Equals(seen);
        public override int GetHashCode() => unchecked((int)(Session * 397 ^ Logon * 31 ^ Helper));
    }

    // Decides when a technician may see and control a Windows screen while the PC moves between its lock
    // screen, sign-in page, desktop and UAC prompt. Pure: the caller supplies verified facts and the time,
    // and calls from one thread. Each screen gets its own generation. Leaving a screen ends its pictures
    // and input for good. Kept in step with Frontera's native/staff_console_state.hpp by the shared cases.
    internal sealed class FronteraConsoleState
    {
        // What this computer does by itself stays short. Whatever has to come back from the technician may take as long as a slow line.
        private const long AcquireMs = 1000, RefreshMs = FronteraConsoleTiming.RefreshMs, FreshMs = 2000, SettleMs = FronteraConsoleTiming.LocalSettleMs, ConfirmMs = 3000, ObserveMs = 8000,
            FirstFrameMs = FronteraConsoleTiming.FirstPictureMs, OutstandingMs = FronteraConsoleTiming.OutstandingMs, VisibleMs = FronteraConsoleTiming.VisibleMs, ViewerMs = FronteraConsoleTiming.ViewerSettleMs;
        private const int MaxDispatches = 64;

        private readonly FronteraConsoleScope _scope;
        private readonly HashSet<uint> _prelogonHelpers = new HashSet<uint>(), _exited = new HashSet<uint>(), _held = new HashSet<uint>();
        private readonly Dictionary<uint, KeyValuePair<FronteraInputEffect, uint>> _dispatches
            = new Dictionary<uint, KeyValuePair<FronteraInputEffect, uint>>();
        private long _now, _grant, _announcedAt, _acquiredAt, _sentAt, _acknowledgedAt, _stoppedAt, _owedBy, _viewerBy, _captureBegun;
        private FronteraConsoleObservation? _seen;
        private FronteraFrameRef _outstanding, _acknowledged, _owedFrame;
        private FronteraConsoleOwed _owed;
        private bool _view, _control, _receipt, _lost, _anchored, _captureComplete;
        private uint _session, _logon, _firstSession, _firstLogon, _capture, _nextCapture, _inputSequence, _inputElapsed, _nextDispatch, _owedGeneration, _owedHelper;
        private ulong _lastFrame;

        internal FronteraConsolePhase Phase { get; private set; } = FronteraConsolePhase.Switching;
        internal FronteraConsoleEnd Reason { get; private set; }
        internal bool Confirmed { get; private set; }
        internal FronteraScreenStamp Stamp { get; private set; }
        internal bool Control => Phase == FronteraConsolePhase.Controlling && _control && _now - _acquiredAt < FreshMs;

        // A quiet screen still needs genuine new captures, also while a picture waits for its acknowledgment.
        // Give back an unpublished capture before starting the next one.
        internal bool NeedsCapture
        {
            get
            {
                if (_capture != 0 && !_captureComplete) return false;
                if (Phase == FronteraConsolePhase.AwaitFrame) return _capture == 0 || _now - _captureBegun >= AcquireMs;
                return (Phase == FronteraConsolePhase.AwaitAck || Phase == FronteraConsolePhase.Controlling) && _now - _acquiredAt >= AcquireMs;
            }
        }
        internal bool NeedsFrame => Phase == FronteraConsolePhase.AwaitFrame
            || (Phase == FronteraConsolePhase.Controlling && _outstanding == null && _now - _sentAt >= RefreshMs);

        private bool Showing => Phase == FronteraConsolePhase.AwaitFrame || Phase == FronteraConsolePhase.AwaitAck
            || Phase == FronteraConsolePhase.Controlling;

        internal FronteraConsoleState(FronteraConsoleScope scope, long now, long grantUntil, uint generation = 1, uint mapping = 0)
        {
            _scope = scope ?? throw new ArgumentNullException(nameof(scope));
            _now = now;
            _grant = grantUntil;
            Stamp = new FronteraScreenStamp(generation, mapping);
        }

        internal bool Observe(long now, FronteraConsoleScope scope, FronteraConsoleObservation seen)
        {
            if (!Advance(now) || !_scope.Matches(scope)) return false;
            if (_seen.HasValue && _seen.Value.Equals(seen)) return true;
            var end = Identity(seen);
            if (end != FronteraConsoleEnd.None) return Finish(end, _now);
            if (_seen.HasValue)
            {
                var before = _seen.Value;
                if (ServesDesktop && seen.Kind == FronteraScreenKind.Ordinary && before.Helper == seen.Helper
                    && before.Coverage == FronteraStopCoverage.LocalVerified && seen.Coverage != FronteraStopCoverage.LocalVerified)
                    return Finish(FronteraConsoleEnd.PanelLost, _now);
                if (!Retire()) return false;
            }
            _seen = seen;
            if (seen.Prelogon && seen.Verified && seen.Session == _session && seen.Helper != 0) _prelogonHelpers.Add(seen.Helper);
            return true;
        }

        // Viewing comes before any picture. Control comes before any input.
        internal bool Authority(long now, FronteraConsoleScope scope, bool view, bool control)
        {
            if (!Advance(now) || !_scope.Matches(scope) || (control && !view)) return false;
            var reduced = (_view && !view) || (_control && !control);
            if (reduced && Phase != FronteraConsolePhase.Switching && !Retire()) return false;
            _view = view;
            _control = control;
            return true;
        }

        internal bool Grant(long now, FronteraConsoleScope scope, long until)
        {
            if (!Advance(now) || !_scope.Matches(scope) || until < _grant || until > _scope.HardExpiry) return false;
            _grant = until;
            return true;
        }

        internal bool Screen(long now)
        {
            if (!Advance(now) || Phase != FronteraConsolePhase.Switching || !_view || _owed != FronteraConsoleOwed.None || !_seen.HasValue || !_anchored)
                return false;
            var seen = _seen.Value;
            if (seen.Session != _session || seen.Logon != _logon || !Eligible(seen.Helper)
                || !FronteraConsoleContract.CoverageAllows(seen.Kind, seen.Coverage)) return false;
            if (Stamp.Mapping == uint.MaxValue) return Finish(FronteraConsoleEnd.Exhausted, _now);
            Stamp = new FronteraScreenStamp(Stamp.Generation, Stamp.Mapping + 1);
            Phase = FronteraConsolePhase.AwaitFrame;
            _announcedAt = _now;
            return true;
        }

        // Returns a capture number, or zero. From here the helper owes a buffer. One capture at a time.
        internal uint BeginCapture(long now, FronteraScreenStamp stamp)
        {
            if (!Advance(now) || !stamp.Equals(Stamp) || !Showing || _capture != 0 || _nextCapture == uint.MaxValue) return 0;
            _capture = ++_nextCapture;
            _captureBegun = _now;
            _captureComplete = false;
            return _capture;
        }

        // A genuine capture finished, and the encoder may now hold a copy. Its age counts from when it began.
        internal bool EndCapture(long now, FronteraConsoleScope scope, uint capture, bool succeeded)
        {
            if (!Advance(now) || !_scope.Matches(scope) || capture == 0 || capture != _capture || _captureComplete) return false;
            if (!succeeded)
            {
                _capture = 0;
                return true;
            }
            _captureComplete = true;
            _acquiredAt = _captureBegun;
            return true;
        }

        // The helper and the encoder both gave back a capture that was never published.
        internal bool ReturnCapture(long now, FronteraConsoleScope scope, uint capture)
        {
            if (!Advance(now) || !_scope.Matches(scope) || capture == 0 || capture != _capture || !_captureComplete) return false;
            _capture = 0;
            return true;
        }

        // Publishes one recent capture as one picture.
        internal bool Frame(long now, FronteraConsoleScope scope, uint capture, FronteraFrameRef frame)
        {
            if (!Advance(now) || !_scope.Matches(scope) || frame == null || !frame.Stamp.Equals(Stamp) || capture == 0 || capture != _capture
                || !_captureComplete || _now - _captureBegun >= FreshMs || _outstanding != null || frame.Sequence <= _lastFrame
                || (Phase != FronteraConsolePhase.AwaitFrame && Phase != FronteraConsolePhase.Controlling)) return false;
            _lastFrame = frame.Sequence;
            _outstanding = frame;
            _capture = 0;
            _sentAt = _now;
            if (Phase == FronteraConsolePhase.AwaitFrame) Phase = FronteraConsolePhase.AwaitAck;
            return true;
        }

        // The viewer painted this exact picture while it was current.
        internal bool Ack(long now, FronteraFrameRef frame)
        {
            if (!Advance(now) || _outstanding == null || !_outstanding.Matches(frame)) return false;
            _acknowledged = _outstanding;
            _acknowledgedAt = _now;
            _outstanding = null;
            Phase = FronteraConsolePhase.Controlling;
            return true;
        }

        // One key is delivered in order, and release-all waits for every key. An event that has to wait is not used up.
        internal bool InputWaits(FronteraInputEffect effect, uint slot)
        {
            if (effect == FronteraInputEffect.None) return false;
            foreach (var other in _dispatches.Values)
                if (other.Key != FronteraInputEffect.None && (effect == FronteraInputEffect.Release
                    || other.Key == FronteraInputEffect.Release || other.Value == slot)) return true;
            return false;
        }

        // Returns a dispatch number, or zero. The slot is an opaque number for a key or button held elsewhere. The Agent never
        // learns which key. Events on this screen are numbered from one without gaps. A refused one is used up. A gap needs a new screen.
        internal uint BeginInput(long now, FronteraFrameRef frame, uint sequence, uint elapsed, FronteraInputEffect effect, uint slot)
        {
            if (!Advance(now) || frame == null || !frame.Stamp.Equals(Stamp) || !Showing || sequence <= _inputSequence) return 0;
            if (sequence != _inputSequence + 1)
            {
                Retire();
                return 0;
            }
            if (InputWaits(effect, slot)) return 0;
            _inputSequence = sequence;
            if (!Control || _acknowledged == null || !_acknowledged.Matches(frame) || elapsed < _inputElapsed
                || _dispatches.Count >= MaxDispatches || _nextDispatch == uint.MaxValue) return 0;
            _inputElapsed = elapsed;
            _dispatches.Add(++_nextDispatch, new KeyValuePair<FronteraInputEffect, uint>(effect, slot));
            return _nextDispatch;
        }

        // Windows took the event, refused it, or nobody can tell. A key is released only when its release was delivered.
        internal bool CompleteInput(long now, FronteraConsoleScope scope, uint dispatch, FronteraInputDelivery delivery)
        {
            if (!Advance(now) || !_scope.Matches(scope) || !_dispatches.TryGetValue(dispatch, out var done)) return false;
            if (delivery == FronteraInputDelivery.Unknown)
            {
                _lost = true;
                return Finish(FronteraConsoleEnd.Unsettled, _now);
            }
            _dispatches.Remove(dispatch);
            if (delivery == FronteraInputDelivery.Delivered)
            {
                if (done.Key == FronteraInputEffect.Down) _held.Add(done.Value);
                if (done.Key == FronteraInputEffect.Up) _held.Remove(done.Value);
                if (done.Key == FronteraInputEffect.Release) _held.Clear();
            }
            return true;
        }

        // Proof that one kind of work on an earlier screen was given back, or that it was not.
        internal bool Settle(long now, FronteraConsoleScope scope, uint generation, FronteraConsoleOwed kind, bool complete)
        {
            var live = Advance(now);
            if (kind != FronteraConsoleOwed.Input && kind != FronteraConsoleOwed.Helper && kind != FronteraConsoleOwed.Peer && kind != FronteraConsoleOwed.Viewer) return false; // One at a time, never a mixture.
            if (!_scope.Matches(scope) || Phase == FronteraConsolePhase.Ended || (_owed & kind) == 0 || generation != _owedGeneration) return false;
            // A picture that was on its way when the screen changed is paid for by the viewer's own receipt, see Cleared. Only the end
            // of the attempt itself, when the lane is gone, can be settled here.
            if (complete && kind == FronteraConsoleOwed.Viewer && generation != Stamp.Generation) return false;
            if (!complete)
            {
                _lost = true;
                if (live) Finish(FronteraConsoleEnd.Unsettled, _now);
                return false;
            }
            _owed &= ~kind;
            Conclude();
            return true;
        }

        // The viewer dropped the one picture that was on its way when this screen ended, and cleared its canvas. That pays the
        // viewer's part of the debt and nothing else. A picture that was acknowledged before is not owed, so then this says nothing.
        internal bool Cleared(long now, FronteraFrameRef frame)
        {
            Advance(now);
            if (Phase == FronteraConsolePhase.Ended || (_owed & FronteraConsoleOwed.Viewer) == 0 || _owedFrame == null || !_owedFrame.Matches(frame)) return false;
            _owed &= ~FronteraConsoleOwed.Viewer;
            Conclude();
            return true;
        }

        // The exit of this exact helper is verified, and it can never come back. That returns its own buffers only.
        internal bool HelperExited(long now, FronteraConsoleScope scope, uint helper)
        {
            var live = Advance(now);
            var desktop = ServesDesktop;
            if (!_scope.Matches(scope) || Phase == FronteraConsolePhase.Ended || helper == 0 || !_exited.Add(helper)) return false;
            if (_owed != FronteraConsoleOwed.None && helper == _owedHelper)
            {
                _owed &= ~FronteraConsoleOwed.Helper;
                if ((_owed & FronteraConsoleOwed.Input) != 0)
                {
                    _lost = true;
                    if (live) return Finish(FronteraConsoleEnd.Unsettled, _now);
                }
                Conclude();
            }
            if (!live || !_seen.HasValue || helper != _seen.Value.Helper) return true;
            var input = _held.Count != 0 || _dispatches.Count != 0;
            if (input) _lost = true;
            if (input || desktop)
                Finish(input ? FronteraConsoleEnd.Unsettled : FronteraConsoleEnd.HelperLost, _now);
            else if (Retire()) _seen = null;
            if (_owedHelper == helper) _owed &= ~FronteraConsoleOwed.Helper;
            return Phase == FronteraConsolePhase.Switching;
        }

        internal bool Stop(long now, FronteraConsoleScope scope, FronteraConsoleEnd reason)
        {
            if (!Advance(now) || !_scope.Matches(scope) || (reason != FronteraConsoleEnd.Stop && reason != FronteraConsoleEnd.Revoked)) return false;
            Finish(reason, _now);
            return true;
        }

        // A verified signed receipt for this attempt. It confirms only with everything given back inside the time limit.
        internal bool Receipt(long now, FronteraConsoleScope scope, bool valid)
        {
            Advance(now);
            if (!_scope.Matches(scope) || Phase != FronteraConsolePhase.Stopping || !valid || _now - _stoppedAt >= ConfirmMs) return false;
            _receipt = true;
            Conclude();
            return true;
        }

        internal void Tick(long now) => Advance(now);

        // A helper that exited, or that served the sign-in page before the first sign-in, never shows another screen.
        private bool Eligible(uint helper) => !_exited.Contains(helper) && !(_logon != 0 && _prelogonHelpers.Contains(helper));

        // The desktop's own helper, not a sign-in helper that is waiting to be replaced.
        private bool ServesDesktop => _seen.HasValue && _logon != 0 && _seen.Value.Session == _session && _seen.Value.Logon == _logon
            && Eligible(_seen.Value.Helper) && _seen.Value.Kind == FronteraScreenKind.Ordinary;

        private static FronteraConsoleEnd ReplacedBy(FronteraConsoleObservation seen, uint session, uint logon)
        {
            if (seen.Session != session) return FronteraConsoleEnd.SessionReplaced;
            if (!seen.Verified || seen.Logon == logon) return FronteraConsoleEnd.None;
            return seen.Logon != 0 ? FronteraConsoleEnd.IdentityChanged : FronteraConsoleEnd.SignedOut;
        }

        private FronteraConsoleEnd Identity(FronteraConsoleObservation seen)
        {
            if (!seen.Console) return FronteraConsoleEnd.RemoteSession;
            if (seen.Session == 0) return FronteraConsoleEnd.None; // Windows names no console session while it switches.
            if (!_anchored)
            {
                if (!seen.Verified) return FronteraConsoleEnd.None;
                _anchored = true;
                _session = seen.Session;
                _logon = seen.Logon;
                return FronteraConsoleEnd.None;
            }
            if (_logon != 0) return ReplacedBy(seen, _session, _logon);

            // Nobody was signed in. The first person verified is the only one this attempt can follow, even before
            // a helper is ready. Windows may give them their own session.
            if (_firstLogon == 0)
            {
                if (!seen.Verified || seen.Logon == 0) return FronteraConsoleEnd.None;
                _firstSession = seen.Session;
                _firstLogon = seen.Logon;
            }
            else
            {
                var end = ReplacedBy(seen, _firstSession, _firstLogon);
                if (end != FronteraConsoleEnd.None) return end;
            }
            if (!seen.Verified || seen.Lock != FronteraConsoleLock.Unlocked || seen.Helper == 0) return FronteraConsoleEnd.None;
            if (_exited.Contains(seen.Helper) || _prelogonHelpers.Contains(seen.Helper))
                return seen.Session == _session ? FronteraConsoleEnd.None : FronteraConsoleEnd.SessionReplaced;
            _session = _firstSession;
            _logon = _firstLogon;
            return FronteraConsoleEnd.None;
        }

        // Handles every limit that passed, earliest first, before any new fact counts.
        // Returns false once the attempt is stopping or ended.
        private bool Advance(long now)
        {
            if (Phase == FronteraConsolePhase.Ended) return false;
            if (now < _now)
            {
                _lost = true;
                return Phase != FronteraConsolePhase.Stopping && Finish(FronteraConsoleEnd.Clock, _now);
            }
            _now = now;
            if (Phase != FronteraConsolePhase.Stopping)
            {
                var first = _now + 1;
                var reason = FronteraConsoleEnd.None;
                void Due(bool applies, long at, FronteraConsoleEnd why)
                {
                    if (!applies || at >= first) return;
                    first = at;
                    reason = why;
                }
                Due((_owed & ~FronteraConsoleOwed.Viewer) != 0, _owedBy, FronteraConsoleEnd.Unsettled);
                Due((_owed & FronteraConsoleOwed.Viewer) != 0, _viewerBy, FronteraConsoleEnd.Unsettled);
                Due(true, Math.Min(_grant, _scope.HardExpiry), FronteraConsoleEnd.Expired);
                Due(_outstanding != null, _sentAt + OutstandingMs, FronteraConsoleEnd.FrameTimeout);
                Due(Phase == FronteraConsolePhase.Controlling, _acknowledgedAt + VisibleMs, FronteraConsoleEnd.PictureStale);
                Due(Phase == FronteraConsolePhase.AwaitFrame, _announcedAt + FirstFrameMs, FronteraConsoleEnd.FirstFrame);
                if (reason == FronteraConsoleEnd.None) return true;
                Finish(reason, first);
            }
            if (((_owed & ~FronteraConsoleOwed.Viewer) != 0 && _now >= _owedBy) || ((_owed & FronteraConsoleOwed.Viewer) != 0 && _now >= _viewerBy)) _lost = true;
            if (_now - _stoppedAt >= ObserveMs) Phase = FronteraConsolePhase.Ended;
            return false;
        }

        // An older debt keeps its own deadlines. No screen opens until it is paid, so there is never a second one.
        private void Leave(long at)
        {
            var owed = FronteraConsoleOwed.None;
            if (_held.Count != 0 || _dispatches.Count != 0) owed |= FronteraConsoleOwed.Input;
            if (_capture != 0 || _outstanding != null) owed |= FronteraConsoleOwed.Helper;
            if ((_capture != 0 && _captureComplete) || _outstanding != null) owed |= FronteraConsoleOwed.Peer;
            if (_outstanding != null) owed |= FronteraConsoleOwed.Viewer;
            if (_owed == FronteraConsoleOwed.None && owed != FronteraConsoleOwed.None)
            {
                _owed = owed;
                _owedGeneration = Stamp.Generation;
                _owedHelper = _seen?.Helper ?? 0;
                _owedFrame = _outstanding;
                _owedBy = at + SettleMs;
                _viewerBy = at + ViewerMs;
            }
            _capture = 0;
            _outstanding = _acknowledged = null;
            _held.Clear();
            _dispatches.Clear();
            _inputSequence = _inputElapsed = 0;
        }

        private bool Retire()
        {
            if (Stamp.Generation == uint.MaxValue) return Finish(FronteraConsoleEnd.Exhausted, _now);
            Leave(_now);
            Stamp = new FronteraScreenStamp(Stamp.Generation + 1, Stamp.Mapping);
            Phase = FronteraConsolePhase.Switching;
            return true;
        }

        private bool Finish(FronteraConsoleEnd reason, long at)
        {
            Leave(at);
            Reason = reason;
            Phase = FronteraConsolePhase.Stopping;
            _stoppedAt = at;
            return false;
        }

        private void Conclude()
        {
            if (Phase != FronteraConsolePhase.Stopping || !_receipt || _owed != FronteraConsoleOwed.None || _lost
                || _now - _stoppedAt >= ConfirmMs) return;
            Confirmed = true;
            Phase = FronteraConsolePhase.Ended;
        }
    }
}
