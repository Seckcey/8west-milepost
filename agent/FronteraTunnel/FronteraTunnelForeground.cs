using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Threading;

namespace EightWest.Agent
{
    // Serialized, pure requester. The future link supplies independently authenticated peer snapshots,
    // monotonic time, fresh random nonces, and the separately verified registration authorization.
    internal sealed class FronteraTunnelForeground
    {
        internal const int StartupMilliseconds = 5000;
        internal const int PulseMilliseconds = 1000;
        internal const int VisibilityMilliseconds = 2000;
        internal const int MaximumRunMilliseconds = 30 * 60 * 1000;
        internal const int MaximumNonces = 4096;
        internal const int MaximumFrame = 4096;
        private const string Channel = "FRONTERA-TUNNEL-2";

        internal enum Kind { Hello, HelloAck, Check, Visible, Prepare, PrepareAck, Pending, Prepared, Begin, Begun, Stop, StopAck }
        internal enum Phase { New, NeedVisible, Ready, Preparing, Prepared, Active, Stopped }
        private static readonly string[] Names =
        {
            "HELLO", "HELLO_ACK", "CHECK", "VISIBLE", "PREPARE", "PREPARE_ACK", "PENDING", "PREPARED", "BEGIN", "BEGUN",
            "STOP", "STOP_ACK",
        };

        internal sealed class Launch
        {
            internal string Attempt { get; }
            internal uint Process { get; }
            internal uint Session { get; }
            internal long DispatchedAt { get; }
            internal long ExpiresAt { get; }
            internal bool Console { get; private set; }
            private int _claimed;

            internal Launch(string attempt, uint process, uint session, long dispatchedAt, long expiresAt)
            {
                Attempt = attempt;
                Process = process;
                Session = session;
                DispatchedAt = dispatchedAt;
                ExpiresAt = expiresAt;
            }

            // The restricted media peer of an attempt that follows the Windows screen. It runs as a service in session 0 and shows
            // nothing itself, so no desktop session belongs to it.
            internal static Launch ForConsole(string attempt, uint process, long dispatchedAt, long expiresAt)
                => new Launch(attempt, process, 0, dispatchedAt, expiresAt) { Console = true };

            internal bool TryClaim() => Interlocked.Exchange(ref _claimed, 1) == 0;
        }

        internal readonly struct Peer
        {
            internal readonly string Connection;
            internal readonly uint Process, Session, ConsoleSession;
            internal readonly long ConnectedAt, AuthenticatedAt;
            internal readonly bool Trusted, OnDemand, Visible, StopVisible, Console;

            internal Peer(string connection, uint process, uint session, uint consoleSession, long connectedAt, long authenticatedAt,
                bool trusted, bool onDemand, bool visible, bool stopVisible)
                : this(connection, process, session, consoleSession, connectedAt, authenticatedAt, trusted, onDemand, visible, stopVisible, console: false) { }

            /// <param name="alive">The verified peer still runs and answers on the same pipe. It says nothing about any screen. What
            /// may be shown, and where Stop works, is decided for each screen.</param>
            internal static Peer ForConsole(string connection, uint process, long connectedAt, long authenticatedAt, bool trusted, bool alive)
                => new Peer(connection, process, 0, 0, connectedAt, authenticatedAt, trusted, onDemand: true, visible: alive, stopVisible: false, console: true);

            private Peer(string connection, uint process, uint session, uint consoleSession, long connectedAt, long authenticatedAt,
                bool trusted, bool onDemand, bool visible, bool stopVisible, bool console)
            {
                Console = console;
                Connection = connection;
                Process = process;
                Session = session;
                ConsoleSession = consoleSession;
                ConnectedAt = connectedAt;
                AuthenticatedAt = authenticatedAt;
                Trusted = trusted;
                OnDemand = onDemand;
                Visible = visible;
                StopVisible = stopVisible;
            }
        }

        // BEGIN has no caller-provided role or source origin in this object. The only accepted
        // wire role is HOST and its embedded source is the fixed FronteraTunnelWire.HostOrigin.
        internal sealed class BeginData
        {
            internal string Attempt { get; }
            internal string Session { get; }
            internal string Binding { get; }
            internal string Authority { get; }
            internal long HardExpiryUnixMilliseconds { get; }
            internal string ViewerOrigin { get; }
            internal string SocketTarget { get; }
            internal string ControlTicket { get; }
            internal string MediaTicket { get; }

            internal BeginData(string attempt, string session, string binding, string authority, long hardExpiryUnixMilliseconds,
                string viewerOrigin, string socketTarget, string controlTicket, string mediaTicket)
            {
                Attempt = attempt;
                Session = session;
                Binding = binding;
                Authority = authority;
                HardExpiryUnixMilliseconds = hardExpiryUnixMilliseconds;
                ViewerOrigin = viewerOrigin;
                SocketTarget = socketTarget;
                ControlTicket = controlTicket;
                MediaTicket = mediaTicket;
            }

            internal string Payload => string.Join(" ", "HOST", Attempt, Session, Binding, Authority,
                HardExpiryUnixMilliseconds.ToString(CultureInfo.InvariantCulture), ViewerOrigin, SocketTarget, ControlTicket, MediaTicket);
        }

        // Construct after the proof/registration checks. Capture the UTC and monotonic observations
        // together so the signed absolute hard expiry does not move with later clock changes.
        internal sealed class BeginAuthorization
        {
            internal readonly BeginData Data;
            internal readonly string Connection, Kx, Sign;
            internal readonly long VerifiedAt, VerifiedUnixMilliseconds, ValidUntil;

            internal BeginAuthorization(BeginData data, string connection, string kx, string sign,
                long verifiedAt, long verifiedUnixMilliseconds, long validUntil)
            {
                Data = data;
                Connection = connection;
                Kx = kx;
                Sign = sign;
                VerifiedAt = verifiedAt;
                VerifiedUnixMilliseconds = verifiedUnixMilliseconds;
                ValidUntil = validUntil;
            }
        }

        internal readonly struct Frame
        {
            internal readonly Kind Type;
            internal readonly string Nonce;
            internal readonly string[] Fields;

            internal Frame(Kind type, string nonce, string[] fields)
            {
                Type = type;
                Nonce = nonce;
                Fields = fields;
            }
        }

        internal Phase State { get; private set; } = Phase.New;
        internal string Kx { get; private set; }
        internal string Sign { get; private set; }
        private readonly Launch _launch;
        private readonly Peer _peer;
        private readonly int _nonceLimit;
        private bool _renewable;
        private readonly HashSet<string> _used = new HashSet<string>(StringComparer.Ordinal);
        private long _last, _visibleUntil, _preparedAt, _hardUntil, _replyBy;
        private string _outstanding;
        private Kind _sent;
        private bool _acknowledgedStop;

        private FronteraTunnelForeground(Launch launch, Peer peer, long now, int nonceLimit)
        {
            _launch = launch;
            _peer = peer;
            _last = now;
            _nonceLimit = nonceLimit;
        }

        internal static bool TryBind(Launch launch, Peer peer, long now, out FronteraTunnelForeground link,
            int nonceLimit = MaximumNonces)
        {
            link = null;
            if (launch == null || nonceLimit <= 0 || nonceLimit > MaximumNonces || !ValidNonce(launch.Attempt)
                || launch.DispatchedAt < 0
                || now >= launch.ExpiresAt || !Present(peer)
                || !PeerMatches(launch, peer, now) || now - peer.ConnectedAt >= StartupMilliseconds || !launch.TryClaim()) return false;
            link = new FronteraTunnelForeground(launch, peer, now, nonceLimit);
            return true;
        }

        // A desktop helper has to be seen, together with its Stop. The console peer only has to be alive.
        private static bool Present(Peer peer) => peer.Visible && (peer.Console || peer.StopVisible);

        private static bool PeerMatches(Launch launch, Peer peer, long now)
            => peer.Trusted && peer.OnDemand && ValidNonce(peer.Connection)
                && peer.Process != 0 && peer.Process == launch.Process
                && peer.Console == launch.Console && (launch.Console ? peer.Session == 0 && peer.ConsoleSession == 0 && launch.Session == 0
                    : peer.Session != 0 && peer.Session != uint.MaxValue && peer.Session == peer.ConsoleSession && peer.Session == launch.Session)
                && peer.ConnectedAt >= launch.DispatchedAt && peer.AuthenticatedAt >= peer.ConnectedAt
                && peer.AuthenticatedAt > launch.DispatchedAt && peer.AuthenticatedAt <= now;

        internal bool Observe(Peer peer, long now)
        {
            if (State == Phase.Stopped) return false;
            if (!CurrentPeer(peer, now) || !Present(peer)
                || !WithinPhase(now) || (_outstanding != null && now >= _replyBy))
            {
                Close();
                return false;
            }
            _last = now;
            return true;
        }

        private bool CurrentPeer(Peer peer, long now)
            => now >= _last && peer.Connection == _peer.Connection && peer.ConnectedAt == _peer.ConnectedAt
                && peer.AuthenticatedAt == _peer.AuthenticatedAt
                && PeerMatches(_launch, peer, now);

        private bool WithinPhase(long now)
        {
            if (State == Phase.Active)
                return now < _hardUntil && now < _visibleUntil;
            if (now >= _launch.ExpiresAt) return false;
            return _visibleUntil == 0 ? now - _peer.ConnectedAt < StartupMilliseconds : now < _visibleUntil;
        }

        internal bool TryRequest(Kind kind, string nonce, Peer peer, long now, out byte[] wire, BeginAuthorization authorization = null,
            FronteraTunnelProof.Launch approved = null)
        {
            wire = null;
            if (!Observe(peer, now) || _outstanding != null || !CanRequest(kind)) return false;
            var isBegin = kind == Kind.Begin;
            long hardUntil = 0;
            if (isBegin && !TryAuthorizedDeadline(authorization, now, out hardUntil)) return false;
            string payload = isBegin ? authorization.Data.Payload : null;
            if (approved != null)
            {
                if (kind != Kind.Prepare || approved.Support == null || approved.Attempt != _launch.Attempt
                    || now >= approved.Support.Until) return false;
                payload = string.Format(CultureInfo.InvariantCulture, "SUPPORT_V1 {0} {1} {2} screen_and_control {3}",
                    approved.Attempt, approved.Staff, approved.Role, approved.Support.ExpiresUnix);
            }
            if (!TryEncode(kind, nonce, payload, out wire)) return false;
            if ((!_renewable && _used.Count >= _nonceLimit) || !_used.Add(nonce))
            {
                wire = null;
                Close();
                return false;
            }
            _sent = kind;
            _outstanding = nonce;
            // Addition must not wrap on an exhausted monotonic counter.
            _replyBy = Horizon(now);
            if (isBegin)
            {
                _hardUntil = hardUntil;
                _renewable = _launch.Console && authorization.Data.HardExpiryUnixMilliseconds == FronteraTunnelOffer.RenewableExpiry;
                _replyBy = Math.Min(Horizon(authorization.VerifiedAt), Math.Min(authorization.ValidUntil, _hardUntil));
            }
            return true;
        }

        private bool TryAuthorizedDeadline(BeginAuthorization authorization, long now, out long hardUntil)
        {
            hardUntil = 0;
            if (authorization?.Data == null || authorization.Data.Attempt != _launch.Attempt
                || authorization.Connection != _peer.Connection || authorization.Kx != Kx || authorization.Sign != Sign
                || authorization.VerifiedAt < _preparedAt || authorization.VerifiedAt > now
                || now >= Horizon(authorization.VerifiedAt) || authorization.ValidUntil <= now
                || authorization.VerifiedUnixMilliseconds <= 0
                || authorization.Data.HardExpiryUnixMilliseconds <= authorization.VerifiedUnixMilliseconds) return false;
            var lifetime = authorization.Data.HardExpiryUnixMilliseconds - authorization.VerifiedUnixMilliseconds;
            if ((lifetime > MaximumRunMilliseconds && !(_launch.Console
                && authorization.Data.HardExpiryUnixMilliseconds == FronteraTunnelOffer.RenewableExpiry))
                || authorization.VerifiedAt > long.MaxValue - lifetime) return false;
            hardUntil = authorization.VerifiedAt + lifetime;
            return now < hardUntil;
        }

        private bool CanRequest(Kind kind)
        {
            switch (kind)
            {
                case Kind.Hello: return State == Phase.New;
                case Kind.Check: return State != Phase.New;
                case Kind.Prepare: return State == Phase.Ready;
                case Kind.Begin: return State == Phase.Prepared;
                default: return false;
            }
        }

        internal bool TryReceive(byte[] wire, Peer peer, long now, out byte[] stopAck)
        {
            stopAck = null;
            if (!TryDecode(wire, out var frame))
            {
                Close();
                return false;
            }
            if (frame.Type == Kind.Stop)
            {
                var canAcknowledge = !_acknowledgedStop && CurrentPeer(peer, now) && !_used.Contains(frame.Nonce);
                Close();
                if (!canAcknowledge) return false;
                _acknowledgedStop = true;
                return TryEncode(Kind.StopAck, frame.Nonce, null, out stopAck);
            }
            if (!Observe(peer, now) || _outstanding == null || frame.Nonce != _outstanding || !AcceptReply(frame, now))
            {
                Close();
                return false;
            }
            _outstanding = null;
            return true;
        }

        private bool AcceptReply(Frame frame, long now)
        {
            switch (_sent)
            {
                case Kind.Hello when frame.Type == Kind.HelloAck:
                    State = Phase.NeedVisible;
                    return true;
                case Kind.Prepare when frame.Type == Kind.PrepareAck:
                    State = Phase.Preparing;
                    return true;
                case Kind.Begin when frame.Type == Kind.Begun:
                    State = Phase.Active;
                    return true;
                case Kind.Check:
                    if (!AcceptCheck(frame, now)) return false;
                    // The CHECK reply is valid only through the deadline established when it was sent.
                    _visibleUntil = _replyBy;
                    return true;
                default:
                    return false;
            }
        }

        private bool AcceptCheck(Frame frame, long now)
        {
            if (State == Phase.Preparing && frame.Type == Kind.Pending) return true;
            if ((State == Phase.Preparing || State == Phase.Prepared) && frame.Type == Kind.Prepared)
            {
                if (State == Phase.Prepared) return Kx == frame.Fields[0] && Sign == frame.Fields[1];
                Kx = frame.Fields[0];
                Sign = frame.Fields[1];
                _preparedAt = now;
                State = Phase.Prepared;
                return true;
            }
            if (frame.Type != Kind.Visible || (State != Phase.NeedVisible && State != Phase.Ready && State != Phase.Active))
                return false;
            if (State == Phase.NeedVisible) State = Phase.Ready;
            return true;
        }

        internal void Close()
        {
            _outstanding = null;
            Kx = Sign = null;
            State = Phase.Stopped;
        }

        private static long Horizon(long now)
            => now > long.MaxValue - VisibilityMilliseconds ? long.MaxValue : now + VisibilityMilliseconds;

        internal static bool TryEncode(Kind kind, string nonce, string payload, out byte[] wire)
        {
            wire = null;
            var index = (int)kind;
            if (index < 0 || index >= Names.Length || !ValidNonce(nonce)
                || (payload != null && payload.Length > MaximumFrame)) return false;
            var line = Channel + " " + Names[index] + " " + nonce + (string.IsNullOrEmpty(payload) ? "" : " " + payload) + "\n";
            foreach (var c in line)
                if (c > 126) return false;
            var candidate = Encoding.ASCII.GetBytes(line);
            if (!TryDecode(candidate, out _)) return false;
            wire = candidate;
            return true;
        }

        internal static bool TryDecode(byte[] wire, out Frame frame)
        {
            frame = default;
            if (wire == null || wire.Length < Channel.Length + 36 || wire.Length > MaximumFrame || wire[wire.Length - 1] != (byte)'\n')
                return false;
            for (var i = 0; i < wire.Length - 1; i++)
                if (wire[i] < 32 || wire[i] > 126) return false;
            var tokens = Encoding.ASCII.GetString(wire, 0, wire.Length - 1).Split(' ');
            if (tokens.Length < 3 || tokens[0] != Channel || !ValidNonce(tokens[2])) return false;
            var index = Array.IndexOf(Names, tokens[1]);
            if (index < 0) return false;
            var kind = (Kind)index;
            var count = kind == Kind.Begin ? 10 : kind == Kind.Prepared ? 2 : kind == Kind.Prepare && tokens.Length != 3 ? 6 : 0;
            if (tokens.Length != count + 3) return false;
            var fields = new string[count];
            Array.Copy(tokens, 3, fields, 0, count);
            if (kind == Kind.Prepare && count != 0 && (fields[0] != "SUPPORT_V1" || !ValidNonce(fields[1])
                || !TryReadHardExpiry(fields[2], out _) || (fields[3] != "admin" && fields[3] != "tech")
                || fields[4] != "screen_and_control" || !TryReadHardExpiry(fields[5], out var expires)
                || expires > 253402300799000L)) return false;
            if (kind == Kind.Prepared && !FronteraTunnelWire.Distinct32(fields[0], fields[1])) return false;
            if (kind == Kind.Begin && !ValidateBegin(fields)) return false;
            frame = new Frame(kind, tokens[2], fields);
            return true;
        }

        private static bool ValidateBegin(string[] f)
        {
            if (f[0] != "HOST" || !ValidNonce(f[1]) || !FronteraTunnelWire.TryBase64Url(f[2], 16, out _)
                || !FronteraTunnelWire.TryBase64Url(f[3], 32, out _) || !FronteraTunnelWire.TryBase64Url(f[4], 32, out _)
                || !TryReadHardExpiry(f[5], out _) || !FronteraTunnelWire.Distinct32(f[8], f[9])
                || !FronteraTunnelWire.TryEndpoint(f[6], "https://", out var viewerHost, out var viewerPort)
                || !FronteraTunnelWire.TryEndpoint(f[7], "wss://", out var socketHost, out var socketPort)) return false;
            return viewerHost == "127.0.0.1" || socketHost == "127.0.0.1" ? viewerPort != socketPort : viewerHost != socketHost;
        }

        private static bool TryReadHardExpiry(string value, out long expiry)
            => long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out expiry)
                && expiry > 0 && value == expiry.ToString(CultureInfo.InvariantCulture);

        private static bool ValidNonce(string value)
            => FronteraTunnelProof.TryHex(value, 16, out var bytes) && FronteraTunnelProof.Nonzero(bytes);
    }
}
