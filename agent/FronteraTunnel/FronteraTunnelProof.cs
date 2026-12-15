using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace EightWest.Agent
{
    internal sealed class FronteraTunnelProof : IDisposable
    {
        private const int StaffOffset = 34;
        private const int FingerprintOffset = StaffOffset + 5 * 8;
        private const int SessionOffset = FingerprintOffset + 32;
        private const int NonceOffset = SessionOffset + 16;
        private const int ChallengeBytes = NonceOffset + 32;
        private const long RegisterWindow = 12_000;
        private const long HardWindow = 30 * 60 * 1000;
        private const int RenewalInterval = 20_000;
        internal const int MaxRunRenewals = (int)(HardWindow / RenewalInterval);
        internal const int FullRunProofs = 2 + MaxRunRenewals;
        private const int MaxConsumedProofs = 4096;
        private static readonly byte[] DeviceDomain = Encoding.ASCII.GetBytes("frontera-managed-device-proof-v1\0");
        private static readonly byte[] ScopeDomain = Encoding.ASCII.GetBytes("frontera-staff-scope-v2\0");
        private static readonly byte[] RegistrationDomain = Encoding.ASCII.GetBytes("frontera-staff-host-registration-v2\0");
        private static readonly byte[] CngPublicP256Header = { (byte)'E', (byte)'C', (byte)'S', (byte)'1', 32, 0, 0, 0 };

        private readonly object _gate = new object();
        private readonly Dictionary<string, object> _consumed = new Dictionary<string, object>(StringComparer.Ordinal);
        private readonly object _issuedHere = new object();
        private readonly FronteraTunnelWire _wire;
        private readonly Func<long> _unixMilliseconds;
        private readonly byte[] _fingerprint;
        private readonly int _proofLimit;
        private Launch _activeLaunch;
        private int _activeRenewals;
        private ECDsaCng _signer;

        internal string PublicKey { get; }

        internal FronteraTunnelProof(FronteraTunnelWire wire, Func<long> unixMilliseconds = null, int proofLimit = MaxConsumedProofs)
        {
            _wire = wire ?? throw new ArgumentNullException(nameof(wire));
            _unixMilliseconds = unixMilliseconds ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            if (proofLimit < FullRunProofs || proofLimit > MaxConsumedProofs)
                throw new ArgumentOutOfRangeException(nameof(proofLimit));
            _proofLimit = proofLimit;
            using (var key = CngKey.Create(CngAlgorithm.ECDsaP256, null, new CngKeyCreationParameters
            {
                ExportPolicy = CngExportPolicies.None,
                KeyUsage = CngKeyUsages.Signing,
            }))
            {
                if (!key.IsEphemeral || key.ExportPolicy != CngExportPolicies.None)
                    throw new CryptographicException("P-256 signer must be ephemeral and nonexportable.");
                var publicBlob = key.Export(CngKeyBlobFormat.EccPublicBlob);
                if (publicBlob.Length != 72 || !Equal(publicBlob, 0, CngPublicP256Header))
                    throw new CryptographicException("Unexpected P-256 public key format.");
                var sec1 = new byte[65];
                sec1[0] = 4;
                Buffer.BlockCopy(publicBlob, 8, sec1, 1, 64);
                PublicKey = Hex(sec1);
                _fingerprint = Hash(sec1);
                _wire.BindPublicKey(PublicKey);
                _signer = new ECDsaCng(key);
            }
        }

        internal bool TryReadLaunch(Dictionary<string, object> reply, out Launch launch)
        {
            launch = null;
            if (reply == null || !_wire.IsCurrent()
                || !FronteraTunnelWire.HasState(reply, "launch", "protocol", "state", "attempt", "user_id", "role", "challenge")
                || !TryHex(reply["attempt"] as string, 16, out var attempt) || !Nonzero(attempt)
                || !(reply["user_id"] is long staff) || staff <= 0 || RoleCode(reply["role"] as string) == 0
                || !TryReadChallenge(reply["challenge"] as string, 1, staff, _wire.Offer, _fingerprint, new byte[16],
                    out var challenge)) return false;

            lock (_gate)
            {
                if (!CanBeginLaunch()) return false;
                launch = new Launch(_issuedHere, reply["attempt"] as string, reply["role"] as string, challenge);
                return true;
            }
        }

        internal bool TrySignLaunch(Launch launch, out string signature)
        {
            signature = null;
            lock (_gate)
            {
                if (launch?.IssuedBy(_issuedHere) != true || !CanBeginLaunch()
                    || !TrySignOnce(launch.ProofId, launch, launch.Challenge, _wire.IsCurrent, out signature)) return false;
                _activeLaunch = launch;
                _activeRenewals = 0;
                return true;
            }
        }

        // The run owner calls this after its attempt ends, including Stop and abandoned attempts.
        // The entire allowance is checked before another idle poll can advertise this key.
        internal bool FinishRun(Launch launch)
        {
            lock (_gate)
            {
                if (launch == null || !ReferenceEquals(launch, _activeLaunch)) return false;
                _activeLaunch = null;
                CanBeginLaunch();
                return true;
            }
        }

        internal static bool HasFullRunCapacity(int consumed, int limit)
            => consumed >= 0 && limit >= FullRunProofs && consumed <= limit - FullRunProofs;

        private bool CanBeginLaunch()
        {
            if (_signer == null || _activeLaunch != null || !_wire.IsCurrent()) return false;
            if (HasFullRunCapacity(_consumed.Count, _proofLimit)) return true;
            _wire.Retire(FronteraTunnelRetirement.ProofCapacityExhausted);
            return false;
        }

        internal bool TryReadRegistration(Dictionary<string, object> reply, Launch launch, out Registration registration)
        {
            registration = null;
            var unix = _unixMilliseconds();
            var receivedAt = _wire.ElapsedMilliseconds;
            if (launch?.IssuedBy(_issuedHere) != true || !WasConsumed(launch, launch.ProofId, launch) || reply == null || !_wire.IsCurrent()
                || !FronteraTunnelWire.HasState(reply, "register_required", "protocol", "state", "attempt", "session", "registration")
                || !Equals(reply["attempt"], launch.Attempt)
                || !FronteraTunnelWire.TryBase64Url(reply["session"] as string, 16, out var sid)
                || !(reply["registration"] is Dictionary<string, object> fields)
                || !FronteraTunnelWire.Exact(fields, "binding", "nonce", "registerByMs", "authorityPublicKey", "hardExpiryMs",
                    "viewerOrigin", "hostOrigin", "hostSocketTarget")
                || !FronteraTunnelWire.TryBase64Url(fields["binding"] as string, 32, out var binding)
                || Equal(binding, 0, _fingerprint) || !FronteraTunnelWire.TryBase64Url(fields["nonce"] as string, 32, out _)
                || !FronteraTunnelWire.TryBase64Url(fields["authorityPublicKey"] as string, 32, out var authority)
                || !(fields["registerByMs"] is long registerBy) || !(fields["hardExpiryMs"] is long hard)
                || !Future(unix, registerBy, RegisterWindow) || !Future(unix, hard, HardWindow) || registerBy > hard
                || !Equals(fields["viewerOrigin"], _wire.Offer.Origin)
                || !Equals(fields["hostOrigin"], FronteraTunnelWire.HostOrigin)
                || !ValidSocketTarget(_wire.Offer.Origin, fields["hostSocketTarget"] as string)) return false;

            TryHex(launch.Attempt, 16, out var attempt);
            var target = (string)fields["hostSocketTarget"];
            var expected = BuildScopeBinding(launch.Challenge, RoleCode(launch.Role), attempt, sid, authority, hard,
                _wire.Offer.Origin, FronteraTunnelWire.HostOrigin, target);
            if (!Equal(binding, 0, expected)) return false;

            var accepted = new Registration(_issuedHere, launch, (string)reply["session"], (string)fields["binding"], (string)fields["nonce"],
                (string)fields["authorityPublicKey"], target, unix, receivedAt, registerBy, hard);
            lock (_gate)
            {
                if (!ReferenceEquals(launch, _activeLaunch) || !IsCurrent(accepted, registerBy)
                    || !launch.TryAcceptRegistration()) return false;
                registration = accepted;
                return true;
            }
        }

        internal bool TrySignRegistration(Registration registration, string kx, string sign, out string signature)
        {
            signature = null;
            if (registration?.IssuedBy(_issuedHere) != true || !FronteraTunnelWire.Distinct32(kx, sign)
                || kx == registration.AuthorityPublicKey || sign == registration.AuthorityPublicKey) return false;
            FronteraTunnelWire.TryBase64Url(registration.Binding, 32, out var binding);
            FronteraTunnelWire.TryBase64Url(registration.Nonce, 32, out var nonce);
            FronteraTunnelWire.TryBase64Url(kx, 32, out var exchange);
            FronteraTunnelWire.TryBase64Url(sign, 32, out var verify);
            bool RegistrationOpen() => IsCurrent(registration, registration.RegisterBy);
            lock (_gate)
                return ReferenceEquals(registration.Launch, _activeLaunch) && TrySignOnce(registration.ProofId, registration,
                    BuildRegistrationTranscript(binding, nonce, registration.RegisterBy, exchange, verify), RegistrationOpen, out signature);
        }

        internal bool TryReadHostBootstrap(Dictionary<string, object> reply, Registration registration, out HostBootstrap bootstrap)
        {
            bootstrap = null;
            if (registration?.IssuedBy(_issuedHere) != true
                || !WasConsumed(registration.Launch, registration.ProofId, registration) || reply == null
                || !IsCurrent(registration, registration.HardExpiry)
                || !FronteraTunnelWire.HasState(reply, "connected", "protocol", "state", "bootstrap")
                || !(reply["bootstrap"] is Dictionary<string, object> fields)
                || !FronteraTunnelWire.Exact(fields, "role", "sid", "binding", "purpose", "viewerOrigin", "hostOrigin",
                    "sourceOrigin", "socketTarget", "authorityPublicKey", "hardExpiryMs", "tickets")
                || !Equals(fields["role"], "host") || !Equals(fields["sid"], registration.Session)
                || !Equals(fields["binding"], registration.Binding) || !Equals(fields["purpose"], "staff")
                || !Equals(fields["viewerOrigin"], _wire.Offer.Origin) || !Equals(fields["hostOrigin"], FronteraTunnelWire.HostOrigin)
                || !Equals(fields["sourceOrigin"], FronteraTunnelWire.HostOrigin)
                || !Equals(fields["socketTarget"], registration.SocketTarget)
                || !Equals(fields["authorityPublicKey"], registration.AuthorityPublicKey)
                || !Equals(fields["hardExpiryMs"], registration.HardExpiry)
                || !(fields["tickets"] is Dictionary<string, object> tickets)
                || !FronteraTunnelWire.Exact(tickets, "control", "media")
                || !FronteraTunnelWire.Distinct32(tickets["control"] as string, tickets["media"] as string)) return false;

            var accepted = new HostBootstrap(_issuedHere, registration, (string)tickets["control"], (string)tickets["media"]);
            lock (_gate)
            {
                if (!ReferenceEquals(registration.Launch, _activeLaunch) || !IsCurrent(registration, registration.HardExpiry)
                    || !registration.TryAcceptBootstrap()) return false;
                bootstrap = accepted;
                return true;
            }
        }

        internal bool TrySignRenewal(Dictionary<string, object> reply, HostBootstrap bootstrap, out string signature)
        {
            signature = null;
            var registration = bootstrap?.Registration;
            if (bootstrap?.IssuedBy(_issuedHere) != true || reply == null
                || !FronteraTunnelWire.HasState(reply, "renewal", "protocol", "state", "challenge")
                || !FronteraTunnelWire.TryBase64Url(registration.Session, 16, out var session)
                || !TryReadChallenge(reply["challenge"] as string, 2, registration.Launch.Staff, _wire.Offer, _fingerprint, session,
                    out var challenge) || !Equal(challenge, StaffOffset, registration.Launch.Identity)) return false;
            bool RenewalOpen() => IsCurrent(registration, registration.HardExpiry);
            var proofId = "renewal:" + Hex(Hash(challenge));
            lock (_gate)
            {
                if (!ReferenceEquals(registration.Launch, _activeLaunch) || !RenewalOpen() || _consumed.ContainsKey(proofId))
                    return false;
                if (_activeRenewals >= MaxRunRenewals)
                {
                    _wire.Retire(FronteraTunnelRetirement.ProofCapacityExhausted);
                    return false;
                }
                _activeRenewals++;
                return TrySignOnce(proofId, registration, challenge, RenewalOpen, out signature);
            }
        }

        internal static bool TryReadChallenge(string hex, byte operation, long staff, FronteraTunnelOffer offer,
            byte[] fingerprint, byte[] session, out byte[] challenge)
        {
            challenge = null;
            if (!TryHex(hex, ChallengeBytes, out var bytes) || !Equal(bytes, 0, DeviceDomain)
                || (operation != 1 && operation != 2) || bytes[DeviceDomain.Length] != operation
                || staff <= 0 || ReadUInt64(bytes, StaffOffset) != (ulong)staff
                || fingerprint.Length != 32 || !Equal(bytes, FingerprintOffset, fingerprint)
                || session.Length != 16 || (operation == 2) != Nonzero(session) || !Equal(bytes, SessionOffset, session)
                || !Nonzero(bytes, NonceOffset, 32)) return false;

            var tenant = (long)ReadUInt64(bytes, StaffOffset + 8);
            var client = (long)ReadUInt64(bytes, StaffOffset + 16);
            var agent = (long)ReadUInt64(bytes, StaffOffset + 24);
            var generation = (long)ReadUInt64(bytes, StaffOffset + 32);
            if (!offer.MatchesGeneration(tenant, client, agent, generation)) return false;
            challenge = bytes;
            return true;
        }

        internal static byte[] BuildScopeBinding(byte[] launch, byte role, byte[] attempt, byte[] session,
            byte[] authority, long hard, string viewerOrigin, string hostOrigin, string socketTarget)
        {
            using (var bytes = new MemoryStream())
            {
                Write(bytes, ScopeDomain);
                bytes.Write(launch, StaffOffset, 5 * 8);
                bytes.WriteByte(role);
                bytes.Write(launch, FingerprintOffset, 32);
                Write(bytes, attempt);
                Write(bytes, session);
                bytes.Write(launch, NonceOffset, 32);
                Write(bytes, authority);
                WriteUInt64(bytes, (ulong)hard);
                WriteTarget(bytes, viewerOrigin);
                WriteTarget(bytes, hostOrigin);
                WriteTarget(bytes, socketTarget);
                return Hash(bytes.ToArray());
            }
        }

        internal static byte[] BuildRegistrationTranscript(byte[] binding, byte[] nonce, long deadline, byte[] kx, byte[] sign)
        {
            using (var bytes = new MemoryStream())
            {
                Write(bytes, RegistrationDomain);
                Write(bytes, binding);
                Write(bytes, nonce);
                WriteUInt64(bytes, (ulong)deadline);
                Write(bytes, kx);
                Write(bytes, sign);
                return bytes.ToArray();
            }
        }

        private static void WriteTarget(Stream stream, string target)
        {
            var bytes = Encoding.ASCII.GetBytes(target);
            stream.WriteByte((byte)(bytes.Length >> 8));
            stream.WriteByte((byte)bytes.Length);
            Write(stream, bytes);
        }

        private static void WriteUInt64(Stream stream, ulong number)
        {
            for (var shift = 56; shift >= 0; shift -= 8) stream.WriteByte((byte)(number >> shift));
        }

        private static void Write(Stream stream, byte[] bytes) => stream.Write(bytes, 0, bytes.Length);

        private bool WasConsumed(Launch launch, string proofId, object context)
        {
            lock (_gate)
                return _signer != null && ReferenceEquals(launch, _activeLaunch)
                    && _consumed.TryGetValue(proofId, out var consumed) && ReferenceEquals(consumed, context);
        }

        // The caller holds _gate across the current-run and replay checks.
        private bool TrySignOnce(string proofId, object context, byte[] bytes, Func<bool> open, out string signature)
        {
            signature = null;
            if (_signer == null || !open() || _consumed.ContainsKey(proofId)) return false;
            if (_consumed.Count >= _proofLimit)
            {
                _wire.Retire(FronteraTunnelRetirement.ProofCapacityExhausted);
                return false;
            }
            _consumed.Add(proofId, context);
            try
            {
                // Record consumption before signing. An uncertain submit must use a fresh exchange.
                var signed = _signer.SignHash(Hash(bytes));
                if (signed.Length != 64)
                {
                    _wire.Retire(FronteraTunnelRetirement.SigningFailed);
                    return false;
                }
                if (!open()) return false;
                signature = Hex(signed);
                return true;
            }
            catch (CryptographicException)
            {
                _wire.Retire(FronteraTunnelRetirement.SigningFailed);
                return false;
            }
        }

        private bool IsCurrent(Registration registration, long deadline)
        {
            return _wire.IsCurrent() && registration.IsBefore(deadline, _unixMilliseconds(), _wire.ElapsedMilliseconds);
        }

        private static bool Future(long now, long expiry, long bound)
            => now > 0 && expiry > now && expiry - now <= bound;

        private static bool ValidSocketTarget(string viewer, string target)
            => FronteraTunnelWire.TryEndpoint(viewer, "https://", out var viewerHost, out var viewerPort)
                && FronteraTunnelWire.TryEndpoint(target, "wss://", out var targetHost, out var targetPort)
                && ((viewerHost == "127.0.0.1" || targetHost == "127.0.0.1")
                    ? viewerPort != targetPort : viewerHost != targetHost);

        private static byte RoleCode(string role) => role == "admin" ? (byte)1 : role == "tech" ? (byte)2 : (byte)0;

        internal static ulong ReadUInt64(byte[] bytes, int offset)
        {
            ulong number = 0;
            for (var i = 0; i < 8; i++) number = (number << 8) | bytes[offset + i];
            return number;
        }

        internal static bool TryHex(string hex, int length, out byte[] bytes)
        {
            bytes = null;
            if (hex == null || hex.Length != 2 * length) return false;
            var result = new byte[length];
            for (var i = 0; i < length; i++)
            {
                var upper = Nibble(hex[2 * i]);
                var lower = Nibble(hex[2 * i + 1]);
                if (upper < 0 || lower < 0) return false;
                result[i] = (byte)((upper << 4) | lower);
            }
            bytes = result;
            return true;
        }

        internal static bool IsSec1P256(string value)
        {
            if (!TryHex(value, 65, out var point) || point[0] != 4) return false;
            var blob = new byte[72];
            Buffer.BlockCopy(CngPublicP256Header, 0, blob, 0, CngPublicP256Header.Length);
            Buffer.BlockCopy(point, 1, blob, 8, 64);
            try
            {
                using (var key = CngKey.Import(blob, CngKeyBlobFormat.EccPublicBlob))
                    return key.KeySize == 256;
            }
            catch (CryptographicException) { return false; }
        }

        private static int Nibble(char c) => c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        internal static string Hex(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();

        internal static byte[] Hash(byte[] bytes)
        {
            using (var sha = SHA256.Create()) return sha.ComputeHash(bytes);
        }

        internal static bool Nonzero(byte[] bytes) => Nonzero(bytes, 0, bytes.Length);

        internal static bool Nonzero(byte[] bytes, int offset, int length)
        {
            var any = 0;
            for (var i = 0; i < length; i++) any |= bytes[offset + i];
            return any != 0;
        }

        private static bool Equal(byte[] bytes, int offset, byte[] expected)
        {
            var differences = 0;
            for (var i = 0; i < expected.Length; i++) differences |= bytes[offset + i] ^ expected[i];
            return differences == 0;
        }

        public void Dispose()
        {
            _wire.Retire(FronteraTunnelRetirement.Disposed);
            lock (_gate)
            {
                _signer?.Dispose();
                _signer = null;
                _consumed.Clear();
                _activeLaunch = null;
            }
            _wire.ProofDisposed();
        }

        internal sealed class Launch
        {
            private readonly object _issuer;
            private int _acceptedRegistration;
            internal string Attempt { get; }
            internal string Role { get; }
            internal long Staff { get; }
            internal string ProofId { get; }
            private readonly byte[] _challenge;
            internal byte[] Challenge => (byte[])_challenge.Clone();
            internal byte[] Identity
            {
                get
                {
                    var identity = new byte[5 * 8];
                    Buffer.BlockCopy(_challenge, StaffOffset, identity, 0, identity.Length);
                    return identity;
                }
            }

            internal Launch(object issuer, string attempt, string role, byte[] challenge)
            {
                _issuer = issuer;
                Attempt = attempt;
                Role = role;
                _challenge = (byte[])challenge.Clone();
                Staff = (long)ReadUInt64(_challenge, StaffOffset);
                ProofId = "launch:" + Hex(Hash(_challenge));
            }

            internal bool IssuedBy(object issuer) => ReferenceEquals(_issuer, issuer);

            internal bool TryAcceptRegistration() => Interlocked.Exchange(ref _acceptedRegistration, 1) == 0;
        }

        internal sealed class Registration
        {
            private readonly object _issuer;
            private readonly object _clockGate = new object();
            private int _acceptedBootstrap;
            private long _latestUnix;
            private long _latestElapsed;
            private bool _badClock;
            internal Launch Launch { get; }
            internal string Session { get; }
            internal string Binding { get; }
            internal string Nonce { get; }
            internal string AuthorityPublicKey { get; }
            internal string SocketTarget { get; }
            internal long RegisterBy { get; }
            internal long HardExpiry { get; }
            internal string ProofId => "registration:" + Launch.Attempt;

            internal Registration(object issuer, Launch launch, string session, string binding, string nonce, string authorityPublicKey,
                string socketTarget, long receivedUnix, long receivedAt, long registerBy, long hardExpiry)
            {
                _issuer = issuer;
                Launch = launch;
                Session = session;
                Binding = binding;
                Nonce = nonce;
                AuthorityPublicKey = authorityPublicKey;
                SocketTarget = socketTarget;
                _latestUnix = receivedUnix;
                _latestElapsed = receivedAt;
                RegisterBy = registerBy;
                HardExpiry = hardExpiry;
            }

            internal bool IssuedBy(object issuer) => ReferenceEquals(_issuer, issuer);

            internal bool TryAcceptBootstrap() => Interlocked.Exchange(ref _acceptedBootstrap, 1) == 0;

            internal bool IsBefore(long deadline, long wall, long elapsed)
            {
                lock (_clockGate)
                {
                    if (_badClock || elapsed < _latestElapsed || wall <= 0)
                    {
                        _badClock = true;
                        return false;
                    }
                    var delta = elapsed - _latestElapsed;
                    var projected = _latestUnix > long.MaxValue - delta ? long.MaxValue : _latestUnix + delta;
                    _latestUnix = Math.Max(wall, projected);
                    _latestElapsed = elapsed;
                    return _latestUnix < deadline;
                }
            }
        }

        internal sealed class HostBootstrap
        {
            private readonly object _issuer;
            internal Registration Registration { get; }
            internal string ControlTicket { get; }
            internal string MediaTicket { get; }

            internal HostBootstrap(object issuer, Registration registration, string controlTicket, string mediaTicket)
            {
                _issuer = issuer;
                Registration = registration;
                ControlTicket = controlTicket;
                MediaTicket = mediaTicket;
            }

            internal bool IssuedBy(object issuer) => ReferenceEquals(_issuer, issuer);
        }
    }
}
