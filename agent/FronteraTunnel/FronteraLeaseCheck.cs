using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Wire = EightWest.Agent.FronteraTunnelWire;

namespace EightWest.Agent
{
    // Checks for itself what a grant from the media peer rests on. The peer faces the network, so its word is not enough: both
    // leases have to carry the relay authority's own signature, for exactly this connection and these keys. One attempt, one
    // thread.
    internal sealed class FronteraLeaseCheck
    {
        // The longest that the authority signs a lease for. A session that follows the Windows screen has to outlive a line that is
        // silent for a few seconds. Any other keeps what it always had.
        internal static long Maximum(bool console) => console ? FronteraConsoleTiming.LeaseMs : 3000;
        // Both sides renew every 260 ms at most, for at most thirty minutes. Each grant has two leases.
        private const int MaximumNonces = 2 * (30 * 60 * 1000 / 250);

        private readonly Foreground.BeginData _begin;
        private readonly string _exchangeKey, _signingKey;
        private readonly byte[] _authority;
        private readonly IFronteraStopSignatureVerifier _verifier;
        private readonly HashSet<string> _nonces = new HashSet<string>(StringComparer.Ordinal);
        private readonly bool _console;
        private readonly long _maximum;
        private string _digest;
        private byte[] _digestBytes, _viewerSign;
        private long _sequence, _host, _viewer;

        /// <param name="console">The session follows the Windows screen, and the manifest has to say so. For any other it must not.</param>
        internal FronteraLeaseCheck(Foreground.BeginData begin, string exchangeKey, string signingKey, IFronteraStopSignatureVerifier verifier, bool console = false)
        {
            _console = console;
            _maximum = Maximum(console);
            _begin = begin ?? throw new ArgumentNullException(nameof(begin));
            _exchangeKey = exchangeKey;
            _signingKey = signingKey;
            _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
            if (!Wire.TryBase64Url(begin.Authority, 32, out _authority)) throw new ArgumentException("Invalid authority key.", nameof(begin));
        }

        // Once, before any grant.
        internal bool TryManifest(string envelope)
        {
            if (_digest != null || !TryOpen(envelope, out var fields, out var body)
                || !FronteraStopEvidence.IsManifest(fields, _console)
                || !Equals(fields["type"], "frontera-manifest-v2") || !Equals(fields["purpose"], "staff") || !Equals(fields["sid"], _begin.Session)
                || !Equals(fields["binding"], _begin.Binding) || !Equals(fields["viewerOrigin"], _begin.ViewerOrigin) || !Equals(fields["hostOrigin"], Wire.HostOrigin)
                || !Equals(fields["hostKx"], _exchangeKey) || !Equals(fields["hostSign"], _signingKey) || !Equals(fields["hardExpiryMs"], _begin.HardExpiryUnixMilliseconds)) return false;
            var keys = new[] { _begin.Authority, _exchangeKey, _signingKey, fields["viewerKx"] as string, fields["viewerSign"] as string };
            if (keys.Any(key => !Wire.TryBase64Url(key, 32, out _)) || keys.Distinct(StringComparer.Ordinal).Count() != keys.Length) return false;
            if (!Wire.TryBase64Url((string)fields["viewerSign"], 32, out _viewerSign)) return false;
            _digestBytes = Proof.Hash(body);
            _digest = Wire.Base64Url(_digestBytes);
            return true;
        }

        // Who the technician is on this connection: the manifest that the relay's authority has signed, and the open key in it that the
        // technician's browser signs with. Both null before that was checked here.
        internal byte[] ManifestDigest => (byte[])_digestBytes?.Clone();
        internal byte[] ViewerSign => _digestBytes == null ? null : (byte[])_viewerSign.Clone();

        // Grants count from one without gaps, and each one needs newer leases from both sides. Returns how much longer it really
        // lasts: never beyond what either lease was signed for, nor beyond the peer's own two cutoffs, however long it was on its way.
        internal bool TryGrant(FronteraControlMessage grant, long unix, ulong shared, out long left)
        {
            left = 0;
            if (_digest == null || grant.Sequence != (ulong)_sequence + 1 || !TryLease(grant.Envelope, "host", _host, unix, out var host, out var hostLeft)
                || !TryLease(grant.Other, "viewer", _viewer, unix, out var viewer, out var viewerLeft)) return false;
            var reported = grant.Until > shared ? (long)Math.Min((grant.Until - shared) / 1000, (ulong)_maximum) : 0;
            left = Math.Min(Math.Min(reported, Math.Min((long)grant.Wall, long.MaxValue) - unix), Math.Min(hostLeft, viewerLeft));
            if (left <= 0) return false;
            _sequence++;
            _host = host;
            _viewer = viewer;
            return true;
        }

        // The word for the end that the authority has signed for exactly this connection, or null. It is for the log only. Whether a
        // Stop was clean is judged elsewhere.
        internal string Terminal(string envelope)
        {
            if (_console)
            {
                // Log only an authenticated reason. A successful verdict is reported
                // exclusively by the independent two-receipt result collector.
                if (_digest == null || envelope == null || !FronteraStopEvidenceFrame.DirectWire(Encoding.ASCII.GetBytes(envelope),
                    FronteraDirectContract.Op.Ended, out var data)) return null;
                var end = FronteraDirectContract.DecodeScoped(data, FronteraDirectContract.Sender.Authority,
                    FronteraDirectContract.Lane.Control, _digestBytes, 0, 0, 0);
                if (end?.Code != FronteraDirectContract.Op.Ended) return null;
                try
                {
                    if (!_verifier.VerifyEd25519(_authority, data.Take(data.Length - 64).ToArray(), end.Signature)) return null;
                }
                catch (Exception) { return null; } // Logging must never prevent forwarding the original evidence.
                return new[] { "", "stop_evidence", "stop_unconfirmed", "join_timeout", "progress_timeout", "lease_expired", "hard_expiry", "lane_dropped" }[end.Reason];
            }
            return _digest != null && TryOpen(envelope, out var fields, out _) && Wire.Exact(fields, "type", "digest", "reason", "confirmed", "endedMs")
                && Equals(fields["type"], "frontera-ended-v2") && Equals(fields["digest"], _digest) ? fields["reason"] as string : null;
        }

        private bool TryLease(string envelope, string role,
 long after, long unix, out long sequence, out long left)
        {
            sequence = left = 0;
            if (!TryOpen(envelope, out var fields, out _) || !Wire.Exact(fields, "type", "digest", "role", "seq", "nonce", "ttlMs", "expiresMs")
                || !Equals(fields["type"], "frontera-lease-v2") || !Equals(fields["digest"], _digest) || !Equals(fields["role"], role)
                || !(fields["seq"] is long number) || number <= after || !(fields["ttlMs"] is long life) || life < 1 || life > _maximum
                || !(fields["expiresMs"] is long expires) || expires <= unix || expires > _begin.HardExpiryUnixMilliseconds
                || !(fields["nonce"] is string nonce) || !Wire.TryBase64Url(nonce, 32, out _) || _nonces.Count >= MaximumNonces || !_nonces.Add(nonce)) return false;
            sequence = number;
            left = Math.Min(life, expires - unix);
            return true;
        }

        private bool TryOpen(string envelope, out Dictionary<string, object> fields, out byte[] body)
        {
            fields = null;
            body = null;
            return envelope != null && FronteraStopEvidence.TrySignedObject(_verifier, _authority, Encoding.ASCII.GetBytes(envelope), out fields, out body);
        }
    }
}
