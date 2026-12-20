using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Wire = EightWest.Agent.FronteraTunnelWire;
using D = EightWest.Agent.FronteraDirectContract;

namespace EightWest.Agent
{
    // Implementations are trusted in-process cryptographic providers for Ed25519 over the exact body.
    // Transport flags, registration status and local acknowledgments are outside this interface.
    internal interface IFronteraStopSignatureVerifier
    {
        bool VerifyEd25519(byte[] publicKey, byte[] body, byte[] signature);
    }

    internal enum FronteraStopOutcome { Confirmed, Unconfirmed }

    internal sealed class FronteraSignedEnded
    {
        internal readonly FronteraStopProofIdentity Identity;
        internal readonly FronteraStopOutcome Outcome;
        internal readonly long EndedUnix;

        internal FronteraSignedEnded(FronteraStopProofIdentity identity, FronteraStopOutcome outcome, long endedUnix)
        { Identity = identity; Outcome = outcome; EndedUnix = endedUnix; }
    }

    internal sealed class FronteraSignedStop
    {
        internal readonly FronteraStopProofIdentity Identity;
        internal readonly string Challenge;
        internal readonly long DeadlineUnix, Until;

        internal FronteraSignedStop(FronteraStopProofIdentity identity, string challenge, long deadlineUnix, long until)
        { Identity = identity; Challenge = challenge; DeadlineUnix = deadlineUnix; Until = until; }
    }

    // One in-memory collector for a run whose local revocation has begun. Local teardown proceeds
    // independently. The authority's signed Stop command and signed terminal outcome are separate evidence.
    internal sealed class FronteraStopEvidence
    {
        internal const int MaxEnvelopeBytes = Wire.MaxBytes;
        private const int StopBudget = FronteraStopLimits.Confirm, UnconfirmedBudget = FronteraStopLimits.Observe;
        private readonly object _gate = new object();
        private readonly FronteraStopProofScope _scope;
        private readonly IFronteraStopSignatureVerifier _verifier;
        private readonly Func<FronteraTunnelRunTime> _readTime;
        private readonly FronteraTunnelRunClock _clock = new FronteraTunnelRunClock();
        private readonly long _stopUntil, _observeUntil;
        private FronteraSignedStop _stop;
        private FronteraSignedEnded _ended;
        private byte[] _manifest, _directNotice;
        private readonly FronteraTunnelRunTime _first;
        private bool _contradiction;
        private bool _clockClosed, _checkingStop, _checkingEnded, _recordedStop;

        internal FronteraStopEvidence(FronteraStopProofScope scope, IFronteraStopSignatureVerifier verifier,
            FronteraTunnelRunTime stoppedAt, Func<FronteraTunnelRunTime> readTime)
        {
            _scope = scope ?? throw new ArgumentNullException(nameof(scope));
            _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
            _readTime = readTime ?? throw new ArgumentNullException(nameof(readTime));
            if (stoppedAt.Elapsed < scope.BeginElapsed || stoppedAt.Unix < scope.BeginUnix
                || stoppedAt.Unix > FronteraStopProofScope.MaxUnix || !_clock.Read(stoppedAt))
                throw new ArgumentOutOfRangeException(nameof(stoppedAt));
            _first = stoppedAt;
            _stopUntil = Math.Min(FronteraTunnelRunClock.Add(stoppedAt.Elapsed, StopBudget), scope.HardUntil);
            _observeUntil = Math.Min(FronteraTunnelRunClock.Add(stoppedAt.Elapsed, UnconfirmedBudget), scope.HardUntil);
        }

        internal FronteraSignedStop VerifyStop(FronteraStopProofIdentity source, byte[] manifest, byte[] notice,
            CancellationToken cancellation)
        {
            lock (_gate)
            {
                if (_stop != null || _ended != null || _checkingStop || !CanObserve(source, manifest, notice, cancellation)
                    || _clock.Now >= _stopUntil) return null;
                _checkingStop = true;
            }
            try
            {
                var manifestSnapshot = (byte[])manifest.Clone();
                if (_scope.Direct) return DirectStop(manifestSnapshot, (byte[])notice.Clone(), cancellation);
                if (!TryManifest(manifestSnapshot, out var digest) || !TrySignedObject((byte[])notice.Clone(), out var fields)
                    || !Wire.Exact(fields, "type", "digest", "challenge", "deadlineMs")
                    || !Equals(fields["type"], "frontera-stop-v2") || !Equals(fields["digest"], digest)
                    || !Wire.TryBase64Url(fields["challenge"] as string, 32, out _)
                    || !Timestamp(fields["deadlineMs"], out var deadline)) return null;
                lock (_gate)
                {
                    if (_ended != null || !ReadTime(cancellation) || _clock.Now >= _stopUntil || _clock.Unix >= deadline) return null;
                    _manifest = manifestSnapshot;
                    return _stop = new FronteraSignedStop(_scope.Identity, (string)fields["challenge"], deadline,
                        Math.Min(_stopUntil, _clock.Project(deadline)));
                }
            }
            finally { lock (_gate) _checkingStop = false; }
        }

        // Recheck the authority's command window at the owner handoff. Only VerifyEnded supplies a terminal outcome.
        internal bool TryRecordNotice(FronteraStopProofIdentity source, FronteraSignedStop receipt,
            Func<string, long, bool> record, CancellationToken cancellation)
        {
            if (receipt == null || record == null) return false;
            long cutoff;
            lock (_gate)
            {
                if (!_scope.Identity.Matches(source) || !ReferenceEquals(receipt, _stop) || _recordedStop
                    || !ReadTime(cancellation) || _clock.Now >= receipt.Until || _clock.Unix >= receipt.DeadlineUnix) return false;
                _recordedStop = true;
                cutoff = Math.Min(receipt.Until, _clock.Project(receipt.DeadlineUnix));
            }
            return record(receipt.Identity.Run, cutoff);
        }

        internal FronteraSignedEnded VerifyEnded(FronteraStopProofIdentity source, byte[] manifest, byte[] notice,
            CancellationToken cancellation)
        {
            lock (_gate)
            {
                if (_ended != null || _checkingEnded || !CanObserve(source, manifest, notice, cancellation)) return null;
                _checkingEnded = true;
            }
            try
            {
                var manifestSnapshot = (byte[])manifest.Clone();
                if (_scope.Direct) return DirectEnded(manifestSnapshot, (byte[])notice.Clone(), cancellation);
                if (!TryManifest(manifestSnapshot, out var digest) || !TrySignedObject((byte[])notice.Clone(), out var fields)
                    || !Wire.Exact(fields, "type", "digest", "reason", "confirmed", "endedMs")
                    || !Equals(fields["type"], "frontera-ended-v2") || !Equals(fields["digest"], digest)
                    || !(fields["confirmed"] is bool confirmed) || !Timestamp(fields["endedMs"], out var ended)
                    || ended < _scope.BeginUnix
                    || !Equals(fields["reason"], confirmed ? "stop_confirmed" : "stop_unconfirmed")) return null;
                lock (_gate)
                {
                    if (!ReadTime(cancellation) || ended > _clock.Unix
                        || (_manifest != null && !_manifest.SequenceEqual(manifestSnapshot)) || !EndedWithinBounds(confirmed, ended))
                        return null;
                    return _ended = new FronteraSignedEnded(_scope.Identity,
                        confirmed ? FronteraStopOutcome.Confirmed : FronteraStopOutcome.Unconfirmed, ended);
                }
            }
            finally { lock (_gate) _checkingEnded = false; }
        }

        private bool DirectObject(byte[] manifest, byte[] envelope, D.Op op, out byte[] wire, out D.Record record, out D.Verify verify)
        {
            wire = null;
            record = null;
            verify = null;
            if (manifest.Length > FronteraStopEvidenceFrame.MaxEnvelopeBytes || !TryManifest(manifest, out var digest, out var fields)
                || !Wire.TryBase64Url(digest, 32, out var hash) || !Wire.TryBase64Url(_scope.Authority, 32, out var authority)
                || !Wire.TryBase64Url(_scope.HostSign, 32, out var host) || !Wire.TryBase64Url((string)fields["viewerSign"], 32, out var viewer)
                || !FronteraStopEvidenceFrame.DirectWire(envelope, op, out wire)) return false;
            record = D.DecodeScoped(wire, D.Sender.Authority, D.Lane.Control, hash, 0, 0, 0);
            verify = (role, bytes, signature) =>
            {
                try { return _verifier.VerifyEd25519(role == D.Sender.Host ? host : role == D.Sender.Viewer ? viewer : authority, bytes, signature); }
                catch (CryptographicException) { return false; }
                catch (NotSupportedException) { return false; }
            };
            return record?.Code == op && verify(D.Sender.Authority, wire.Take(wire.Length - 64).ToArray(), record.Signature);
        }

        private FronteraSignedStop DirectStop(byte[] manifest, byte[] envelope, CancellationToken cancellation)
        {
            var valid = DirectObject(manifest, envelope, D.Op.Stop, out var wire, out var r, out _);
            lock (_gate)
            {
                if (!valid || _contradiction || _ended != null || !ReadTime(cancellation) || _clock.Now >= _stopUntil
                    || r.Started + D.ClockSkew < (ulong)_scope.BeginUnix || r.Started > (ulong)_clock.Unix + D.ClockSkew || r.Deadline > (ulong)_scope.HardUnix
                    || (ulong)_clock.Unix >= r.Deadline)
                { _contradiction = true; return null; }
                _manifest = manifest;
                _directNotice = wire;
                return _stop = new FronteraSignedStop(_scope.Identity, Wire.Base64Url(r.Challenge), (long)r.Deadline,
                    Math.Min(_stopUntil, _clock.Project((long)r.Deadline)));
            }
        }

        private FronteraSignedEnded DirectEnded(byte[] manifest, byte[] envelope, CancellationToken cancellation)
        {
            if (!DirectObject(manifest, envelope, D.Op.Ended, out var wire, out var r, out var verify))
            { lock (_gate) _contradiction = true; return null; }
            long now, elapsed;
            lock (_gate)
            {
                // Loss before a bilateral challenge can still carry an authenticated
                // negative for this manifest. It can never satisfy either receipt.
                if (_stop == null && r.Reason != 1 && !_contradiction && !_checkingStop
                    && ReadTime(cancellation) && r.Ended + D.ClockSkew >= (ulong)_scope.BeginUnix && r.Ended <= (ulong)_clock.Unix + D.ClockSkew)
                    return _ended = new FronteraSignedEnded(_scope.Identity, FronteraStopOutcome.Unconfirmed, (long)r.Ended);
                if (_contradiction || _stop == null || !manifest.SequenceEqual(_manifest) || _stop.Challenge != Wire.Base64Url(r.Challenge)
                    || !ReadTime(cancellation) || r.Ended > (ulong)_clock.Unix + D.ClockSkew || r.Ended < D.Decode(_directNotice, D.Sender.Authority).Started)
                { _contradiction = true; return null; }
                now = _clock.Unix;
                elapsed = _clock.Now - _first.Elapsed;
            }
            // Do not wait for signature checks under the run/settlement lock.
            bool proved = r.Reason == 1 && D.Confirmed(r.Digest, _directNotice, wire, now, elapsed, true, verify);
            lock (_gate)
            {
                if (!ReadTime(cancellation)) { _contradiction = true; return null; }
                bool clean = proved && !_contradiction && _clock.Now < _stop.Until && _clock.Unix < _stop.DeadlineUnix;
                return _ended = new FronteraSignedEnded(_scope.Identity,
                    clean ? FronteraStopOutcome.Confirmed : FronteraStopOutcome.Unconfirmed, (long)r.Ended);
            }
        }

        private bool EndedWithinBounds(bool confirmed, long ended)
        {
            if (_stop == null) return confirmed && _clock.Now < _stopUntil && ended < _scope.HardUnix;
            if (ended < _stop.DeadlineUnix - StopBudget) return false;
            return confirmed ? _clock.Now < _stopUntil && ended < _stop.DeadlineUnix : ended <= _stop.DeadlineUnix;
        }

        private bool CanObserve(FronteraStopProofIdentity source, byte[] manifest, byte[] notice, CancellationToken cancellation)
            => _scope.Identity.Matches(source) && Bounded(manifest) && Bounded(notice) && ReadTime(cancellation);

        private bool ReadTime(CancellationToken cancellation)
        {
            if (_clockClosed || cancellation.IsCancellationRequested) return false;
            var sample = _readTime();
            _clockClosed = sample.Unix > FronteraStopProofScope.MaxUnix || !_clock.Read(sample)
                || _clock.Unix >= _scope.HardUnix || _clock.Now >= _observeUntil
                || (_scope.Direct && _clock.Unix - _first.Unix >= UnconfirmedBudget);
            return !_clockClosed;
        }

        private bool Timestamp(object value, out long time)
        {
            time = value is long milliseconds ? milliseconds : 0;
            return time > 0 && time <= _scope.HardUnix;
        }

        private static bool Bounded(byte[] value) => value != null && value.Length > 0 && value.Length <= MaxEnvelopeBytes;

        private bool TryManifest(byte[] raw, out string digest) => TryManifest(raw, out digest, out _);
        private bool TryManifest(byte[] raw, out string digest, out Dictionary<string, object> manifest)
        {
            digest = null;
            if (!TrySignedObject(raw, out manifest, out var body)
                || !IsManifest(manifest, _scope.Console)
                || !Equals(manifest["type"], "frontera-manifest-v2") || !Equals(manifest["purpose"], "staff")
                || !Equals(manifest["sid"], _scope.Session) || !Equals(manifest["binding"], _scope.Binding)
                || !Equals(manifest["viewerOrigin"], _scope.ViewerOrigin) || !Equals(manifest["hostOrigin"], Wire.HostOrigin)
                || !Equals(manifest["hardExpiryMs"], _scope.HardUnix) || !Equals(manifest["hostKx"], _scope.HostKx)
                || !Equals(manifest["hostSign"], _scope.HostSign)) return false;
            var keys = new[] { _scope.Authority, _scope.HostKx, _scope.HostSign, manifest["viewerKx"] as string, manifest["viewerSign"] as string };
            if (keys.Any(key => !Wire.TryBase64Url(key, 32, out _)) || keys.Distinct(StringComparer.Ordinal).Count() != keys.Length)
                return false;
            digest = Wire.Base64Url(Proof.Hash(body));
            return true;
        }

        // Exactly the fields of a manifest. One for a session that follows the Windows screen says so, and no other may.
        internal static bool IsManifest(Dictionary<string, object> fields, bool console)
        {
            var required = new[] { "type", "sid", "binding", "purpose", "viewerOrigin", "hostOrigin",
                "viewerKx", "hostKx", "viewerSign", "hostSign", "hardExpiryMs" };
            if (!console) return Wire.Exact(fields, required);
            if (!fields.TryGetValue("payload", out var payload) || !Equals(payload, Wire.ConsolePayload)) return false;
            bool paired = fields.TryGetValue("directPair", out var pair);
            if (paired && (!Equals(payload, "frontera_console_v3") || !Wire.IsDigest(pair as string))) return false;
            return Wire.Exact(fields, required.Concat(paired ? new[] { "payload", "directPair" } : new[] { "payload" }).ToArray());
        }

        private bool TrySignedObject(byte[] envelope, out Dictionary<string, object> fields)
            => TrySignedObject(envelope, out fields, out _);

        private bool TrySignedObject(byte[] envelope, out Dictionary<string, object> fields, out byte[] body)
        {
            fields = null;
            body = null;
            return Wire.TryBase64Url(_scope.Authority, 32, out var publicKey) && TrySignedObject(_verifier, publicKey, envelope, out fields, out body);
        }

        // Opens one envelope that this key has signed.
        internal static bool TrySignedObject(IFronteraStopSignatureVerifier verifier, byte[] publicKey, byte[] envelope, out Dictionary<string, object> fields, out byte[] body)
        {
            fields = null;
            body = null;
            if (!Wire.TryDecode(envelope, out var outer) || !Wire.Exact(outer, "body", "signature")
                || !TryBody(outer["body"] as string, out body) || !Wire.TryBase64Url(outer["signature"] as string, 64, out var sig)) return false;
            try { return verifier.VerifyEd25519(publicKey, body, sig) && Wire.TryDecode(body, out fields); }
            catch (CryptographicException) { return false; }
            catch (NotSupportedException) { return false; }
        }

        private static bool TryBody(string encoded, out byte[] body)
        {
            body = null;
            if (string.IsNullOrEmpty(encoded)) return false;
            var size = encoded.Length * 6 / 8;
            return size <= Wire.MaxBytes && Wire.TryBase64Url(encoded, size, out body);
        }
    }
}
