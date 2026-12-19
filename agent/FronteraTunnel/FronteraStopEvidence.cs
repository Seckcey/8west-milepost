using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Wire = EightWest.Agent.FronteraTunnelWire;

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
        private const int StopBudget = 3000, UnconfirmedBudget = 8000;
        private readonly object _gate = new object();
        private readonly FronteraStopProofScope _scope;
        private readonly IFronteraStopSignatureVerifier _verifier;
        private readonly Func<FronteraTunnelRunTime> _readTime;
        private readonly FronteraTunnelRunClock _clock = new FronteraTunnelRunClock();
        private readonly long _stopUntil, _observeUntil;
        private FronteraSignedStop _stop;
        private FronteraSignedEnded _ended;
        private byte[] _manifest;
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
                || _clock.Unix >= _scope.HardUnix || _clock.Now >= _observeUntil;
            return !_clockClosed;
        }

        private bool Timestamp(object value, out long time)
        {
            time = value is long milliseconds ? milliseconds : 0;
            return time > 0 && time <= _scope.HardUnix;
        }

        private static bool Bounded(byte[] value) => value != null && value.Length > 0 && value.Length <= MaxEnvelopeBytes;

        private bool TryManifest(byte[] raw, out string digest)
        {
            digest = null;
            if (!TrySignedObject(raw, out var manifest, out var body)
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
            => console
                ? Wire.Exact(fields, "type", "sid", "binding", "purpose", "viewerOrigin", "hostOrigin",
                    "viewerKx", "hostKx", "viewerSign", "hostSign", "hardExpiryMs", "payload") && Equals(fields["payload"], Wire.ConsolePayload)
                : Wire.Exact(fields, "type", "sid", "binding", "purpose", "viewerOrigin", "hostOrigin",
                    "viewerKx", "hostKx", "viewerSign", "hostSign", "hardExpiryMs");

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
