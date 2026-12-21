using System;
using System.Globalization;
using System.Text;

namespace EightWest.Agent
{
    internal readonly struct FronteraMediaScope
    {
        internal readonly string Attempt, Run, BeginNonce;

        internal FronteraMediaScope(string attempt, string run, string beginNonce)
        {
            Attempt = attempt;
            Run = run;
            BeginNonce = beginNonce;
        }

        internal bool IsValid => FronteraMediaProtocol.IsValidScope(Attempt, Run, BeginNonce);

        internal bool Matches(string attempt, string run, string beginNonce)
            => IsValid && Attempt == attempt && Run == run && BeginNonce == beginNonce;

        internal bool Matches(FronteraMediaScope other)
            => Matches(other.Attempt, other.Run, other.BeginNonce);
    }

    internal enum FronteraMediaHelperKind { Grant, Evidence, Settled }

    internal readonly struct FronteraMediaGrant
    {
        internal readonly long GrantSequence, ElapsedSincePrepareMs, UntilUnix, TtlMs;

        internal FronteraMediaGrant(long grantSequence, long elapsedSincePrepareMs, long untilUnix, long ttlMs)
        {
            GrantSequence = grantSequence;
            ElapsedSincePrepareMs = elapsedSincePrepareMs;
            UntilUnix = untilUnix;
            TtlMs = ttlMs;
        }
    }

    internal sealed class FronteraMediaHelperMessage
    {
        internal readonly FronteraMediaHelperKind Kind;
        internal readonly FronteraMediaScope Scope;
        internal readonly FronteraMediaGrant Grant;
        internal readonly FronteraStopEvidenceFrame Evidence;
        internal readonly FronteraTunnelRunDrain Settled;

        private FronteraMediaHelperMessage(FronteraMediaHelperKind kind, FronteraMediaScope scope,
            FronteraMediaGrant grant = default, FronteraStopEvidenceFrame evidence = null,
            FronteraTunnelRunDrain settled = default)
        {
            Kind = kind;
            Scope = scope;
            Grant = grant;
            Evidence = evidence;
            Settled = settled;
        }

        internal static FronteraMediaHelperMessage ForGrant(FronteraMediaScope scope, FronteraMediaGrant grant)
            => new FronteraMediaHelperMessage(FronteraMediaHelperKind.Grant, scope, grant: grant);

        internal static FronteraMediaHelperMessage ForEvidence(FronteraMediaScope scope, FronteraStopEvidenceFrame evidence)
            => new FronteraMediaHelperMessage(FronteraMediaHelperKind.Evidence, scope, evidence: evidence);

        internal static FronteraMediaHelperMessage ForSettled(FronteraMediaScope scope, FronteraTunnelRunDrain settled)
            => new FronteraMediaHelperMessage(FronteraMediaHelperKind.Settled, scope, settled: settled);
    }

    // Stateless, direction-specific codec for FRONTERA-MEDIA-2 lines.
    // Encodes only service-to-helper frames (STAGE, ACTIVE, REVOKE) and decodes only
    // helper-to-service frames (GRANT, EVIDENCE, SETTLED). No wall clock or OS side effects.
    internal static class FronteraMediaProtocol
    {
        internal const string Prefix = "FRONTERA-MEDIA-2";
        internal const int MaxFrameBytes = FronteraStopEvidenceFrame.MaxFrameBytes;
        internal const int MaxEnvelopeBytes = FronteraStopEvidenceFrame.MaxEnvelopeBytes;
        internal const long MaxInteger = FronteraStopProofScope.MaxUnix;
        internal const long MaxNativeMs = 30_000;
        internal const long MaxPollMs = 45_000;
        internal const long MaxOfferMs = 90_000;
        internal const long MaxHardMs = 1_800_000;
        internal const long MaxVisibleMs = 2_000;
        internal const long MaxJoinMs = 12_000;
        internal const long MaxBeginMs = 2_000;
        internal const long MaxTransportMs = 3_000;

        private readonly struct CommonBounds
        {
            internal readonly long Snapshot, QpcMs, ObservedUnix, NativeMs, PollMs, OfferMs, HardMs, VisibleMs;

            internal CommonBounds(long snapshot, long qpcMs, long observedUnix,
                long nativeMs, long pollMs, long offerMs, long hardMs, long visibleMs)
            {
                Snapshot = snapshot;
                QpcMs = qpcMs;
                ObservedUnix = observedUnix;
                NativeMs = nativeMs;
                PollMs = pollMs;
                OfferMs = offerMs;
                HardMs = hardMs;
                VisibleMs = visibleMs;
            }
        }

        internal static bool IsValidScope(string attempt, string run, string beginNonce)
            => FronteraStopEvidenceFrame.IsIdentity(attempt)
                && FronteraStopEvidenceFrame.IsIdentity(run)
                && FronteraStopEvidenceFrame.IsIdentity(beginNonce)
                && attempt != run && attempt != beginNonce && run != beginNonce;

        // Converts raw Stopwatch/QPC ticks to absolute milliseconds using checked integer
        // floor(ticks / frequency * 1000) via quotient/remainder. Sample QPC before owner Read*.
        internal static bool TryStopwatchTicksToMilliseconds(long ticks, long frequency, out long qpcMs)
        {
            qpcMs = 0;
            if (ticks <= 0 || frequency <= 0) return false;
            try
            {
                checked
                {
                    var seconds = ticks / frequency;
                    var remainder = ticks % frequency;
                    var fractional = remainder <= long.MaxValue / 1000
                        ? (remainder * 1000) / frequency
                        : ScaleRemainderMilliseconds((ulong)remainder, (ulong)frequency);
                    var total = seconds * 1000 + fractional;
                    if (total < 1 || total > MaxInteger) return false;
                    qpcMs = total;
                    return true;
                }
            }
            catch (OverflowException)
            {
                return false;
            }
        }

        internal static bool TryEncodeStage(FronteraTunnelRunStagingDeadlines staging, long qpcMs, out byte[] frame)
        {
            frame = null;
            var scope = new FronteraMediaScope(staging.Attempt, staging.Bounds.Run, staging.BeginNonce);
            if (!scope.IsValid || !staging.Bounds.JoinUntil.HasValue
                || !TryExtractCommonBounds(staging.Bounds, qpcMs, out var common)
                || !TryRemainingMilliseconds(staging.Bounds.ObservedAt, staging.Bounds.JoinUntil.Value, MaxJoinMs, out var joinMs)
                || !TryRemainingMilliseconds(staging.Bounds.ObservedAt, staging.BeginUntil, MaxBeginMs, out var beginMs))
                return false;

            return TryBuildFrame("STAGE", scope, out frame,
                Invariant(common.Snapshot), Invariant(common.QpcMs), Invariant(common.ObservedUnix),
                Invariant(common.NativeMs), Invariant(common.PollMs), Invariant(common.OfferMs),
                Invariant(common.HardMs), Invariant(common.VisibleMs), Invariant(joinMs), Invariant(beginMs));
        }

        internal static bool TryEncodeStage(FronteraMediaScope expectedScope, FronteraTunnelRunStagingDeadlines staging,
            long qpcMs, out byte[] frame)
        {
            frame = null;
            if (!expectedScope.Matches(staging.Attempt, staging.Bounds.Run, staging.BeginNonce)) return false;
            return TryEncodeStage(staging, qpcMs, out frame);
        }

        internal static bool TryEncodeActive(FronteraMediaScope scope, FronteraTunnelRunDeadlines deadlines,
            long qpcMs, out byte[] frame)
        {
            frame = null;
            if (!scope.IsValid || scope.Run != deadlines.Run || !deadlines.JoinUntil.HasValue
                || !TryExtractCommonBounds(deadlines, qpcMs, out var common)
                || !TryRemainingMilliseconds(deadlines.ObservedAt, deadlines.JoinUntil.Value, MaxJoinMs, out var joinMs))
                return false;

            return TryBuildFrame("ACTIVE", scope, out frame,
                Invariant(common.Snapshot), Invariant(common.QpcMs), Invariant(common.ObservedUnix),
                Invariant(common.NativeMs), Invariant(common.PollMs), Invariant(common.OfferMs),
                Invariant(common.HardMs), Invariant(common.VisibleMs), Invariant(joinMs), "0", "0", "0");
        }

        internal static bool TryEncodeActive(FronteraMediaScope scope, FronteraTunnelRunTransportDeadlines transport,
            long qpcMs, out byte[] frame)
        {
            frame = null;
            var bounds = transport.Bounds;
            if (!scope.IsValid || scope.Run != bounds.Run || bounds.JoinUntil.HasValue
                || !TryExtractCommonBounds(bounds, qpcMs, out var common)
                || !IsPositiveInteger(transport.GrantSequence)
                || !IsPositiveInteger(transport.TransportUntilUnix)
                || transport.TransportUntilUnix <= bounds.ObservedUnix
                || !TryRemainingMilliseconds(bounds.ObservedAt, transport.TransportUntil, MaxTransportMs, out var monoMs))
                return false;

            var utcMs = checked(transport.TransportUntilUnix - bounds.ObservedUnix);
            var transportMs = Math.Min(monoMs, utcMs);
            if (transportMs < 1 || transportMs > MaxTransportMs) return false;

            return TryBuildFrame("ACTIVE", scope, out frame,
                Invariant(common.Snapshot), Invariant(common.QpcMs), Invariant(common.ObservedUnix),
                Invariant(common.NativeMs), Invariant(common.PollMs), Invariant(common.OfferMs),
                Invariant(common.HardMs), Invariant(common.VisibleMs), "0",
                Invariant(transport.GrantSequence), Invariant(transportMs), Invariant(transport.TransportUntilUnix));
        }

        internal static bool TryEncodeRevoke(FronteraMediaScope scope, out byte[] frame)
        {
            frame = null;
            if (!scope.IsValid) return false;
            return TryBuildFrame("REVOKE", scope, out frame);
        }

        internal static bool TryDecodeHelperMessage(byte[] frame, FronteraMediaScope expectedScope,
            out FronteraMediaHelperMessage message)
        {
            message = null;
            if (!expectedScope.IsValid || frame == null || frame.Length < 2 || frame.Length > MaxFrameBytes)
                return false;

            var snapshot = (byte[])frame.Clone();
            if (!IsCanonicalLine(snapshot)) return false;

            var tokens = Encoding.ASCII.GetString(snapshot, 0, snapshot.Length - 1).Split(' ');
            if (tokens.Length < 5 || tokens[0] != Prefix
                || !expectedScope.Matches(tokens[2], tokens[3], tokens[4]))
                return false;

            switch (tokens[1])
            {
                case "GRANT":
                    if (tokens.Length != 9
                        || !TryParseInteger(tokens[5], allowZero: false, MaxInteger, out var grantSeq)
                        || !TryParseInteger(tokens[6], allowZero: true, MaxInteger, out var elapsedSincePrepareMs)
                        || !TryParseInteger(tokens[7], allowZero: false, MaxInteger, out var untilUnix)
                        || !TryParseInteger(tokens[8], allowZero: false, MaxTransportMs, out var ttlMs))
                        return false;
                    message = FronteraMediaHelperMessage.ForGrant(expectedScope,
                        new FronteraMediaGrant(grantSeq, elapsedSincePrepareMs, untilUnix, ttlMs));
                    return true;

                case "EVIDENCE":
                    if (!FronteraStopEvidenceFrame.TryDecode(snapshot, out var evidence)
                        || !expectedScope.Matches(evidence.Attempt, evidence.Run, evidence.BeginNonce))
                        return false;
                    message = FronteraMediaHelperMessage.ForEvidence(expectedScope, evidence);
                    return true;

                case "SETTLED":
                    if (tokens.Length != 8
                        || !TryParseBit(tokens[5], out var workSettled)
                        || !TryParseBit(tokens[6], out var heldInputsReleased)
                        || !TryParseBit(tokens[7], out var buffersReturned))
                        return false;
                    message = FronteraMediaHelperMessage.ForSettled(expectedScope,
                        new FronteraTunnelRunDrain(workSettled, heldInputsReleased, buffersReturned));
                    return true;

                default:
                    return false;
            }
        }

        private static bool TryExtractCommonBounds(FronteraTunnelRunDeadlines deadlines, long qpcMs, out CommonBounds common)
        {
            common = default;
            if (!IsPositiveInteger(deadlines.Sequence)
                || !IsPositiveInteger(qpcMs)
                || !IsPositiveInteger(deadlines.ObservedUnix)
                || !TryRemainingMilliseconds(deadlines.ObservedAt, deadlines.NativeUntil, MaxNativeMs, out var nativeMs)
                || !TryRemainingMilliseconds(deadlines.ObservedAt, deadlines.PollUntil, MaxPollMs, out var pollMs)
                || !TryRemainingMilliseconds(deadlines.ObservedAt, deadlines.OfferUntil, MaxOfferMs, out var offerMs)
                || !TryRemainingMilliseconds(deadlines.ObservedAt, deadlines.HardUntil, MaxHardMs, out var hardMs)
                || !TryRemainingMilliseconds(deadlines.ObservedAt, deadlines.VisibleUntil, MaxVisibleMs, out var visibleMs))
                return false;

            common = new CommonBounds(deadlines.Sequence, qpcMs, deadlines.ObservedUnix,
                nativeMs, pollMs, offerMs, hardMs, visibleMs);
            return true;
        }

        private static bool TryRemainingMilliseconds(long observedAt, long until, long maxMilliseconds, out long remaining)
        {
            remaining = 0;
            if (observedAt < 0 || until <= observedAt) return false;
            var delta = checked(until - observedAt);
            if (delta < 1 || delta > maxMilliseconds) return false;
            remaining = delta;
            return true;
        }

        private static bool TryBuildFrame(string verb, FronteraMediaScope scope, out byte[] frame, params string[] tail)
        {
            frame = null;
            var builder = new StringBuilder(Prefix.Length + verb.Length + 104 + tail.Length * 18);
            builder.Append(Prefix).Append(' ').Append(verb).Append(' ')
                .Append(scope.Attempt).Append(' ').Append(scope.Run).Append(' ').Append(scope.BeginNonce);
            for (var i = 0; i < tail.Length; i++)
                builder.Append(' ').Append(tail[i]);
            builder.Append('\n');

            var line = builder.ToString();
            if (line.Length < 2 || line.Length > MaxFrameBytes || line[line.Length - 1] != '\n') return false;
            for (var i = 0; i < line.Length - 1; i++)
                if (line[i] < 0x20 || line[i] > 0x7e) return false;
            var bytes = Encoding.ASCII.GetBytes(line);
            if (!IsCanonicalLine(bytes)) return false;
            frame = bytes;
            return true;
        }

        private static bool IsCanonicalLine(byte[] frame)
        {
            if (frame == null || frame.Length < 2 || frame.Length > MaxFrameBytes
                || frame[frame.Length - 1] != (byte)'\n')
                return false;
            if (frame[0] == 0x20 || frame[frame.Length - 2] == 0x20) return false;

            var previousSpace = false;
            for (var i = 0; i < frame.Length - 1; i++)
            {
                var value = frame[i];
                if (value < 0x20 || value > 0x7e) return false;
                var isSpace = value == 0x20;
                if (isSpace && previousSpace) return false;
                previousSpace = isSpace;
            }
            return true;
        }

        private static bool IsPositiveInteger(long value) => value >= 1 && value <= MaxInteger;

        private static bool TryParseInteger(string token, bool allowZero, long max, out long value)
        {
            value = 0;
            if (string.IsNullOrEmpty(token) || token.Length > 16) return false;
            if (token.Length == 1)
            {
                var digit = token[0];
                if (digit < '0' || digit > '9') return false;
                var single = digit - '0';
                if ((!allowZero && single == 0) || single > max) return false;
                value = single;
                return true;
            }
            if (token[0] < '1' || token[0] > '9') return false;
            for (var i = 1; i < token.Length; i++)
                if (token[i] < '0' || token[i] > '9') return false;
            if (!long.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
                || parsed < 1 || parsed > max)
                return false;
            value = parsed;
            return true;
        }

        private static bool TryParseBit(string token, out bool value)
        {
            if (token == "0") { value = false; return true; }
            if (token == "1") { value = true; return true; }
            value = false;
            return false;
        }

        private static long ScaleRemainderMilliseconds(ulong remainder, ulong frequency)
        {
            ulong quotient = 0;
            ulong accumulator = 0;
            for (var bit = 9; bit >= 0; bit--)
            {
                quotient <<= 1;
                accumulator <<= 1;
                if (accumulator >= frequency)
                {
                    accumulator -= frequency;
                    quotient++;
                }
                if (((1000 >> bit) & 1) != 0)
                {
                    accumulator += remainder;
                    if (accumulator >= frequency)
                    {
                        accumulator -= frequency;
                        quotient++;
                    }
                }
            }
            return checked((long)quotient);
        }

        private static string Invariant(long value) => value.ToString(CultureInfo.InvariantCulture);
    }
}
