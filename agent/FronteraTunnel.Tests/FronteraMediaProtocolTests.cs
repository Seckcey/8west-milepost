using System;
using System.Globalization;
using System.Linq;
using System.Text;
using EightWest.Agent;
using Protocol = EightWest.Agent.FronteraMediaProtocol;

internal static class FronteraMediaProtocolTests
{
    private static readonly string Attempt = new string('1', 32);
    private static readonly string RunId = new string('2', 32);
    private static readonly string BeginNonce = new string('3', 32);
    private static readonly string OtherId = new string('4', 32);
    private static readonly FronteraMediaScope Scope = new FronteraMediaScope(Attempt, RunId, BeginNonce);

    private static readonly string GoldenStage =
        "FRONTERA-MEDIA-2 STAGE " + Attempt + " " + RunId + " " + BeginNonce
        + " 1 15000 1800000000000 25000 40000 80000 1700000 1700 9000 1400\n";

    private static readonly string GoldenActive =
        "FRONTERA-MEDIA-2 ACTIVE " + Attempt + " " + RunId + " " + BeginNonce
        + " 2 15200 1800000000200 24800 39800 79800 1699800 1500 0 1 2700 1800000002900\n";

    private static readonly string GoldenPregrantActive =
        "FRONTERA-MEDIA-2 ACTIVE " + Attempt + " " + RunId + " " + BeginNonce
        + " 2 15200 1800000000200 24800 39800 79800 1699800 1500 8800 0 0 0\n";

    private static readonly string GoldenRevoke =
        "FRONTERA-MEDIA-2 REVOKE " + Attempt + " " + RunId + " " + BeginNonce + "\n";

    private static readonly string GoldenGrant =
        "FRONTERA-MEDIA-2 GRANT " + Attempt + " " + RunId + " " + BeginNonce
        + " 1 0 1800000002900 3000\n";

    private static readonly string GoldenEvidence =
        "FRONTERA-MEDIA-2 EVIDENCE " + Attempt + " " + RunId + " " + BeginNonce
        + " STOP AQI\n";

    private static readonly string GoldenSettled =
        "FRONTERA-MEDIA-2 SETTLED " + Attempt + " " + RunId + " " + BeginNonce
        + " 1 1 0\n";

    private static int _checked;

    internal static int Run()
    {
        _checked = 0;
        GoldenVectors();
        StopwatchConversion();
        WrongDirectionAndLegacy();
        ScopeAndIdentityValidation();
        MalformedFramingAndAliases();
        LimitsCapsProjectionsAndNegativeVectors();
        return _checked;
    }

    private static void GoldenVectors()
    {
        Check(Protocol.TryStopwatchTicksToMilliseconds(150_000_000L, 10_000_000L, out var stageQpc) && stageQpc == 15000,
            "golden STAGE QPC conversion");
        var staging = MakeStaging(observedAt: 5_000L, sequence: 1, observedUnix: 1_800_000_000_000L,
            nativeMs: 25_000, pollMs: 40_000, offerMs: 80_000, hardMs: 1_700_000, visibleMs: 1_700,
            joinMs: 9_000, beginMs: 1_400);
        Check(Protocol.TryEncodeStage(staging, stageQpc, out var stageWire) && Text(stageWire) == GoldenStage,
            "golden STAGE line matches exact contract");
        Check(Protocol.TryEncodeStage(Scope, staging, stageQpc, out var scopedStageWire) && Text(scopedStageWire) == GoldenStage,
            "scoped STAGE overload matches exact contract");

        // Shifting process-relative ObservedAt and all monotonic deadlines together must not change wire bytes.
        var shiftedStaging = MakeStaging(observedAt: 987_654_321L, sequence: 1, observedUnix: 1_800_000_000_000L,
            nativeMs: 25_000, pollMs: 40_000, offerMs: 80_000, hardMs: 1_700_000, visibleMs: 1_700,
            joinMs: 9_000, beginMs: 1_400);
        Check(Protocol.TryEncodeStage(shiftedStaging, stageQpc, out var shiftedStageWire) && Text(shiftedStageWire) == GoldenStage,
            "STAGE never leaks process-relative monotonic epoch");

        Check(Protocol.TryStopwatchTicksToMilliseconds(152_000_000L, 10_000_000L, out var activeQpc) && activeQpc == 15200,
            "golden ACTIVE QPC conversion");
        var granted = MakeTransport(observedAt: 5_200L, sequence: 2, observedUnix: 1_800_000_000_200L,
            nativeMs: 24_800, pollMs: 39_800, offerMs: 79_800, hardMs: 1_699_800, visibleMs: 1_500,
            grantSeq: 1, monoTransportMs: 3_000, transportUntilUnix: 1_800_000_002_900L);
        Check(Protocol.TryEncodeActive(Scope, granted, activeQpc, out var activeWire) && Text(activeWire) == GoldenActive,
            "golden ACTIVE line projects earlier mono/UTC transport deadline");

        var pregrant = MakeBounds(observedAt: 5_200L, sequence: 2, observedUnix: 1_800_000_000_200L,
            nativeMs: 24_800, pollMs: 39_800, offerMs: 79_800, hardMs: 1_699_800, visibleMs: 1_500, joinMs: 8_800);
        Check(Protocol.TryEncodeActive(Scope, pregrant, activeQpc, out var pregrantWire) && Text(pregrantWire) == GoldenPregrantActive,
            "pregrant ACTIVE emits positive joinMs with zero grant triple");

        Check(Protocol.TryEncodeRevoke(Scope, out var revokeWire) && Text(revokeWire) == GoldenRevoke,
            "golden REVOKE line matches exact contract");

        Check(Protocol.TryDecodeHelperMessage(Bytes(GoldenGrant), Scope, out var grantMessage)
            && grantMessage.Kind == FronteraMediaHelperKind.Grant
            && grantMessage.Scope.Matches(Scope)
            && grantMessage.Grant.GrantSequence == 1
            && grantMessage.Grant.ElapsedSincePrepareMs == 0
            && grantMessage.Grant.UntilUnix == 1_800_000_002_900L
            && grantMessage.Grant.TtlMs == 3000,
            "golden GRANT decodes exact fields");

        Check(Protocol.TryDecodeHelperMessage(Bytes(GoldenEvidence), Scope, out var evidenceMessage)
            && evidenceMessage.Kind == FronteraMediaHelperKind.Evidence
            && evidenceMessage.Scope.Matches(Scope)
            && evidenceMessage.Evidence != null
            && evidenceMessage.Evidence.Kind == FronteraStopEvidenceKind.Stop
            && evidenceMessage.Evidence.Attempt == Attempt
            && evidenceMessage.Evidence.Run == RunId
            && evidenceMessage.Evidence.BeginNonce == BeginNonce
            && evidenceMessage.Evidence.CopyEnvelope().SequenceEqual(new byte[] { 1, 2 }),
            "golden EVIDENCE STOP AQI reuses FronteraStopEvidenceFrame");

        var envelopeCopy = evidenceMessage.Evidence.CopyEnvelope();
        envelopeCopy[0] ^= 0xff;
        Check(evidenceMessage.Evidence.CopyEnvelope().SequenceEqual(new byte[] { 1, 2 }),
            "evidence envelope copy is isolated");

        Check(Protocol.TryDecodeHelperMessage(Bytes(EvidenceLine("MANIFEST", "AQ")), Scope, out var manifestMessage)
            && manifestMessage.Kind == FronteraMediaHelperKind.Evidence
            && manifestMessage.Evidence.Kind == FronteraStopEvidenceKind.Manifest
            && manifestMessage.Evidence.CopyEnvelope().SequenceEqual(new byte[] { 1 }),
            "EVIDENCE MANIFEST decodes cleanly");
        Check(Protocol.TryDecodeHelperMessage(Bytes(EvidenceLine("ENDED", "Aw")), Scope, out var endedMessage)
            && endedMessage.Kind == FronteraMediaHelperKind.Evidence
            && endedMessage.Evidence.Kind == FronteraStopEvidenceKind.Ended
            && endedMessage.Evidence.CopyEnvelope().SequenceEqual(new byte[] { 3 }),
            "EVIDENCE ENDED decodes cleanly");

        Check(Protocol.TryDecodeHelperMessage(Bytes(GoldenSettled), Scope, out var settledMessage)
            && settledMessage.Kind == FronteraMediaHelperKind.Settled
            && settledMessage.Scope.Matches(Scope)
            && settledMessage.Settled.WorkSettled
            && settledMessage.Settled.HeldInputsReleased
            && !settledMessage.Settled.BuffersReturned
            && !settledMessage.Settled.Confirmed,
            "golden SETTLED 1 1 0 decodes exact drain flags");

        for (var bits = 0; bits < 8; bits++)
        {
            var w = (bits & 4) != 0;
            var h = (bits & 2) != 0;
            var b = (bits & 1) != 0;
            var line = "FRONTERA-MEDIA-2 SETTLED " + Attempt + " " + RunId + " " + BeginNonce
                + " " + (w ? "1" : "0") + " " + (h ? "1" : "0") + " " + (b ? "1" : "0") + "\n";
            Check(Protocol.TryDecodeHelperMessage(Bytes(line), Scope, out var decoded)
                && decoded.Kind == FronteraMediaHelperKind.Settled
                && decoded.Settled.WorkSettled == w
                && decoded.Settled.HeldInputsReleased == h
                && decoded.Settled.BuffersReturned == b
                && decoded.Settled.Confirmed == (w && h && b),
                "SETTLED bit combination " + bits);
        }
    }

    private static void StopwatchConversion()
    {
        Check(Protocol.TryStopwatchTicksToMilliseconds(150_009_999L, 10_000_000L, out var ms) && ms == 15000,
            "QPC conversion floors sub-millisecond remainder");
        Check(Protocol.TryStopwatchTicksToMilliseconds(150_010_000L, 10_000_000L, out ms) && ms == 15001,
            "QPC conversion advances at exact millisecond boundary");
        Check(Protocol.TryStopwatchTicksToMilliseconds(10_000L, 10_000_000L, out ms) && ms == 1,
            "QPC conversion accepts minimum positive millisecond");
        Check(!Protocol.TryStopwatchTicksToMilliseconds(9_999L, 10_000_000L, out ms) && ms == 0,
            "QPC conversion rejects sub-1ms floor to zero");
        Check(Protocol.TryStopwatchTicksToMilliseconds(3_579_545L * 15L + 3_579L, 3_579_545L, out ms) && ms == 15000
            && Protocol.TryStopwatchTicksToMilliseconds(3_579_545L * 15L + 3_580L, 3_579_545L, out ms) && ms == 15001,
            "QPC conversion handles non-decimal frequency floor exactly");
        Check(Protocol.TryStopwatchTicksToMilliseconds(long.MaxValue, 10_000_000L, out ms) && ms == 922_337_203_685_477L,
            "QPC conversion avoids ticks*1000 intermediate overflow");
        Check(Protocol.TryStopwatchTicksToMilliseconds(long.MaxValue - 1, long.MaxValue, out ms) && ms == 999
            && Protocol.TryStopwatchTicksToMilliseconds(long.MaxValue, long.MaxValue, out ms) && ms == 1000,
            "QPC conversion avoids remainder*1000 overflow at huge frequency");
        Check(!Protocol.TryStopwatchTicksToMilliseconds(long.MaxValue / 1000, long.MaxValue, out _)
            && Protocol.TryStopwatchTicksToMilliseconds(long.MaxValue / 1000 + 1, long.MaxValue, out ms) && ms == 1,
            "QPC conversion exact floor boundary at long.MaxValue frequency");
        Check(Protocol.TryStopwatchTicksToMilliseconds(Protocol.MaxInteger, 1000L, out ms) && ms == Protocol.MaxInteger
            && !Protocol.TryStopwatchTicksToMilliseconds(Protocol.MaxInteger + 1, 1000L, out _),
            "QPC conversion enforces MaxInteger upper bound");
        Check(!Protocol.TryStopwatchTicksToMilliseconds(long.MaxValue, 1L, out _)
            && !Protocol.TryStopwatchTicksToMilliseconds(long.MaxValue, 1000L, out _)
            && !Protocol.TryStopwatchTicksToMilliseconds(0L, 10_000_000L, out _)
            && !Protocol.TryStopwatchTicksToMilliseconds(-1L, 10_000_000L, out _)
            && !Protocol.TryStopwatchTicksToMilliseconds(long.MinValue, 10_000_000L, out _)
            && !Protocol.TryStopwatchTicksToMilliseconds(10_000L, 0L, out _)
            && !Protocol.TryStopwatchTicksToMilliseconds(10_000L, -1L, out _)
            && !Protocol.TryStopwatchTicksToMilliseconds(10_000L, long.MinValue, out _),
            "QPC conversion rejects zero, negative and overflowing inputs");
    }

    private static void WrongDirectionAndLegacy()
    {
        foreach (var wrongDirection in new[] { GoldenStage, GoldenActive, GoldenPregrantActive, GoldenRevoke })
            Check(!Protocol.TryDecodeHelperMessage(Bytes(wrongDirection), Scope, out _),
                "helper decoder rejects service-to-helper direction frame");

        foreach (var legacyOrUnknown in new[]
        {
            "FRONTERA-MEDIA-1 GRANT " + Attempt + " " + RunId + " " + BeginNonce + " 1 0 1800000002900 3000\n",
            "FRONTERA-TUNNEL-2 GRANT " + Attempt + " " + RunId + " " + BeginNonce + " 1 0 1800000002900 3000\n",
            "FRONTERA-AVAILABILITY-2 GRANT " + Attempt + " " + RunId + " " + BeginNonce + " 1 0 1800000002900 3000\n",
            "FRONTERA-PANEL-2 GRANT " + Attempt + " " + RunId + " " + BeginNonce + " 1 0 1800000002900 3000\n",
            "FRONTERA-REQUEST-1\n",
            "FRONTERA-SESSION-1\n",
            "FRONTERA-MEDIA-2 HELLO " + Attempt + " " + RunId + " " + BeginNonce + "\n",
            "FRONTERA-MEDIA-2 STOP " + Attempt + " " + RunId + " " + BeginNonce + "\n",
            "FRONTERA-MEDIA-2 DRAIN " + Attempt + " " + RunId + " " + BeginNonce + " 1 1 1\n",
        })
            Check(!Protocol.TryDecodeHelperMessage(Bytes(legacyOrUnknown), Scope, out _),
                "reject legacy prefix or unknown verb");
    }

    private static void ScopeAndIdentityValidation()
    {
        var wrongScopes = new[]
        {
            new FronteraMediaScope(OtherId, RunId, BeginNonce),
            new FronteraMediaScope(Attempt, OtherId, BeginNonce),
            new FronteraMediaScope(Attempt, RunId, OtherId),
            new FronteraMediaScope(RunId, Attempt, BeginNonce),
            new FronteraMediaScope(Attempt, BeginNonce, RunId),
            new FronteraMediaScope(BeginNonce, RunId, Attempt),
        };
        foreach (var wrong in wrongScopes)
        {
            Check(!Protocol.TryDecodeHelperMessage(Bytes(GoldenGrant), wrong, out _)
                && !Protocol.TryDecodeHelperMessage(Bytes(GoldenEvidence), wrong, out _)
                && !Protocol.TryDecodeHelperMessage(Bytes(GoldenSettled), wrong, out _),
                "stale, wrong or swapped scope rejected on decode");
        }

        // Lowercase hex a-f identities are valid when all three are distinct and nonzero.
        var hexScope = new FronteraMediaScope("0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210", "abcdef0123456789abcdef0123456789");
        Check(hexScope.IsValid && Protocol.TryEncodeRevoke(hexScope, out var hexRevoke)
            && Text(hexRevoke) == "FRONTERA-MEDIA-2 REVOKE 0123456789abcdef0123456789abcdef fedcba9876543210fedcba9876543210 abcdef0123456789abcdef0123456789\n",
            "lowercase hex a-f distinct identities are accepted");

        // Duplicate or malformed IDs must be rejected even if the frame and expectedScope share them.
        var badIdTriples = new[]
        {
            new FronteraMediaScope(Attempt, Attempt, BeginNonce),
            new FronteraMediaScope(Attempt, RunId, Attempt),
            new FronteraMediaScope(Attempt, RunId, RunId),
            new FronteraMediaScope(Attempt, Attempt, Attempt),
            new FronteraMediaScope(new string('0', 32), RunId, BeginNonce),
            new FronteraMediaScope(Attempt, new string('0', 32), BeginNonce),
            new FronteraMediaScope(Attempt, RunId, new string('0', 32)),
            new FronteraMediaScope("0123456789abcdef0123456789abcdeF", RunId, BeginNonce),
            new FronteraMediaScope(new string('A', 32), RunId, BeginNonce),
            new FronteraMediaScope(new string('1', 31), RunId, BeginNonce),
            new FronteraMediaScope(new string('1', 33), RunId, BeginNonce),
            new FronteraMediaScope(new string('g', 32), RunId, BeginNonce),
            default(FronteraMediaScope),
        };
        foreach (var bad in badIdTriples)
        {
            Check(!bad.IsValid && !Protocol.TryEncodeRevoke(bad, out _), "invalid scope rejected by REVOKE encoder");
            if (bad.Attempt != null && bad.Run != null && bad.BeginNonce != null)
            {
                var dupGrant = "FRONTERA-MEDIA-2 GRANT " + bad.Attempt + " " + bad.Run + " " + bad.BeginNonce + " 1 0 1800000002900 3000\n";
                var dupEvidence = "FRONTERA-MEDIA-2 EVIDENCE " + bad.Attempt + " " + bad.Run + " " + bad.BeginNonce + " STOP AQI\n";
                var dupSettled = "FRONTERA-MEDIA-2 SETTLED " + bad.Attempt + " " + bad.Run + " " + bad.BeginNonce + " 1 1 0\n";
                Check(!Protocol.TryDecodeHelperMessage(Bytes(dupGrant), bad, out _)
                    && !Protocol.TryDecodeHelperMessage(Bytes(dupEvidence), bad, out _)
                    && !Protocol.TryDecodeHelperMessage(Bytes(dupSettled), bad, out _),
                    "invalid or non-distinct scope rejected on decode including EVIDENCE");
            }
            var badStageBounds = new FronteraTunnelRunDeadlines(bad.Run, 1, 5_000L, 1_800_000_000_000L,
                30_000L, 45_000L, 85_000L, 1_705_000L, 6_700L, 14_000L);
            var badStage = new FronteraTunnelRunStagingDeadlines(bad.Attempt, bad.BeginNonce, 6_400L, badStageBounds);
            var badBounds = new FronteraTunnelRunDeadlines(bad.Run, 2, 5_200L, 1_800_000_000_200L,
                30_000L, 45_000L, 85_000L, 1_705_000L, 6_700L, 14_000L);
            var badTransport = new FronteraTunnelRunTransportDeadlines(
                new FronteraTunnelRunDeadlines(bad.Run, 2, 5_200L, 1_800_000_000_200L,
                    30_000L, 45_000L, 85_000L, 1_705_000L, 6_700L, null),
                1, 8_200L, 1_800_000_002_900L);
            Check(!Protocol.TryEncodeStage(badStage, 15_000, out _)
                && !Protocol.TryEncodeActive(bad, badBounds, 15_200, out _)
                && !Protocol.TryEncodeActive(bad, badTransport, 15_200, out _),
                "invalid or non-distinct scope rejected by STAGE and ACTIVE encoders");
        }

        var goodStaging = MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, 9_000, 1_400);
        Check(!Protocol.TryEncodeStage(new FronteraMediaScope(OtherId, RunId, BeginNonce), goodStaging, 15_000, out _),
            "scoped STAGE rejects mismatched expected scope");

        var wrongRunBounds = MakeBounds(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 8_800, run: OtherId);
        var wrongRunTransport = MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500,
            1, 3_000, 1_800_000_002_900L, run: OtherId);
        Check(!Protocol.TryEncodeActive(Scope, wrongRunBounds, 15_200, out _)
            && !Protocol.TryEncodeActive(Scope, wrongRunTransport, 15_200, out _),
            "ACTIVE rejects scope.Run mismatch against owner deadlines");
    }

    private static void MalformedFramingAndAliases()
    {
        Check(!Protocol.TryDecodeHelperMessage(null, Scope, out _)
            && !Protocol.TryDecodeHelperMessage(new byte[0], Scope, out _)
            && !Protocol.TryDecodeHelperMessage(new byte[] { (byte)'\n' }, Scope, out _),
            "reject null, empty and lone LF frames");

        foreach (var bad in new[]
        {
            GoldenGrant.TrimEnd('\n'),
            GoldenGrant.TrimEnd('\n') + "\r\n",
            GoldenGrant + "\n",
            GoldenGrant + GoldenSettled,
            " " + GoldenGrant,
            GoldenGrant.TrimEnd('\n') + " \n",
            GoldenGrant.Replace(" GRANT ", "  GRANT "),
            GoldenGrant.Replace(" 3000\n", "  3000\n"),
            GoldenGrant.Replace(' ', '\t'),
            GoldenGrant.Replace("3000", "3000\0"),
            GoldenGrant.Replace("FRONTERA-MEDIA-2", "frontera-media-2"),
            GoldenGrant.Replace("GRANT", "grant"),
            GoldenGrant.Replace("GRANT", "Grant"),
            GoldenGrant.Replace(" 1 0 ", " 01 0 "),
            GoldenGrant.Replace(" 1 0 ", " 1 00 "),
            GoldenGrant.Replace(" 1 0 ", " +1 0 "),
            GoldenGrant.Replace(" 1 0 ", " 1 +0 "),
            GoldenGrant.Replace(" 1 0 ", " 1 -0 "),
            GoldenGrant.Replace(" 1 0 ", " -1 0 "),
            GoldenGrant.Replace(" 3000\n", " 03000\n"),
            GoldenGrant.Replace(" 3000\n", " 0xbb8\n"),
            GoldenGrant.Replace(" 3000\n", " 3000.0\n"),
            GoldenGrant.Replace(" 3000\n", " 3e3\n"),
            GoldenGrant.Replace(" 3000\n", " 3_000\n"),
            GoldenGrant.Replace(" 3000\n", " 3,000\n"),
            GoldenGrant.TrimEnd('\n') + " 1\n",
            "FRONTERA-MEDIA-2 GRANT " + Attempt + " " + RunId + " " + BeginNonce + " 1 0 1800000002900\n",
            GoldenSettled.Replace("SETTLED", "settled"),
            GoldenSettled.Replace(" 1 1 0\n", " 2 1 0\n"),
            GoldenSettled.Replace(" 1 1 0\n", " 1 -1 0\n"),
            GoldenSettled.Replace(" 1 1 0\n", " 1 +1 0\n"),
            GoldenSettled.Replace(" 1 1 0\n", " 1 1 -0\n"),
            GoldenSettled.Replace(" 1 1 0\n", " 01 1 0\n"),
            GoldenSettled.Replace(" 1 1 0\n", " 1 1 00\n"),
            GoldenSettled.Replace(" 1 1 0\n", " true 1 0\n"),
            GoldenSettled.Replace(" 1 1 0\n", " 1 1 false\n"),
            GoldenSettled.TrimEnd('\n') + " 0\n",
            "FRONTERA-MEDIA-2 SETTLED " + Attempt + " " + RunId + " " + BeginNonce + " 1 1\n",
            GoldenEvidence.Replace("EVIDENCE", "evidence"),
            GoldenEvidence.Replace("STOP", "stop"),
            GoldenEvidence.Replace("STOP", "Stop"),
            GoldenEvidence.Replace("STOP", "UNKNOWN"),
            GoldenEvidence.Replace("AQI", "AQI="),
            GoldenEvidence.Replace("AQI", "AQ=="),
            GoldenEvidence.Replace("AQI", "AQJ"),
            GoldenEvidence.Replace("AQI", "AB"),
            GoldenEvidence.Replace("AQI", "A"),
            GoldenEvidence.Replace("AQI", "AAAAA"),
            GoldenEvidence.Replace("AQI", "+/8"),
            GoldenEvidence.Replace(" STOP AQI\n", " STOP \n"),
            GoldenEvidence.TrimEnd('\n') + " extra\n",
            "FRONTERA-MEDIA-2 EVIDENCE " + Attempt + " " + RunId + " " + BeginNonce + " STOP\n",
        })
            Check(!Protocol.TryDecodeHelperMessage(Bytes(bad), Scope, out _),
                "reject malformed framing or noncanonical alias");

        // Non-ASCII bytes, C0 control, DEL, UTF-8 BOM, and Arabic-Indic digits.
        var bomFrame = new byte[] { 0xef, 0xbb, 0xbf }.Concat(Bytes(GoldenGrant)).ToArray();
        var highAscii = Bytes(GoldenGrant);
        highAscii[0] = 0x80;
        var delByte = Bytes(GoldenGrant);
        delByte[delByte.Length - 2] = 0x7f;
        var controlByte = Bytes(GoldenGrant);
        controlByte[controlByte.Length - 2] = 0x1f;
        var arabicDigit = Encoding.UTF8.GetBytes(GoldenGrant.Replace("3000", "\u0663\u0660\u0660\u0660"));
        var nbsp = Encoding.UTF8.GetBytes(GoldenGrant.Replace(" 3000", "\u00a03000"));
        foreach (var raw in new[] { bomFrame, highAscii, delByte, controlByte, arabicDigit, nbsp })
            Check(!Protocol.TryDecodeHelperMessage(raw, Scope, out _), "reject non-printable ASCII or non-ASCII bytes");

        // Oversized frames (> 4096 bytes including LF).
        var overMax = new byte[Protocol.MaxFrameBytes + 1];
        for (var i = 0; i < overMax.Length - 1; i++) overMax[i] = (byte)'A';
        overMax[overMax.Length - 1] = (byte)'\n';
        Check(!Protocol.TryDecodeHelperMessage(overMax, Scope, out _), "reject 4097-byte frame");
        var overEvidence = Bytes(EvidenceLine("STOP", new string('A', Protocol.MaxFrameBytes)));
        Check(overEvidence.Length > Protocol.MaxFrameBytes
            && !Protocol.TryDecodeHelperMessage(overEvidence, Scope, out _),
            "reject oversized EVIDENCE frame");
    }

    private static void LimitsCapsProjectionsAndNegativeVectors()
    {
        var maxText = Protocol.MaxInteger.ToString(CultureInfo.InvariantCulture);
        var overMaxText = (Protocol.MaxInteger + 1).ToString(CultureInfo.InvariantCulture);
        var longMaxText = long.MaxValue.ToString(CultureInfo.InvariantCulture);

        // GRANT bounds: 1..MaxInteger (except elapsed 0..MaxInteger and ttl 1..3000).
        Check(Protocol.TryDecodeHelperMessage(Bytes(GrantLine(maxText, maxText, maxText, "3000")), Scope, out var maxGrant)
            && maxGrant.Grant.GrantSequence == Protocol.MaxInteger
            && maxGrant.Grant.ElapsedSincePrepareMs == Protocol.MaxInteger
            && maxGrant.Grant.UntilUnix == Protocol.MaxInteger
            && maxGrant.Grant.TtlMs == 3000,
            "GRANT accepts exact inclusive upper bounds");
        Check(Protocol.TryDecodeHelperMessage(Bytes(GrantLine("1", "0", "1", "1")), Scope, out var minGrant)
            && minGrant.Grant.GrantSequence == 1
            && minGrant.Grant.ElapsedSincePrepareMs == 0
            && minGrant.Grant.UntilUnix == 1
            && minGrant.Grant.TtlMs == 1,
            "GRANT accepts exact inclusive lower bounds");

        foreach (var badGrant in new[]
        {
            GrantLine("0", "0", "1800000002900", "3000"),
            GrantLine(overMaxText, "0", "1800000002900", "3000"),
            GrantLine(longMaxText, "0", "1800000002900", "3000"),
            GrantLine("1", overMaxText, "1800000002900", "3000"),
            GrantLine("1", "0", "0", "3000"),
            GrantLine("1", "0", overMaxText, "3000"),
            GrantLine("1", "0", "1800000002900", "0"),
            GrantLine("1", "0", "1800000002900", "3001"),
            GrantLine("1", "0", "1800000002900", maxText),
        })
            Check(!Protocol.TryDecodeHelperMessage(Bytes(badGrant), Scope, out _),
                "GRANT rejects zero or out-of-range integer");

        // EVIDENCE envelope decoded byte limits (1..2048) and base64url alphabet ('-' and '_').
        Check(Protocol.TryDecodeHelperMessage(Bytes(EvidenceLine("STOP", "AA")), Scope, out var oneZero)
            && oneZero.Evidence.CopyEnvelope().SequenceEqual(new byte[] { 0 }),
            "EVIDENCE accepts 1-byte zero payload");
        Check(Protocol.TryDecodeHelperMessage(Bytes(EvidenceLine("STOP", "-_8")), Scope, out var urlChars)
            && urlChars.Evidence.CopyEnvelope().SequenceEqual(new byte[] { 0xfb, 0xff }),
            "EVIDENCE accepts base64url '-' and '_' characters");

        var maxEnvelope = new byte[Protocol.MaxEnvelopeBytes];
        for (var i = 0; i < maxEnvelope.Length; i++) maxEnvelope[i] = (byte)(i & 0xff);
        var maxEnvelopeLine = EvidenceLine("MANIFEST", FronteraTunnelWire.Base64Url(maxEnvelope));
        Check(maxEnvelopeLine.Length <= Protocol.MaxFrameBytes
            && Protocol.TryDecodeHelperMessage(Bytes(maxEnvelopeLine), Scope, out var maxEvidence)
            && maxEvidence.Evidence.CopyEnvelope().SequenceEqual(maxEnvelope),
            "EVIDENCE accepts exact 2048-byte envelope");

        var overEnvelope = new byte[Protocol.MaxEnvelopeBytes + 1];
        overEnvelope[0] = 1;
        Check(!Protocol.TryDecodeHelperMessage(Bytes(EvidenceLine("MANIFEST", FronteraTunnelWire.Base64Url(overEnvelope))), Scope, out _),
            "EVIDENCE rejects 2049-byte envelope");

        // STAGE and ACTIVE exact min and max caps.
        var minStage = MakeStaging(0L, 1, 1, 1, 1, 1, 1, 1, 1, 1);
        var maxStage = MakeStaging(0L, Protocol.MaxInteger, Protocol.MaxInteger,
            Protocol.MaxNativeMs, Protocol.MaxPollMs, Protocol.MaxOfferMs, Protocol.MaxHardMs,
            Protocol.MaxVisibleMs, Protocol.MaxJoinMs, Protocol.MaxBeginMs);
        Check(Protocol.TryEncodeStage(minStage, 1, out _)
            && Protocol.TryEncodeStage(maxStage, Protocol.MaxInteger, out _),
            "STAGE accepts exact min and max duration and integer caps");

        var minPregrant = MakeBounds(0L, 1, 1, 1, 1, 1, 1, 1, 1);
        var maxPregrant = MakeBounds(0L, Protocol.MaxInteger, Protocol.MaxInteger,
            Protocol.MaxNativeMs, Protocol.MaxPollMs, Protocol.MaxOfferMs, Protocol.MaxHardMs,
            Protocol.MaxVisibleMs, Protocol.MaxJoinMs);
        Check(Protocol.TryEncodeActive(Scope, minPregrant, 1, out _)
            && Protocol.TryEncodeActive(Scope, maxPregrant, Protocol.MaxInteger, out _),
            "pregrant ACTIVE accepts exact min and max caps");

        var minGranted = MakeTransport(0L, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2);
        var maxGranted = MakeTransport(0L, Protocol.MaxInteger, Protocol.MaxInteger - Protocol.MaxTransportMs,
            Protocol.MaxNativeMs, Protocol.MaxPollMs, Protocol.MaxOfferMs, Protocol.MaxHardMs, Protocol.MaxVisibleMs,
            Protocol.MaxInteger, Protocol.MaxTransportMs, Protocol.MaxInteger);
        Check(Protocol.TryEncodeActive(Scope, minGranted, 1, out _)
            && Protocol.TryEncodeActive(Scope, maxGranted, Protocol.MaxInteger, out _),
            "granted ACTIVE accepts exact min and max caps");

        // Negative vectors for STAGE caps, expired/inverted durations, null JoinUntil, and invalid scalars.
        var badStages = new[]
        {
            MakeStaging(-1L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 0, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, Protocol.MaxInteger + 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 0, 25_000, 40_000, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, Protocol.MaxInteger + 1, 25_000, 40_000, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 0, 40_000, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, -1, 40_000, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, Protocol.MaxNativeMs + 1, 40_000, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 0, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, Protocol.MaxPollMs + 1, 80_000, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 0, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, Protocol.MaxOfferMs + 1, 1_700_000, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 0, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, Protocol.MaxHardMs + 1, 1_700, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 0, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, Protocol.MaxVisibleMs + 1, 9_000, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, null, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, 0, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, Protocol.MaxJoinMs + 1, 1_400),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, 9_000, 0),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, 9_000, -1),
            MakeStaging(5_000L, 1, 1_800_000_000_000L, 25_000, 40_000, 80_000, 1_700_000, 1_700, 9_000, Protocol.MaxBeginMs + 1),
        };
        foreach (var badStage in badStages)
            Check(!Protocol.TryEncodeStage(badStage, 15_000, out _), "STAGE rejects cap, expiry, inversion or scalar violation");

        Check(!Protocol.TryEncodeStage(minStage, 0, out _)
            && !Protocol.TryEncodeStage(minStage, -1, out _)
            && !Protocol.TryEncodeStage(minStage, Protocol.MaxInteger + 1, out _),
            "STAGE rejects invalid qpcMs");

        // Pregrant ACTIVE requires positive JoinUntil; granted ACTIVE forbids JoinUntil.
        var noJoinBounds = MakeBounds(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, joinMs: null);
        Check(!Protocol.TryEncodeActive(Scope, noJoinBounds, 15_200, out _),
            "pregrant ACTIVE rejects missing JoinUntil");

        var grantedWithJoin = new FronteraTunnelRunTransportDeadlines(
            MakeBounds(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, joinMs: 1_000),
            1, 5_200L + 2_700L, 1_800_000_002_900L);
        Check(!Protocol.TryEncodeActive(Scope, grantedWithJoin, 15_200, out _),
            "granted ACTIVE rejects non-null JoinUntil");

        // Granted ACTIVE expired/inverted/over-cap grant vectors.
        var badTransports = new[]
        {
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 0, 2_700, 1_800_000_002_900L),
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, Protocol.MaxInteger + 1, 2_700, 1_800_000_002_900L),
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 1, 0, 1_800_000_002_900L),
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 1, -1, 1_800_000_002_900L),
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 1, Protocol.MaxTransportMs + 1, 1_800_000_002_900L),
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 1, 2_700, 1_800_000_000_200L),
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 1, 2_700, 1_800_000_000_199L),
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 1, 2_700, 0),
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 1, 2_700, Protocol.MaxInteger + 1),
            MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, 1, 2_700, long.MinValue),
        };
        foreach (var badTransport in badTransports)
            Check(!Protocol.TryEncodeActive(Scope, badTransport, 15_200, out _),
                "granted ACTIVE rejects expired, inverted or over-cap grant");

        // Projection checks: earlier UTC wins, and earlier mono wins even when UTC is skewed further ahead.
        var earlierUtc = MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500,
            1, monoTransportMs: 2_900, transportUntilUnix: 1_800_000_002_400L);
        Check(Protocol.TryEncodeActive(Scope, earlierUtc, 15_200, out var earlierUtcWire)
            && Text(earlierUtcWire).EndsWith(" 0 1 2200 1800000002400\n", StringComparison.Ordinal),
            "granted ACTIVE projects earlier UTC deadline into transportMs");

        var earlierMono = MakeTransport(5_200L, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500,
            1, monoTransportMs: 2_100, transportUntilUnix: 1_800_000_005_200L);
        Check(Protocol.TryEncodeActive(Scope, earlierMono, 15_200, out var earlierMonoWire)
            && Text(earlierMonoWire).EndsWith(" 0 1 2100 1800000005200\n", StringComparison.Ordinal),
            "granted ACTIVE keeps earlier monotonic deadline when UTC is further ahead");

        // Extreme boundary values avoid subtraction overflow.
        var highBase = long.MaxValue - 2_000_000L;
        var highGranted = MakeTransport(highBase, 2, Protocol.MaxInteger - 1_000,
            24_800, 39_800, 79_800, 1_699_800, 1_500,
            1, monoTransportMs: 2_500, transportUntilUnix: Protocol.MaxInteger);
        Check(Protocol.TryEncodeActive(Scope, highGranted, 15_200, out var highWire)
            && Text(highWire).EndsWith(" 0 1 1000 " + maxText + "\n", StringComparison.Ordinal),
            "granted ACTIVE avoids overflow near long.MaxValue and MaxInteger");

        var wideUtcSpan = MakeTransport(highBase, 2, 1,
            24_800, 39_800, 79_800, 1_699_800, 1_500,
            1, monoTransportMs: 2_500, transportUntilUnix: Protocol.MaxInteger);
        Check(Protocol.TryEncodeActive(Scope, wideUtcSpan, 15_200, out var wideWire)
            && Text(wideWire).EndsWith(" 0 1 2500 " + maxText + "\n", StringComparison.Ordinal),
            "granted ACTIVE avoids overflow across full 1..MaxInteger UTC span");

        var validCommon = MakeBounds(100, 2, 1_800_000_000_200L, 24_800, 39_800, 79_800, 1_699_800, 1_500, null);
        var extremeTransportMax = new FronteraTunnelRunTransportDeadlines(validCommon, 1, long.MaxValue, 1_800_000_002_900L);
        var extremeTransportMin = new FronteraTunnelRunTransportDeadlines(validCommon, 1, long.MinValue, 1_800_000_002_900L);
        var extremeSubtract = new FronteraTunnelRunTransportDeadlines(
            new FronteraTunnelRunDeadlines(RunId, 2, 0, 1_800_000_000_200L,
                long.MaxValue, 39_800, 79_800, 1_699_800, 1_500, null),
            1, long.MaxValue, 1_800_000_002_900L);
        var minValueDeadline = new FronteraTunnelRunTransportDeadlines(
            new FronteraTunnelRunDeadlines(RunId, 2, 100, 1_800_000_000_200L,
                long.MinValue, 39_900, 79_900, 1_699_900, 1_600, null),
            1, long.MinValue, 1_800_000_002_900L);
        var minObserved = new FronteraTunnelRunDeadlines(RunId, 2, long.MinValue, 1_800_000_000_200L,
            long.MaxValue, long.MaxValue, long.MaxValue, long.MaxValue, long.MaxValue, long.MaxValue);
        Check(!Protocol.TryEncodeActive(Scope, extremeTransportMax, 15_200, out _)
            && !Protocol.TryEncodeActive(Scope, extremeTransportMin, 15_200, out _)
            && !Protocol.TryEncodeActive(Scope, extremeSubtract, 15_200, out _)
            && !Protocol.TryEncodeActive(Scope, minValueDeadline, 15_200, out _)
            && !Protocol.TryEncodeActive(Scope, minObserved, 15_200, out _),
            "extreme long.MinValue and long.MaxValue inputs fail closed without throwing");
    }

    private static FronteraTunnelRunDeadlines MakeBounds(long observedAt, long sequence, long observedUnix,
        long nativeMs, long pollMs, long offerMs, long hardMs, long visibleMs, long? joinMs, string run = null)
        => new FronteraTunnelRunDeadlines(run ?? RunId, sequence, observedAt, observedUnix,
            observedAt + nativeMs, observedAt + pollMs, observedAt + offerMs, observedAt + hardMs, observedAt + visibleMs,
            joinMs.HasValue ? observedAt + joinMs.Value : (long?)null);

    private static FronteraTunnelRunStagingDeadlines MakeStaging(long observedAt, long sequence, long observedUnix,
        long nativeMs, long pollMs, long offerMs, long hardMs, long visibleMs, long? joinMs, long beginMs,
        string attempt = null, string run = null, string beginNonce = null)
        => new FronteraTunnelRunStagingDeadlines(attempt ?? Attempt, beginNonce ?? BeginNonce, observedAt + beginMs,
            MakeBounds(observedAt, sequence, observedUnix, nativeMs, pollMs, offerMs, hardMs, visibleMs, joinMs, run));

    private static FronteraTunnelRunTransportDeadlines MakeTransport(long observedAt, long sequence, long observedUnix,
        long nativeMs, long pollMs, long offerMs, long hardMs, long visibleMs,
        long grantSeq, long monoTransportMs, long transportUntilUnix, string run = null)
        => new FronteraTunnelRunTransportDeadlines(
            MakeBounds(observedAt, sequence, observedUnix, nativeMs, pollMs, offerMs, hardMs, visibleMs, null, run),
            grantSeq, observedAt + monoTransportMs, transportUntilUnix);

    private static string GrantLine(string grantSeq, string elapsed, string untilUnix, string ttl)
        => "FRONTERA-MEDIA-2 GRANT " + Attempt + " " + RunId + " " + BeginNonce
            + " " + grantSeq + " " + elapsed + " " + untilUnix + " " + ttl + "\n";

    private static string EvidenceLine(string kind, string payload)
        => "FRONTERA-MEDIA-2 EVIDENCE " + Attempt + " " + RunId + " " + BeginNonce
            + " " + kind + " " + payload + "\n";

    private static byte[] Bytes(string text) => Encoding.ASCII.GetBytes(text);
    private static string Text(byte[] wire) => Encoding.ASCII.GetString(wire);

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
        _checked++;
    }
}
