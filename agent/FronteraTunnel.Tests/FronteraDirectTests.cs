using System;
using System.Linq;
using System.Text;
using EightWest.Agent;
using D = EightWest.Agent.FronteraDirectContract;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Wire = EightWest.Agent.FronteraTunnelWire;

internal static partial class Program
{
    // Only this played authority uses the existing deterministic test provider.
    // The shared vector runner separately verifies Ed25519 with the offline provider.
    private static (string Stop, string Ended) DirectPair(string digest, long start, long end, string viewer,
        bool confirmed = true, int fault = 0, long? deadline = null)
    {
        var challenge = Enumerable.Repeat((byte)220, 32).ToArray();
        D.Record New(D.Op code, D.Sender role) => new D.Record {
            Code = code, Role = role, Digest = Base64(digest), Challenge = challenge
        };
        byte[] Sign(D.Record r, string key)
        {
            r.Signature = OwnerProofProvider.TestSignature(Base64(key).Concat(D.SigningBytes(r)).ToArray());
            return D.Encode(r);
        }
        var stop = New(D.Op.Stop, D.Sender.Authority);
        stop.Started = (ulong)start;
        stop.Deadline = (ulong)(deadline ?? start + 3000);
        var h = New(D.Op.HostStopped, D.Sender.Host);
        var v = New(D.Op.ViewerStopped, D.Sender.Viewer);
        h.Flags = v.Flags = 7;
        h.Settled = v.Settled = (ushort)Math.Min(2499, end - start);
        var ended = New(D.Op.Ended, D.Sender.Authority);
        ended.Ended = (ulong)end;
        ended.Reason = (byte)(confirmed ? 1 : 2);
        var hostProof = Sign(h, fault == 1 ? viewer : Text("sign"));
        var viewerProof = Sign(v, fault == 2 ? Text("sign") : viewer);
        ended.Evidence = confirmed ? hostProof.Concat(viewerProof).ToArray() : Array.Empty<byte>();
        var signed = Sign(ended, fault == 3 ? viewer : Text("authority"));
        if (fault == 4) signed = signed.Take(signed.Length - 149).ToArray();
        if (fault == 5) signed[signed.Length - 1] ^= 1;
        return (Wire.Base64Url(Sign(stop, Text("authority"))), Wire.Base64Url(signed));
    }

    // Read the replay's exact bytes. Only the prior local launch and permission
    // are supplied here. No clock, network or installed signature provider.
    private static int VerifyPeer(string file, string verifier)
    {
        var first = _checks;
        var provider = new Frontera.StopProof.Tests.GoSignatureVerifier(verifier);
        var started = Int("now");
        var hard = started + 60000;
        var challenge = ConsoleChallenge("launch", Text("public_key"));
        Check(Proof.SupportReceipt.TryRead(ConsoleLaunch(challenge, Text("attempt"), 5, 1), started, 1, out var receipt, ConsoleCandidate), "prior approval");
        var launch = new Proof.Launch(new object(), Text("attempt"), "tech", challenge, receipt, 5);
        string Key(byte n, int len = 32) => Wire.Base64Url(Enumerable.Repeat(n, len).ToArray());
        byte[] DecodeField(string value)
        {
            Check(Wire.TryBase64Url(value, value.Length * 6 / 8, out var bytes), "canonical signed fixture");
            return bytes;
        }
        var seen = new bool[5];
        foreach (string row in System.IO.File.ReadLines(file))
        {
            var w = row.Split(' ');
            Check(w.Length == 10, "trace width");
            var code = int.Parse(w[0]);
            Check(code >= 0 && code < seen.Length && !seen[code], "unique case");
            seen[code] = true;
            var begin = new Foreground.BeginData(Text("attempt"), Key(7, 16), Key(8), w[1], hard, Text("viewer"), "wss://relay.test", Key(3), Key(4));
            var registration = new Proof.Registration(new object(), launch, begin.Session, begin.Binding, Text("registration_nonce"),
                begin.Authority, begin.SocketTarget, started, 1, started + 12000, hard);
            var bootstrap = new Proof.HostBootstrap(new object(), registration, begin.ControlTicket, begin.MediaTicket);
            var authorization = new Foreground.BeginAuthorization(begin, new string('4', 32), w[2], w[3], 1, started, 2000);
            Check(FronteraStopProofScope.TryCreate(ConsoleOffer(), bootstrap, authorization, new string('5', 32), 60001, out var scope) && scope.Direct, "peer scope");
            var manifest = DecodeField(w[4]);
            var grant = new FronteraControlMessage(FronteraControlOp.Granted) {
                Sequence = 1, Until = 10100000, Wall = (ulong)(started + 10000),
                Envelope = Encoding.ASCII.GetString(DecodeField(w[7])), Other = Encoding.ASCII.GetString(DecodeField(w[8]))
            };
            var leases = new FronteraLeaseCheck(begin, w[2], w[3], provider, true);
            Check(leases.TryManifest(Encoding.ASCII.GetString(manifest)), "peer manifest");
            Check(leases.TryGrant(grant, started, 100000, out var left) && left == 10000, "both signed leases");
            Check(!leases.TryGrant(grant, started, 100000, out _), "never renew from repeated grant");
            var sample = new FronteraTunnelRunTime(1, started);
            var reader = new FronteraStopEvidence(scope, provider, sample, () => sample);
            Check(reader.VerifyStop(scope.Identity, manifest, Encoding.ASCII.GetBytes(w[5]), default) != null, "identical challenge");
            int delay = code == 3 ? 3000 : code == 4 ? 2999 : 0;
            sample = new FronteraTunnelRunTime(1 + delay, started + delay);
            var result = reader.VerifyEnded(scope.Identity, manifest, Encoding.ASCII.GetBytes(w[6]), default);
            bool expected = code == 0 || code == 4;
            Check(w[9] == (expected ? "1" : "0") && (result?.Outcome == FronteraStopOutcome.Confirmed) == expected, "both decisions " + code);
        }
        Check(seen.All(v => v), "all peer decisions");
        return _checks - first;
    }

    private sealed class ThrowOnEnd : IFronteraStopSignatureVerifier
    {
        private readonly OwnerProofProvider _valid = new OwnerProofProvider();
        public bool VerifyEd25519(byte[] key, byte[] body, byte[] signature)
        {
            if (body.Length >= 6 && body[4] == (byte)D.Op.Ended)
                throw new InvalidOperationException("played verifier failure");
            return _valid.VerifyEd25519(key, body, signature);
        }
    }

    private static int PlayedDirect()
    {
        int first = _checks;
        ConsoleVectors();
        ConsoleOffers();
        ConsoleRequests();
        ConsoleReplies();
        ConsoleProof();
        ConsoleSignedByTheRelay();
        var started = Int("now");
        var hard = started + 60000;
        var challenge = ConsoleChallenge("launch", Text("public_key"));
        Check(Proof.SupportReceipt.TryRead(ConsoleLaunch(challenge, Text("attempt"), 5, 1), started, 1, out var receipt, ConsoleCandidate), "played approval");
        var binding = Wire.Base64Url(Proof.BuildScopeBinding(challenge, 2, Hex(Text("attempt")), Hex(Text("raw_session")), Base64(Text("authority")),
            hard, Text("viewer"), Text("host"), Text("socket"), Hex(ConsoleCandidate), 5));
        var begin = new Foreground.BeginData(Text("attempt"), Text("session"), binding, Text("authority"), hard, Text("viewer"), Text("socket"), Text("control"), Text("media"));
        var launch = new Proof.Launch(new object(), Text("attempt"), "tech", challenge, receipt, 5);
        var registration = new Proof.Registration(new object(), launch, begin.Session, binding, Text("registration_nonce"), Text("authority"), Text("socket"), started, 1, started + 12000, hard);
        var bootstrap = new Proof.HostBootstrap(new object(), registration, Text("control"), Text("media"));
        var authorization = new Foreground.BeginAuthorization(begin, new string('4', 32), Text("kx"), Text("sign"), 1, started, 2000);
        Check(FronteraStopProofScope.TryCreate(ConsoleOffer(), bootstrap, authorization, new string('5', 32), 60001, out var scope) && scope.Direct, "bound scope");
        string Key(byte n) => Wire.Base64Url(Enumerable.Repeat(n, 32).ToArray());
        var fields = Object("type", "frontera-manifest-v2", "sid", begin.Session, "binding", binding, "purpose", "staff", "viewerOrigin", begin.ViewerOrigin,
            "hostOrigin", Wire.HostOrigin, "viewerKx", Key(209), "hostKx", Text("kx"), "viewerSign", Key(214), "hostSign", Text("sign"),
            "hardExpiryMs", hard, "payload", Payload);
        var manifest = Encoding.ASCII.GetBytes(FakePeer.Sign(fields));
        var digest = Wire.Base64Url(Proof.Hash(Bytes(fields)));
        var start = started + 100;
        var initial = new FronteraTunnelRunTime(101, start);
        var provider = new OwnerProofProvider();
        var sample = initial;
        FronteraStopEvidence Reader() => new FronteraStopEvidence(scope, provider, initial, () => sample);
        byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);
        foreach (var delay in new[] { 0, 2499, 2500, 2999, 3000, 7999, 8000 })
        {
            foreach (var fault in Enumerable.Range(0, 9))
            {
                sample = initial;
                var reader = Reader();
                var pair = DirectPair(fault == 7 ? Key(9) : digest, start, start + delay, Key(214), fault != 6, fault);
                var ok = reader.VerifyStop(scope.Identity, manifest, Ascii(pair.Stop), default);
                Check((ok != null) == (fault != 7), "only a matching Stop");
                sample = new FronteraTunnelRunTime(101 + delay, fault == 8 ? start - 1 : start + delay);
                var result = reader.VerifyEnded(scope.Identity, manifest, Ascii(pair.Ended), default);
                Check((result?.Outcome == FronteraStopOutcome.Confirmed) == (fault == 0 && delay < 3000), "verdict, identity, clock and both signatures");
                Check(reader.VerifyEnded(scope.Identity, manifest, Ascii(pair.Ended), default) == null, "never upgrade a verdict");
            }
        }
        sample = initial;
        var good = DirectPair(digest, start, start, Key(214));
        var logger = new FronteraLeaseCheck(begin, Text("kx"), Text("sign"), new ThrowOnEnd(), true);
        Check(logger.TryManifest(Encoding.ASCII.GetString(manifest)) && logger.Terminal(good.Ended) == null,
            "a logging verifier failure leaves terminal evidence for the collector");
        var pinned = fields.ToDictionary(k => k.Key, k => k.Value);
        pinned.Add("directPair", new string('a', 64));
        Check(FronteraStopEvidence.IsManifest(pinned, true) && !FronteraStopEvidence.IsManifest(pinned, false),
            "signed pin belongs to console v3 only");
        pinned["directPair"] = new string('A', 64);
        Check(!FronteraStopEvidence.IsManifest(pinned, true), "reject noncanonical pilot pin");
        foreach (var skew in new[] { -3000, -2001, -2000, -500, 500, 2000, 3000 })
        {
            var at = new FronteraTunnelRunTime(4101, start + 4000 + skew);
            var signed = DirectPair(digest, start + 4000, start + 4000, Key(214));
            var clocked = new FronteraStopEvidence(scope, provider, at, () => at);
            var notice = clocked.VerifyStop(scope.Identity, manifest, Ascii(signed.Stop), default);
            var end = clocked.VerifyEnded(scope.Identity, manifest, Ascii(signed.Ended), default);
            Check((notice != null && end?.Outcome == FronteraStopOutcome.Confirmed) == (skew >= -2000 && skew < 3000),
                "clock skew never extends the signed deadline");
        }
        var nonce = new string('6',32);
        FronteraStopEvidenceFrame Frame(FronteraStopEvidenceKind kind, string body) =>
            FronteraStopEvidenceFrame.FromPeer(scope.Identity.Attempt, scope.Identity.Run, nonce, kind, body);
        using (var collector = new FronteraStopResultCollector(scope, nonce, provider, () => sample,
            (a,b,c,t) => new FronteraStopNoticeReservation(true, sample)))
        {
            var id = scope.Identity;
            Check(collector.TryAccept(id, Frame(FronteraStopEvidenceKind.Manifest, Encoding.ASCII.GetString(manifest)))
                && collector.Revoke(initial), "duplicate fixture bound");
            var stopFrame = Frame(FronteraStopEvidenceKind.Stop, good.Stop);
            var endFrame = Frame(FronteraStopEvidenceKind.Ended, good.Ended);
            Check(collector.TryAccept(id, stopFrame) && collector.TryAccept(id, endFrame) &&
                System.Threading.SpinWait.SpinUntil(() => collector.ReadSnapshot(id).SignedTerminal.HasValue, 5000),
                "both worker verifications finished");
            Check(collector.TryAccept(id, stopFrame) && collector.TryAccept(id, endFrame)
                && !collector.ReadSnapshot(id).Uncertain, "worker wipes do not change duplicate identities");
            Check(!collector.TryAccept(id, Frame(FronteraStopEvidenceKind.Ended,
                DirectPair(digest, start, start + 1, Key(214)).Ended)) && collector.ReadSnapshot(id).Uncertain,
                "different repeated signed verdict invalidates settlement");
        }
        var wrong = new FronteraStopProofIdentity(1, new string('7', 32), new string('5', 32), new string('4', 32));
        Check(Reader().VerifyStop(wrong, manifest, Ascii(good.Stop), default) == null, "wrong attempt");
        Check(Reader().VerifyStop(scope.Identity, manifest, Ascii(good.Stop + "="), default) == null, "noncanonical");
        Check(Reader().VerifyEnded(scope.Identity, manifest, Ascii(good.Ended), default) == null, "lost control notice");
        foreach (var delay in new[] { 2499, 2500 })
            foreach (var debt in new[] { false, true })
                using (var collector = new FronteraStopResultCollector(scope, new string('6',32), provider, () => sample, (a,b,c,t) => default))
                {
                    Check(collector.Revoke(initial), "first revoke");
                    Check(!collector.Revoke(initial), "Stop cannot reset");
                    Check(collector.RecordLocalSettlement(scope.Identity, new FronteraTunnelRunTime(101 + delay, start + delay), !debt, true, true), "local settlement");
                    var state = collector.ReadSnapshot(scope.Identity);
                    Check(state.TimelyDrain == (!debt && delay < 2500) && !state.Confirmed, "unpaid work or no viewer never confirms");
                }
        return _checks - first;
    }
}
