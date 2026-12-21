using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;
using Frontera.StopProof.Tests;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Wire = EightWest.Agent.FronteraTunnelWire;

internal static class Program
{
    private const long Now = 1700000000000, Started = 100;
    private const string PrepareNonce = "1234567890abcdef1234567890abcdef";
    private const string BrokerAttempt = "abcdef1234567890abcdef1234567890";
    private const string Connection = "abcdef12345678901234567890abcdef";
    private static readonly CancellationToken Token = CancellationToken.None;
    private static int _checks;

    private static int Main(string[] args)
    {
        try
        {
            if (ProviderChecks.TryRunRejection(args, Check))
            {
                Console.WriteLine($"Stop signature provider rejection passed {_checks} checks.");
                return 0;
            }
            if (args.Length != 1 && args.Length != 2) return 2;

            var go = new GoSignatureVerifier(args[0]);
            VerifyStopEvidence(go, "synthetic Go signature provider");
            if (args.Length == 2)
            {
                var provider = FronteraStopSignatureVerifier.LoadForOfflineTest(Path.GetFullPath(args[1]));
                Check(provider != null, "pinned Ed25519 provider starts and self-tests");
                var baseline = _checks;
                ProviderChecks.Vectors(provider, go, Check);
                Console.WriteLine($"Pinned Ed25519 provider passed {_checks - baseline} direct signature checks.");
                VerifyStopEvidence(provider, "pinned Ed25519 signature provider");
            }
            return 0;
        }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }

    private static void VerifyStopEvidence(IFronteraStopSignatureVerifier provider, string description)
    {
        var baseline = _checks;
        var f = new Fixture(provider);
        VerifyTrustedScope(f);
        VerifyEvidence(f);
        VerifyDeadlines(f);
        VerifyUnconfirmed(f);
        VerifyConcurrentDelivery(f);
        Console.WriteLine($"Production-source Stop proof passed {_checks - baseline} checks with {description}.");
        baseline = _checks;
        CollectorChecks.Run(provider, f.Scope(), hardUntil => f.Scope(hardUntil), f.Frame, Check);
        Console.WriteLine($"Production-source Stop result collector passed {_checks - baseline} checks with {description}.");
    }

    private static void VerifyTrustedScope(Fixture f)
    {
        Check(f.TryScope(out var scope) && scope.Identity.Run == PrepareNonce && scope.Identity.Attempt == BrokerAttempt
            && scope.Identity.Connection == Connection && scope.Identity.Generation == f.Offer.Generation, "pinned authenticated scope");
        Check(!f.TryScope(out _, offer: Fixture.NewOffer("rotated-synthetic-bearer")), "swapped offer generation rejected");
        Check(!f.TryScope(out _, beginAttempt: new string('e', 32)), "swapped BEGIN attempt rejected");
        Check(!f.TryScope(out _, socket: "wss://swapped.frontera.test:8444"), "swapped BEGIN socket rejected");
        Check(!f.TryScope(out _, session: Key(9, 16)), "swapped BEGIN session rejected");
        Check(!f.TryScope(out _, control: Key(11, 32)), "swapped BEGIN ticket rejected");
        Check(!f.TryScope(out _, hostKx: f.Value("hostSign")), "identical prepared keys rejected");
        Check(!f.TryScope(out _, hostKx: f.Value("authorityPublicKey")), "authority key cannot be a host endpoint key");
        Check(!f.TryScope(out _, hardUntil: Started + 20_000), "untrusted extended monotonic cutoff rejected");
    }

    private static void VerifyEvidence(Fixture f)
    {
        var manifest = f.Frame("manifest");
        var stop = f.Frame("stop");
        var ended = f.Frame("ended");
        f.Sample(600, 600);
        var scope = f.Scope();
        var evidence = f.Evidence(scope);
        var actual = scope.Identity;
        foreach (var wrong in new[]
        {
            new FronteraStopProofIdentity(actual.Generation + 1, actual.Attempt, actual.Run, actual.Connection),
            new FronteraStopProofIdentity(actual.Generation, new string('e', 32), actual.Run, actual.Connection),
            new FronteraStopProofIdentity(actual.Generation, actual.Attempt, new string('e', 32), actual.Connection),
            new FronteraStopProofIdentity(actual.Generation, actual.Attempt, actual.Run, new string('e', 32)),
        })
            Check(evidence.VerifyStop(wrong, manifest, stop, Token) == null
                && evidence.VerifyEnded(wrong, manifest, ended, Token) == null, "swapped generation, attempt, run or connection does not accept evidence");

        Check(evidence.VerifyStop(actual, f.ModifiedEnvelope("manifest", "signature"), stop, Token) == null,
            "manifest signature is independently verified");
        Check(evidence.VerifyStop(actual, manifest, f.ModifiedEnvelope("stop", "signature"), Token) == null,
            "Stop signature is independently verified");
        Check(evidence.VerifyEnded(actual, manifest, f.ModifiedEnvelope("ended", "signature"), Token) == null,
            "Ended signature is independently verified");
        Check(evidence.VerifyStop(actual, manifest, f.ModifiedEnvelope("stop", "body"), Token) == null,
            "the provider verifies the exact signed body bytes");
        Check(evidence.VerifyStop(actual, manifest, f.AddDuplicateField("stop"), Token) == null,
            "duplicate envelope fields are rejected before crypto");
        Check(evidence.VerifyStop(actual, new byte[FronteraStopEvidence.MaxEnvelopeBytes + 1], stop, Token) == null,
            "oversized envelope is rejected before crypto");
        Check(evidence.VerifyEnded(actual, manifest, Encoding.ASCII.GetBytes("{\"confirmed\":true}"), Token) == null,
            "unsigned ENDED indication carries no Stop evidence");
        Check(evidence.VerifyEnded(actual, manifest, stop, Token) == null, "Stop notice cannot stand in for Ended");
        Check(evidence.VerifyStop(actual, manifest, ended, Token) == null, "Ended cannot stand in for Stop notice");
        var other = f.Evidence(f.Scope(hostKx: Key(15, 32)));
        Check(other.VerifyStop(actual, manifest, stop, Token) == null, "signed manifest cannot swap the prepared host key");
        Check(f.Evidence(f.Scope(authority: Key(17, 32))).VerifyStop(actual, manifest, stop, Token) == null,
            "a different pinned authority cannot authenticate the same manifest");

        var receipt = evidence.VerifyStop(actual, manifest, stop, Token);
        Check(receipt?.Identity.Run == PrepareNonce && receipt.Until == Started + 2200 && receipt.DeadlineUnix == Now + 2200,
            "exact signed Stop preserves the original deadline despite transit");
        var recorded = 0;
        bool Record(string run, long until) { recorded++; return run == PrepareNonce && until == Started + 2200; }
        Check(!f.Evidence(scope).TryRecordNotice(actual, receipt, Record, Token)
            && evidence.TryRecordNotice(actual, receipt, Record, Token) && !evidence.TryRecordNotice(actual, receipt, Record, Token)
            && recorded == 1, "signed Stop is recordable once in the exact collector");
        Check(evidence.VerifyStop(actual, manifest, stop, Token) == null, "exact signed Stop replay rejected");
        var terminal = evidence.VerifyEnded(actual, manifest, ended, Token);
        Check(terminal?.Outcome == FronteraStopOutcome.Confirmed && terminal.EndedUnix == Now + 200,
            "separate authenticated confirmed terminal outcome");
        Check(evidence.VerifyEnded(actual, manifest, ended, Token) == null, "terminal replay rejected");

        var lostStop = f.Evidence(scope);
        Check(lostStop.VerifyStop(actual, manifest, null, Token) == null
            && lostStop.VerifyEnded(actual, manifest, ended, Token)?.Outcome == FronteraStopOutcome.Confirmed
            && !lostStop.TryRecordNotice(actual, null, Record, Token)
            && lostStop.VerifyStop(actual, manifest, stop, Token) == null && recorded == 1,
            "independent signed Ended survives a lost Stop notice, but that notice cannot be invented or applied after terminal");
        var lostEnded = f.Evidence(scope);
        Check(lostEnded.VerifyStop(actual, manifest, stop, Token) != null && lostEnded.VerifyEnded(actual, manifest, null, Token) == null,
            "a signed Stop command and missing Ended never produce terminal confirmation");
    }

    private static void VerifyDeadlines(Fixture f)
    {
        var scope = f.Scope();
        var id = scope.Identity;
        var manifest = f.Frame("manifest");
        var stop = f.Frame("stop");
        var ended = f.Frame("ended");
        f.Sample(2200, 2200);
        Check(f.Evidence(scope).VerifyStop(id, manifest, stop, Token) == null, "signed deadline is exclusive");
        f.Sample(3000, 3000);
        Check(f.Evidence(scope).VerifyEnded(id, manifest, ended, Token) == null, "confirmed evidence cannot extend the original Stop budget");
        f.Sample(100, 100);
        Check(f.Evidence(scope).VerifyEnded(id, manifest, ended, Token) == null, "future-dated terminal result rejected");
        var hardScope = f.Scope(hardUntil: Started + 500);
        f.Sample(400, 400);
        var hardAttempt = f.Evidence(hardScope);
        var receipt = hardAttempt.VerifyStop(id, manifest, stop, Token);
        Check(receipt?.Until == Started + 500, "earlier local hard expiry limits the receipt");
        f.Sample(500, 500);
        Check(!hardAttempt.TryRecordNotice(id, receipt, (_, __) => true, Token), "hard elapsed cutoff prevents handoff");
        f.Sample(401, 401);
        Check(!hardAttempt.TryRecordNotice(id, receipt, (_, __) => true, Token), "rollback cannot reopen an observed hard cutoff");

        foreach (var wall in new long[] { 2199, 2200 })
        {
            f.Sample(600, 600);
            var attempt = f.Evidence(scope);
            var validations = 0;
            f.Verifier.AfterVerification = () => { if (++validations == 2) f.Sample(650, wall); };
            try
            {
                receipt = attempt.VerifyStop(id, manifest, stop, Token);
                Check(wall == 2199 ? receipt?.Until == Started + 651 : receipt == null, "verification completion reprojects signed wall deadline");
            }
            finally { f.Verifier.AfterVerification = null; }

            f.Sample(600, 600);
            attempt = f.Evidence(scope);
            receipt = attempt.VerifyStop(id, manifest, stop, Token);
            f.Sample(650, wall);
            Check(attempt.TryRecordNotice(id, receipt, (_, until) => until == Started + 651, Token) == (wall == 2199),
                "owner handoff reprojects signed wall deadline");
        }

        f.Sample(600, 600);
        var rollback = f.Evidence(scope);
        receipt = rollback.VerifyStop(id, manifest, stop, Token);
        f.Sample(601, 599);
        Check(!rollback.TryRecordNotice(id, receipt, (_, __) => true, Token), "wall rollback poisons the collector");
        f.Sample(650, 650);
        Check(rollback.VerifyEnded(id, manifest, ended, Token) == null, "clock poisoning is sticky");
        Check(f.Evidence(scope).VerifyStop(id, manifest, stop, new CancellationToken(true)) == null, "canceled verification earns no receipt");
    }

    private static void VerifyUnconfirmed(Fixture f)
    {
        var scope = f.Scope();
        var id = scope.Identity;
        var manifest = f.Frame("manifest");
        var stop = f.Frame("stopLong");
        FronteraStopEvidence Prepared(byte[] usedManifest = null)
        {
            f.Sample(600, 600);
            var collector = f.Evidence(scope);
            Check(collector.VerifyStop(id, usedManifest ?? manifest, stop, Token) != null, "authentic Stop before unconfirmed outcome");
            return collector;
        }

        f.Sample(3100, 3100);
        Check(f.Evidence(scope).VerifyEnded(id, manifest, f.Frame("unconfirmedBefore"), Token) == null,
            "signed unconfirmed result requires the exact accepted Stop window");
        foreach (var test in new[] { ("unconfirmedBeforeLower", false), ("unconfirmedAtLower", true),
            ("unconfirmedBefore", true), ("unconfirmedAtDeadline", true), ("unconfirmedAfterDeadline", false) })
        {
            var collector = Prepared();
            f.Sample(3100, 3100);
            var result = collector.VerifyEnded(id, manifest, f.Frame(test.Item1), Token);
            Check((result?.Outcome == FronteraStopOutcome.Unconfirmed) == test.Item2, "separate unconfirmed bounds for " + test.Item1);
            if (test.Item2) Check(collector.VerifyEnded(id, manifest, f.Frame(test.Item1), Token) == null, "unconfirmed result is one-shot");
        }

        var changed = (byte[])manifest.Clone();
        var evidence = Prepared(changed);
        changed[1] = (byte)' ';
        f.Sample(3100, 3100);
        Check(evidence.VerifyEnded(id, changed, f.Frame("unconfirmedBefore"), Token) == null
            && evidence.VerifyEnded(id, manifest, f.Frame("unconfirmedBefore"), Token)?.Outcome == FronteraStopOutcome.Unconfirmed,
            "verified Stop retains the immutable exact manifest");
        evidence = Prepared();
        f.Sample(8000, 8000);
        Check(evidence.VerifyEnded(id, manifest, f.Frame("unconfirmedBefore"), Token) == null, "unconfirmed observation expires at eight seconds");
        evidence = Prepared();
        f.Sample(4000, 10000);
        Check(evidence.VerifyEnded(id, manifest, f.Frame("unconfirmedBefore"), Token) == null, "wall hard cutoff also closes unconfirmed observation");
    }

    private static void VerifyConcurrentDelivery(Fixture f)
    {
        f.Sample(600, 600);
        var scope = f.Scope();
        var collector = f.Evidence(scope);
        using (var inVerification = new ManualResetEventSlim())
        using (var release = new ManualResetEventSlim())
        {
            f.Verifier.AfterVerification = () => { inVerification.Set(); if (!release.Wait(3000)) throw new TimeoutException(); };
            try
            {
                var first = Task.Run(() => collector.VerifyStop(scope.Identity, f.Frame("manifest"), f.Frame("stop"), Token));
                Check(inVerification.Wait(3000), "synthetic provider reached during concurrent Stop delivery");
                Check(collector.VerifyStop(scope.Identity, f.Frame("manifest"), f.Frame("stop"), Token) == null,
                    "concurrent Stop does not acquire a second verification slot");
                release.Set();
                Check(first.GetAwaiter().GetResult() != null, "exact in-flight delivery resolves once");
            }
            finally { release.Set(); f.Verifier.AfterVerification = null; }
        }
    }

    private static void Check(bool condition, string message)
    { if (!condition) throw new InvalidOperationException(message); _checks++; }

    private static string Key(byte value, int length)
    {
        var bytes = new byte[length];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = value;
        return Wire.Base64Url(bytes);
    }

    private sealed class ObservedVerifier : IFronteraStopSignatureVerifier
    {
        private readonly IFronteraStopSignatureVerifier _provider;
        internal Action AfterVerification;

        internal ObservedVerifier(IFronteraStopSignatureVerifier provider) { _provider = provider; }

        public bool VerifyEd25519(byte[] publicKey, byte[] body, byte[] signature)
        {
            if (!_provider.VerifyEd25519(publicKey, body, signature)) return false;
            AfterVerification?.Invoke();
            return true;
        }
    }

    private sealed class Fixture
    {
        internal readonly ObservedVerifier Verifier;
        internal readonly FronteraTunnelOffer Offer = NewOffer("synthetic-bearer");
        private readonly JavaScriptSerializer _serializer = new JavaScriptSerializer();
        private readonly Dictionary<string, object> _vectors, _values;
        private FronteraTunnelRunTime _sample;

        internal Fixture(IFronteraStopSignatureVerifier provider)
        {
            Verifier = new ObservedVerifier(provider);
            _vectors = _serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(
                Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "synthetic-wire.json")));
            _values = (Dictionary<string, object>)_vectors["scope"];
        }

        internal string Value(string name) => (string)_values[name];
        internal void Sample(long offset, long wall) => _sample = new FronteraTunnelRunTime(Started + offset, Now + wall);
        internal byte[] Frame(string name) => Encoding.UTF8.GetBytes(_serializer.Serialize(_vectors[name]));
        internal FronteraStopEvidence Evidence(FronteraStopProofScope scope)
            => new FronteraStopEvidence(scope, Verifier, new FronteraTunnelRunTime(Started, Now), () => _sample);

        internal byte[] ModifiedEnvelope(string name, string field)
        {
            var frame = new Dictionary<string, object>((Dictionary<string, object>)_vectors[name]);
            var value = (string)frame[field];
            frame[field] = (value[0] == 'A' ? 'B' : 'A') + value.Substring(1);
            return Encoding.UTF8.GetBytes(_serializer.Serialize(frame));
        }

        internal byte[] AddDuplicateField(string name)
            => Encoding.UTF8.GetBytes("{\"b\\u006fdy\":\"x\"," + Encoding.UTF8.GetString(Frame(name)).Substring(1));

        internal FronteraStopProofScope Scope(long hardUntil = Started + 10000, string hostKx = null, string authority = null)
        {
            if (!TryScope(out var scope, hardUntil: hardUntil, hostKx: hostKx, authority: authority))
                throw new InvalidOperationException("Invalid synthetic scope.");
            return scope;
        }

        internal bool TryScope(out FronteraStopProofScope scope, FronteraTunnelOffer offer = null, string beginAttempt = null,
            string socket = null, string session = null, string control = null, string hostKx = null, string authority = null,
            long hardUntil = Started + 10000)
        {
            var owner = new object();
            var challenge = new byte[154];
            long[] binding = { 1, 2, 3, 4, Offer.Generation };
            for (int field = 0; field < binding.Length; field++)
                for (int index = 0; index < 8; index++) challenge[34 + field * 8 + index] = (byte)(binding[field] >> ((7 - index) * 8));
            var launch = new Proof.Launch(owner, BrokerAttempt, "admin", challenge);
            const string target = "wss://socket.frontera.test:8444";
            var hard = Convert.ToInt64(_values["hardExpiryMs"], CultureInfo.InvariantCulture);
            var registration = new Proof.Registration(owner, launch, Value("sid"), Value("binding"), Key(10, 32),
                authority ?? Value("authorityPublicKey"), target, Now - 10, Started - 10, Now + 100, hard);
            var bootstrap = new Proof.HostBootstrap(owner, registration, Key(5, 32), Key(6, 32));
            var data = new Foreground.BeginData(beginAttempt ?? launch.Attempt, session ?? registration.Session,
                registration.Binding, registration.AuthorityPublicKey, hard, Value("viewerOrigin"), socket ?? target,
                control ?? bootstrap.ControlTicket, bootstrap.MediaTicket);
            var begin = new Foreground.BeginAuthorization(data, Connection, hostKx ?? Value("hostKx"), Value("hostSign"),
                Started - 10, Now - 10, Started + 100);
            return FronteraStopProofScope.TryCreate(offer ?? Offer, bootstrap, begin, PrepareNonce, hardUntil, out scope);
        }

        internal static FronteraTunnelOffer NewOffer(string bearer)
        {
            const string origin = "https://viewer.frontera.test:8443";
            var bearerHash = Proof.Hex(Proof.Hash(Encoding.UTF8.GetBytes(bearer)));
            var generation = (long)(Proof.ReadUInt64(Proof.Hash(Encoding.ASCII.GetBytes("milepost-frontera-generation-v1\n2\n3\n4\n"
                + bearerHash)), 0) >> 4) + 1;
            var heartbeat = new Dictionary<string, object>
            {
                ["ok"] = true, ["agent_id"] = 4,
                ["frontera"] = new Dictionary<string, object> { ["contract"] = Wire.Protocol, ["generation"] = generation, ["ttl_seconds"] = 90 },
            };
            if (!FronteraTunnelOffer.TryRead(heartbeat, origin, bearer, 4, 0, out var offer))
                throw new InvalidOperationException("Invalid synthetic generation.");
            return offer;
        }
    }
}
