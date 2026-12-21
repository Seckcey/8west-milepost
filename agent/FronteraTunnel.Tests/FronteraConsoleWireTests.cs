using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using EightWest.Agent;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Operation = EightWest.Agent.FronteraTunnelOperation;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Report = EightWest.Agent.FronteraConsoleReport;
using Wire = EightWest.Agent.FronteraTunnelWire;

// Sessions that follow the Windows screen, as Milepost, the broker and this PC agree on them. Every field one at a time, and the
// older kind next to it, because neither may ever stand in for the other.
internal static partial class Program
{
    private static readonly string ConsoleCandidate = string.Concat(Enumerable.Repeat("5c0f9d1a", 8));
    private static readonly string ConsoleReference = Proof.Hex(Proof.Hash(Encoding.ASCII.GetBytes("synthetic")));
    private const string Payload = Wire.ConsolePayload;

    private static int TestConsoleWire()
    {
        var start = _checks;
        ConsoleVectors();
        ConsoleOffers();
        FleetProof();
        ConsoleRequests();
        ConsoleReplies();
        ConsoleProof();
        ConsoleManifests();
        ConsoleSignedByTheRelay();
        ConsoleRun();
        ConsoleLimits();
        ConsoleCancelled();
        return _checks - start;
    }

    // ---- what the other side says

    private static byte[] ConsolePolicy() => Proof.SupportReceipt.PolicyTranscript(Int("tenant"), Int("client"), Int("agent"), Int("generation"), Int("staff"), "tech",
        ConsoleReference, 1797264000L, 1797264120L, ConsoleCandidate);
    private static long ConsoleGeneration => Proof.SupportReceipt.GenerationOf(Proof.Hash(ConsolePolicy()));

    private static Dictionary<string, object> ConsoleHeartbeat(string candidate = null, long? generation = null)
        => Object("ok", true, "agent_id", Int("agent"), "frontera", Object("contract", Wire.Protocol, "generation", generation ?? ConsoleGeneration, "ttl_seconds", 90,
            "payload", Payload, "candidate_sha256", candidate ?? ConsoleCandidate));

    private static FronteraTunnelOffer ConsoleOffer(long receivedAt = 1, string candidate = null, long? generation = null)
        => FronteraTunnelOffer.TryRead(ConsoleHeartbeat(candidate, generation), Text("viewer"), Text("bearer"), Int("agent"), receivedAt, out var offer) ? offer
            : throw new InvalidOperationException("The console offer was refused");

    private static byte[] ConsoleChallenge(string template, string publicKey)
    {
        var bytes = ReplaceFingerprint(Text(template), publicKey);
        for (var i = 0; i < 8; ++i) bytes[73 - i] = (byte)(ConsoleGeneration >> (i * 8));
        return bytes;
    }

    private static Dictionary<string, object> ConsoleLaunch(byte[] challenge, string attempt, long revision, long sequence)
    {
        var reply = Reply("launch", "attempt", attempt, "user_id", Int("staff"), "role", "tech", "challenge", Proof.Hex(challenge), "payload", Payload, "admission_revision", revision, "report_seq", sequence);
        var input = "frontera-staff-launch-v1\n" + Proof.Hex(Proof.Hash(ConsolePolicy())) + "\n" + attempt + "\n" + reply["challenge"];
        reply["support"] = Object("scope", "screen_and_control", "enrollment_generation", Int("generation"), "reference_hash", ConsoleReference,
            "valid_from", 1797264000L, "expires_at", 1797264120L, "binding", Proof.Hex(Proof.Hash(Encoding.ASCII.GetBytes(input))), "payload", Payload, "candidate_sha256", ConsoleCandidate);
        return reply;
    }

    private static byte[] Bytes(Dictionary<string, object> reply) => Encoding.UTF8.GetBytes(Json.Serialize(reply));
    private static Dictionary<string, object> Without(Dictionary<string, object> source, params string[] names)
    {
        var less = Copy(source);
        foreach (var name in names) less.Remove(name);
        return less;
    }
    private static Dictionary<string, object> With(Dictionary<string, object> source, string name, object value)
    {
        var more = Copy(source);
        more[name] = value;
        return more;
    }

    // ---- the cases

    // The digests of the shared file. The broker's own code gives the same ones.
    private static void ConsoleVectors()
    {
        var file = (Dictionary<string, object>)Json.DeserializeObject(File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixtures", "console-binding-v1.json")));
        var scopes = ((object[])file["scope"]).Cast<Dictionary<string, object>>().ToArray();
        string Digest(Dictionary<string, object> v)
        {
            object Get(string name) => v.TryGetValue(name, out var found) ? found : null;
            var launch = new byte[154];
            var at = 34;
            foreach (var name in new[] { "staff_id", "tenant_id", "client_id", "agent_id", "generation" })
                for (var shift = 56; shift >= 0; shift -= 8) launch[at++] = (byte)(Convert.ToInt64(Get(name)) >> shift);
            Hex((string)Get("device_key_hash")).CopyTo(launch, 74);
            Hex((string)Get("launch_nonce")).CopyTo(launch, 122);
            return Proof.Hex(Proof.BuildScopeBinding(launch, (string)Get("role") == "admin" ? (byte)1 : (byte)2, Hex((string)Get("attempt")), Hex((string)Get("session")), Hex((string)Get("authority")),
                Convert.ToInt64(Get("hard_deadline_ms")), (string)Get("viewer_origin"), (string)Get("host_origin"), (string)Get("socket_target"),
                Get("candidate_sha256") is string candidate ? Hex(candidate) : null, Convert.ToInt64(Get("admission_revision") ?? 0L)));
        }
        foreach (var v in scopes)
        {
            Check(Digest(v) == (string)v["digest"] && Wire.Base64Url(Hex(Digest(v))) == (string)v["binding"], "shared scope digest: " + v["name"]);
            foreach (var other in scopes.Where(it => it != v)) Check(Digest(v) != (string)other["digest"], "which fits no other scope");
        }
        var console = scopes.Single(it => (string)it["name"] == "console");
        foreach (var change in new Dictionary<string, object> { ["staff_id"] = 24, ["generation"] = 5, ["attempt"] = new string('1', 32), ["admission_revision"] = 4,
            ["candidate_sha256"] = new string('b', 64), ["hard_deadline_ms"] = 1L, ["socket_target"] = "wss://other.frontera.test" })
            Check(Digest(With(console, change.Key, change.Value)) != (string)console["digest"], "another " + change.Key + " is another scope");

        foreach (var v in ((object[])file["policy"]).Cast<Dictionary<string, object>>())
        {
            var transcript = Proof.SupportReceipt.PolicyTranscript(Convert.ToInt64(v["tenant_id"]), Convert.ToInt64(v["client_id"]), Convert.ToInt64(v["agent_id"]), Convert.ToInt64(v["enrollment_generation"]),
                v["staff_user_id"], v["role"], (string)v["reference_hash"], Convert.ToInt64(v["valid_from"]), Convert.ToInt64(v["expires_at"]), v.TryGetValue("candidate_sha256", out var candidate) ? (string)candidate : null);
            var digest = Proof.Hash(transcript);
            Check(Encoding.ASCII.GetString(transcript) == (string)v["transcript"] && Proof.Hex(digest) == (string)v["digest"]
                && Proof.SupportReceipt.GenerationOf(digest) == Convert.ToInt64(v["generation"]), "shared policy: " + v["name"]);
            var reply = Object("attempt", v["attempt"], "challenge", v["challenge"], "user_id", Convert.ToInt64(v["staff_user_id"]), "role", v["role"]);
            var receipt = Object("scope", "screen_and_control", "enrollment_generation", Convert.ToInt64(v["enrollment_generation"]), "reference_hash", v["reference_hash"],
                "valid_from", Convert.ToInt64(v["valid_from"]), "expires_at", Convert.ToInt64(v["expires_at"]), "binding", v["support_binding"]);
            if (candidate != null) { receipt["payload"] = v["payload"]; receipt["candidate_sha256"] = candidate; }
            reply["support"] = receipt;
            Check(Proof.SupportReceipt.TryRead(reply, 1797264000500L, 1, out var read, (string)candidate) && read.Matches(Convert.ToInt64(v["tenant_id"]), Convert.ToInt64(v["client_id"]), Convert.ToInt64(v["agent_id"]),
                Convert.ToInt64(v["enrollment_generation"]), Convert.ToInt64(v["generation"])), "and its receipt");
            Check(!Proof.SupportReceipt.TryRead(reply, 1797264000500L, 1, out _, candidate == null ? ConsoleCandidate : null), "which is none for the other kind");
        }
    }

    private static void ConsoleOffers()
    {
        var offer = ConsoleOffer();
        Check(offer.Console && offer.Candidate == ConsoleCandidate && !Offer().Console && Offer().Candidate == null, "an offer says which kind it is");
        var fields = (Dictionary<string, object>)ConsoleHeartbeat()["frontera"];
        bool Reads(Dictionary<string, object> changed) => FronteraTunnelOffer.TryRead(With(ConsoleHeartbeat(), "frontera", changed), Text("viewer"), Text("bearer"), Int("agent"), 1, out _);
        Check(Reads(fields), "the exact offer");
        foreach (var name in fields.Keys) Check(!Reads(Without(fields, name)), "an offer without " + name + " is none");
        foreach (var change in new (string Name, object Value)[] { ("payload", "frontera_console_v1"), ("payload", null), ("payload", ""), ("candidate_sha256", ConsoleCandidate.ToUpperInvariant()),
            ("candidate_sha256", new string('0', 64)), ("candidate_sha256", "ab"), ("candidate_sha256", null), ("ttl_seconds", 91), ("generation", 0), ("extra", 1) })
            Check(!Reads(With(fields, change.Name, change.Value)), "an offer with another " + change.Name + " is none");

        var bound = offer.BindEpoch(null);
        Check(bound.IsCurrent(ConsoleOffer(2).BindEpoch(bound), 3), "the next heartbeat keeps the registration");
        foreach (var other in new[] { ConsoleOffer(2, new string('a', 64)), ConsoleOffer(2, generation: 7), Offer(2) })
            Check(!bound.IsCurrent(other.BindEpoch(bound), 3), "other parts, another approval or the older kind never do");
        Check(FronteraTunnelOffer.TryRead(With(ConsoleHeartbeat(), "frontera", Without(fields, "payload", "candidate_sha256")), Text("viewer"), Text("bearer"), Int("agent"), 2, out var older)
            && older.Generation == offer.Generation && !bound.IsCurrent(older.BindEpoch(bound), 3), "not even with the same generation");
        Check(Offer().MatchesGeneration(Int("tenant"), Int("client"), Int("agent"), Int("generation"))
            && !ConsoleOffer(1, generation: Int("generation")).MatchesGeneration(Int("tenant"), Int("client"), Int("agent"), Int("generation")), "enrollment alone is enough for the older kind only");
    }

    private static void ConsoleRequests()
    {
        var hex = new string('b', 64);
        bool Encode(Operation operation, out Dictionary<string, object> fields, Report? report = null, string candidate = null)
        {
            bool open = operation == Operation.RegistrationOpen, status = operation == Operation.RegistrationStatus, poll = operation == Operation.Poll, host = operation == Operation.RegisterHost;
            var scoped = !open && !status && !poll;
            var encoded = Wire.TryEncode(operation, Int("generation"), Text("public_key"), out var body, scoped ? Text("attempt") : null, scoped && operation != Operation.Prove ? Text("session") : null,
                scoped && operation != Operation.ChallengeMedia ? new string('a', 128) : null, host ? Text("kx") : null, host ? Text("sign") : null,
                poll || status ? hex : null, open || status ? hex : null, status ? 5 : (long?)null, candidate, report);
            fields = encoded ? Decode(body) : null;
            return encoded;
        }
        foreach (var operation in new[] { Operation.Prove, Operation.RegisterHost, Operation.ChallengeMedia, Operation.RenewMedia, Operation.RegistrationOpen, Operation.RegistrationStatus })
        {
            Check(Encode(operation, out var older) & Encode(operation, out var console, candidate: ConsoleCandidate), "both kinds of " + operation);
            var expected = operation == Operation.RegistrationStatus ? new string[0] : operation == Operation.RegistrationOpen ? new[] { "candidate_sha256", "payload" } : new[] { "payload" };
            Check(older.All(it => Equals(console[it.Key], it.Value)) && console.Keys.Except(older.Keys).OrderBy(it => it, StringComparer.Ordinal).SequenceEqual(expected), operation + " adds exactly what it has to");
            Check(expected.Length == 0 || Equals(console["payload"], Payload), "and says what it is for");
        }
        foreach (var state in new[] { "checking", "paused", "prelogon", "locked", "desktop", "ordinary", "unverified", "remote", "multiple", "unsupported", "cleanup", "unavailable", "starting", "active" })
        {
            var names = state == "starting" || state == "active";
            Check(Encode(Operation.Poll, out var poll, new Report(state, 4, 9, names ? Text("attempt") : null), ConsoleCandidate) && poll.Count == (names ? 10 : 9) && Equals(poll["payload"], Payload)
                && Equals(poll["console_state"], state) && Equals(poll["admission_revision"], 4L) && Equals(poll["report_seq"], 9L) && poll.ContainsKey("attempt") == names, "a poll says " + state);
            Check(!names || Equals(poll["attempt"], Text("attempt")), "and which session");
            Check(!Encode(Operation.Poll, out _, new Report(state, 4, 9, names ? null : Text("attempt")), ConsoleCandidate), "exactly when there is one: " + state);
        }
        foreach (var wrong in new[] { new Report("open", 4, 9), new Report(null, 4, 9), new Report("locked", 0, 9), new Report("locked", 4, 0), new Report("locked", -1, 9),
            new Report("starting", 4, 9, new string('0', 32)), new Report("starting", 4, 9, "AB") })
            Check(!Encode(Operation.Poll, out _, wrong, ConsoleCandidate), "no other report is ever sent");
        Check(!Encode(Operation.Poll, out _, null, ConsoleCandidate) && !Encode(Operation.Poll, out _, new Report("locked", 4, 9)) && !Encode(Operation.Prove, out _, new Report("locked", 4, 9), ConsoleCandidate),
            "a report belongs to every poll of this kind and to nothing else");
    }

    private static void ConsoleReplies()
    {
        bool Reads(Operation operation, Dictionary<string, object> reply, bool console) => Wire.TryReadResponse(operation, Bytes(reply), out _, console);
        var hex = new string('b', 64);
        var launch = ConsoleLaunch(ConsoleChallenge("launch", Text("public_key")), Text("attempt"), 4, 9);
        foreach (var (operation, reply) in new (Operation, Dictionary<string, object>)[]
        {
            (Operation.Poll, Reply("registered", "payload", Payload, "admission_revision", 4L, "report_seq", 9L)),
            (Operation.Poll, launch),
            (Operation.RegistrationOpen, Reply("opened", "binding", hex, "nonce", hex, "generation", 5L, "lease", hex, "payload", Payload, "candidate_sha256", ConsoleCandidate)),
        })
        {
            Check(Reads(operation, reply, true) && !Reads(operation, reply, false), "an answer of this kind is for this kind only");
            foreach (var name in reply.Keys) Check(!Reads(operation, Without(reply, name), true), operation + " without " + name);
            var changes = new List<(string Name, object Value)> { ("payload", "x"), ("payload", null), ("extra", 1L) };
            if (operation == Operation.Poll) changes.AddRange(new (string, object)[] { ("admission_revision", 0L), ("admission_revision", "4"), ("report_seq", -1L), ("report_seq", null) });
            else changes.Add(("candidate_sha256", "x"));
            foreach (var change in changes) Check(!Reads(operation, With(reply, change.Name, change.Value), true), operation + " with another " + change.Name);
        }
        var support = (Dictionary<string, object>)launch["support"];
        Check(!Reads(Operation.Poll, With(launch, "support", Without(support, "payload")), true) && !Reads(Operation.Poll, With(launch, "support", Without(support, "candidate_sha256")), true),
            "an approval for the older kind is none for this one");
        Check(!Reads(Operation.Poll, Reply("registered"), true) && Reads(Operation.Poll, Reply("registered"), false) && Reads(Operation.Poll, Reply("unavailable"), true),
            "a broker that does not know this kind is refused, and one that says no is heard");
        var status = Reply("expired", "binding", hex, "nonce", hex, "generation", 5L, "lease", hex, "retired_generation", 4L);
        Check(Reads(Operation.RegistrationStatus, status, true) && Reads(Operation.RegistrationStatus, status, false), "cleaning up is the same for both");
    }

    private static void FleetProof()
    {
        var set = new FronteraTunnelOffer.FleetInstallation("1.40.2", "0.1.27", new string('b', 64));
        const long revision = 9007199254740993;
        string Digest(string text) => Proof.Hex(Proof.Hash(Encoding.UTF8.GetBytes(text)));
        var policy = Digest("frontera-fleet-v1\n" + Int("generation") + "\nscreen_and_control\n" + ConsoleReference +
            "\n1797264000\n1.40.2\n0.1.27\n" + Payload + "\n" + ConsoleCandidate + "\n" + set.Installer + "\n0\n" + revision + "\n2");
        long generation = Convert.ToInt64(policy.Substring(0, 15), 16) + 1;
        var heartbeat = ConsoleHeartbeat(generation: generation);
        var discovery = (Dictionary<string, object>)heartbeat["frontera"];
        discovery["fleet_policy"] = policy;
        discovery["idle_seconds"] = 60;
        bool Read(out FronteraTunnelOffer result) => FronteraTunnelOffer.TryRead(heartbeat, Text("viewer"), Text("bearer"), Int("agent"), 1, out result, set);
        Check(!FronteraTunnelOffer.TryRead(heartbeat, Text("viewer"), Text("bearer"), Int("agent"), 1, out _), "no fleet without installed media");
        Check(Read(out var offer) && offer.Fleet && offer.Console && offer.Generation == generation, "exact fleet discovery");
        FleetDiscoveryRecovery(offer);
        ConnectWithWakeBlocked(offer, revision);
        CheckWakeCadence(offer, now =>
        {
            Check(FronteraTunnelOffer.TryRead(heartbeat, Text("viewer"), Text("bearer"), Int("agent"), now, out var renewed, set), "heartbeat renewal");
            return renewed;
        });
        discovery["idle_seconds"] = 1;
        Check(!Read(out _), "no fast fallback from discovery");
        discovery["idle_seconds"] = 60;
        discovery["generation"] = generation - 1;
        Check(!Read(out _), "the entire policy generation counts");
        // The relay's fixture stays fixed. Only the PC varies.
        foreach (var seconds in new[] { -900, -2, 2, 350, 900 })
        {
            long pc = Int("now") + seconds * 1000;
            var epoch = new WorkerFronteraRun.EpochClock(() => new FronteraTunnelRunTime(10, pc), console: true);
            Check(epoch.AcceptTime(10, Int("now").ToString(), Int("now") / 1000), "fresh server sample");
            var simulateOldClock = false;
            string refused = null;
            using (var proof = new Proof(new Wire(offer, () => offer, () => 10), () => simulateOldClock ? pc : epoch.Read().Unix)
                { RegistrationRefused = reason => refused = reason })
            {
                var challenge = ConsoleChallenge("launch", proof.PublicKey);
                for (var i = 0; i < 8; ++i) challenge[73 - i] = (byte)(generation >> (i * 8));
                var message = ConsoleLaunch(challenge, Text("attempt"), 4, 9);
                var support = (Dictionary<string, object>)message["support"];
                support["fleet_policy"] = policy;
                support["fleet_revisions"] = new long[] { 0, revision, 2 };
                support["expires_at"] = 253402300799L;
                support["binding"] = Digest("frontera-fleet-launch-v1\n" + policy + "\n" + Int("staff") + "\ntech\n" + Text("attempt") + "\n" + message["challenge"]);
                var decoded = RoundTrip(message);
                Check(proof.TryReadLaunch(decoded, out var launch) && launch.SameSupport(decoded), "fleet receipt including 64-bit switch revisions");
                Check(!proof.TryReadLaunch(With(decoded, "role", "admin"), out _), "no actor substitution");
                support["fleet_revisions"] = new long[] { 0, revision - 1, 2 };
                Check(!proof.TryReadLaunch(RoundTrip(message), out _), "no rounded revisions");
                support["fleet_revisions"] = new long[] { 0, 2 };
                Check(!Wire.TryDecode(Bytes(message), out _), "no missing revision");
                Check(proof.TrySignLaunch(launch, out _), "one fleet proof");
                Dictionary<string, object> Registration(long expiry)
                {
                    var binding = Wire.Base64Url(Proof.BuildScopeBinding(challenge, 2, Hex(Text("attempt")), Hex(Text("raw_session")), Base64(Text("authority")),
                        expiry, Text("viewer"), Text("host"), Text("socket"), Hex(ConsoleCandidate), 4));
                    return Reply("register_required", "attempt", Text("attempt"), "session", Text("session"), "registration",
                        Object("binding", binding, "nonce", Text("registration_nonce"), "registerByMs", Int("register_by"),
                        "authorityPublicKey", Text("authority"), "hardExpiryMs", expiry, "viewerOrigin", Text("viewer"),
                        "hostOrigin", Text("host"), "hostSocketTarget", Text("socket"), "payload", Payload, "admission_revision", 4L));
                }
                var valid = Registration(253402300799000L);
                if (seconds == -2)
                {
                    simulateOldClock = true;
                    Check(Int("register_by") - pc == 14_000 && !proof.TryReadRegistration(valid, launch, out _)
                        && refused == "register_by_too_far", "the original slow PC rejects the 12 second challenge by name");
                    simulateOldClock = false;
                }
                Check(!proof.TryReadRegistration(Registration(253402300798999L), launch, out _) && refused == "hard_expiry", "no near marker");
                var expired = Registration(253402300799000L);
                ((Dictionary<string, object>)expired["registration"])["registerByMs"] = epoch.Read().Unix;
                Check(!proof.TryReadRegistration(expired, launch, out _) && refused == "register_by_expired", "equality is expired");
                Check(proof.TryReadRegistration(valid, launch, out var registration), "renewable fleet registration on a skewed PC");
                Check(!proof.TryReadRegistration(valid, launch, out _) && refused == "registration_replayed", "only once");
                Check(proof.TrySignRegistration(registration, Text("kx"), Text("sign"), out _), "sign fleet registration");
                var boot = Object("role", "host", "sid", Text("session"), "binding", registration.Binding, "purpose", "staff",
                    "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "sourceOrigin", Text("host"), "socketTarget", Text("socket"),
                    "authorityPublicKey", Text("authority"), "hardExpiryMs", registration.HardExpiry,
                    "tickets", Object("control", Text("control"), "media", Text("media")), "payload", Payload);
                Check(proof.TryReadHostBootstrap(Reply("connected", "bootstrap", boot), registration, out var bootstrap), "fleet Begin");
                var renewal = ConsoleChallenge("renew", proof.PublicKey);
                for (var i = 0; i < 8; ++i) renewal[73 - i] = (byte)(generation >> (i * 8));
                var renew = Reply("renewal", "challenge", Proof.Hex(renewal));
                pc += 1_800_000;
                Check(proof.TrySignRenewal(renew, bootstrap, out _), "fresh renewal after wall change");
                pc -= 3_600_000;
                Check(!proof.TrySignRenewal(renew, bootstrap, out _), "changing the wall back cannot replay a renewal");
            }
        }
        for (var i = 0; i < 64; i++)
        {
            var delay = FronteraTunnelRun.IdleDelay();
            Check(delay >= 45000 && delay <= 55000, "failed wake retries registration after 45 to 55 seconds");
        }
    }

    private static void FleetDiscoveryRecovery(FronteraTunnelOffer offer)
    {
        Dictionary<string, object> Echo(Report said) => Reply("registered", "payload", Payload,
            "admission_revision", said.Revision, "report_seq", said.Sequence, "wake_pending", false);
        foreach (bool demand in new[] { false, true })
        using (var f = new RunFixture(console: true, fleet: offer) { FleetReply = Echo })
        {
            f.Drive();
            if (demand) Check(f.Run.OnWake(f.Run.WakeReport, true), "technician waiting");
            else f.Advance(60000);
            f.Hold = "Poll";
            f.ReplyOverride["Poll"] = null;
            f.Drive();
            Check(f.HasHeldWork && f.Said.Count == 2, "poll after wake or idle");
            f.Advance(400);
            f.Release();
            f.ReplyOverride.Clear();
            f.Advance(demand ? 599 : 1999);
            f.Drive();
            Check(f.Said.Count == 2, "no early retry after one lost answer");
            f.Advance(demand ? 1 : 3001);
            f.Drive();
            Check(f.Said.Count == 3, demand ? "lost answer must preserve one second from dispatch"
                : "idle retry within two to five seconds of loss");
        }
        foreach (var fault in new[] { "display only", "display and loss", "invalidated", "lost", "late" })
        using (var f = new RunFixture(console: true, fleet: offer) { Hold = "Poll", FleetReply = Echo })
        using (var host = new FronteraConsoleHost(() => true, null, null))
        {
            Check(host.AttachEpoch(new FronteraForegroundEpochBinding(f.Run, offer.Generation, () => f.CurrentTime,
                null, () => { }, offer.Candidate)), "attach the display watcher target");
            if (fault != "display only" && fault != "invalidated") f.ReplyOverride["Poll"] = null;
            f.Drive();
            Check(f.HasHeldWork && f.Said.Count == 1, "first discovery in flight");
            if (fault == "display only" || fault == "display and loss")
            {
                host.SignalConsoleChange();
                Check(!f.HeldCancellation.IsCancellationRequested, "display alone does not cancel discovery");
            }
            if (fault == "invalidated") f.Run.Stop();
            // The wire returns no body at its timeout. Deliver the late echo on the next exchange.
            if (fault == "late") f.Advance(f.Run.RegistrationWire.Patience(Operation.Poll));
            f.Release();
            f.ReplyOverride.Clear();
            if (fault == "display only")
            {
                Check(f.Run.WakeReport == 1, "the undisturbed echo confirms registration");
                continue;
            }
            Check(f.Run.WakeReport == 0, "no confirmation from " + fault);
            if (fault == "late") f.FleetReply = said => Echo(said.Sequence == 2 ? f.Said[0] : said);
            f.Advance(1999);
            f.Drive();
            Check(f.Said.Count == 1, "no immediate retry");
            f.Advance(3001);
            f.Drive();
            if (fault == "late")
            {
                Check(f.Run.WakeReport == 0, "late first echo cannot confirm a newer report");
                f.Advance(10000);
                f.Drive();
            }
            var expected = fault == "late" ? 3 : 2;
            Check(f.Run.WakeReport == expected, "timely fleet recovery after " + fault);
            f.Advance(45000);
            f.Drive();
            Check(f.Count("RegistrationOpen") == 1 && f.Count("PRESENT") == 0, "same registration, no launch");
            Check(!f.Run.Retired && f.Said.Count == expected, "back to idle");
            f.Advance(15000);
            f.Drive();
            Check(f.Said.Count == expected + 1, "60 seconds from the successful retry");
        }
        using (var f = new RunFixture(console: true, fleet: offer) { FleetReply = Echo })
        {
            f.ReplyOverride["Poll"] = null;
            f.Drive();
            f.Advance(5000);
            f.Drive();
            f.Advance(5999);
            f.Drive();
            Check(f.Said.Count == 2, "second retry backs off");
            f.Advance(4001);
            f.Drive();
            f.Advance(29999);
            f.Drive();
            Check(f.Said.Count == 3 && !f.Run.Retired, "outage costs at most two extra polls");
            f.Advance(1);
            f.Drive();
            Check(f.Run.Retired && f.Said.Count == 3, "retries never extend the unconfirmed lease");
        }
        using (var f = new RunFixture(console: true))
        {
            f.ReplyOverride["Poll"] = null;
            f.Drive();
            f.Advance(999);
            f.Drive();
            Check(f.Said.Count == 1, "no early fixed pilot poll");
            f.Advance(1);
            f.Drive();
            Check(f.Said.Count == 2, "fixed pilot still polls every second");
        }
    }

    private static void ConnectWithWakeBlocked(FronteraTunnelOffer offer, long revision)
    {
        Dictionary<string, object> Launch(RunFixture f, Report said)
        {
            var challenge = ConsoleChallenge("launch", f.PublicKey);
            for (var i = 0; i < 8; ++i) challenge[73 - i] = (byte)(offer.Generation >> (i * 8));
            var message = ConsoleLaunch(challenge, f.AttemptId, said.Revision, said.Sequence);
            var support = (Dictionary<string, object>)message["support"];
            support["fleet_policy"] = offer.FleetPolicy;
            support["fleet_revisions"] = new long[] { 0, revision, 2 };
            support["expires_at"] = 253402300799L;
            var input = "frontera-fleet-launch-v1\n" + offer.FleetPolicy + "\n" + Int("staff") + "\ntech\n" + f.AttemptId + "\n" + message["challenge"];
            support["binding"] = Proof.Hex(Proof.Hash(Encoding.UTF8.GetBytes(input)));
            return message;
        }
        using (var f = new RunFixture(console: true, fleet: offer) { Hold = "Poll" })
        {
            f.FleetReply = said => Launch(f, said);
            f.Drive();
            f.Run.Stop();
            f.Release();
            Check(!f.Run.HasOpenAttempt, "invalidated launch is discarded");
            f.Advance(5000);
            f.Drive();
            Check(f.Said.Count == 2 && !f.Run.HasOpenAttempt && f.Count("PRESENT") == 0,
                "retry cannot replay the abandoned launch");
        }
        foreach (bool negotiated in new[] { false, true })
        using (var f = new RunFixture(console: true, fleet: offer))
        {
            bool connected = false;
            f.FleetReply = said =>
            {
                if (!connected)
                {
                    var response = Reply("registered", "payload", Payload, "admission_revision", said.Revision, "report_seq", said.Sequence);
                    if (negotiated) response["wake_pending"] = said.Sequence == 2;
                    return response;
                }
                return Launch(f, said);
            };
            f.Drive();
            Check(f.Run.OnWake(f.Run.WakeReport, null), "blocked socket schedules fallback");
            f.Advance(44999);
            f.Drive();
            Check(f.Said.Count == 1, "no idle spin");
            f.Advance(10001);
            f.Drive();
            Check(f.Said.Count == 2, "fallback registration");
            f.Advance(999);
            f.Drive();
            Check(f.Said.Count == 2, "bounded demand cadence");
            connected = true;
            f.Hold = "PRESENT";
            f.Advance(1);
            f.Drive();
            Check(f.Said.Count >= 3 && f.Count("PRESENT") == 1, "connect with wake blocked, negotiated=" + negotiated);
        }
    }

    private static void CheckWakeCadence(FronteraTunnelOffer offer, Func<long, FronteraTunnelOffer> renew)
    {
        var echo = Reply("registered", "payload", Payload, "admission_revision", 7L, "report_seq", 1L);
        var extended = With(echo, "wake_pending", true);
        Check(!Wire.TryReadResponse(Operation.Poll, Bytes(extended), out _, true)
            && Wire.TryReadResponse(Operation.Poll, Bytes(echo), out _, true), "fixed pilot accepts only the original echo");
        Check(!Wire.TryReadResponse(Operation.Poll, Bytes(With(extended, "wake_pending", 1L)), out _, true, true)
            && !Wire.TryReadResponse(Operation.Poll, Bytes(With(extended, "extra", true)), out _, true, true), "strict fleet hint");
        foreach (bool hints in new[] { false, true })
        using (var f = new RunFixture(console: true, fleet: offer))
        {
            f.FleetReply = said => With(hints ? With(echo, "wake_pending", false) : echo, "report_seq", said.Sequence);
            f.Drive();
            // A healthy subscription starts after the poll. Its idle frame loses the race.
            for (int second = 1; second <= 245; second++)
            {
                f.Advance(1000);
                if (second % 60 == 0) Check(f.Run.ObserveOffer(renew(f.Now)), "healthy heartbeat");
                f.Drive();
                Check(f.Said.Count == 1 + second / 60, "healthy poll count " + f.Said.Count + " at " + second + ", hints=" + hints);
            }
        }
        foreach (bool pending in new[] { false, true })
        using (var f = new RunFixture(console: true, fleet: offer))
        {
            f.FleetReply = said => With(With(echo, "report_seq", said.Sequence), "wake_pending", pending && said.Sequence == 2);
            f.Drive();
            var first = f.Run.WakeReport;
            Check(f.Run.OnWake(first, null), "wake lost");
            f.Advance(55000);
            f.Drive();
            Check(!f.Run.OnWake(first, true), "late hint ignored");
            for (int i = 1; i <= 4; ++i)
            {
                f.Advance(1000);
                f.Drive();
                Check(f.Said.Count == 2 + (pending ? Math.Min(i, 3) : 0), "only three fast polls on demand");
            }
            Check(f.Run.WakeReport == f.Said.Count, "idle subscription resumes");
        }
    }

    private static void ConsoleProof()
    {
        long wall = Int("now"), elapsed = 10;
        Dictionary<string, object> Registration(Dictionary<string, object> with) => Reply("register_required", "attempt", Text("attempt"), "session", Text("session"), "registration", with);
        var offer = ConsoleOffer();
        using (var proof = new Proof(new Wire(offer, () => offer, () => elapsed), () => wall))
        {
            var challenge = ConsoleChallenge("launch", proof.PublicKey);
            var message = ConsoleLaunch(challenge, Text("attempt"), 4, 9);
            Check(proof.TryReadLaunch(RoundTrip(message), out _), "an approved launch");
            Check(!proof.TryReadLaunch(Without(message, "support"), out _), "without the approval there is no session, and nobody is asked instead");
            foreach (var name in message.Keys) Check(!proof.TryReadLaunch(Without(message, name), out _), "a launch without " + name);
            foreach (var change in new (string Name, object Value)[] { ("payload", "x"), ("admission_revision", 0L), ("role", "admin"), ("attempt", new string('2', 32)), ("user_id", 24L) })
                Check(!proof.TryReadLaunch(With(message, change.Name, change.Value), out _), "a launch with another " + change.Name);
            var support = (Dictionary<string, object>)message["support"];
            foreach (var name in support.Keys)
            {
                Check(!proof.TryReadLaunch(With(message, "support", Without(support, name)), out _), "an approval without " + name);
                Check(!proof.TryReadLaunch(With(message, "support", With(support, name, support[name] is long n ? (object)(n + 1) : new string('a', 64))), out _), "an approval with another " + name);
            }
            Check(!proof.TryReadLaunch(LaunchReply(challenge), out _), "a launch of the older kind");
            Check(proof.TryReadLaunch(RoundTrip(message), out var launch) && launch.AdmissionRevision == 4 && launch.Support != null && proof.TrySignLaunch(launch, out _), "it is signed under its number");
            Check(launch.SameSupport(message) && !launch.SameSupport(With(message, "support", With(support, "candidate_sha256", new string('a', 64))))
                && !launch.SameSupport(With(message, "support", Without(support, "payload"))), "the approval stays the same one");

            string Binding(byte[] candidate, long revision) => Wire.Base64Url(Proof.BuildScopeBinding(challenge, 2, Hex(Text("attempt")), Hex(Text("raw_session")), Base64(Text("authority")), Int("hard_expiry"),
                Text("viewer"), Text("host"), Text("socket"), candidate, revision));
            var binding = Binding(Hex(ConsoleCandidate), 4);
            var fields = Object("binding", binding, "nonce", Text("registration_nonce"), "registerByMs", Int("register_by"), "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("hard_expiry"),
                "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "hostSocketTarget", Text("socket"), "payload", Payload, "admission_revision", 4L);
            foreach (var name in fields.Keys) Check(!proof.TryReadRegistration(Registration(Without(fields, name)), launch, out _), "a registration without " + name);
            foreach (var change in new (string Name, object Value)[] { ("payload", "x"), ("admission_revision", 5L), ("admission_revision", "4"), ("admissionRevision", 4L),
                ("binding", Binding(null, 0)), ("binding", Binding(Hex(ConsoleCandidate), 5)), ("binding", Binding(Hex(new string('a', 64)), 4)) })
                Check(!proof.TryReadRegistration(Registration(With(fields, change.Name, change.Value)), launch, out _), "a registration with another " + change.Name);
            Check(proof.TryReadRegistration(RoundTrip(Registration(fields)), launch, out var registration) && proof.TrySignRegistration(registration, Text("kx"), Text("sign"), out _), "the exact registration");

            var boot = Object("role", "host", "sid", Text("session"), "binding", binding, "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "sourceOrigin", Text("host"),
                "socketTarget", Text("socket"), "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("hard_expiry"), "tickets", Object("control", Text("control"), "media", Text("media")), "payload", Payload);
            foreach (var wrong in new[] { Without(boot, "payload"), With(boot, "payload", "x"), With(boot, "extra", 1) })
                Check(!proof.TryReadHostBootstrap(Reply("connected", "bootstrap", wrong), registration, out _), "a bootstrap of another kind opens nothing");
            Check(proof.TryReadHostBootstrap(RoundTrip(Reply("connected", "bootstrap", boot)), registration, out var bootstrap), "the exact bootstrap");
            Check(proof.TrySignRenewal(Reply("renewal", "challenge", Proof.Hex(ConsoleChallenge("renew", proof.PublicKey))), bootstrap, out _), "and its renewal");
        }

        // The older kind refuses what this one adds.
        var old = Offer();
        using (var proof = new Proof(new Wire(old, () => old, () => elapsed), () => wall))
        {
            var message = LaunchReply(ReplaceFingerprint(Text("launch"), proof.PublicKey));
            Check(!proof.TryReadLaunch(With(With(With(message, "payload", Payload), "admission_revision", 4L), "report_seq", 9L), out _), "an older registration never begins such a session");
            Check(proof.TryReadLaunch(message, out var launch) && launch.AdmissionRevision == 0 && proof.TrySignLaunch(launch, out _), "its own it does");
            var fields = Object("binding", Wire.Base64Url(Scope(launch.Challenge)), "nonce", Text("registration_nonce"), "registerByMs", Int("register_by"), "authorityPublicKey", Text("authority"),
                "hardExpiryMs", Int("hard_expiry"), "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "hostSocketTarget", Text("socket"));
            Check(!proof.TryReadRegistration(Registration(With(With(fields, "payload", Payload), "admission_revision", 4L)), launch, out _)
                && proof.TryReadRegistration(Registration(fields), launch, out _), "nor does it take such a registration");
        }
    }

    // The relay signs which kind a session is. Both places that read the manifest ask for it.
    private static void ConsoleManifests()
    {
        string Key(byte fill) => Wire.Base64Url(Enumerable.Repeat(fill, 32).ToArray());
        var begin = new Foreground.BeginData(new string('1', 32), Text("session"), Key(1), Text("authority"), Int("now") + 60_000, Text("viewer"), Text("socket"), Key(3), Key(4));
        var plain = Object("type", "frontera-manifest-v2", "sid", begin.Session, "binding", begin.Binding, "purpose", "staff", "viewerOrigin", begin.ViewerOrigin, "hostOrigin", Wire.HostOrigin,
            "viewerKx", Key(5), "hostKx", Key(6), "viewerSign", Key(7), "hostSign", Key(8), "hardExpiryMs", begin.HardExpiryUnixMilliseconds);
        bool Takes(bool console, Dictionary<string, object> manifest) => new FronteraLeaseCheck(begin, Key(6), Key(8), new OwnerProofProvider(), console).TryManifest(FakePeer.Sign(manifest));
        var marked = With(plain, "payload", Payload);
        Check(Takes(true, marked) && !Takes(true, plain) && !Takes(true, With(plain, "payload", "x")) && !Takes(true, With(marked, "extra", 1)), "a session that follows the Windows screen needs the signed word for it");
        Check(Takes(false, plain) && !Takes(false, marked), "and no other may have it");

        foreach (var console in new[] { true, false })
            foreach (var says in new[] { true, false })
                using (var f = new RunFixture(new OwnerProofProvider(), console: console))
                {
                    f.Activate();
                    var source = OwnerIdentity(f);
                    var frames = BuildOwnerEvidence(f, console: says);
                    f.Run.ReceiveStopProofEvidence(source, frames.Manifest);
                    f.Run.Stop();
                    f.Run.RecordStopProofSettlement(source, f.BeginNonce, f.CurrentTime, MediaSettled);
                    f.Run.ReceiveStopProofEvidence(source, frames.Stop);
                    f.Run.ReceiveStopProofEvidence(source, frames.Ended);
                    var result = WaitForOwnerProof(f, source, f.BeginNonce, state => state.SignedTerminal.HasValue || state.Uncertain);
                    Check(result.Confirmed == (console == says), "a Stop counts only with the manifest of its own kind");
                    f.Run.DisposeStopProof(source, f.BeginNonce);
                }
    }

    // What Frontera's own relay authority has signed, with real signatures, for one session of each kind.
    private static void ConsoleSignedByTheRelay()
    {
        var file = (Dictionary<string, object>)Json.DeserializeObject(File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixtures", "relay-signed-v1.json")));
        var sessions = ((object[])file["sessions"]).Cast<Dictionary<string, object>>().ToArray();
        var verifier = new Ed25519Reference();
        Check(verifier.SelfTest(), "the signature check is the one of RFC 8032");
        Check(sessions.Count(it => (string)it["payload"] == Payload) == 1 && sessions.Count(it => (string)it["payload"] == "") == 1, "one of each kind");
        foreach (var signed in sessions)
        {
            string Get(string name) => (string)signed[name];
            long started = (long)signed["started_ms"], hard = (long)signed["hard_expiry_ms"], stopped = (long)signed["stopped_ms"];
            var of = Get("payload") == Payload;
            var begin = new Foreground.BeginData(Text("attempt"), Get("session"), Get("binding"), Get("authority"), hard, Text("viewer"), Text("socket"), Text("control"), Text("media"));
            foreach (var console in new[] { true, false })
            {
                var leases = new FronteraLeaseCheck(begin, Get("host_kx"), Get("host_sign"), verifier, console);
                Check(leases.TryManifest(Get("manifest")) == (console == of), "the relay's manifest opens a session of its own kind only, at the first reader");
                const ulong shared = 900_000_000;
                var grant = new FronteraControlMessage(FronteraControlOp.Granted) { Sequence = 1, Until = shared + 2_900_000, Wall = (ulong)started + 2900, Envelope = Get("host_lease"), Other = Get("viewer_lease") };
                Check(leases.TryGrant(grant, started, shared, out var left) == (console == of) && (left > 0) == (console == of), "and its leases grant only that");
                // For as long as the relay has really signed, and not longer, whatever the peer says about it.
                var whole = new FronteraLeaseCheck(begin, Get("host_kx"), Get("host_sign"), verifier, console);
                whole.TryManifest(Get("manifest"));
                grant.Until = shared + 60_000_000;
                grant.Wall = (ulong)started + 60_000;
                Check(!whole.TryGrant(grant, started, shared, out left) ? console != of : console == of && left == (console ? 10_000 : 3000), "for " + left + " ms");

                // The second reader judges the Stop. Its scope is made from the same verified objects as in a real run.
                var offer = console ? ConsoleOffer() : Offer();
                var challenge = console ? ConsoleChallenge("launch", Text("public_key")) : Hex(Text("launch"));
                Proof.SupportReceipt receipt = null;
                if (console) Check(Proof.SupportReceipt.TryRead(ConsoleLaunch(challenge, Text("attempt"), 5, 1), started, 1, out receipt, ConsoleCandidate), "an approval");
                var launch = new Proof.Launch(new object(), Text("attempt"), "tech", challenge, receipt, console ? 5 : 0);
                var registration = new Proof.Registration(new object(), launch, Get("session"), Get("binding"), Text("registration_nonce"), Get("authority"), Text("socket"), started, 1, started + 12_000, hard);
                var bootstrap = new Proof.HostBootstrap(new object(), registration, Text("control"), Text("media"));
                var authorization = new Foreground.BeginAuthorization(begin, new string('4', 32), Get("host_kx"), Get("host_sign"), 1, started, 2000);
                Check(FronteraStopProofScope.TryCreate(offer, bootstrap, authorization, new string('5', 32), 1 + hard - started, out var scope) && scope.Console == console, "the scope knows the kind from the offer");
                var evidence = new FronteraStopEvidence(scope, verifier, new FronteraTunnelRunTime(1 + stopped - started, stopped), () => new FronteraTunnelRunTime(201 + stopped - started, stopped + 200));
                var manifest = Encoding.ASCII.GetBytes(Get("manifest"));
                Check((evidence.VerifyStop(scope.Identity, manifest, Encoding.ASCII.GetBytes(Get("stop")), default) != null) == (console == of), "the relay's Stop counts only for its own kind");
                var ended = evidence.VerifyEnded(scope.Identity, manifest, Encoding.ASCII.GetBytes(Get("ended")), default);
                Check(console == of ? ended?.Outcome == FronteraStopOutcome.Confirmed : ended == null, "and so does its signed end");
            }
            // The signature covers the kind. Nobody can add it or take it away afterwards.
            var outer = Decode(Encoding.ASCII.GetBytes(Get("manifest")));
            var encoded = (string)outer["body"];
            Check(Wire.TryBase64Url(encoded, encoded.Length * 6 / 8, out var body), "the signed text");
            var other = of ? Without(Decode(body), "payload") : With(Decode(body), "payload", Payload);
            var forged = Encoding.ASCII.GetString(Bytes(Object("body", Wire.Base64Url(Bytes(other)), "signature", outer["signature"])));
            Check(!new FronteraLeaseCheck(begin, Get("host_kx"), Get("host_sign"), verifier, !of).TryManifest(forged), "a manifest that was changed into the other kind is not signed");
        }
    }

    private static string States(RunFixture f) => string.Join(" ", f.Said.Select(it => it.State).Where((it, at) => at == 0 || f.Said[at - 1].State != it));

    // The run with a made-up clock. The real readiness, host and scheduler are in the attempt tests.
    private static void ConsoleRun()
    {
        using (var f = new RunFixture(console: true))
        {
            f.Activate();
            Check(States(f) == "locked starting active", "registered, launched and begun, each told at once, not " + States(f));
            Check(f.Said.Select(it => it.Sequence).SequenceEqual(Enumerable.Range(1, f.Said.Count).Select(it => (long)it)) && f.Said.All(it => it.Revision == 7), "in order and under one number");
            Check(f.Said.All(it => it.Attempt == (it.State == "locked" ? null : f.AttemptId)), "with the name of the session once there is one");
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            foreach (var state in new[] { new Report("paused", 8), new Report("ordinary", 9), new Report("unverified", 10) })
            {
                f.Windows = state;
                Check(f.Grant(run), "what has begun goes on");
                f.Drive();
                Check(f.Run.ReadNativeDeadlines().HasValue && f.Said.Last().State == "active" && f.Said.Last().Revision == state.Revision, "while this PC is " + state.State + ", and only the number changes");
            }
            var before = f.Said.Count;
            f.Advance(999);
            f.Drive();
            Check(f.Said.Count == before, "nothing new is told only once a second");
            for (var second = 0; second < 5; second++)
            {
                f.Advance(second == 0 ? 1 : 1000);
                f.Drive();
                Check(f.Grant(run) && f.Said.Count == before + second + 1, "and that for as long as it lasts");
            }

            f.Windows = new Report("locked", 10);
            f.Hold = "DRAIN";
            f.Run.Stop();
            f.Drive();
            Check(f.HasHeldWork && f.Said.Last().State == "cleanup" && f.Said.Last().Attempt == null, "a session that is being cleared away is told as that");
            before = f.Said.Count;
            f.Advance(1000);
            f.Drive();
            Check(f.Said.Count == before + 1 && f.Said.Last().State == "cleanup" && !f.Run.Retired, "again and again");
            f.Release();
            f.Drive();
            Check(f.Said.Last().State == "locked" && f.Said.Last().Revision == 10, "and the end of it at once, without waiting for the next second");
            f.NextAttempt();
            f.Advance(1000);
            f.Activate();
            Check(f.Said.Last().State == "active" && f.Said.Last().Attempt == f.AttemptId, "then the next one can begin under the same registration");
        }

        // A launch that is given up before anybody heard of it. The broker waits for a new word all the same.
        using (var f = new RunFixture(console: true) { Hold = "Poll" })
        {
            f.Drive();
            f.Release();
            f.Run.Stop();
            f.Drive();
            Check(f.Said.Count >= 2 && f.Said.Last().State == "locked" && f.Now == 10, "told without waiting, " + States(f));
        }

        // Nothing can begin, but the PC stays registered and says why.
        foreach (var state in new[] { "checking", "paused", "ordinary", "unverified", "remote", "multiple", "unavailable", "cleanup" })
            using (var f = new RunFixture(console: true) { Windows = new Report(state, 3) })
            {
                f.Drive();
                f.Advance(1000);
                f.Drive();
                Check(f.Said.Count == 2 && f.Said.All(it => it.State == state) && f.Count("PRESENT") == 0 && !f.Run.Retired, "registered and " + state);
                f.Windows = new Report("prelogon", 4);
                f.Drive();
                Check(f.Said[2].State == "prelogon" && f.Count("PRESENT") == 1, "until that changes, which is told at once");
            }
        using (var f = new RunFixture(console: true) { Windows = new Report("ordinary", 3), LaunchAnyway = true })
        {
            f.Drive();
            f.Advance(1000);
            f.Drive();
            Check(f.Said.Count == 2 && f.Count("PRESENT") == 0, "a broker that launches all the same begins nothing");
        }
        foreach (var what in new[] { "admission_revision", "report_seq", "payload", "support" })
            using (var f = new RunFixture(console: true) { PollChange = what })
            {
                f.Drive();
                Check(f.Count("Poll") == 1 && f.Count("PRESENT") == 0, "an answer with another " + what + " begins nothing");
            }
        using (var f = new RunFixture(console: true))
        {
            f.Windows = new Report("ordinary", 7);
            f.Drive();
            f.ReportFails = true;
            f.Drive();
            Check(f.Said.Last().State == "unverified" && f.Said.Last().Revision == 7, "when nobody can tell, that is what is told, and the number never goes back");
        }
        using (var f = new RunFixture(console: true))
        {
            f.Activate();
            Check(!f.Run.ObserveOffer(ConsoleOffer(f.Now, new string('a', 64))) && f.Run.Retired, "other parts retire everything");
        }
    }

    // A technician's line may be silent for longer than for the older kind. Everything local, and everything after a Stop, is as before.
    private static void ConsoleLimits()
    {
        foreach (var console in new[] { true, false })
        {
            var lease = console ? 10_000 : 3000;
            using (var f = new RunFixture(console: console))
            {
                f.Activate();
                var run = f.Run.ReadNativeDeadlines().Value.Run;
                Check(f.Grant(run, ttl: lease) && f.Run.ReadTransportDeadlines(run, f.GrantSequence)?.TransportUntil == f.Now + lease, "a lease of " + lease + " ms counts in full");
                for (var moment = 0; moment < (lease - 1) / 500; moment++) { f.Advance(500); f.Drive(); Check(f.Run.CanUseMedia(run, f.GrantSequence), "for as long as it lasts"); }
                f.Advance(lease - (lease - 1) / 500 * 500 - 1);
                Check(f.Run.CanUseMedia(run, f.GrantSequence), "to its last millisecond");
                f.Advance(1);
                f.Drive();
                Check(!f.Run.CanUseMedia(run, f.GrantSequence) && f.Finished == 1, "and then the session is over");
            }
            using (var f = new RunFixture(console: console))
            {
                f.Activate();
                var run = f.Run.ReadNativeDeadlines().Value.Run;
                Check(!f.Grant(run, ttl: lease + 1) && !f.Run.ReadNativeDeadlines().HasValue, "a longer one is refused, and it ends the session");
            }
            using (var f = new RunFixture(console: console))
            {
                long until = 0;
                var observer = new RecordingMediaObserver(revoked => until = revoked.DrainUntil);
                f.Activate();
                Check(f.Grant(f.Run.ReadNativeDeadlines().Value.Run, ttl: lease), "a running session");
                Check(f.Run.TryAttachMediaObserver(f.AttemptId, observer), "that somebody follows");
                f.Run.Stop();
                Check(until == f.Now + 3000, "has three seconds for its Stop, whatever its leases were");
                f.Run.DetachMediaObserver(observer);
            }
            using (var f = new RunFixture(console: console))
            {
                f.HardDuration = 40_000;
                f.Activate();
                var run = f.Run.ReadNativeDeadlines().Value.Run;
                var every = console ? 15_000 : 20_000;
                Check(f.Grant(run), "grants");
                while (f.Now < f.ProvedAt + every - 1000) { f.Advance(1000); f.Drive(); Check(f.Grant(run), "go on"); }
                f.Advance((int)(f.ProvedAt + every - 1 - f.Now));
                f.Drive();
                Check(f.Count("ChallengeMedia") == 0, "nothing is renewed before its time");
                f.Advance(1);
                f.Drive();
                Check(f.Count("RenewMedia") == 1 && f.RenewedAt == f.ProvedAt + every && f.Run.ReadNativeDeadlines().Value.NativeUntil == f.RenewedAt + 30_000, "the first renewal comes after " + every + " ms, for thirty seconds from then on");
            }
        }

        // How long one question to the broker may take. Only the renewal of a running session of this kind has more than before.
        foreach (var offer in new[] { ConsoleOffer(), Offer() })
        {
            var wire = new Wire(offer, () => offer, () => 1);
            wire.BindPublicKey(Text("public_key"));
            foreach (Operation operation in Enum.GetValues(typeof(Operation)))
                Check(wire.Patience(operation) == (offer.Console && (operation == Operation.ChallengeMedia || operation == Operation.RenewMedia) ? 12_000 : 5000), operation + " of the " + (offer.Console ? "new" : "older") + " kind");
        }

        // Half an hour with a renewal every fifteen seconds.
        using (var f = new RunFixture(console: true))
        {
            f.HardDuration = Foreground.MaximumRunMilliseconds;
            f.Activate();
            var nonce = f.Run.ReadNativeDeadlines().Value.Run;
            Check(f.Grant(nonce), "a whole session begins");
            for (var second = 1; second < 115; second++) // As long as the approval in the fixture lasts.
            {
                f.Advance(1000);
                if (second % 40 == 0) Check(f.Run.ObserveOffer(ConsoleOffer(f.Now)), "with an offer that is renewed");
                f.Drive();
                Check(f.Grant(nonce), "and goes on");
            }
            Check(f.Count("RenewMedia") == 7, "seven renewals in less than two minutes, not " + f.Count("RenewMedia"));
        }
        Check(Proof.Renewals(console: true) == 120 && Proof.Renewals(console: false) == 90, "and the signing key has enough for all thirty minutes of either kind");
    }

    // Everything that happens between the poll and BEGIN has another number, also when it all looks the same again.
    private static void ConsoleCancelled()
    {
        foreach (var step in new[] { "Poll", "PRESENT", "HELLO", "CHECK", "PREPARE", "REPOLL", "Prove", "RegisterHost", "BEGIN" })
            foreach (var back in new[] { false, true })
                using (var f = new RunFixture(console: true) { Hold = step })
                {
                    f.Drive();
                    f.Advance(1000);
                    f.Drive();
                    Check(f.HasHeldWork, "held at " + step);
                    f.Windows = back ? new Report("locked", 9) : new Report("paused", 8);
                    f.Release();
                    f.Drive();
                    Check(!f.Run.ReadNativeDeadlines().HasValue && f.Count("BEGIN") == (step == "BEGIN" ? 1 : 0), (back ? "away and back" : "a pause") + " during " + step + " cancels it");
                    Check(f.Said.All(it => it.State != "active"), "and nothing ever says that it has begun");
                }
        using (var f = new RunFixture(console: true) { Hold = "BEGIN" })
        {
            f.Activate(requireActive: false);
            f.Release();
            f.Windows = new Report("paused", 8);
            f.Drive();
            Check(f.Run.ReadNativeDeadlines().HasValue && f.Said.Last().State == "active", "a pause just after BEGIN is too late for this session");
        }
    }
}
