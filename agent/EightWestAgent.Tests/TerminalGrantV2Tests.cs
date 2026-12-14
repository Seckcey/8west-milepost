using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;

namespace EightWest.Agent.Tests
{
    internal static class TerminalGrantV2Tests
    {
        // PUBLIC SYNTHETIC reference vectors copied from portal/tests/terminal_grant_test.php,
        // sections A and I. These are fixtures, not credentials from any installed agent.
        private const string VKey = "4626965fce1740b91e2990556e375e666" + "a98f57ba824eed63dcbdc3216d68f42";
        private const string VLabel = "20f0a309b2086d4c";
        private const string VNonce = "AAECAwQFBgcICQoLDA0ODw";
        private const string VGrant = "v2.42.7.3.system.admin.AAECAwQFBgcICQoLDA0ODw.1767225600."
            + "2e45264d709d572a31b8ee73cbf4f590d955b862521a35e3921074421bbfe6e9";
        private const string VUser = "v2.42.7.3.user.tech.AAECAwQFBgcICQoLDA0ODw.1767225600."
            + "58c8d1cea434da0fead2063cf05b1e10a924d7b6826f14f7d2f644465dd0683c";
        private const string VProof = "0bec032c839517a274a1503fefeb1b01d6b290e113a3dab13a21ca5e5a206fc3";
        private const string V1 = "v1.42.7.3.AAECAwQFBgcICQoLDA0ODw.1767225600."
            + "d024f9bcb85a62a2827ca2fc697dbbbddb96d9763b668d31dbf9e0b24fb4bff7";
        private static readonly string VBearer = string.Concat(Enumerable.Repeat("0123456789abcdef", 4));
        private static readonly DateTime Now = new DateTime(2025, 12, 31, 23, 59, 0, DateTimeKind.Utc);

        // Independent reference implementation, matching PHP hash_hmac(..., hex2bin(term_key)).
        private static string ReferenceMac(string payload, string keyHex = VKey)
        {
            var bytes = Enumerable.Range(0, keyHex.Length / 2)
                .Select(i => Convert.ToByte(keyHex.Substring(i * 2, 2), 16)).ToArray();
            using (var hmac = new HMACSHA256(bytes))
                return BitConverter.ToString(hmac.ComputeHash(Encoding.ASCII.GetBytes(payload)))
                    .Replace("-", "").ToLowerInvariant();
        }

        private static string Mint(string payload, string keyHex = VKey) => payload + "." + ReferenceMac(payload, keyHex);

        public static void Run(Action<bool, string> check)
        {
            Console.WriteLine("== Terminal grant v2: portal vectors, downgrade, proof and heartbeat state ==");
            var credentials = new TerminalGrantCredentials(VKey, 42);
            Func<string, bool> valid = grant => TerminalManager.ValidateGrant(grant, VBearer, credentials, Now);
            var payload = VGrant.Substring(0, VGrant.LastIndexOf('.'));
            check(Mint(payload) == VGrant, "independent signer equals the portal's SYSTEM/admin grant vector");
            check(valid(VGrant), "portal v2 grant validates for its own agent");
            check(TerminalManager.TerminalKeyId(VKey) == VLabel, "key id equals PHP's domain-separated ASCII-hex label");
            check(TerminalManager.SystemAckProof(VKey, VNonce) == VProof
                && VProof == ReferenceMac("ack.v2." + VNonce + ".system.0."),
                "SYSTEM proof bytes equal the PHP reference, including the trailing empty-user field");
            check(!TerminalManager.ValidateGrant(VGrant, VBearer,
                new TerminalGrantCredentials(VKey, 43), Now), "a grant for another numeric agent is refused");
            check(!TerminalManager.ValidateGrant(VGrant, VBearer,
                new TerminalGrantCredentials(VKey, 0), Now), "missing trusted agent identity refuses v2");
            check(!TerminalManager.ValidateGrant(VGrant, VBearer,
                new TerminalGrantCredentials("", 42), Now), "v2 cannot validate without the HTTPS-delivered key");
            check(!valid(V1), "v1 is refused once a terminal key is held");
            check(TerminalManager.ValidateGrant(V1, VBearer,
                new TerminalGrantCredentials("", 0), Now), "keyless agents retain the portal's legacy v1 behavior");
            check(!TerminalManager.ValidateGrant(V1, VBearer,
                new TerminalGrantCredentials("malformed-held-key", 42), Now),
                "a malformed held key cannot enable v1 fallback");
            check(!TerminalManager.ValidateGrant(VGrant, VBearer, credentials,
                DateTimeOffset.FromUnixTimeSeconds(1767225600).UtcDateTime), "expiry is exclusive at exp");
            var nowSecs = new DateTimeOffset(Now).ToUnixTimeSeconds();
            var prefix = "v2.42.7.3.system.admin." + VNonce + ".";
            check(valid(Mint(prefix + (nowSecs + 1).ToString(CultureInfo.InvariantCulture)))
                && valid(Mint(prefix + (nowSecs + TerminalManager.MaxGrantFutureSecs).ToString(CultureInfo.InvariantCulture))),
                "v2 accepts the same 1-to-300-second remaining window as PHP");
            var invalid = new Dictionary<string, string>
            {
                ["bad signature"] = VGrant.Substring(0, VGrant.Length - 1) + "0",
                ["expired"] = Mint(prefix + (nowSecs - 1).ToString(CultureInfo.InvariantCulture)),
                ["too far in future"] = Mint(prefix + (nowSecs + TerminalManager.MaxGrantFutureSecs + 1).ToString(CultureInfo.InvariantCulture)),
                ["wrong signed agent"] = Mint(payload.Replace("v2.42.", "v2.43.")),
                ["signed SYSTEM/tech"] = Mint(payload.Replace(".admin.", ".tech.")),
                ["portal user/tech vector"] = VUser,
                ["signed user/admin"] = Mint(payload.Replace(".system.", ".user.")),
                ["unknown mode"] = Mint(payload.Replace(".system.", ".root.")),
                ["unknown role"] = Mint(payload.Replace(".admin.", ".owner.")),
                ["mode is case sensitive"] = Mint(payload.Replace(".system.", ".SYSTEM.")),
                ["role is case sensitive"] = Mint(payload.Replace(".admin.", ".Admin.")),
                ["mode tampering"] = VUser.Replace(".user.tech.", ".system.admin."),
                ["missing signature"] = payload,
                ["missing field"] = VGrant.Replace(".admin", ""),
                ["extra field"] = VGrant + ".extra",
                ["empty"] = "",
                ["null"] = null,
                ["oversized"] = new string('x', TerminalManager.MaxGrantLength + 1),
                ["zero user"] = Mint(payload.Replace(".7.3.", ".0.3.")),
                ["zero tenant"] = Mint(payload.Replace(".7.3.", ".7.0.")),
                ["negative agent"] = Mint(payload.Replace("v2.42.", "v2.-42.")),
                ["signed decimal plus"] = Mint(payload.Replace("v2.42.", "v2.+42.")),
                ["unicode digits"] = Mint(payload.Replace("v2.42.", "v2.４２.")),
                ["overlong numeric field"] = Mint(payload.Replace(".7.3.", ".1234567890123456789.3.")),
                ["short nonce"] = Mint(payload.Replace(VNonce, VNonce.Substring(1))),
                ["invalid nonce alphabet"] = Mint(payload.Replace(VNonce, VNonce.Substring(0, 21) + "+")),
                ["trailing newline"] = VGrant + "\n",
                ["uppercase signature"] = payload + "." + ReferenceMac(payload).ToUpperInvariant(),
                ["non-hex signature"] = payload + "." + new string('g', 64),
                ["token-digest forgery"] = Mint(payload, BitConverter.ToString(TerminalManager.DeriveTokenHash(VBearer))
                    .Replace("-", "").ToLowerInvariant()),
                ["other terminal key"] = Mint(payload, new string('b', 64)),
            };
            foreach (var pair in invalid) check(!valid(pair.Value), "v2 refuses " + pair.Key);
            check(TerminalManager.SystemAckProof(VKey, "AAAAAAAAAAAAAAAAAAAAAA") != VProof,
                "ack proof binds the grant nonce");
            check(TerminalManager.SystemAckProof(new string('b', 64), VNonce) != VProof,
                "ack proof binds the same agent key as the grant");
            foreach (var bad in new[] { null, "", "x", VKey.ToUpperInvariant(), VKey + "\n" })
                check(TerminalManager.TerminalKeyId(bad) == "" && TerminalManager.SystemAckProof(bad, VNonce) == "",
                    "malformed key never produces a label or proof");
            check(TerminalManager.SystemAckProof(VKey, "bad") == "", "proof requires a valid nonce");
            check(valid(Mint(payload.Replace("v2.42.", "v2.042."))),
                "leading-zero decimal identity matches PHP while preserving signed payload bytes");

            foreach (var candidate in new[] { null, new TerminalGrantCredentials("", 0),
                new TerminalGrantCredentials("", 42), new TerminalGrantCredentials(VKey, 0),
                new TerminalGrantCredentials(VKey, -1), new TerminalGrantCredentials("malformed", 42),
                credentials })
            {
                var caps = Worker.BuildAdvertisedCapabilities(candidate);
                check(caps.Count(c => c == "terminal_v2_capable") == 1,
                    "every credential state advertises terminal_v2_capable exactly once");
                check(caps.Contains("terminal_v2") == ReferenceEquals(candidate, credentials),
                    "only a valid key with a trusted positive identity advertises terminal_v2");
                check(caps.Length <= 32 && Array.IndexOf(caps, "terminal") < 32
                    && Array.IndexOf(caps, "terminal_v2_capable") < 32
                    && (!caps.Contains("terminal_v2") || Array.IndexOf(caps, "terminal_v2") < 32),
                    "advertised capabilities and all terminal entries fit the portal's first 32 slots");
                check(Array.IndexOf(caps, "terminal") < 4 && Array.IndexOf(caps, "terminal_v2_capable") < 4
                    && (!caps.Contains("terminal_v2") || Array.IndexOf(caps, "terminal_v2") < 4),
                    "terminal capabilities have headroom at the front of the advertised list");
            }

            var logs = new List<string>();
            var oldLog = Log.SinkForTests;
            var oldDiagnostics = RuntimeDiagnostics.DiagnosticSinkForTests;
            Log.SinkForTests = (level, line) => logs.Add(line);
            RuntimeDiagnostics.DiagnosticSinkForTests = logs.Add;
            try
            {
                StateTests(check);
                EnrollmentTests(check);
                SaveFailureHeartbeatTests(check);
                PendingTokenSaveTests(check);
                TerminalClockTests.Run(check);
                if (TerminalManager.IsSupported)
                {
                    OpenTests(check, invalid);
                    ReplayTests(check, legacy: false);
                    ReplayTests(check, legacy: true);
                    ReplayGuardTests(check);
                }
                else Console.WriteLine("  skip  terminal manager spawn tests: ConPTY unavailable");
                check(logs.All(line => !line.Contains(VKey) && !line.Contains(VGrant) && !line.Contains(VBearer)),
                    "state and terminal operations never log key, grant, or bearer fixture bytes");
            }
            finally
            {
                Log.SinkForTests = oldLog;
                RuntimeDiagnostics.DiagnosticSinkForTests = oldDiagnostics;
            }
        }

        private static void StateTests(Action<bool, string> check)
        {
            var root = Path.Combine(Path.GetTempPath(), "mp-term-grant-" + Guid.NewGuid().ToString("N"));
            var oldRoot = AgentState.StorageDirectoryOverrideForTests;
            AgentState.StorageDirectoryOverrideForTests = root;
            try
            {
                var json = new JavaScriptSerializer();
                // Check unbound state too: pinning an existing id must not mask type coercion.
                foreach (var badJson in new[] { "null", "\"42\"", "42.0", "4.2e1", "42.5", "true", "false",
                    "0", "-1", "-2147483649", "9223372036854775808", "[42]", "{\"id\":42}" })
                {
                    var unbound = new AgentState();
                    var malformed = json.Deserialize<Dictionary<string, object>>("{\"agent_id\":" + badJson + "}");
                    check(!unbound.ApplyTerminalHeartbeat("https://portal.invalid", malformed)
                        && unbound.TerminalAgentId == 0 && unbound.TerminalKey == "",
                        "an unbound agent ignores non-positive or non-integer JSON identity: " + badJson);
                }

                var state = AgentState.NormalizeLoaded(new AgentState { TerminalKey = null, TerminalAgentId = -1 });
                check(state.TerminalKey == "" && state.TerminalAgentId == 0, "older state loads with no terminal key or identity");
                var response = json.Deserialize<Dictionary<string, object>>(json.Serialize(
                    new Dictionary<string, object> { ["terminal_key"] = VKey, ["agent_id"] = 42, ["rotate_token"] = false }));
                check(!state.ApplyTerminalHeartbeat("http://portal.invalid", response) && state.TerminalKey == "",
                    "plain HTTP cannot provision a terminal key");
                check(!Worker.BuildAdvertisedCapabilities(state.GetTerminalCredentials()).Contains("terminal_v2"),
                    "keyless heartbeat never advertises terminal_v2");
                var bootstrap = HeartbeatBody(state);
                check(((string[])bootstrap["capabilities"]).Count(c => c == "terminal_v2_capable") == 1
                    && !((string[])bootstrap["capabilities"]).Contains("terminal_v2")
                    && (string)bootstrap["terminal_key_id"] == "",
                    "actual first heartbeat requests bootstrap with an empty key id and no readiness claim");
                check(state.ApplyTerminalHeartbeat("https://portal.invalid", response), "HTTPS heartbeat stores its key and numeric identity");
                var loaded = AgentState.Load();
                check(loaded.TerminalKey == VKey && loaded.TerminalAgentId == 42, "terminal key and identity survive a state.json reload");
                check(Worker.BuildAdvertisedCapabilities(loaded.GetTerminalCredentials()).Count(c => c == "terminal_v2") == 1,
                    "held key and trusted identity advertise terminal_v2 exactly once");
                check(!Worker.BuildAdvertisedCapabilities(new TerminalGrantCredentials(VKey, 0)).Contains("terminal_v2"),
                    "missing trusted identity never advertises an unusable verifier");
                check(!Worker.AdvertisedCapabilities.Contains("terminal_v2"), "runtime advertisement does not mutate the baseline capabilities");
                check(!state.ApplyTerminalHeartbeat("https://portal.invalid", response), "identical key receipt does not rewrite machine state");
                foreach (var bad in new object[] { null, "", new string('A', 64), new string('g', 64), new[] { VKey }, 42 })
                    check(!state.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object> { ["terminal_key"] = bad })
                        && state.TerminalKey == VKey, "malformed heartbeat key preserves the held key and downgrade refusal");
                check(!state.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object>())
                    && state.TerminalKey == VKey, "omitted heartbeat key preserves the stored key");
                foreach (var bad in new object[] { null, "43", 43.0, 43.5m, true, 0, 0L, -1, -1L, new[] { 43 } })
                    check(!state.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object> { ["agent_id"] = bad })
                        && state.TerminalAgentId == 42, "identity must be a positive JSON integer");

                var storedBytes = File.ReadAllBytes(Path.Combine(root, "state.json"));
                foreach (var conflict in new[] {
                    new Dictionary<string, object> { ["agent_id"] = 43 },
                    new Dictionary<string, object> { ["agent_id"] = 43L, ["terminal_key"] = VKey },
                    new Dictionary<string, object> { ["agent_id"] = 43, ["terminal_key"] = new string('b', 64) } })
                {
                    check(!state.ApplyTerminalHeartbeat("https://portal.invalid", conflict)
                        && state.TerminalAgentId == 42 && state.TerminalKey == VKey,
                        "a different response identity cannot replace the pinned identity or its key");
                    var persisted = AgentState.Load();
                    check(persisted.TerminalAgentId == 42 && persisted.TerminalKey == VKey
                        && storedBytes.SequenceEqual(File.ReadAllBytes(Path.Combine(root, "state.json"))),
                        "identity conflict leaves durable terminal credentials unchanged");
                    var held = state.GetTerminalCredentials();
                    check(TerminalManager.ValidateGrant(VGrant, VBearer, held, Now)
                        && !TerminalManager.ValidateGrant(Mint(VGrant.Substring(0, VGrant.LastIndexOf('.'))
                            .Replace("v2.42.", "v2.43.")), VBearer, held, Now)
                        && !TerminalManager.ValidateGrant(V1, VBearer, held, Now),
                        "identity conflict preserves own-agent validation, other-agent refusal and keyed v1 refusal");
                }
                check(!state.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object>
                    { ["agent_id"] = 42L, ["rotate_token"] = false }) && state.TerminalKey == VKey,
                    "matching identity with an omitted key preserves credentials without rewriting state");

                var body = HeartbeatBody(state);
                check((string)body["terminal_key_id"] == VLabel
                    && ((string[])body["capabilities"]).Count(c => c == "terminal_v2") == 1
                    && ((string[])body["capabilities"]).Count(c => c == "terminal_v2_capable") == 1,
                    "actual post-bootstrap heartbeat carries the portal key label and both capabilities exactly once");
                check(!new JavaScriptSerializer().Serialize(body).Contains(VKey) && !body.ContainsKey("terminal_key"),
                    "actual heartbeat request never contains the key");

                check(state.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object> { ["terminal_key"] = new string('b', 64) })
                    && state.TerminalAgentId == 42, "replacement heartbeat key keeps the trusted numeric identity");
                check(AgentState.Load().TerminalKey == new string('b', 64), "replacement key is durable before publication");
                File.WriteAllText(Path.Combine(root, "state.json"), "{truncated");
                check(AgentState.Load().TerminalKey == VKey, "atomic backup recovery retains a held key and downgrade refusal");
                check(Directory.GetFiles(root, "state.json.tmp.*").Length == 0, "no secret-bearing temporary file remains after save");

                AgentState.StorageDirectoryOverrideForTests = Path.Combine(root, "identity-first");
                var identityFirst = new AgentState();
                var idResponse = json.Deserialize<Dictionary<string, object>>("{\"agent_id\":2147483648,\"rotate_token\":true}");
                check(identityFirst.ApplyTerminalHeartbeat("https://portal.invalid", idResponse)
                    && AgentState.Load().TerminalAgentId == 2147483648L && identityFirst.TerminalKey == "",
                    "a positive 64-bit JSON integer can establish identity before key delivery");
                check(!identityFirst.ApplyTerminalHeartbeat("https://portal.invalid", response)
                    && identityFirst.TerminalAgentId == 2147483648L && identityFirst.TerminalKey == "",
                    "identity is pinned even before a key arrives; another identity's key is not adopted");
                check(identityFirst.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object>
                    { ["agent_id"] = 2147483648L, ["terminal_key"] = VKey })
                    && Worker.BuildAdvertisedCapabilities(identityFirst.GetTerminalCredentials()).Contains("terminal_v2"),
                    "a matching pinned identity can receive its first key on a later heartbeat");

                AgentState.StorageDirectoryOverrideForTests = Path.Combine(root, "key-first");
                var keyFirst = new AgentState();
                check(keyFirst.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object>
                    { ["terminal_key"] = VKey }) && keyFirst.TerminalAgentId == 0
                    && !TerminalManager.ValidateGrant(VGrant, VBearer, keyFirst.GetTerminalCredentials(), Now)
                    && keyFirst.TerminalAgentId == 0,
                    "a valid signed grant cannot supply the missing trusted identity");
                check(keyFirst.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object>
                    { ["agent_id"] = 42 }) && keyFirst.TerminalKey == VKey
                    && TerminalManager.ValidateGrant(VGrant, VBearer, keyFirst.GetTerminalCredentials(), Now),
                    "only the later HTTPS heartbeat binds a key-first agent's trusted identity");

                // Force persistence failure without touching any machine directory.
                AgentState.StorageDirectoryOverrideForTests = Path.Combine(root, "blocked");
                File.WriteAllText(AgentState.StorageDirectoryOverrideForTests, "synthetic file blocks directory creation");
                var fresh = new AgentState();
                check(!fresh.ApplyTerminalHeartbeat("https://portal.invalid", response)
                    && fresh.TerminalKey == VKey && fresh.TerminalAgentId == 42
                    && !TerminalManager.ValidateGrant(V1, VBearer, fresh.GetTerminalCredentials(), Now),
                    "failed first-key persistence retains authenticated credentials and never permits v1");
                AgentState.StorageDirectoryOverrideForTests = Path.Combine(root, "save-retry");
                check(fresh.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object>())
                    && AgentState.Load().TerminalKey == VKey && AgentState.Load().TerminalAgentId == 42,
                    "a later heartbeat retries pending persistence even when it omits both terminal fields");
                check(!fresh.ApplyTerminalHeartbeat("https://portal.invalid", response),
                    "a successful retry clears the pending save and avoids identical-state writes");

                var acl = AgentState.TerminalStateFileSecurity();
                var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
                check(acl.AreAccessRulesProtected && rules.Length == 2
                    && rules.All(r => !r.IsInherited && r.AccessControlType == AccessControlType.Allow
                        && r.FileSystemRights == FileSystemRights.FullControl)
                    && rules.Select(r => r.IdentityReference.Value).OrderBy(s => s)
                        .SequenceEqual(new[] { "S-1-5-18", "S-1-5-32-544" }),
                    "key-bearing state, backup and staging DACL admits only SYSTEM and Administrators");
            }
            finally
            {
                AgentState.StorageDirectoryOverrideForTests = oldRoot;
                if (Directory.Exists(root)) Directory.Delete(root, true);
            }
        }

        private static Dictionary<string, object> HeartbeatBody(AgentState state)
        {
            var worker = new Worker();
            typeof(Worker).GetField("_state", BindingFlags.Instance | BindingFlags.NonPublic).SetValue(worker, state);
            return (Dictionary<string, object>)typeof(Worker)
                .GetMethod("BuildHeartbeatBody", BindingFlags.Instance | BindingFlags.NonPublic).Invoke(worker, null);
        }

        private static object WorkerCall(Worker worker, string method) => typeof(Worker)
            .GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic).Invoke(worker, null);

        private static object WorkerField(Worker worker, string field) => typeof(Worker)
            .GetField(field, BindingFlags.Instance | BindingFlags.NonPublic).GetValue(worker);

        private static Worker TestWorker(AgentState state,
            Func<string, object, bool, Dictionary<string, object>> post, Func<DateTime> now = null, Func<TimeSpan> elapsed = null)
        {
            var worker = new Worker();
            foreach (var pair in new Dictionary<string, object>
            {
                ["_state"] = state,
                ["_cfg"] = new Config { PortalUrl = "https://portal.invalid", EnrollKey = "fixture" },
                ["_api"] = new ApiClient("https://portal.invalid", state.AuthToken),
            })
                typeof(Worker).GetField(pair.Key, BindingFlags.Instance | BindingFlags.NonPublic)
                    .SetValue(worker, pair.Value);
            worker.SetRuntimeTestHooksForTests(new WorkerRuntimeTestHooks { PortalPost = post, UtcNow = now, EnrollmentElapsed = elapsed });
            return worker;
        }

        private static void EnrollmentTests(Action<bool, string> check)
        {
            var root = Path.Combine(Path.GetTempPath(), "mp-term-enroll-" + Guid.NewGuid().ToString("N"));
            var oldRoot = AgentState.StorageDirectoryOverrideForTests;
            AgentState.StorageDirectoryOverrideForTests = root;
            var clock = DateTime.UtcNow;
            var elapsed = TimeSpan.Zero;
            var response = new Dictionary<string, object> { ["ok"] = false };
            var calls = 0;
            var state = new AgentState { AgentUid = "synthetic-agent", AuthToken = VBearer,
                TerminalKey = VKey, TerminalAgentId = 42 };
            var worker = TestWorker(state, (path, body, auth) =>
            {
                check(path == "/api/enroll.php" && auth,
                    "re-enrollment exercises the real enrollment request path and presents the token it holds");
                calls++;
                return response;
            }, () => clock, () => elapsed);
            try
            {
                state.Save();
                check(!(bool)WorkerCall(worker, "Enroll") && state.TerminalAgentId == 42
                    && AgentState.Load().TerminalAgentId == 42 && state.TerminalKey == VKey,
                    "rejected enrollment preserves the pinned identity and key");
                check(!(bool)WorkerCall(worker, "Enroll") && calls == 1, "a refusal delays the next enrollment");
                clock = clock.AddMinutes(2);
                elapsed += TimeSpan.FromMinutes(2);
                response = new Dictionary<string, object> { ["ok"] = true, ["token"] = "synthetic-new-bearer" };
                var blocked = Path.Combine(root, "blocked");
                File.WriteAllText(blocked, "synthetic directory blocker");
                AgentState.StorageDirectoryOverrideForTests = blocked;
                // The portal has already replaced the token when the save fails. Going back to the
                // old one would leave the computer with a token the portal no longer accepts.
                check((bool)WorkerCall(worker, "Enroll") && state.AuthToken == "synthetic-new-bearer"
                    && state.TerminalAgentId == 0 && state.TerminalKey == VKey && state.HasPendingTokenSave(),
                    "a save failure after the portal replaced the token keeps the NEW token in memory, never the old one");
                check((string)typeof(ApiClient).GetField("_token", BindingFlags.Instance | BindingFlags.NonPublic)
                        .GetValue(WorkerField(worker, "_api")) == "synthetic-new-bearer",
                    "and the next request already uses the new token");
                check(!state.RetryPendingTokenSave() && state.AuthToken == "synthetic-new-bearer" && state.HasPendingTokenSave(),
                    "a retry that fails again keeps the new token and stays pending");
                AgentState.StorageDirectoryOverrideForTests = root;
                check(AgentState.Load().AuthToken == VBearer && AgentState.Load().TerminalAgentId == 42,
                    "fixture: the disk still holds the replaced token until the save is retried");
                check(state.RetryPendingTokenSave() && !state.HasPendingTokenSave()
                    && AgentState.Load().AuthToken == "synthetic-new-bearer" && AgentState.Load().TerminalAgentId == 0
                    && AgentState.Load().TerminalKey == VKey,
                    "the retried save writes the new token, and only then is nothing owed");
                check(state.RetryPendingTokenSave(), "a retry with nothing owed does nothing");
                check((bool)WorkerCall(worker, "Enroll") && calls == 3
                    && state.TerminalAgentId == 0 && AgentState.Load().TerminalAgentId == 0
                    && state.TerminalKey == VKey && AgentState.Load().TerminalKey == VKey,
                    "successful enrollment durably clears only the terminal identity pin");
                check(!TerminalManager.ValidateGrant(V1, VBearer, state.GetTerminalCredentials(), Now)
                    && !Worker.BuildAdvertisedCapabilities(state.GetTerminalCredentials()).Contains("terminal_v2"),
                    "re-enrollment keeps v1 blocked and withholds v2 readiness until identity is re-pinned");
                var newKey = new string('b', 64);
                check(state.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object>
                    { ["agent_id"] = 43, ["terminal_key"] = newKey })
                    && AgentState.Load().TerminalAgentId == 43 && AgentState.Load().TerminalKey == newKey,
                    "the first heartbeat after re-enrollment accepts a new identity and key");
                var newGrant = Mint(VGrant.Substring(0, VGrant.LastIndexOf('.')).Replace("v2.42.", "v2.43."), newKey);
                check(TerminalManager.ValidateGrant(newGrant, VBearer, state.GetTerminalCredentials(), Now)
                    && !TerminalManager.ValidateGrant(VGrant, VBearer, state.GetTerminalCredentials(), Now),
                    "re-pinned credentials accept the new identity's grant and refuse the old one");
                check(!state.ApplyTerminalHeartbeat("https://portal.invalid", new Dictionary<string, object>
                    { ["agent_id"] = 44, ["terminal_key"] = VKey })
                    && state.TerminalAgentId == 43 && state.TerminalKey == newKey,
                    "another identity change without successful re-enrollment is still refused");
            }
            finally
            {
                worker.ResetRuntimeTestHooksForTests();
                AgentState.StorageDirectoryOverrideForTests = oldRoot;
                if (Directory.Exists(root)) Directory.Delete(root, true);
            }
        }

        /// <summary>A token the portal issued while the state file could not be written is kept, is
        /// used at once, and is written by a later heartbeat.</summary>
        private static void PendingTokenSaveTests(Action<bool, string> check)
        {
            var root = Path.Combine(Path.GetTempPath(), "mp-token-save-" + Guid.NewGuid().ToString("N"));
            var oldRoot = AgentState.StorageDirectoryOverrideForTests;
            var oldLog = Log.SinkForTests;
            var warnings = new List<string>();
            var seen = new List<string>();
            var state = new AgentState { AgentUid = "synthetic-agent" };
            var worker = TestWorker(state, (path, body, auth) =>
            {
                seen.Add(path + (auth ? " +token" : " no-token"));
                return path == "/api/enroll.php"
                    ? new Dictionary<string, object> { ["ok"] = true, ["token"] = "synthetic-token-" + seen.Count }
                    : new Dictionary<string, object> { ["ok"] = true, ["pending_jobs"] = 0 };
            });
            try
            {
                Directory.CreateDirectory(root);
                var blocked = Path.Combine(root, "blocked");
                File.WriteAllText(blocked, "synthetic directory blocker");
                AgentState.StorageDirectoryOverrideForTests = root;
                Log.SinkForTests = (level, line) => { warnings.Add(line); oldLog?.Invoke(level, line); };

                check((bool)WorkerCall(worker, "Enroll") && seen.SequenceEqual(new[] { "/api/enroll.php no-token" })
                    && state.AuthToken == "synthetic-token-1" && !state.HasPendingTokenSave()
                    && AgentState.Load().AuthToken == "synthetic-token-1",
                    "a first enrollment has no token to present, and its new token is saved");

                AgentState.StorageDirectoryOverrideForTests = blocked;
                check((bool)WorkerCall(worker, "Enroll") && seen.Last() == "/api/enroll.php +token"
                    && state.AuthToken == "synthetic-token-2" && state.HasPendingTokenSave(),
                    "a re-enrollment presents the held token; when the save fails the replacement is still adopted");
                check(warnings.Count(w => w.StartsWith("The new sign-in token could not be saved")) == 1
                    && !warnings.Any(w => w.Contains("synthetic-token-")),
                    "the failed save is logged once, without the token");
                WorkerCall(worker, "Heartbeat");
                check(seen.Last() == "/api/heartbeat.php +token" && state.AuthToken == "synthetic-token-2" && state.HasPendingTokenSave()
                    && warnings.Count(w => w.StartsWith("The new sign-in token still could not be saved")) == 1,
                    "a heartbeat while the disk is still unwritable keeps the token and tries the save again");

                AgentState.StorageDirectoryOverrideForTests = root;
                check(AgentState.Load().AuthToken == "synthetic-token-1", "fixture: the disk still holds the token the portal replaced");
                WorkerCall(worker, "Heartbeat");
                check(!state.HasPendingTokenSave() && AgentState.Load().AuthToken == "synthetic-token-2",
                    "the next heartbeat with a writable disk saves the new token");
                var warned = warnings.Count;
                WorkerCall(worker, "Heartbeat");
                check(warnings.Count == warned && !state.HasPendingTokenSave(), "after that nothing is owed and nothing is logged");

                // A request from the portal is forgotten only when a rotation succeeds.
                var asks = typeof(Worker).GetField("_portalAsksRotation", BindingFlags.Instance | BindingFlags.NonPublic);
                asks.SetValue(worker, true);
                state.TokenRotatedForVersion = "1.27.0";   // already rotated once: only the portal's request makes it rotate again
                var before = state.AuthToken;
                typeof(Worker).GetMethod("RotateTokenForHelloV2", BindingFlags.Instance | BindingFlags.NonPublic)
                    .Invoke(worker, new object[] { (bool)asks.GetValue(worker) });
                check(seen.Last() == "/api/enroll.php +token" && state.AuthToken != before && !(bool)asks.GetValue(worker),
                    "a rotation the portal asked for re-enrolls with the held token, and the request is cleared once it succeeds");
            }
            finally
            {
                worker.ResetRuntimeTestHooksForTests();
                Log.SinkForTests = oldLog;
                AgentState.StorageDirectoryOverrideForTests = oldRoot;
                if (Directory.Exists(root)) Directory.Delete(root, true);
            }
        }

        private static void SaveFailureHeartbeatTests(Action<bool, string> check)
        {
            var root = Path.Combine(Path.GetTempPath(), "mp-term-heartbeat-" + Guid.NewGuid().ToString("N"));
            var oldRoot = AgentState.StorageDirectoryOverrideForTests;
            var oldLog = Log.SinkForTests;
            var warnings = new List<string>();
            var state = new AgentState { AgentUid = "synthetic-agent", AuthToken = VBearer };
            var update = new Dictionary<string, object> { ["version"] = "synthetic-update" };
            var response = new Dictionary<string, object>
            {
                ["ok"] = true, ["terminal_key"] = VKey, ["agent_id"] = 42,
                ["rustdesk"] = new Dictionary<string, object>
                    { ["relay_host"] = "relay.invalid", ["relay_key"] = "synthetic-public-relay-key" },
                ["realtime_url"] = "wss://realtime.invalid", ["update"] = update, ["pending_jobs"] = 3,
                ["patch"] = new Dictionary<string, object> { ["enabled"] = true, ["interval_hours"] = 4 },
                ["rotate_token"] = true,
            };
            var posts = 0;
            var worker = TestWorker(state, (path, body, auth) =>
            {
                check(path == "/api/heartbeat.php" && auth,
                    "save-failure test exercises the authenticated heartbeat request path");
                posts++;
                return response;
            });
            try
            {
                Directory.CreateDirectory(root);
                var blocked = Path.Combine(root, "blocked");
                File.WriteAllText(blocked, "synthetic directory blocker");
                AgentState.StorageDirectoryOverrideForTests = blocked;
                Log.SinkForTests = (level, line) => { warnings.Add(line); oldLog?.Invoke(level, line); };
                for (var i = 0; i < 2; i++)
                {
                    state.IsolationEvent = "synthetic-event";
                    check((int)WorkerCall(worker, "Heartbeat") == 3 && state.IsolationEvent == ""
                        && (string)WorkerField(worker, "_advertisedRtUrl") == "wss://realtime.invalid"
                        && ReferenceEquals(WorkerField(worker, "_pendingUpdate"), update)
                        && (bool)WorkerField(worker, "_patchEnabled"),
                        "terminal save failure does not skip isolation clearing, realtime, update, policy or pending jobs");
                    check((bool)WorkerField(worker, "_portalAsksRotation"),
                        "terminal save failure does not skip the portal's rotate_token directive");
                    check(state.TerminalKey == VKey && state.TerminalAgentId == 42
                        && !TerminalManager.ValidateGrant(V1, VBearer, state.GetTerminalCredentials(), Now),
                        "repeated failed saves retain the authenticated key and prohibit v1");
                }
                check(warnings.Count(s => s.StartsWith("Terminal credentials could not be persisted")) == 2
                    && warnings.Count(s => s.StartsWith("RustDesk relay settings could not be persisted")) == 2,
                    "each failed terminal save logs safely and still reaches RustDesk directive handling");
                // The request is remembered until a rotation succeeds, also while the save keeps
                // failing: a heartbeat that does not carry it does not cancel it.
                response.Remove("rotate_token");
                check((int)WorkerCall(worker, "Heartbeat") == 3 && (bool)WorkerField(worker, "_portalAsksRotation"),
                    "a heartbeat without rotate_token does not cancel a request the portal already made");
                var asks = typeof(Worker).GetField("_portalAsksRotation", BindingFlags.Instance | BindingFlags.NonPublic);
                asks.SetValue(worker, false);
                check((int)WorkerCall(worker, "Heartbeat") == 3 && !(bool)WorkerField(worker, "_portalAsksRotation"),
                    "with no request on record, a heartbeat without rotate_token asks for nothing");
                response["rotate_token"] = "true";
                check((int)WorkerCall(worker, "Heartbeat") == 3 && !(bool)WorkerField(worker, "_portalAsksRotation"),
                    "only a real boolean true counts as the request");
                response["rotate_token"] = false;
                check((int)WorkerCall(worker, "Heartbeat") == 3 && !(bool)WorkerField(worker, "_portalAsksRotation"),
                    "a boolean false is not a request either");
                response["rotate_token"] = true;
                check((int)WorkerCall(worker, "Heartbeat") == 3 && (bool)WorkerField(worker, "_portalAsksRotation"),
                    "and a real request is taken on a failing-save heartbeat");
                response.Remove("rotate_token");
                AgentState.StorageDirectoryOverrideForTests = root;
                check((int)WorkerCall(worker, "Heartbeat") == 3
                    && AgentState.Load().TerminalKey == VKey && AgentState.Load().TerminalAgentId == 42
                    && AgentState.Load().RustDeskRelayHost == "relay.invalid",
                    "the next heartbeat retries identical credentials and the relay directive durably");

                // An already-keyed immediate check-in has the same containment contract.
                AgentState.StorageDirectoryOverrideForTests = blocked;
                response["terminal_key"] = new string('b', 64);
                state.IsolationEvent = "synthetic-immediate-event";
                WorkerCall(worker, "PushHeartbeatQuiet");
                check(posts == 9 && state.IsolationEvent == "" && state.TerminalKey == new string('b', 64)
                    && !TerminalManager.ValidateGrant(V1, VBearer, state.GetTerminalCredentials(), Now)
                    && !warnings.Any(s => s.StartsWith("Post-repair check-in failed")),
                    "immediate heartbeat continues after a replacement-key save failure without enabling v1");
                AgentState.StorageDirectoryOverrideForTests = root;
                check(AgentState.Load().TerminalKey == VKey,
                    "failed replacement persistence leaves the previous durable key intact");
                WorkerCall(worker, "PushHeartbeatQuiet");
                check(AgentState.Load().TerminalKey == new string('b', 64),
                    "a later immediate heartbeat retries and persists the replacement key");
            }
            finally
            {
                worker.ResetRuntimeTestHooksForTests();
                Log.SinkForTests = oldLog;
                AgentState.StorageDirectoryOverrideForTests = oldRoot;
                if (Directory.Exists(root)) Directory.Delete(root, true);
            }
        }

        private static void OpenTests(Action<bool, string> check, Dictionary<string, string> invalid)
        {
            var held = new TerminalGrantCredentials(VKey, 42);
            var spawner = new FakeSpawner();
            var manager = new TerminalManager(() => VBearer, new NullSink(), spawner, () => Now,
                terminalCredentialsProvider: () => held, replayGuard: new TerminalGrantReplayGuard());
            try
            {
                foreach (var pair in invalid)
                {
                    var denied = manager.Open("refused", 80, 24, pair.Value);
                    check(!denied.Accepted && denied.Reason == TerminalManager.ReasonGrantInvalid
                        && !denied.ToAck("refused").ContainsKey("proof"), "open refuses " + pair.Key + " before spawning or signing");
                }
                check(!manager.Open("v1-keyed", 80, 24, V1).Accepted && spawner.Calls == 0,
                    "held-key manager refuses v1 and no rejected grant spawned a shell");
                // Simulate a heartbeat racing shell startup. The proof must attest the verified key.
                spawner.OnSpawn = () => held = new TerminalGrantCredentials(new string('b', 64), 42);
                var opened = manager.Open("v2-open", 80, 24, VGrant);
                var ack = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(
                    new JavaScriptSerializer().Serialize(opened.ToAck("v2-open")));
                check(opened.Accepted && spawner.Calls == 1 && spawner.Command == TerminalManager.ShellCommandLine,
                    "valid v2 admin grant starts only the existing SYSTEM shell");
                check((bool)ack["accepted"] && (string)ack["sid"] == "v2-open" && (string)ack["mode"] == "system"
                    && ack["session"] is int && (int)ack["session"] == 0 && (string)ack["user"] == ""
                    && (string)ack["proof"] == VProof && ack.Count == 6,
                    "wire ack retains the verified key snapshot and exact PHP SYSTEM proof fields");
                held = new TerminalGrantCredentials(VKey, 42);
                spawner.OnSpawn = null;
                var duplicate = Mint(VGrant.Substring(0, VGrant.LastIndexOf('.')).Replace(VNonce, new string('D', 22)));
                var atCapacity = Mint(VGrant.Substring(0, VGrant.LastIndexOf('.')).Replace(VNonce, new string('E', 22)));
                check(manager.Open("v2-open", 80, 24, duplicate).Reason == TerminalManager.ReasonBusy
                    && manager.Open("v2-second", 80, 24, Mint(VGrant.Substring(0, VGrant.LastIndexOf('.'))
                        .Replace(VNonce, new string('F', 22)))).Accepted
                    && manager.Open("v2-third", 80, 24, atCapacity).Reason == TerminalManager.ReasonBusy,
                    "a duplicate session id and the session limit both report busy");
                manager.CloseAll(TerminalManager.CloseSocketLost);
                check(manager.Open("after-duplicate", 80, 24, duplicate).Reason == TerminalManager.ReasonGrantInvalid
                    && manager.Open("after-busy", 80, 24, atCapacity).Reason == TerminalManager.ReasonGrantInvalid
                    && spawner.Calls == 2, "both busy decisions consume their verified grants");
                held = new TerminalGrantCredentials("", 0);
                var legacy = manager.Open("v1-open", 80, 24, TerminalManager.SignGrant(
                    TerminalManager.DeriveTokenHash(VBearer), 42, 7, 3, new string('B', 22), 1767225600));
                check(legacy.Accepted && legacy.ToAck("v1-open").Count == 2,
                    "keyless manager accepts v1 with its original unsigned ack");
                manager.CloseAll(TerminalManager.CloseSocketLost);
                held = new TerminalGrantCredentials(VKey, 42);
                spawner.OnSpawn = () => { throw new IOException("synthetic spawn failure"); };
                var failed = manager.Open("spawn-failed", 80, 24,
                    Mint(VGrant.Substring(0, VGrant.LastIndexOf('.')).Replace(VNonce, new string('C', 22))));
                check(!failed.Accepted && failed.Reason == TerminalManager.ReasonConPtyFailed
                    && !failed.ToAck("spawn-failed").ContainsKey("proof"), "failed shell spawn never sends a signed success");
                var failedReplay = manager.Open("spawn-failed-again", 80, 24,
                    Mint(VGrant.Substring(0, VGrant.LastIndexOf('.')).Replace(VNonce, new string('C', 22))));
                check(!failedReplay.Accepted && failedReplay.Reason == TerminalManager.ReasonGrantInvalid,
                    "a failed spawn consumes its grant and cannot be replayed");
            }
            finally { manager.Shutdown(); }
        }

        /// <summary>The used-grant memory itself: its own clock, the wall clock stepping back,
        /// a full memory, and one memory shared by a rebuilt terminal manager.</summary>
        private static void ReplayGuardTests(Action<bool, string> check)
        {
            long n = new DateTimeOffset(Now).ToUnixTimeSeconds();
            string a = new string('a', 22), b = new string('b', 22), c = new string('c', 22), d = new string('d', 22);
            check(TerminalManager.MaxGrantFutureSecs == 150,
                "a grant may expire at most 150 s ahead (the portal mints 120 s or less)");

            long mono = 1000;
            var guard = new TerminalGrantReplayGuard(() => mono);
            check(!guard.WouldRefuse(a, n + 60) && guard.Count == 0, "asking about a grant records nothing");
            check(guard.TryUse(a, n + 60, n) && guard.Count == 1 && guard.WouldRefuse(a, n + 60) && !guard.TryUse(a, n + 60, n),
                "a grant is used once");
            check(!guard.TryUse("", n + 60, n) && !guard.TryUse(null, n + 60, n) && guard.Count == 1,
                "a grant with no nonce is never recorded");
            mono += 89; guard.Prune();
            check(guard.Count == 1, "an entry is kept until its own clock reaches expiry plus the margin");
            mono += 1; guard.Prune();
            check(guard.Count == 0, "and is forgotten once that clock has passed it");

            // The computer's clock is set back to before the grant's expiry. The grant passes the
            // ordinary expiry check again, and its entry is gone. It must still be refused.
            check(guard.WouldRefuse(a, n + 60) && !guard.TryUse(a, n + 60, n + 10) && guard.Count == 0,
                "a forgotten grant stays refused after the wall clock is set back");
            check(guard.TryUse(b, n + 10 + 120, n + 10) && guard.Count == 1,
                "a freshly minted grant still opens after the wall clock was set back");
            mono -= 500; guard.Prune();
            check(guard.Count == 1 && guard.WouldRefuse(b, n + 130), "a timer that steps back is held at its highest value");
            mono += 500;

            // A wall time far in the future, handed in with a grant, is capped at that grant's own
            // expiry, so it cannot push the floor far ahead and lock the terminal out.
            check(guard.TryUse(c, n + 300, n + 999999) && guard.TryUse(d, n + 400, n + 300),
                "a wrong wall time cannot move the floor past the grant's own expiry: the next grant still opens");

            long mono2 = 0;
            var fullWarnings = new List<string>();
            var small = new TerminalGrantReplayGuard(() => mono2, 2, fullWarnings.Add);
            check(small.TryUse(a, n + 120, n) && small.TryUse(b, n + 120, n) && !small.TryUse(c, n + 120, n)
                  && small.Count == 2 && fullWarnings.Count == 1 && fullWarnings[0].Contains("is full (2)"),
                "a full memory refuses a new grant instead of forgetting a live one, and logs a warning");
            check(!small.TryUse(d, n + 120, n) && small.WouldRefuse(d, n + 120) && fullWarnings.Count == 1,
                "the warning is not repeated for every refusal");
            mono2 += 60;
            check(!small.TryUse(c, n + 120, n + 60) && fullWarnings.Count == 2, "it is repeated a minute later while still full");
            check(!fullWarnings.Any(w => w.Contains(a) || w.Contains(b) || w.Contains(c)), "the warning never carries a nonce");
            mono2 += 90;
            check(small.TryUse(c, n + 250, n + 150) && small.Count == 1, "space comes back when the old grants expire");
            var throwing = new TerminalGrantReplayGuard(() => 0, 1, m => { throw new IOException("synthetic log failure"); });
            check(throwing.TryUse(a, n + 120, n) && !throwing.TryUse(b, n + 120, n),
                "a warning that cannot be written does not turn a refusal into an error");

            // One memory, two managers: what the supervisor does when it rebuilds the realtime client.
            var shared = new TerminalGrantReplayGuard();
            var credentials = new TerminalGrantCredentials(VKey, 42);
            var firstSpawner = new FakeSpawner();
            var secondSpawner = new FakeSpawner();
            var first = new TerminalManager(() => VBearer, new NullSink(), firstSpawner, () => Now,
                terminalCredentialsProvider: () => credentials, replayGuard: shared);
            var second = new TerminalManager(() => VBearer, new NullSink(), secondSpawner, () => Now,
                terminalCredentialsProvider: () => credentials, replayGuard: shared);
            var byDefault = new TerminalManager(() => VBearer, new NullSink(), new FakeSpawner(), () => Now);
            try
            {
                check(first.Open("before-rebuild", 80, 24, VGrant).Accepted && firstSpawner.Calls == 1,
                    "fixture: the grant opens a terminal on the first manager");
                first.CloseAll(TerminalManager.CloseSocketLost);
                var again = second.Open("after-rebuild", 80, 24, VGrant);
                check(!again.Accepted && again.Reason == TerminalManager.ReasonGrantInvalid && secondSpawner.Calls == 0,
                    "a grant used before the realtime client was rebuilt is refused by the rebuilt one");
                var simultaneous = Mint(VGrant.Substring(0, VGrant.LastIndexOf('.')).Replace(VNonce, b));
                using (var start = new ManualResetEventSlim(false))
                {
                    var attempts = new[] { first, second }.Select(manager => Task.Run(() =>
                    {
                        start.Wait();
                        return manager.Open("simultaneous", 80, 24, simultaneous);
                    })).ToArray();
                    start.Set();
                    check(Task.WaitAll(attempts, TimeSpan.FromSeconds(5))
                        && attempts.Count(t => t.Result.Accepted) == 1
                        && attempts.Count(t => t.Result.Reason == TerminalManager.ReasonGrantInvalid) == 1
                        && firstSpawner.Calls + secondSpawner.Calls == 2,
                        "simultaneous managers sharing the guard spend a grant once");
                }
                check(ReferenceEquals(typeof(TerminalManager)
                        .GetField("_replayGuard", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(byDefault),
                        TerminalGrantReplayGuard.ProcessWide),
                    "a manager built without a memory of its own uses the process-wide one");
            }
            finally
            {
                first.Shutdown();
                second.Shutdown();
                byDefault.Shutdown();
            }
        }

        private static void ReplayTests(Action<bool, string> check, bool legacy)
        {
            var version = legacy ? "v1" : "v2";
            var now = Now;
            var credentials = new TerminalGrantCredentials(legacy ? "" : VKey, legacy ? 0 : 42);
            Func<DateTime, long> unix = time => new DateTimeOffset(time).ToUnixTimeSeconds();
            Func<string, long, string> mint = (nonce, exp) => legacy
                ? TerminalManager.SignGrant(TerminalManager.DeriveTokenHash(VBearer), 42, 7, 3, nonce, exp)
                : Mint("v2.42.7.3.system.admin." + nonce + "." + exp.ToString(CultureInfo.InvariantCulture));
            var spawner = new FakeSpawner();
            // This memory's own clock follows the test clock, which only moves forward here. What
            // happens when the two clocks disagree is covered by ReplayGuardTests.
            var guard = new TerminalGrantReplayGuard(() => unix(now));
            var manager = new TerminalManager(() => VBearer, new NullSink(), spawner, () => now,
                terminalCredentialsProvider: () => credentials, replayGuard: guard);
            Func<int> cached = () => guard.Count;
            try
            {
                var expiry = unix(now) + 60;
                var grant = mint(VNonce, expiry);
                var bad = grant.Substring(0, grant.Length - 1) + (grant.EndsWith("0") ? "1" : "0");
                check(!manager.Open("bad", 80, 24, bad).Accepted && cached() == 0,
                    version + " invalid signatures cannot consume or poison a nonce");
                check(manager.Open("first", 80, 24, grant).Accepted && cached() == 1,
                    version + " a fully verified grant consumes exactly one nonce");
                var replay = manager.Open("new-sid", 80, 24, grant);
                check(!replay.Accepted && replay.Reason == TerminalManager.ReasonGrantInvalid && spawner.Calls == 1,
                    version + " replay with a new sid is refused before spawning");
                manager.CloseAll(TerminalManager.CloseSocketLost);
                check(!manager.Open("after-reconnect", 80, 24, grant).Accepted && cached() == 1,
                    version + " session and socket teardown preserve replay memory");

                now = DateTimeOffset.FromUnixTimeSeconds(expiry).UtcDateTime;
                var renewed = mint(VNonce, unix(now) + 120);
                check(!manager.Open("expired", 80, 24, grant).Accepted
                    && !manager.Open("within-skew", 80, 24, renewed).Accepted && cached() == 1,
                    version + " expiry stays strict while consumed nonces remain through the clock-skew margin");
                now = now.AddSeconds(TerminalManager.GrantReplayClockSkewSecs - 1);
                check(!manager.Open("before-prune", 80, 24, renewed).Accepted && cached() == 1,
                    version + " a consumed nonce remains until the whole retention margin has elapsed");
                now = now.AddSeconds(1);
                check(manager.Open("after-prune", 80, 24, renewed).Accepted && cached() == 1,
                    version + " a freshly signed grant can reuse the nonce after expiry and pruning");
                manager.CloseAll(TerminalManager.CloseSocketLost);

                now = now.AddSeconds(300 + TerminalManager.GrantReplayClockSkewSecs);
                check(!manager.Open("invalid-prunes-too", 80, 24, "invalid").Accepted && cached() == 0,
                    version + " every open prunes expired nonce entries, including invalid requests");
                var allAccepted = true;
                for (var i = 0; i < TerminalManager.MaxUsedGrantNonces; i++)
                {
                    var nonce = i.ToString("D22", CultureInfo.InvariantCulture);
                    allAccepted &= manager.Open("capacity", 80, 24, mint(nonce, unix(now) + 120)).Accepted;
                    manager.Close("capacity");
                }
                check(allAccepted && cached() == 256,
                    version + " replay memory admits exactly 256 live nonces");
                var callsAtCapacity = spawner.Calls;
                var overflow = manager.Open("overflow", 80, 24, mint(new string('Z', 22), unix(now) + 120));
                check(!overflow.Accepted && overflow.Reason == TerminalManager.ReasonGrantInvalid
                    && cached() == 256 && spawner.Calls == callsAtCapacity,
                    version + " a full replay cache refuses new grants instead of evicting live entries");
                check(!manager.Open("oldest", 80, 24, mint(0.ToString("D22"), unix(now) + 120)).Accepted
                    && cached() == 256,
                    version + " capacity pressure cannot make the oldest authorization replayable");
                now = now.AddSeconds(120 + TerminalManager.GrantReplayClockSkewSecs);
                check(manager.Open("space-reclaimed", 80, 24, mint(VNonce, unix(now) + 120)).Accepted
                    && cached() == 1,
                    version + " expired capacity is reclaimed on the next open");
            }
            finally { manager.Shutdown(); }

            var raceSpawner = new FakeSpawner();
            var raceManager = new TerminalManager(() => VBearer, new NullSink(), raceSpawner, () => Now,
                terminalCredentialsProvider: () => credentials, replayGuard: new TerminalGrantReplayGuard());
            using (var start = new ManualResetEventSlim(false))
            {
                try
                {
                    var grant = mint(VNonce, unix(Now) + 60);
                    var tasks = new[] { "race-a", "race-b" }.Select(sid => Task.Run(() =>
                    {
                        start.Wait();
                        return raceManager.Open(sid, 80, 24, grant);
                    })).ToArray();
                    start.Set();
                    var completed = Task.WaitAll(tasks, TimeSpan.FromSeconds(5));
                    check(completed && tasks.Count(t => t.Result.Accepted) == 1
                        && tasks.Count(t => t.Result.Reason == TerminalManager.ReasonGrantInvalid) == 1
                        && raceSpawner.Calls == 1,
                        version + " simultaneous replays can spawn only one shell");
                }
                finally { raceManager.Shutdown(); }
            }
        }

        internal sealed class NullSink : ITerminalFrameSink
        {
            public void Send(string type, Dictionary<string, object> body, string refId) { }
        }
        internal sealed class FakeSpawner : ITerminalShellSpawner
        {
            public int Calls;
            public string Command;
            public Action OnSpawn;
            public ITerminalShell Spawn(short cols, short rows, string commandLine,
                Action<byte[]> output, Action<int, bool> exit)
            {
                Calls++;
                Command = commandLine;
                OnSpawn?.Invoke();
                return new FakeShell();
            }
        }
        private sealed class FakeShell : ITerminalShell
        {
            public void Write(byte[] data) { }
            public void Resize(short cols, short rows) { }
            public void Kill() { }
            public void Dispose() { }
        }
    }
}
