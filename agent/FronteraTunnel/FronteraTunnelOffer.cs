using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;

namespace EightWest.Agent
{
    internal sealed class FronteraTunnelOffer
    {
        internal const long MaxGeneration = 1L << 60;
        internal const long LifetimeMilliseconds = 90_000;
        private static readonly Regex BearerShape = new Regex(
            @"\A[A-Za-z0-9._~+/-]+=*\z", RegexOptions.CultureInvariant);

        internal string Origin { get; }
        internal long AgentId { get; }
        internal long Generation { get; }
        internal long ReceivedAt { get; }
        // For sessions that follow the Windows screen: the digest of the installed parts that Milepost has approved. Null for the
        // older kind. Neither kind ever stands in for the other.
        internal string Candidate { get; }
        internal const long RenewableExpiry = 253402300799000L;
        internal string FleetPolicy { get; }
        internal FleetInstallation Installation { get; }
        internal bool Fleet => FleetPolicy != null;
        internal sealed class FleetInstallation
        {
            internal readonly string Agent, Helper, Installer;
            internal FleetInstallation(string agent, string helper, string installer)
            {
                Agent = agent;
                Helper = helper;
                Installer = installer;
            }
        }

        internal bool Console => Candidate != null;
        private readonly string _bearer;
        private readonly object _epoch;

        private FronteraTunnelOffer(string origin, string bearer, long agentId, long generation, long receivedAt,
            string candidate, string policy, FleetInstallation installation, object epoch = null)
        {
            Origin = origin;
            _bearer = bearer;
            AgentId = agentId;
            Generation = generation;
            ReceivedAt = receivedAt;
            Candidate = candidate;
            FleetPolicy = policy;
            Installation = installation;
            _epoch = epoch;
        }

        // The caller captures these values from the request that produced the authenticated heartbeat.
        // Current offer publication remains the caller's responsibility after bearer rotation.
        internal static bool TryRead(IDictionary<string, object> heartbeat, string requestBaseUrl,
            string respondingBearer, long knownAgentId, long receivedAt, out FronteraTunnelOffer offer, FleetInstallation installation = null)
        {
            offer = null;
            if (heartbeat == null || knownAgentId <= 0 || receivedAt < 0
                || !TryNormalizeOrigin(requestBaseUrl, out var origin)
                || string.IsNullOrEmpty(respondingBearer) || respondingBearer.Length > 1024
                || !BearerShape.IsMatch(respondingBearer)
                || !heartbeat.TryGetValue("ok", out var ok) || !Equals(ok, true)
                || ReadAgentId(heartbeat) != knownAgentId
                || !heartbeat.TryGetValue("frontera", out var value) || !(value is IDictionary<string, object> fields)
                || !TryReadKind(fields, out var candidate, out var policy)
                || !Equals(fields["contract"], FronteraTunnelWire.Protocol)
                || Integer(fields["ttl_seconds"]) != LifetimeMilliseconds / 1000)
                return false;

            var generation = Integer(fields["generation"]);
            if (generation <= 0 || generation > MaxGeneration) return false;
            if (policy != null && (installation == null || !FronteraTunnelWire.IsDigest(installation.Installer)
                || string.IsNullOrEmpty(installation.Agent) || string.IsNullOrEmpty(installation.Helper)
                || generation != 1 + long.Parse(policy.Substring(0, 15), NumberStyles.HexNumber, CultureInfo.InvariantCulture))) return false;
            offer = new FronteraTunnelOffer(origin, respondingBearer, knownAgentId, generation, receivedAt, candidate, policy,
                policy == null ? null : installation);
            return true;
        }

        private static bool TryReadKind(IDictionary<string, object> fields, out string candidate, out string policy)
        {
            policy = null;
            candidate = null;
            if (FronteraTunnelWire.Exact(fields, "contract", "generation", "ttl_seconds")) return true;
            if (FronteraTunnelWire.Exact(fields, "contract", "generation", "ttl_seconds", "payload", "candidate_sha256", "fleet_policy", "idle_seconds"))
            {
                policy = fields["fleet_policy"] as string;
                if (Integer(fields["idle_seconds"]) != 60 || !FronteraTunnelWire.IsDigest(policy)) return false;
            }
            if (policy == null && !FronteraTunnelWire.Exact(fields, "contract", "generation", "ttl_seconds", "payload", "candidate_sha256")
                || !Equals(fields["payload"], FronteraTunnelWire.ConsolePayload)
                || !FronteraTunnelWire.IsDigest(fields["candidate_sha256"] as string)) return false;
            candidate = (string)fields["candidate_sha256"];
            return true;
        }

        internal bool MatchesCredential(string requestBaseUrl, string bearer, long agentId)
            => AgentId == agentId && TryNormalizeOrigin(requestBaseUrl, out var origin) && Origin == origin
                && string.Equals(_bearer, bearer, StringComparison.Ordinal);

        // A matching fresh heartbeat extends the offer without replacing its ephemeral proof key.
        internal bool IsCurrent(FronteraTunnelOffer latest, long now)
            => latest != null && ReferenceEquals(_epoch, latest._epoch) && SameBinding(latest)
                && latest.ReceivedAt >= ReceivedAt && latest.IsFreshAt(now);

        internal bool IsFreshAt(long now)
            => now >= ReceivedAt && now - ReceivedAt < LifetimeMilliseconds;

        // Once withdrawn or expired, a proof key from an earlier offer must stay retired even
        // when the portal later advertises the same generation and bearer.
        internal FronteraTunnelOffer BindEpoch(FronteraTunnelOffer previous)
        {
            var epoch = previous != null && previous.IsFreshAt(ReceivedAt) && SameBinding(previous)
                ? previous._epoch : null;
            return new FronteraTunnelOffer(Origin, _bearer, AgentId, Generation, ReceivedAt, Candidate, FleetPolicy, Installation, epoch ?? new object());
        }

        private bool SameBinding(FronteraTunnelOffer offer)
            => offer.Generation == Generation && offer.AgentId == AgentId && offer.Origin == Origin && offer.Candidate == Candidate
                && offer.FleetPolicy == FleetPolicy && offer.Installation?.Installer == Installation?.Installer
                && string.Equals(offer._bearer, _bearer, StringComparison.Ordinal);

        internal static long ReadAgentId(IDictionary<string, object> heartbeat)
            => heartbeat != null && heartbeat.TryGetValue("agent_id", out var value)
                ? Math.Max(0, Integer(value)) : 0;

        internal bool TryAuthorize(System.Net.HttpWebRequest request)
        {
            if (request == null || request.Method != "POST" || request.AllowAutoRedirect
                || request.RequestUri.AbsoluteUri != Origin + FronteraTunnelWire.DevicePath) return false;
            request.Headers[System.Net.HttpRequestHeader.Authorization] = "Bearer " + _bearer;
            return true;
        }

        internal bool MatchesGeneration(long tenant, long client, long agent, long generation,
            FronteraTunnelProof.SupportReceipt support = null)
        {
            if (tenant <= 0 || client <= 0 || agent != AgentId || generation != Generation) return false;
            var bytes = System.Text.Encoding.UTF8.GetBytes(_bearer);
            string bearerHash;
            try { bearerHash = FronteraTunnelProof.Hex(FronteraTunnelProof.Hash(bytes)); }
            finally { Array.Clear(bytes, 0, bytes.Length); }
            var input = string.Format(CultureInfo.InvariantCulture, "milepost-frontera-generation-v1\n{0}\n{1}\n{2}\n{3}",
                tenant, client, agent, bearerHash);
            var hash = FronteraTunnelProof.Hash(System.Text.Encoding.ASCII.GetBytes(input));
            long enrolled = (long)(FronteraTunnelProof.ReadUInt64(hash, 0) >> 4) + 1;
            return support == null ? enrolled == generation && !Console // Nobody at a lock screen can agree to anything.
                : enrolled != generation && support.Matches(tenant, client, agent, enrolled, generation);
        }

        private static bool TryNormalizeOrigin(string raw, out string origin)
        {
            origin = raw != null && raw.EndsWith("/", StringComparison.Ordinal)
                ? raw.Substring(0, raw.Length - 1) : raw;
            return FronteraTunnelWire.TryEndpoint(origin, "https://", out _, out _);
        }

        private static long Integer(object value) => value is int narrow ? narrow : value is long wide ? wide : 0;
    }
}
