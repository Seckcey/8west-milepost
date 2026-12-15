using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Proof = EightWest.Agent.FronteraTunnelProof;

internal static class FixtureProtocol
{
    internal const int NodeLimit = 11_200;
    internal const int ChildLimit = 4096;
    internal const long Agent = 31;

    internal static void Require(bool ok)
    {
        if (!ok) throw new InvalidDataException("integrated fixture protocol failed");
    }

    internal static async Task Within(Task work, int milliseconds, CancellationToken cancellation)
    {
        Require(milliseconds > 0);
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
        {
            var timer = Task.Delay(milliseconds, timeout.Token);
            var completed = await Task.WhenAny(work, timer);
            timeout.Cancel();
            if (completed != work) throw new TimeoutException();
            await work;
        }
    }

    internal static string Line(params object[] fields) => string.Join(" ", fields);
    internal static string[] Fields(string line)
    {
        var fields = line.Split(' ');
        foreach (var field in fields) Require(field.Length > 0);
        return fields;
    }

    internal static long Number(string wire, bool zero = false)
    {
        Require(long.TryParse(wire, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
            && value >= (zero ? 0 : 1) && value <= (1L << 53) - 1
            && wire == value.ToString(CultureInfo.InvariantCulture));
        return value;
    }

    internal static bool IsNonce(string value) => Proof.TryHex(value, 16, out var bytes) && Proof.Nonzero(bytes);
    internal static string Nonce() => Guid.NewGuid().ToString("N");

    internal static string DistinctNonce(string attempt, string run, string begin)
    {
        var bytes = new byte[16];
        using (var random = RandomNumberGenerator.Create())
        {
            for (int i = 0; i < 16; i++)
            {
                random.GetBytes(bytes);
                if (!Proof.Nonzero(bytes)) continue;
                var candidate = Proof.Hex(bytes);
                if (candidate != attempt && candidate != run && candidate != begin) return candidate;
            }
        }
        throw new CryptographicException("could not create the fixture command nonce");
    }

    internal static byte[] ProofEnvelope(string token)
    {
        const int maximum = Frontera.StopProof.StopProofAttempt.MaxEnvelopeBytes;
        Require(token.Length > 0 && token.Length <= (maximum * 4 + 2) / 3 && token.Length % 4 != 1);
        var bytes = Convert.FromBase64String(token.Replace('-', '+').Replace('_', '/').PadRight((token.Length + 3) / 4 * 4, '='));
        Require(bytes.Length > 0 && bytes.Length <= maximum && FronteraTunnelWire.Base64Url(bytes) == token);
        return bytes;
    }

    internal static string Stage(FronteraTunnelRunStagingDeadlines stage, long join)
    {
        var b = stage.Bounds;
        Require(b.JoinUntil == join && join > b.ObservedAt && stage.Until > b.ObservedAt);
        return Line("FTP3", "STAGE", stage.Attempt, b.Run, stage.BeginNonce, b.Sequence,
            b.ObservedAt, b.ObservedUnix, b.NativeUntil, b.PollUntil, b.OfferUntil, b.HardUntil, b.VisibleUntil,
            join, stage.BeginUntil);
    }

    internal static string Active(string attempt, string begin, FronteraTunnelRunDeadlines b, long join,
        FronteraTunnelRunTransportDeadlines? grant)
    {
        Require(b.Until > b.ObservedAt && (grant.HasValue ? !b.JoinUntil.HasValue && grant.Value.Until > b.ObservedAt
            && grant.Value.Bounds.Sequence == b.Sequence : b.JoinUntil == join && join > b.ObservedAt));
        return Line("FTP3", "ACTIVE", attempt, b.Run, begin, b.Sequence, b.ObservedAt, b.ObservedUnix,
            b.NativeUntil, b.PollUntil, b.OfferUntil, b.HardUntil, b.VisibleUntil, join,
            grant?.GrantSequence ?? 0, grant?.TransportUntil ?? 0, grant?.TransportUntilUnix ?? 0);
    }

    internal static (string Bearer, string Hash, long Generation) Enrollment()
    {
        var entropy = new byte[32];
        using (var random = RandomNumberGenerator.Create())
        {
            try
            {
                for (int i = 0; i < 64; i++)
                {
                    random.GetBytes(entropy);
                    var bearer = Proof.Hex(entropy);
                    var hash = Proof.Hex(Proof.Hash(Encoding.ASCII.GetBytes(bearer)));
                    var marker = Proof.Hash(Encoding.ASCII.GetBytes("milepost-frontera-generation-v1\n1\n23\n31\n" + hash));
                    var exact = (long)(Proof.ReadUInt64(marker, 0) >> 4) + 1;
                    if (exact > (1L << 53) && (exact & 1L) != 0) return (bearer, hash, exact);
                }
            }
            finally { Array.Clear(entropy, 0, entropy.Length); }
        }
        throw new CryptographicException("could not create exactness test enrollment");
    }
}

internal sealed class FixtureSetup
{
    internal readonly int ViewerPort, HostPort;
    internal readonly string Certificate, Spki, Mode;
    internal bool IsFault => FaultHandshake.Supports(Mode);
    internal bool NeedsSustained => Mode != "interrupt" && !IsFault;
    internal bool ExpectsUnconfirmedEnded => Mode == "encode" || Mode == "release";

    internal FixtureSetup(string record)
    {
        var fields = FixtureProtocol.Fields(record);
        FixtureProtocol.Require(fields.Length == 6 && fields[0] == "setup");
        var viewer = FixtureProtocol.Number(fields[1]);
        var host = FixtureProtocol.Number(fields[2]);
        FixtureProtocol.Require(viewer >= 1024 && viewer <= 65_535 && host >= 1024 && host <= 65_535 && viewer != host
            && Proof.TryHex(fields[3], 32, out _) && fields[4].Length == 44);
        var spki = Convert.FromBase64String(fields[4]);
        FixtureProtocol.Require(spki.Length == 32 && Convert.ToBase64String(spki) == fields[4]
            && (FaultHandshake.Supports(fields[5]) || Array.IndexOf(new[] { "viewer", "host", "lost", "interrupt" }, fields[5]) >= 0));
        ViewerPort = (int)viewer;
        HostPort = (int)host;
        Certificate = fields[3];
        Spki = Proof.Hex(spki);
        Mode = fields[5];
    }
}
