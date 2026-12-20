using Proof = EightWest.Agent.FronteraTunnelProof;
using Wire = EightWest.Agent.FronteraTunnelWire;
using Foreground = EightWest.Agent.FronteraTunnelForeground;

namespace EightWest.Agent
{
    internal readonly struct FronteraStopProofIdentity
    {
        internal readonly long Generation;
        internal readonly string Attempt, Run, Connection;

        internal FronteraStopProofIdentity(long generation, string attempt, string run, string connection)
        { Generation = generation; Attempt = attempt; Run = run; Connection = connection; }

        internal bool Matches(FronteraStopProofIdentity other) => Generation == other.Generation
            && Attempt == other.Attempt && Run == other.Run && Connection == other.Connection;
    }

    internal sealed class FronteraStopProofScope
    {
        internal const long MaxUnix = (1L << 53) - 1;
        internal readonly FronteraStopProofIdentity Identity;
        internal readonly string Session, Binding, ViewerOrigin, Authority, HostKx, HostSign;
        internal readonly long BeginElapsed, BeginUnix, HardUnix, HardUntil;
        internal bool Direct => Console && Wire.ConsolePayload == FronteraDirectContract.Payload;
        internal readonly bool Console; // The session follows the Windows screen. The signed manifest has to say so as well.

        private FronteraStopProofScope(FronteraStopProofIdentity identity, Foreground.BeginAuthorization begin, long hardUntil, bool console)
        {
            Console = console;
            Identity = identity;
            Session = begin.Data.Session;
            Binding = begin.Data.Binding;
            ViewerOrigin = begin.Data.ViewerOrigin;
            Authority = begin.Data.Authority;
            HostKx = begin.Kx;
            HostSign = begin.Sign;
            BeginElapsed = begin.VerifiedAt;
            BeginUnix = begin.VerifiedUnixMilliseconds;
            HardUnix = begin.Data.HardExpiryUnixMilliseconds;
            HardUntil = hardUntil;
        }

        // The run owner supplies these already authenticated objects after the native BEGIN.
        // A signed envelope cannot set the generation, peer identity, or local receipt budget.
        internal static bool TryCreate(FronteraTunnelOffer offer, Proof.HostBootstrap bootstrap,
            Foreground.BeginAuthorization begin, string run, long hardUntil, out FronteraStopProofScope scope)
        {
            scope = null;
            var registration = bootstrap?.Registration;
            var launch = registration?.Launch;
            var data = begin?.Data;
            if (offer == null || launch == null || data == null || !ValidNonce(run) || !ValidNonce(begin.Connection)
                || !ValidNonce(data.Attempt) || data.Attempt != launch.Attempt || data.ViewerOrigin != offer.Origin
                || data.Session != registration.Session || !Wire.TryBase64Url(data.Session, 16, out _)
                || data.Binding != registration.Binding || !Wire.TryBase64Url(data.Binding, 32, out _)
                || data.Authority != registration.AuthorityPublicKey || !Wire.TryBase64Url(data.Authority, 32, out _)
                || !Wire.Distinct32(begin.Kx, begin.Sign) || data.Authority == begin.Kx || data.Authority == begin.Sign
                || data.SocketTarget != registration.SocketTarget || !Wire.TryEndpoint(data.SocketTarget, "wss://", out _, out _)
                || data.ControlTicket != bootstrap.ControlTicket || data.MediaTicket != bootstrap.MediaTicket
                || !Wire.Distinct32(data.ControlTicket, data.MediaTicket)
                || data.HardExpiryUnixMilliseconds != registration.HardExpiry || data.HardExpiryUnixMilliseconds > MaxUnix
                || begin.VerifiedUnixMilliseconds <= 0 || begin.VerifiedUnixMilliseconds >= data.HardExpiryUnixMilliseconds
                || begin.VerifiedAt < offer.ReceivedAt || hardUntil <= begin.VerifiedAt || begin.ValidUntil <= begin.VerifiedAt
                || hardUntil > FronteraTunnelRunClock.Add(begin.VerifiedAt,
                    data.HardExpiryUnixMilliseconds - begin.VerifiedUnixMilliseconds)) return false;

            // Launch.Identity is the staff, tenant, client, agent and generation tuple originally
            // verified in the signed broker transcript. Recheck it against this exact offer epoch.
            var identity = launch.Identity;
            if (!offer.MatchesGeneration((long)Proof.ReadUInt64(identity, 8), (long)Proof.ReadUInt64(identity, 16),
                (long)Proof.ReadUInt64(identity, 24), (long)Proof.ReadUInt64(identity, 32), launch.Support)
                || !launch.Current(begin.VerifiedUnixMilliseconds, begin.VerifiedAt)) return false;

            scope = new FronteraStopProofScope(new FronteraStopProofIdentity(offer.Generation, launch.Attempt, run, begin.Connection),
                begin, hardUntil, offer.Console);
            return true;
        }

        private static bool ValidNonce(string value) => Proof.TryHex(value, 16, out var bytes) && Proof.Nonzero(bytes);
    }
}
