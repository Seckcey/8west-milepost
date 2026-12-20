using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Proof = EightWest.Agent.FronteraTunnelProof;

internal static class Program
{
    private const long Agent = 31;
    private const int FrameLimit = 96;

    internal static int Main(string[] args)
    {
        if (args.Length != 0 || Environment.OSVersion.Platform != PlatformID.Win32NT
            || !Console.IsInputRedirected || !Console.IsOutputRedirected)
            return 2;

        using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(55)))
        using (var input = Console.OpenStandardInput())
        {
            try
            {
                RunAsync(input, timeout.Token).GetAwaiter().GetResult();
                return 0;
            }
            catch (Exception)
            {
                return 1;
            }
        }
    }

    private static async Task RunAsync(Stream input, CancellationToken cancellation)
    {
        var stage = "create enrollment";
        try
        {
            var enrollment = GenerateEnrollment();
            Publish("enrollment " + enrollment.Hash);

            stage = "read the pinned loopback listener";
            var frames = await ReadCommandAsync(input, cancellation);
            if (frames == "collision") return;
            var command = frames.Split(' ');
            Require(command.Length == 2 && int.TryParse(command[0], NumberStyles.None, CultureInfo.InvariantCulture, out _),
                "listener command");
            var port = int.Parse(command[0], CultureInfo.InvariantCulture);
            Require(port >= 1024 && port <= 65535 && Proof.TryHex(command[1], 32, out _), "loopback listener and pin");

            stage = "read the real heartbeat offer";
            var clock = new FixtureClock();
            var portal = new PinnedPortal(port, command[1]);
            var heartbeat = await portal.HeartbeatAsync(enrollment.Bearer, cancellation);
            Require(FronteraTunnelOffer.TryRead(heartbeat, portal.Origin, enrollment.Bearer, Agent,
                    clock.Read().Elapsed, out var offer)
                && offer.Generation == enrollment.Generation && offer.MatchesGeneration(1, 23, Agent, enrollment.Generation),
                "exact heartbeat enrollment");

            using (var broker = new BrokerHarness(clock, portal, offer))
            {
                stage = "register the CNG key with a real poll";
                await broker.RegisterAsync();
                Publish("registered " + broker.Fingerprint);

                stage = "wait for the real staff attempt";
                Require(await ReadCommandAsync(input, cancellation) == "connected", "staff attempt");

                stage = "prove, register and expire the synthetic attempt";
                try
                {
                    await broker.ExerciseAsync(cancellation);
                }
                catch
                {
                    if (broker.Evidence != null) Console.Error.WriteLine("LAB " + broker.Evidence);
                    throw;
                }
            }
            Publish("expired");
        }
        catch
        {
            Console.Error.WriteLine("FAIL " + stage);
            throw;
        }
    }

    private static void Publish(string line)
    {
        Console.WriteLine(line);
        Console.Out.Flush();
    }

    private static async Task<string> ReadCommandAsync(Stream input, CancellationToken cancellation)
    {
        var bytes = new byte[FrameLimit];
        for (int i = 0; i < bytes.Length; i++)
        {
            Require(await input.ReadAsync(bytes, i, 1, cancellation) == 1, "fixture control EOF");
            if (bytes[i] == (byte)'\n') return Encoding.ASCII.GetString(bytes, 0, i);
            Require(bytes[i] >= 32 && bytes[i] <= 126, "fixture control ASCII");
        }
        throw new InvalidDataException("fixture control exceeded its bound");
    }

    private static (string Bearer, string Hash, long Generation) GenerateEnrollment()
    {
        using (var random = RandomNumberGenerator.Create())
        {
            var bytes = new byte[32];
            try
            {
                for (int i = 0; i < 64; i++)
                {
                    random.GetBytes(bytes);
                    var bearer = Proof.Hex(bytes);
                    var hash = Proof.Hex(Proof.Hash(Encoding.ASCII.GetBytes(bearer)));
                    var marker = Proof.Hash(Encoding.ASCII.GetBytes("milepost-frontera-generation-v1\n1\n23\n31\n" + hash));
                    var generation = (long)(Proof.ReadUInt64(marker, 0) >> 4) + 1;
                    if (generation > (1L << 53) && (generation & 1L) != 0)
                        return (bearer, hash, generation);
                }
            }
            finally { Array.Clear(bytes, 0, bytes.Length); }
        }
        throw new CryptographicException("could not generate an exactness test enrollment");
    }

    internal static void Require(bool value, string expectation)
    {
        if (!value) throw new InvalidDataException(expectation);
    }
}
