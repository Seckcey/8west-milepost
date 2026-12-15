using System;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using static FixtureProtocol;

internal static class Program
{
    private const string IntegratedImage = "FronteraTunnelIntegratedChild.exe";
    private const string FaultImage = "FronteraTunnelFaultChild.exe";

    internal static int Main(string[] args)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        try
        {
            if (args.Length == 1 && args[0] == "--self-test")
            {
                FixtureChecks.RunAll();
                Console.WriteLine("PASS integrated fixture protocol checks");
                return 0;
            }

            if (args.Length != 2 || !Console.IsInputRedirected || !Console.IsOutputRedirected
                || Environment.OSVersion.Platform != PlatformID.Win32NT) return 2;
            var child = Image(args[0]);
            Require(HasImageName(child, IntegratedImage) || HasImageName(child, FaultImage));
            var verifier = Image(args[1]);
            using (var limit = new CancellationTokenSource(TimeSpan.FromSeconds(125)))
            using (var input = Console.OpenStandardInput())
            using (var output = Console.OpenStandardOutput())
            using (var node = new FixtureLines(input, output, NodeLimit))
            {
                RunAsync(node, child, verifier, limit.Token).GetAwaiter().GetResult();
            }
            return 0;
        }
        catch (Exception)
        {
            Console.Error.WriteLine("FAIL isolated Windows integrated fixture");
            return 1;
        }
    }

    internal static void Require(bool ok) => FixtureProtocol.Require(ok);

    internal static void Require(bool ok, string expectation)
    {
        if (!ok) throw new InvalidDataException(expectation);
    }

    private static bool HasImageName(string path, string expected)
        => Path.GetFileName(path).Equals(expected, StringComparison.OrdinalIgnoreCase);

    internal static bool IsChildImage(string path, FixtureSetup setup)
        => HasImageName(path, setup.IsFault ? FaultImage : IntegratedImage);

    private static string Image(string raw)
    {
        var candidate = Path.GetFullPath(raw);
        Require(Path.IsPathRooted(raw) && !candidate.StartsWith("\\\\", StringComparison.Ordinal)
            && Path.GetExtension(candidate).Equals(".exe", StringComparison.OrdinalIgnoreCase)
            && File.Exists(candidate) && (File.GetAttributes(candidate) & FileAttributes.ReparsePoint) == 0);
        return candidate;
    }

    private static async Task RunAsync(FixtureLines node, string child, string verifier, CancellationToken cancellation)
    {
        var enrollment = Enrollment();
        await Within(node.Send(Line("enrollment", enrollment.Hash)), 3000, cancellation);
        var record = await node.WaitAsync(32_000, cancellation);
        if (record == "collision") return;

        var setup = new FixtureSetup(record);
        Require(IsChildImage(child, setup));
        var portal = new PinnedPortal(setup.ViewerPort, setup.Certificate);
        var offer = await IntegratedSession.ReadOfferAsync(portal, enrollment.Bearer, enrollment.Generation, cancellation);
        using (var session = new IntegratedSession(node, setup, portal, enrollment.Bearer, offer, child, verifier))
            await session.RunAsync(cancellation);
    }
}
