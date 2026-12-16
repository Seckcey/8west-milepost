using System;
using System.IO.Pipes;
using System.Reflection;
using System.Threading;
using EightWest.Agent;

internal static partial class Program
{
    private static void TestStationShutdown()
    {
        const BindingFlags fields = BindingFlags.Instance | BindingFlags.NonPublic;
        var type = typeof(FronteraInstalledForeground);
        for (int i = 0; i < 32; ++i)
        {
            using (var pipe = new NamedPipeServerStream("frontera-test-" + Guid.NewGuid().ToString("N"),
                PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
            using (var station = new FronteraCompanionStation(
                new FronteraTunnelWindows.Listener(null, pipe), () => 0, () => true))
            using (var host = FronteraInstalledForeground.CreateSyntheticForTests(
                () => 0, () => true, true, () => false, (a, b, c, d, e) => throw new InvalidOperationException()))
            {
                var shutdown = (CancellationTokenSource)type.GetField("_shutdown", fields).GetValue(host);
                type.GetField("_station", fields).SetValue(host, station);
                var pending = station.RunAsync(shutdown.Token);
                if (pending.IsCompleted) throw new Exception("Expected pending Windows pipe accept");
                if (i % 2 != 0) station.Dispose();
                host.Dispose();
                host.Dispose();
                if (!pending.Wait(2000) || station.IsReady || host.HasActiveLaunch)
                    throw new Exception("Station did not settle during service shutdown");
            }
        }
        Console.WriteLine("Frontera station shutdown passed 32 pending and closed pipe cases");
    }
}
