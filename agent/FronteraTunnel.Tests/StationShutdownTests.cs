using System;
using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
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
        // A failure here ends the process from a timer thread, so it runs in its own.
        using (var child = Process.Start(new ProcessStartInfo(typeof(Program).Assembly.Location, "--station-race") { UseShellExecute = false, CreateNoWindow = true }))
        {
            if (!child.WaitForExit(60000)) { child.Kill(); throw new Exception("The station race did not finish"); }
            if (child.ExitCode != 0) throw new Exception("The station race ended with " + child.ExitCode);
        }
        Console.WriteLine("Frontera station shutdown passed 32 pending and closed pipe cases and 3000 races");
    }

    // Timer cancellation, disposal and service shutdown compete over real pending pipes.
    private static void RaceStations()
    {
        var work = new Task[3000];
        using (var gate = new SemaphoreSlim(48))
        {
            for (var i = 0; i < work.Length; ++i)
            {
                gate.Wait();
                var round = i;
                work[i] = Task.Run(async () =>
                {
                    try
                    {
                        using (var pipe = new NamedPipeServerStream("frontera-race-" + Guid.NewGuid().ToString("N"),
                            PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
                        using (var listener = new FronteraTunnelWindows.Listener(null, pipe))
                        using (var station = new FronteraCompanionStation(listener, () => 0, () => true))
                        using (var shutdown = new CancellationTokenSource())
                        {
                            var pending = round % 2 == 0 ? station.RunAsync(shutdown.Token) : listener.AcceptAsync(shutdown.Token);
                            shutdown.CancelAfter(1 + round % 4);
                            var spin = Stopwatch.StartNew();
                            while (spin.Elapsed.TotalMilliseconds < 1 + round % 4 + round % 7 * 0.1) Thread.SpinWait(20);
                            if (round % 3 == 0) pipe.Dispose(); else listener.Dispose();
                            if (await Task.WhenAny(pending, Task.Delay(5000)).ConfigureAwait(false) != pending)
                                throw new Exception("A raced accept did not end");
                            try { await pending.ConfigureAwait(false); }
                            catch (Exception error) when (error is OperationCanceledException || error is ObjectDisposedException || error is System.IO.IOException) { }
                        }
                    }
                    finally { gate.Release(); }
                });
            }
            Task.WaitAll(work);
        }
    }
}
