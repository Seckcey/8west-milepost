using System;
using System.Diagnostics;
using System.Threading;
using EightWest.Agent;

internal static partial class Program
{
    private static void TestEpochClock()
    {
        long elapsed = 100, utc = 1800000000000;
        var clock = new WorkerFronteraRun.EpochClock(() => new FronteraTunnelRunTime(elapsed, utc));
        Check(clock.Read().Unix == utc, "first sample uses actual UTC");
        elapsed++;
        Check(clock.Read().Unix == utc + 1, "elapsed time advances even before the next UTC tick");
        utc += 25;
        Check(clock.Read().Unix == utc, "a forward UTC jump still shortens deadlines");
        elapsed++;
        utc--;
        Check(clock.Read().Unix == 0, "a raw UTC rollback cannot hide behind projected time");
        utc += 100;
        Check(clock.Read().Unix == 0, "a clock fault stays with the original connection");
        var next = new WorkerFronteraRun.EpochClock(() => new FronteraTunnelRunTime(elapsed, utc));
        Check(next.Read().Unix == utc, "another connection samples the clocks independently");
        elapsed--;
        Check(next.Read().Unix == 0, "an elapsed-clock rollback also fails");
        utc = FronteraStopProofScope.MaxUnix;
        var bound = new WorkerFronteraRun.EpochClock(() => new FronteraTunnelRunTime(elapsed, utc));
        Check(bound.Read().Unix == utc, "maximum supported UTC is accepted");
        elapsed++;
        Check(bound.Read().Unix == 0, "a projection beyond supported UTC is invalid");

        const long server = 1800000000000;
        var warnings = new System.Collections.Generic.List<string>();
        Log.Warning = warnings.Add;
        try
        {
            foreach (var offset in new[] { -900, -2, 2, 350, 900 })
            {
                var trial = new WorkerFronteraRun.EpochClock(() => new FronteraTunnelRunTime(5000, server + offset * 1000), true);
                Check(!trial.AcceptTime(4900, null, 1) && !trial.AcceptTime(4900, "bad", 1)
                    && !trial.AcceptTime(4900, server + ", " + server, 1)
                    && !trial.AcceptTime(4900, server.ToString(), server / 1000 + 1)
                    && !trial.AcceptTime(0, server.ToString(), 1), "refused samples");
            }
            Check(string.Join("|", warnings) == "Frontera: time_missing|Frontera: time_malformed|Frontera: time_duplicate|Frontera: time_approval_not_started|Frontera: time_late",
                "one fixed warning per reason across epochs");
        }
        finally { Log.Warning = null; }
        foreach (var offset in new[] { -900, -2, 2, 350, 900 })
        {
            elapsed = 10_000;
            var trial = new WorkerFronteraRun.EpochClock(() => new FronteraTunnelRunTime(elapsed, server + offset * 1000), true);
            var run = new FronteraTunnelRunClock();
            Check(trial.Read().RelayStamp == 0, "no BEGIN time before a launch");
            Check(!trial.AcceptTime(elapsed - 2001, server.ToString(), 1) && trial.Read().RelayStamp == 0, "slow first launch at " + offset);
            Check(trial.AcceptTime(elapsed - 2000, server.ToString(), 1) && run.Read(trial.Read())
                && trial.Read().RelayStamp == server && run.Unix == server + 2001, "bad line at bound still connects");
            foreach (var trip in new[] { 100, 15 })
            {
                elapsed += 5000;
                Check(trial.AcceptTime(elapsed - trip, (server + elapsed - 10000).ToString(), 1)
                    && run.Read(trial.Read()) && run.Unix == server + elapsed - 10000 + trip + 1,
                    "next admission has only its own delay at " + offset);
            }
        }
        elapsed = 5_000;
        var console = new WorkerFronteraRun.EpochClock(() => new FronteraTunnelRunTime(elapsed, utc), console: true);
        var stamp = server.ToString();
        foreach (var invalid in new[] { null, "", "0", stamp + ", " + stamp, " " + stamp, "0000000000001", stamp + "x" })
            Check(!console.AcceptTime(4900, invalid, 1), "malformed or duplicate server clock");
        Check(!console.AcceptTime(0, stamp, 1) && !console.AcceptTime(5001, stamp, 1), "late or backwards clock exchange");
        Check(!console.AcceptTime(4000, stamp, server / 1000 + 1), "uncertainty cannot start a future approval");
        Check(console.AcceptTime(4900, stamp, 1) && console.Read().Unix == server + 101, "whole trip charged including rounding");
        elapsed += 40;
        utc = 1;
        Check(console.Read().Unix == server + 141, "no time back on a wall correction");
        utc = long.MaxValue;
        Check(!console.AcceptTime(elapsed, (server - 1).ToString(), 1), "a backwards stamp is refused");
        Check(console.AcceptTime(elapsed, stamp, 1) && console.Read().Unix == server + 141, "later samples never rewind the projection");
        elapsed--;
        Check(console.Read().Unix == 0 && !console.AcceptTime(elapsed, stamp, 1), "monotonic reversal still fails closed");
    }

    private static void TestConsoleRetryAndExpiry()
    {
        int attempts = 0, scheduler = 0, listener = 0, notices = 0, expired = 0;
        var initial = Offer().BindEpoch(null);
        FronteraTunnelOffer current = initial;
        long clock = 100;
        using (var idle = new FronteraInstalledForeground(() => 100, () => {
            if (Interlocked.Increment(ref listener) == 1) throw new InvalidOperationException("transient availability read");
            return false;
        }))
        using (var host = FronteraInstalledForeground.CreateSyntheticForTests(() => 100, () => false,
            false, () => { Interlocked.Increment(ref scheduler); return false; },
            (_, __, ___, ____, _____) => throw new InvalidOperationException("unexpected launch")))
        {
            var run = new WorkerFronteraRun(host, () => {
                // Both initial consumers encounter a failed read, without another heartbeat.
                if (Interlocked.Increment(ref attempts) <= 2) throw new InvalidOperationException("transient offer read");
                var offer = Volatile.Read(ref current);
                if (offer.IsFreshAt(Interlocked.Read(ref clock))) return offer;
                Interlocked.Increment(ref expired);
                return null;
            }, () => new FronteraTunnelRunTime(Interlocked.Read(ref clock), 1800000000000), null, null,
                readConsole: () => FronteraTunnelWindows.ConsoleState.Locked,
                reportLocked: (_, __, allowed) => { if (allowed()) Interlocked.Increment(ref notices); });
            run.Start();
            try
            {
                Check(SpinWait.SpinUntil(() => Volatile.Read(ref notices) == 1 && Volatile.Read(ref scheduler) > 3
                    && Volatile.Read(ref listener) > 1, 5000), "failed reads retry without another heartbeat or Windows event");
                Interlocked.Exchange(ref clock, 90001);
                Check(SpinWait.SpinUntil(() => Volatile.Read(ref expired) > 0, 3500),
                    "idle scheduler checks expiry even when no helper is ready");
                int previous = Volatile.Read(ref scheduler);
                Thread.Sleep(350);
                Check(previous == Volatile.Read(ref scheduler), "expired offer parks the scheduler without a signal");
                Volatile.Write(ref current, Offer(90001).BindEpoch(null));
                run.Signal();
                Check(SpinWait.SpinUntil(() => Volatile.Read(ref notices) == 2 && Volatile.Read(ref scheduler) > previous, 3000),
                    "fresh offer restarts both consumers after expiry");
            }
            finally
            {
                run.Stop();
                Check(run.Completion.Wait(5000), "retry fixture stops promptly");
            }
        }
    }

    // Exercise the production waits without opening a pipe or contacting a broker.
    // The real listener has no offer. A separate synthetic host counts scheduler probes.
    private static void TestConsoleIdle()
    {
        int listener = 0, scheduler = 0, authority = 0, console = 0;
        using (var idle = new FronteraInstalledForeground(() => 100, () => {
            Interlocked.Increment(ref listener);
            return false;
        }))
        using (var host = FronteraInstalledForeground.CreateSyntheticForTests(() => 100, () => false,
            false, () => { Interlocked.Increment(ref scheduler); return false; },
            (_, __, ___, ____, _____) => throw new InvalidOperationException("unexpected launch")))
        {
            var run = new WorkerFronteraRun(host, () => { Interlocked.Increment(ref authority); return null; },
                () => new FronteraTunnelRunTime(100, 1800000000000), null, null,
                readConsole: () => { Interlocked.Increment(ref console); return FronteraTunnelWindows.ConsoleState.Unknown; });
            run.Start();
            try
            {
                Check(SpinWait.SpinUntil(() => Volatile.Read(ref listener) > 0 && Volatile.Read(ref scheduler) > 0
                    && Volatile.Read(ref authority) > 0, 5000), "inactive loops reached their first check");
                Thread.Sleep(200);
                int l = Volatile.Read(ref listener), s = Volatile.Read(ref scheduler), a = Volatile.Read(ref authority);
                var timer = Stopwatch.StartNew();
                Thread.Sleep(3000);
                var elapsed = timer.ElapsedMilliseconds;
                int dl = Volatile.Read(ref listener) - l, ds = Volatile.Read(ref scheduler) - s,
                    da = Volatile.Read(ref authority) - a, dc = Volatile.Read(ref console);
                Console.WriteLine($"Idle window {elapsed} ms. Listener checks {dl}, scheduler checks {ds}, offer reads {da}, Windows queries {dc}.");
                Check(dl == 0 && ds == 0 && da == 0 && dc == 0, "no periodic Frontera checks without an offer");
            }
            finally
            {
                run.Stop();
                Check(run.Completion.Wait(5000), "a parked scheduler responds to Stop");
            }
        }
    }
}
