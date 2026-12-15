using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using static FixtureProtocol;

internal static class FixtureChecks
{
    private const string Attempt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string Run = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string Begin = "cccccccccccccccccccccccccccccccc";

    internal static void RunAll()
    {
        var setup = "setup 43081 43082 " + new string('a', 64) + " " + Convert.ToBase64String(new byte[32]) + " interrupt";
        var parsed = new FixtureSetup(setup);
        Require(parsed.ViewerPort == 43081 && parsed.HostPort == 43082 && parsed.Mode == "interrupt");
        foreach (var name in new[] { "panel", "expiry", "encode", "release" })
        {
            var faultSetup = new FixtureSetup(setup.Replace("interrupt", name));
            Require(faultSetup.IsFault && !faultSetup.NeedsSustained
                && faultSetup.ExpectsUnconfirmedEnded == (name == "encode" || name == "release")
                && Program.IsChildImage("FronteraTunnelFaultChild.exe", faultSetup)
                && !Program.IsChildImage("FronteraTunnelIntegratedChild.exe", faultSetup));
        }
        foreach (var name in new[] { "viewer", "lost", "host" })
        {
            var sustainedSetup = new FixtureSetup(setup.Replace("interrupt", name));
            Require(!sustainedSetup.IsFault && sustainedSetup.NeedsSustained && !sustainedSetup.ExpectsUnconfirmedEnded
                && !Program.IsChildImage("FronteraTunnelFaultChild.exe", sustainedSetup)
                && Program.IsChildImage("FronteraTunnelIntegratedChild.exe", sustainedSetup));
        }
        Reject(() => new FixtureSetup(setup.Replace("43082", "43081")));
        Reject(() => new FixtureSetup(setup.Replace("43082", "043082")));
        Reject(() => new FixtureSetup(setup.Replace(" interrupt", " public")));
        Reject(() => Fields("paint  run"));
        Reject(() => Number("+1"));
        Require(ProofEnvelope("AA").SequenceEqual(new byte[] { 0 }));
        Reject(() => ProofEnvelope("AB"));
        Reject(() => ProofEnvelope("AA=="));
        Reject(() => ProofEnvelope(new string('A', NodeLimit)));

        using (var source = new MemoryStream(Encoding.ASCII.GetBytes("a\nb\n")))
        {
            Require(FixtureLines.ReadLine(source, new byte[4]) == "a");
            Require(FixtureLines.ReadLine(source, new byte[4]) == "b");
            Require(FixtureLines.ReadLine(source, new byte[4]) == null);
        }
        using (var partial = new MemoryStream(Encoding.ASCII.GetBytes("ab"))) Reject(() => FixtureLines.ReadLine(partial, new byte[4]));
        using (var over = new MemoryStream(Encoding.ASCII.GetBytes("abcd\n"))) Reject(() => FixtureLines.ReadLine(over, new byte[4]));
        using (var cr = new MemoryStream(Encoding.ASCII.GetBytes("x\r\n"))) Reject(() => FixtureLines.ReadLine(cr, new byte[4]));

        const long Stamp = 1000, Unix = 1700000000000, Join = 12000;
        var staged = new FronteraTunnelRunDeadlines(Run, 9, Stamp, Unix, 30_000, 45_000, 90_000, 180_000, 3000, Join);
        var stage = Stage(new FronteraTunnelRunStagingDeadlines(Attempt, Begin, 3600, staged), Join);
        var fields = Fields(stage);
        Require(fields.Length == 15 && fields[12] == "3000" && fields[13] == "12000" && fields[14] == "3600");
        var active = Fields(Active(Attempt, Begin, staged, Join, null));
        Require(active.Length == 17 && active.Skip(13).SequenceEqual(new[] { "12000", "0", "0", "0" }));
        var approved = new FronteraTunnelRunDeadlines(Run, 13, Stamp, Unix, 30_000, 45_000, 90_000, 180_000, 3000, null);
        var transport = new FronteraTunnelRunTransportDeadlines(approved, 1, 2700, Unix + 1700);
        Require(Fields(Active(Attempt, Begin, approved, Join, transport)).Skip(13)
            .SequenceEqual(new[] { "12000", "1", "2700", (Unix + 1700).ToString() }));
        Reject(() => Active(Attempt, Begin, staged, Join, transport));

        CheckQueuedRevocation();
        CheckPreparedEvidence();
        CheckOwnerDrain();
        CheckCleanClosure();
        CheckFailedClosure();
        CheckHostStopAcknowledgment();
        CheckFaultHandshake();
        CheckTransportExpiry();
    }

    private static void CheckPreparedEvidence()
    {
        const string kx = "az7mdGNYPL49wI_p0HZcJmb_UhDdUnydhwXkSSfIDVU";
        const string sign = "dPyio7OJ-xpk2b9SzA3UwpZPOATAz3x1XoUTxtuBmNw";
        const string changed = "0uuZO2MUNSjnDc3H65yiEBDddpvpUlDCxbq_rRXUWOI";
        var keys = kx + " " + sign;
        var prepared = new PreparedEvidence();
        var first = ForegroundFrame(Foreground.Kind.Check, Attempt);
        var second = ForegroundFrame(Foreground.Kind.Check, Run);
        var third = ForegroundFrame(Foreground.Kind.Check, Begin);
        Require(prepared.Observe(first, ForegroundFrame(Foreground.Kind.Prepared, Attempt, keys)));
        Require(!prepared.Observe(second, ForegroundFrame(Foreground.Kind.Prepared, Run, keys)));
        Reject(() => prepared.Observe(second, ForegroundFrame(Foreground.Kind.Prepared, Run, keys)));
        Reject(() => prepared.Observe(third, ForegroundFrame(Foreground.Kind.Prepared, Attempt, keys)));
        Reject(() => prepared.Observe(third, ForegroundFrame(Foreground.Kind.Prepared, Begin, kx + " " + changed)));
        Require(prepared.Keys.Kx == kx && prepared.Keys.Sign == sign);
        Require(!prepared.Observe(third, ForegroundFrame(Foreground.Kind.Prepared, Begin, keys)));
    }

    private static Foreground.Frame ForegroundFrame(Foreground.Kind kind, string nonce, string payload = null)
    {
        Require(Foreground.TryEncode(kind, nonce, payload, out var bytes));
        Require(Foreground.TryDecode(bytes, out var frame));
        return frame;
    }

    private static void CheckOwnerDrain()
    {
        var dispatched = false;
        var revoked = false;
        var call = IntegratedSession.DispatchDrain(ref dispatched, Attempt, Attempt, 20, 50,
            () => revoked = true,
            () =>
            {
                Require(revoked && dispatched);
                return Task.FromResult(new FronteraTunnelRunDrain(true, true, true));
            });
        Require(call.GetAwaiter().GetResult().Confirmed);
        Reject(() => IntegratedSession.DispatchDrain(ref dispatched, Attempt, Attempt, 21, 50,
            () => throw new InvalidOperationException("duplicate revoke"),
            () => throw new InvalidOperationException("duplicate drain")));

        dispatched = revoked = false;
        call = IntegratedSession.DispatchDrain(ref dispatched, Attempt, Attempt, 50, 50,
            () => revoked = true, () => throw new InvalidOperationException("late positive drain"));
        Require(dispatched && revoked && !call.GetAwaiter().GetResult().Confirmed);
    }

    private static void CheckCleanClosure()
    {
        using (var input = new MemoryStream(Encoding.ASCII.GetBytes("closed\n")))
        using (var output = new MemoryStream())
        using (var pipe = new FixtureLines(input, output, ChildLimit))
        {
            Require(pipe.WaitAsync(2000, CancellationToken.None).GetAwaiter().GetResult() == "closed");
            pipe.Send("cleanup").GetAwaiter().GetResult();
            pipe.CloseCleanlyAsync(CancellationToken.None).GetAwaiter().GetResult();
            Require(pipe.Ended && !pipe.Broken && Encoding.ASCII.GetString(output.ToArray()) == "cleanup\n");
        }

        RejectChildTrailing("closed\ntrailing\n");
        RejectChildTrailing("closed\npartial");
    }

    private static void RejectChildTrailing(string input)
    {
        using (var source = new MemoryStream(Encoding.ASCII.GetBytes(input)))
        using (var pipe = new FixtureLines(source, new MemoryStream(), ChildLimit))
        {
            Require(pipe.WaitAsync(2000, CancellationToken.None).GetAwaiter().GetResult() == "closed");
            Reject(() => pipe.CloseCleanlyAsync(CancellationToken.None).GetAwaiter().GetResult());
        }
    }

    private static void CheckFailedClosure()
    {
        // A failed attempt can have no REVOKED/CHECKED even when the child sends cleanup and exits.
        using (var source = new MemoryStream(Encoding.ASCII.GetBytes("FTP3 DRAINED expired 0\nFTP3 CLOSED expired\n")))
        using (var pipe = new FixtureLines(source, new MemoryStream(), ChildLimit))
        {
            Require(pipe.DiscardUntilEndedAsync(2000).GetAwaiter().GetResult() && pipe.Ended && !pipe.TryRead(out _));
        }
    }

    private static void CheckHostStopAcknowledgment()
    {
        var nonce = DistinctNonce(Attempt, Run, Begin);
        Require(IsNonce(nonce) && nonce != Attempt && nonce != Run && nonce != Begin
            && IsNonce(DistinctNonce(Attempt, Run, nonce)));

        var evidenced = new StopHandshake();
        var hostWrite = new TaskCompletionSource<bool>();
        evidenced.RequestHost(Attempt, Run, nonce, frame =>
        {
            Require(frame == "FTP3 HOST_STOP " + Attempt + " " + Run + " " + nonce);
            return hostWrite.Task;
        });
        Reject(() => evidenced.RequestHost(Attempt, Run, Begin, _ => Task.CompletedTask));
        evidenced.Observe(nonce, accepted: true, alreadyRevoked: false);
        Reject(() => evidenced.AckWritten(Attempt));
        Require(!evidenced.HostQualified);
        evidenced.AckWritten(nonce);
        Require(!evidenced.HostQualified);
        hostWrite.SetResult(true);
        Require(evidenced.HostQualified);
        Reject(() => evidenced.AckWritten(nonce));

        var unrequested = new StopHandshake();
        unrequested.Observe(nonce, accepted: true, alreadyRevoked: false);
        unrequested.AckWritten(nonce);
        Require(!unrequested.HostQualified);
        Reject(() => unrequested.RequestHost(Attempt, Run, nonce, _ => Task.CompletedTask));

        var crossed = new StopHandshake();
        crossed.RequestHost(Attempt, Run, nonce, _ => Task.CompletedTask);
        crossed.Observe(Begin, accepted: true, alreadyRevoked: false);
        crossed.AckWritten(Begin); // The generic Stop still receives its actual acknowledgement.
        Require(!crossed.HostQualified);

        var late = new StopHandshake();
        late.RequestHost(Attempt, Run, nonce, _ => Task.CompletedTask);
        late.Observe(nonce, accepted: true, alreadyRevoked: true);
        late.AckWritten(nonce);
        Require(!late.HostQualified);

        var rejected = new StopHandshake();
        Reject(() => rejected.RequestHost(Attempt, Run, new string('0', 32), _ => Task.CompletedTask));
        Reject(() => rejected.RequestHost(Attempt, Run, Run, _ => Task.CompletedTask));
        rejected.RequestHost(Attempt, Run, nonce, _ => Task.CompletedTask);
        rejected.Observe(nonce, accepted: false, alreadyRevoked: false);
        Reject(() => rejected.AckWritten(nonce));
        Require(!rejected.HostQualified);
    }

    private static void CheckFaultHandshake()
    {
        const string nonce = "dddddddddddddddddddddddddddddddd";
        const string stale = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        var revoked = Line("FTP3", "REVOKED", Attempt, Run, nonce, "panel", 1000, 1050);
        var checkedLine = Line("FTP3", "CHECKED", Attempt, Run, nonce, "panel");
        var fault = new FaultHandshake("panel");
        var write = new TaskCompletionSource<bool>();
        Reject(() => fault.ObserveRevoked(Fields(revoked), 1200));
        Reject(() => fault.Dispatch(Attempt, Run, Begin, Begin, () => 1000, _ => Task.CompletedTask));
        Reject(() => fault.Dispatch(Attempt, Run, Begin, new string('0', 32), () => 1000, _ => Task.CompletedTask));
        Reject(() => fault.Dispatch(Attempt, Run, Begin, nonce.ToUpperInvariant(), () => 1000, _ => Task.CompletedTask));
        fault.Dispatch(Attempt, Run, Begin, nonce, () => 1000, line =>
        {
            Require(line == Line("FTP3", "FAULT", Attempt, Run, nonce, "panel"));
            return write.Task;
        });
        Reject(() => fault.Dispatch(Attempt, Run, Begin, stale, () => 1001, _ => Task.CompletedTask));
        Reject(() => fault.ObserveChecked(Fields(checkedLine)));
        Reject(() => fault.ObserveRevoked(Fields(revoked.Replace(nonce, stale)), 1200));
        Reject(() => fault.ObserveRevoked(Fields(revoked.Replace(Attempt, stale)), 1200));
        Reject(() => fault.ObserveRevoked(Fields(revoked.Replace(Run, stale)), 1200));
        Reject(() => fault.ObserveRevoked(Fields(revoked.Replace("panel", "expiry")), 1200));
        Reject(() => fault.ObserveRevoked(Fields(revoked.Replace("1000", "0999")), 1200));
        Reject(() => fault.ObserveRevoked(Fields(revoked.Replace("1000", "999")), 1200));
        Reject(() => fault.ObserveRevoked(Fields(revoked.Replace("1050", "999")), 1200));
        Reject(() => fault.ObserveRevoked(Fields(revoked), 1049));
        Reject(() => fault.ObserveRevoked(Fields(revoked), 1251));
        Require(fault.ObserveRevoked(Fields(revoked), 1250) == 1000 && fault.Revoked && !fault.Complete);
        Reject(() => fault.ObserveRevoked(Fields(revoked), 1250));
        Reject(() => fault.ObserveChecked(Fields(checkedLine.Replace(nonce, stale))));
        fault.ObserveChecked(Fields(checkedLine));
        Require(fault.Checked && !fault.Complete);
        write.SetResult(true);
        Require(fault.Complete);
        Reject(() => fault.ObserveChecked(Fields(checkedLine)));

        using (var output = new MemoryStream())
        using (var pipe = new FixtureLines(new MemoryStream(), output, ChildLimit))
        {
            var expiry = new FaultHandshake("expiry");
            var queuedOrdinaryActive = false;
            long DispatchSample()
            {
                Require(queuedOrdinaryActive);
                return 1000;
            }
            expiry.Dispatch(Attempt, Run, Begin, nonce, DispatchSample, line => pipe.SendOrdinary(line), () =>
            {
                Require(!expiry.Dispatched);
                _ = pipe.SendOrdinary("ordinary ACTIVE G");
                queuedOrdinaryActive = true;
            });
            pipe.CloseCleanlyAsync(CancellationToken.None).GetAwaiter().GetResult();
            Require(Encoding.ASCII.GetString(output.ToArray())
                == "ordinary ACTIVE G\n" + Line("FTP3", "FAULT", Attempt, Run, nonce, "expiry") + "\n");
        }
    }

    private static void CheckTransportExpiry()
    {
        const long wall = 1_700_000_000_000;
        var start = new FronteraTunnelRunTime(1000, wall);
        var bounds = new FronteraTunnelRunDeadlines(Run, 1, start.Elapsed, start.Unix, 5000, 5000, 5000, 5000, 2500, null);
        var previous = new FronteraTunnelRunTransportDeadlines(bounds, 7, 2300, wall + 1300);
        var expiry = new TransportExpiryFault();
        var narrowed = expiry.NarrowWallCutoff(start, 8, wall + 2900, 3000, previous, previous);
        Require(narrowed == wall + 450);
        Require(expiry.NarrowWallCutoff(start, 8, wall + 420, 3000, previous, previous) == wall + 210);
        Require(expiry.NarrowWallCutoff(start, 8, wall + 2900, 86, previous, previous) == wall + 43);
        Require(expiry.NarrowWallCutoff(start, 8, wall + 80, 3000, previous, previous) == wall + 40);
        Reject(() => expiry.NarrowWallCutoff(start, 8, wall + 79, 3000, previous, previous));
        Reject(() => expiry.NarrowWallCutoff(start, 8, wall, 3000, previous, previous));
        Reject(() => expiry.NarrowWallCutoff(start, 9, wall + 2900, 3000, previous, previous));

        var priorWallFirst = new FronteraTunnelRunTransportDeadlines(bounds, 7, 2300, wall + 261);
        var priorMonoFirst = new FronteraTunnelRunTransportDeadlines(bounds, 7, 1240, wall + 1300);
        Require(expiry.NarrowWallCutoff(start, 8, wall + 2900, 3000, priorWallFirst, previous) == wall + 130);
        Require(expiry.NarrowWallCutoff(start, 8, wall + 2900, 3000, previous, priorMonoFirst) == wall + 120);
        var visibility = new FronteraTunnelRunDeadlines(Run, 1, start.Elapsed, start.Unix, 5000, 5000, 5000, 5000, 1110, null);
        var visibilityFirst = new FronteraTunnelRunTransportDeadlines(visibility, 7, 2300, wall + 1300);
        Require(expiry.NarrowWallCutoff(start, 8, wall + 2900, 3000, previous, visibilityFirst) == wall + 55);
        var projected = new FronteraTunnelRunTime(1100, wall - 20);
        Require(expiry.NarrowWallCutoff(projected, 8, wall + 420, 3000, previous, previous) == wall + 260);
        var expired = new FronteraTunnelRunTransportDeadlines(bounds, 7, start.Elapsed, wall + 1300);
        Reject(() => expiry.NarrowWallCutoff(start, 8, wall + 2900, 3000, previous, expired));

        var accepted = new FronteraTunnelRunTransportDeadlines(bounds, 8, 1450, narrowed);
        var sample = new FronteraTunnelRunTime(1451, wall + 451);
        var atBudget = new FronteraTunnelRunTime(1700, wall + 700);
        var afterBudget = new FronteraTunnelRunTime(1701, wall + 701);
        Reject(() => expiry.Commit(previous, previous, accepted, narrowed, live: false));
        Reject(() => expiry.Commit(previous, previous, previous, narrowed, live: true));
        Reject(() => expiry.Commit(previous, visibilityFirst, accepted, narrowed, live: true));
        Reject(() => expiry.Commit(previous, previous, new FronteraTunnelRunTransportDeadlines(bounds, 8, 2500, narrowed), narrowed, true));
        Reject(() => expiry.Commit(previous, previous, new FronteraTunnelRunTransportDeadlines(bounds, 8, 1300, narrowed), narrowed, true));
        expiry.Commit(previous, previous, accepted, narrowed, live: true);
        Require(expiry.Committed && !expiry.Expired);
        Reject(() => expiry.NarrowWallCutoff(start, 9, wall + 2900, 3000, accepted, accepted));
        Reject(() => expiry.Update(previous));
        Reject(() => expiry.Update(new FronteraTunnelRunTransportDeadlines(bounds, 8, 1451, narrowed)));
        Reject(() => expiry.Update(new FronteraTunnelRunTransportDeadlines(bounds, 9, 1450, narrowed)));
        Require(!expiry.ObserveExpiry(new FronteraTunnelRunTime(1449, wall + 449),
            () => throw new InvalidOperationException("cutoff has not elapsed"), () => sample));
        Reject(() => expiry.CheckCause(1450, sample));
        Reject(() => expiry.ObserveExpiry(sample, () => true, () => sample));
        Reject(() => expiry.ObserveExpiry(afterBudget, () => false, () => afterBudget));
        Reject(() => expiry.ObserveExpiry(atBudget, () => false, () => afterBudget));
        Require(!expiry.Expired && expiry.ObserveExpiry(sample, () => false, () => sample));
        expiry.CheckCause(1450, sample);
        expiry.CheckCause(1455, atBudget);
        Reject(() => expiry.CheckCause(1456, atBudget));
        Reject(() => expiry.CheckCause(1450, afterBudget));
        Reject(() => expiry.CheckCause(1400, sample));

        const string nonce = "dddddddddddddddddddddddddddddddd";
        var fault = new FaultHandshake("expiry");
        fault.Dispatch(Attempt, Run, Begin, nonce, () => 1000, _ => Task.CompletedTask);
        var delayed = new FronteraTunnelRunTime(1850, wall + 850);
        var cause = fault.ObserveRevoked(Fields(Line("FTP3", "REVOKED", Attempt, Run, nonce, "expiry", 1650, 1850)), delayed.Elapsed);
        Reject(() => expiry.CheckCause(cause, delayed));

        var atLimit = new TransportExpiryFault();
        atLimit.Commit(previous, previous, accepted, narrowed, live: true);
        Require(atLimit.ObserveExpiry(atBudget, () => false, () => atBudget));
        atLimit.CheckCause(1450, atBudget);

        var wallFirst = new TransportExpiryFault();
        wallFirst.Commit(previous, previous, accepted, narrowed, live: true);
        var wallSample = new FronteraTunnelRunTime(1447, narrowed);
        Require(wallFirst.ObserveExpiry(wallSample, () => false, () => wallSample));
        wallFirst.CheckCause(1447, wallSample);
        Reject(() => wallFirst.CheckCause(1447, new FronteraTunnelRunTime(1698, wall + 698)));
    }

    private static void CheckQueuedRevocation()
    {
        using (var input = new MemoryStream())
        using (var output = new HeldWrite())
        using (var pipe = new FixtureLines(input, output, ChildLimit))
        {
            var inProgress = pipe.SendOrdinary("first");
            Require(output.Started.Wait(2000));
            var queued = pipe.SendOrdinary("queued");
            var cleanup = pipe.Send("cleanup");
            pipe.RevokeOrdinary();
            output.Release.Set();
            Require(Task.WaitAll(new[] { inProgress, cleanup }, 2000) && queued.IsCanceled
                && Encoding.ASCII.GetString(output.ToArray()) == "first\ncleanup\n");
        }
    }

    private sealed class HeldWrite : MemoryStream
    {
        internal readonly ManualResetEventSlim Started = new ManualResetEventSlim();
        internal readonly ManualResetEventSlim Release = new ManualResetEventSlim();

        public override void Write(byte[] buffer, int offset, int count)
        {
            Started.Set();
            Require(Release.Wait(2000));
            base.Write(buffer, offset, count);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { Started.Dispose(); Release.Dispose(); }
            base.Dispose(disposing);
        }
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        catch (FormatException) { return; }
        throw new InvalidOperationException("invalid offline fixture record was accepted");
    }
}
