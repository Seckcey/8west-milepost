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
        CheckHostStopAcknowledgment();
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

    private static void CheckHostStopAcknowledgment()
    {
        var nonce = ButtonNonce(Attempt, Run, Begin);
        Require(IsNonce(nonce) && nonce != Attempt && nonce != Run && nonce != Begin
            && IsNonce(ButtonNonce(Attempt, Run, nonce)));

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
