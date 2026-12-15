using Frontera.StopProof;
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

internal static class Program
{
    private const long Now = 1700000000000;
    private const long Started = 100;
    private const string Run = "1234567890abcdef1234567890abcdef";

    private static async Task<int> Main(string[] args)
    {
        if (args.Length != 1) return 2;
        var verifier = Path.GetFullPath(args[0]);
        var serializer = new JavaScriptSerializer();
        var vector = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "synthetic-wire.json")));
        var values = (Dictionary<string, object>)vector["scope"];
        StopProofScope Scope(long hardUntil = Started + 10000, string hostKx = null) => new StopProofScope(Run,
            (string)values["sid"], (string)values["binding"], (string)values["viewerOrigin"], (string)values["hostOrigin"],
            (string)values["authorityPublicKey"], hostKx ?? (string)values["hostKx"], (string)values["hostSign"],
            (long)values["hardExpiryMs"], hardUntil);
        byte[] Frame(string name) => Encoding.UTF8.GetBytes(serializer.Serialize(vector[name]));
        var manifest = Frame("manifest");
        var stop = Frame("stop");
        var ended = Frame("ended");
        var noCancellation = CancellationToken.None;

        var sample = new StopProofTime(Started + 600, Now + 600);
        StopProofTime Read() => sample;
        StopProofAttempt Attempt(StopProofScope scope = null)
            => new StopProofAttempt(verifier, scope ?? Scope(), Started, Now, Read);
        var attempt = Attempt();
        var receipt = await attempt.VerifyStopAsync(manifest, stop, noCancellation);
        Check(receipt?.Run == Run && receipt.Until == Started + 2200, "deadline stays anchored despite delivery transit");
        var records = 0;
        bool Record(string run, long until)
        {
            Check(run == Run && until == Started + 2200, "callback scope");
            records++;
            return true;
        }
        Check(!Attempt().TryRecordStop(receipt, Record) && attempt.TryRecordStop(receipt, Record)
            && !attempt.TryRecordStop(receipt, Record) && records == 1, "receipt applies once to its exact attempt");
        Check(await attempt.VerifyStopAsync(manifest, stop, noCancellation) == null, "exact Stop replay is rejected");

        attempt = Attempt();
        Check(await attempt.VerifyStopAsync(manifest, null, noCancellation) == null
            && await attempt.VerifyConfirmedEndedAsync(manifest, ended, noCancellation)
            && !await attempt.VerifyConfirmedEndedAsync(manifest, ended, noCancellation),
            "lost Stop proof does not preclude an independent signed Ended and Ended cannot be replayed");
        Check(!await Attempt().VerifyConfirmedEndedAsync(manifest, stop, noCancellation), "Stop is not confirmed Ended");
        Check(await Attempt(Scope(hostKx: (string)values["binding"])).VerifyStopAsync(manifest, stop, noCancellation) == null,
            "cryptographic proof cannot substitute another PREPARED key");
        Check(await Attempt().VerifyStopAsync(manifest, stop, new CancellationToken(true)) == null,
            "canceled proof remains unconfirmed");

        sample = new StopProofTime(Started + 2200, Now + 2200);
        Check(await Attempt().VerifyStopAsync(manifest, stop, noCancellation) == null, "signed deadline is exclusive");
        sample = new StopProofTime(Started + 3000, Now + 3000);
        Check(!await Attempt().VerifyConfirmedEndedAsync(manifest, ended, noCancellation),
            "late Ended is outside the original Stop budget");
        sample = new StopProofTime(Started + 400, Now + 400);
        attempt = Attempt(Scope(Started + 500));
        receipt = await attempt.VerifyStopAsync(manifest, stop, noCancellation);
        Check(receipt?.Until == Started + 500, "earlier monotonic hard expiry limits proof");
        sample = new StopProofTime(Started + 500, Now + 500);
        Check(!attempt.TryRecordStop(receipt, Record), "handoff cannot cross the hard cutoff");

        foreach (var cutoff in new[] { Started + 500, Started + 3000 })
        {
            sample = new StopProofTime(Started + 400, Now + 400);
            attempt = Attempt(Scope(cutoff == Started + 500 ? cutoff : Started + 10000));
            receipt = await attempt.VerifyStopAsync(manifest, stop, noCancellation);
            Check(receipt != null, "verified Stop before the fixed cutoff");
            sample = new StopProofTime(cutoff, Now + cutoff - Started);
            Check(!await attempt.VerifyConfirmedEndedAsync(manifest, ended, noCancellation),
                "Ended check independently observes a fixed cutoff");
            sample = new StopProofTime(Started + 401, Now + 401);
            Check(!attempt.TryRecordStop(receipt, Record), "observed hard or Stop cutoff cannot reopen on rollback");
        }

        var clockReads = 0;
        StopProofAttempt JumpAtCompletion(long wallAdvance)
        {
            clockReads = 0;
            // Reads through child verification are stable. The final sample is
            // taken when the receipt is about to be handed back to the caller.
            StopProofTime ReadJump() => Interlocked.Increment(ref clockReads) <= 5
                ? new StopProofTime(Started + 600, Now + 600) : new StopProofTime(Started + 650, Now + wallAdvance);
            return new StopProofAttempt(verifier, Scope(), Started, Now, ReadJump);
        }
        attempt = JumpAtCompletion(2199);
        receipt = await attempt.VerifyStopAsync(manifest, stop, noCancellation);
        Check(receipt?.Until == Started + 651, "completion reprojects the one remaining signed millisecond");
        Check(await JumpAtCompletion(2200).VerifyStopAsync(manifest, stop, noCancellation) == null && clockReads >= 6,
            "completion rejects a wall-clock step through the signed cutoff");

        sample = new StopProofTime(Started + 600, Now + 600);
        attempt = Attempt();
        receipt = await attempt.VerifyStopAsync(manifest, stop, noCancellation);
        Check(receipt?.Until == Started + 2200, "verification initially sees the full deadline");
        sample = new StopProofTime(Started + 650, Now + 2199);
        Check(attempt.TryRecordStop(receipt, (run, until) => run == Run && until == Started + 651),
            "owner handoff reprojects the one remaining signed millisecond");

        sample = new StopProofTime(Started + 600, Now + 600);
        attempt = Attempt();
        receipt = await attempt.VerifyStopAsync(manifest, stop, noCancellation);
        sample = new StopProofTime(Started + 650, Now + 2200);
        Check(receipt != null && !attempt.TryRecordStop(receipt, Record), "owner handoff rejects zero signed time left");

        sample = new StopProofTime(Started + 400, Now + 400);
        attempt = Attempt();
        receipt = await attempt.VerifyStopAsync(manifest, stop, noCancellation);
        sample = new StopProofTime(Started + 401, Now + 399);
        Check(receipt != null && !attempt.TryRecordStop(receipt, Record), "clock rollback invalidates a verified receipt");
        await CheckUnconfirmedEnded(verifier, Frame, Scope());
        Console.WriteLine("Synthetic net48 Stop proof checks passed.");
        return 0;
    }

    private static async Task CheckUnconfirmedEnded(string verifier, Func<string, byte[]> frame, StopProofScope scope)
    {
        var manifest = frame("manifest");
        var endEarly = frame("unconfirmedBefore");
        var endAtDeadline = frame("unconfirmedAtDeadline");
        var stop = frame("stopLong");
        var confirmed = frame("ended");
        var token = CancellationToken.None;
        StopProofTime sample = default;
        void Sample(long elapsed, long wall) => sample = new StopProofTime(Started + elapsed, Now + wall);
        StopProofAttempt Attempt() => new StopProofAttempt(verifier, scope, Started, Now, () => sample);

        async Task<StopProofAttempt> Prepared(byte[] usedManifest = null)
        {
            Sample(600, 600);
            var candidate = Attempt();
            Check(await candidate.VerifyStopAsync(usedManifest ?? manifest, stop, token) != null,
                "prepared an authentic signed Stop for unconfirmed verification");
            return candidate;
        }

        Sample(600, 600);
        var attempt = Attempt();
        Check(await attempt.VerifyStopAsync(manifest, confirmed, token) == null
            && !await attempt.VerifyUnconfirmedEndedAsync(manifest, endEarly, token), "unconfirmed Ended requires a verified Stop");
        foreach (var test in new[] { ("unconfirmedBeforeLower", false), ("unconfirmedAtLower", true),
            ("unconfirmedBefore", true), ("unconfirmedAtDeadline", true), ("unconfirmedAfterDeadline", false) })
        {
            attempt = await Prepared();
            Sample(3100, 3100);
            Check(await attempt.VerifyUnconfirmedEndedAsync(manifest, frame(test.Item1), token) == test.Item2,
                "authenticated signed Stop window for " + test.Item1);
            Check(!await attempt.VerifyUnconfirmedEndedAsync(manifest, endEarly, token), "unconfirmed Ended is one-shot");
        }

        var changedManifest = (byte[])manifest.Clone();
        attempt = await Prepared(changedManifest);
        changedManifest[1] = (byte)' ';
        Sample(3100, 3100);
        Check(!await attempt.VerifyUnconfirmedEndedAsync(changedManifest, endEarly, token)
            && await attempt.VerifyUnconfirmedEndedAsync(manifest, endEarly, token), "verified Stop retains immutable exact manifest bytes");

        attempt = await Prepared();
        Check(await attempt.VerifyConfirmedEndedAsync(manifest, confirmed, token)
            && !await attempt.VerifyUnconfirmedEndedAsync(manifest, endAtDeadline, token), "confirmed Ended consumes the shared slot");
        attempt = await Prepared();
        Sample(2501, 2501);
        Check(await attempt.VerifyUnconfirmedEndedAsync(manifest, endEarly, token)
            && !await attempt.VerifyConfirmedEndedAsync(manifest, confirmed, token), "unconfirmed Ended consumes the shared slot");

        attempt = await Prepared();
        Sample(3100, 3100);
        var trailing = new byte[endEarly.Length + 1];
        Array.Copy(endEarly, trailing, endEarly.Length);
        trailing[trailing.Length - 1] = (byte)'0';
        Check(!await attempt.VerifyUnconfirmedEndedAsync(manifest, new byte[StopProofAttempt.MaxEnvelopeBytes + 1], token)
            && !await attempt.VerifyUnconfirmedEndedAsync(manifest, endEarly, new CancellationToken(true))
            && !await attempt.VerifyUnconfirmedEndedAsync(manifest, trailing, token), "bounded unconfirmed envelope, cancellation, and trailing data");
        attempt = await Prepared();
        Check(!await attempt.VerifyUnconfirmedEndedAsync(manifest, confirmed, token), "unconfirmed operation rejects a signed positive Ended");

        foreach (var cutoff in new[] { (8000L, 8000L), (4000L, 10000L) })
        {
            attempt = await Prepared();
            Sample(cutoff.Item1, cutoff.Item2);
            Check(!await attempt.VerifyUnconfirmedEndedAsync(manifest, endEarly, token), "unconfirmed observation stops at fixed or hard cutoff");
        }
        attempt = await Prepared();
        Sample(3100, 599);
        Check(!await attempt.VerifyUnconfirmedEndedAsync(manifest, endEarly, token), "unconfirmed observation rejects wall rollback");
        Sample(3101, 3101);
        Check(!await attempt.VerifyUnconfirmedEndedAsync(manifest, endEarly, token), "unconfirmed clock failure is sticky");

        Sample(600, 600);
        attempt = Attempt();
        var receipt = await attempt.VerifyStopAsync(manifest, stop, token);
        Sample(3100, 3100);
        Check(receipt != null && !await attempt.VerifyConfirmedEndedAsync(manifest, confirmed, token)
            && await attempt.VerifyUnconfirmedEndedAsync(manifest, endAtDeadline, token), "positive expiry preserves only bounded unconfirmed observation");
        Sample(601, 601);
        Check(!attempt.TryRecordStop(receipt, (_, __) => throw new InvalidOperationException("late receipt recorded")),
            "late unconfirmed evidence cannot reopen Stop handoff after the clock rolls back");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
