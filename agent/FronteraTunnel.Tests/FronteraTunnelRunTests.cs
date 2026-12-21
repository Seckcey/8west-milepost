using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Proof = EightWest.Agent.FronteraTunnelProof;

internal static partial class Program
{
    private static int TestRunOwner()
    {
        var start = _checks;
        RunHappyPathAndDeadlines();
        RunSupportPolicy();
        RunInvalidOffersAndProofs();
        RunCanceledCompletions();
        RunStopEvidence();
        RunOwnedStopProof();
        RunGrantExpiry();
        RunStagingAndPreparation();
        RunFullLifetime();
        RunRevocationOrderingAndScopedStop();
        RunForegroundMediaBridgeTests();
        RunPaused();
        return _checks - start;
    }

    // A pause at every step of a launch. Before BEGIN is answered nothing may come of it. After that the session goes on until
    // it stops, and then nothing new begins.
    private static void RunPaused()
    {
        foreach (var step in new[] { "RegistrationOpen", "Poll", "PRESENT", "HELLO", "CHECK", "PREPARE", "REPOLL", "Prove", "RegisterHost", "BEGIN" })
            foreach (var late in new[] { false, true })
                using (var f = new RunFixture { Hold = step })
                {
                    f.Drive();
                    f.Advance(1000);
                    f.Drive();
                    Check(f.HasHeldWork, "held at " + step);
                    if (late) f.Release(); // The answer arrives just before the pause. Only a begun session survives that.
                    Check(f.Run.ObserveOffer(Offer(f.Now), admitting: false) == (late && step == "BEGIN"), "a pause after " + step);
                    if (!late) f.Release();
                    f.Drive();
                    var begun = late && step == "BEGIN";
                    Check(f.Run.ReadNativeDeadlines().HasValue == begun && f.Run.Retired == !begun, "what had not begun is withdrawn: " + step);
                    Check(begun || f.Count("BEGIN") <= (step == "BEGIN" ? 1 : 0), "and never begins afterwards");
                    Check(!f.Run.ObserveOffer(Offer(f.Now)) || begun, "nor does resuming bring it back");
                }
        using (var f = new RunFixture())
        {
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            for (var second = 0; second < 50; second++)
            {
                Check(f.Run.ObserveOffer(Offer(f.Now), admitting: false) && f.Grant(run), "a session goes on during a pause");
                f.Advance(1000);
                f.Drive();
            }
            Check(f.Count("RenewMedia") >= 2, "and is renewed");
            f.Run.Stop();
            Check(!f.Run.ObserveOffer(Offer(f.Now), admitting: false) && f.Run.Retired, "once it has stopped, nothing new begins");
        }
    }

    private static void RunSupportPolicy()
    {
        using (var f = new RunFixture(policy: true))
        {
            f.HardDuration = 300000;
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            for (int i = 0; i < 118; i++)
            {
                Check(f.Grant(run), "independent grants in an approved session");
                f.Advance(1000);
                if (i == 59) Check(FronteraTunnelOffer.TryRead(Heartbeat(PolicyGeneration, 90), Text("viewer"),
                    Text("bearer"), Int("agent"), f.Now, out var renewed) && f.Run.ObserveOffer(renewed),
                    "fresh heartbeat preserves the same approval");
                f.Drive();
            }
            Check(f.Count("RenewMedia") == 5, "policy generation remains bound through renewal");
            Check(f.Run.ReadNativeDeadlines().Value.PollUntil == 120000, "approval caps foreground deadline");
            f.Advance(120000 - f.Now);
            f.Drive();
            Check(!f.Run.ReadNativeDeadlines().HasValue && !f.Grant(run), "approval ends at exclusive expiry");
        }
        using (var f = new RunFixture(policy: true) { RepollChange = "revoke" })
        {
            f.Activate(false);
            Check(f.Count("REPOLL") == 1 && f.Count("Prove") == 0 && f.Count("BEGIN") == 0,
                "withdrawn preauthorization cannot progress from preparation to sharing");
        }
        using (var f = new RunFixture(policy: true))
        {
            f.Activate();
            f.Run.ObserveOffer(Offer(f.Now));
            Check(!f.Run.ReadNativeDeadlines().HasValue, "returning to attended enrollment retires prior approval");
        }
    }

    private static void RunHappyPathAndDeadlines()
    {
        using (var f = new RunFixture())
        {
            f.KeysReady = false;
            f.Drive();
            f.Advance(1000);
            f.Drive();
            Check(f.Count("CHECK") == 2 && f.Count("Prove") == 0, "PENDING keeps visibility independent of proof");
            Check(f.Run.ObserveOffer(Offer(f.Now)), "matching authentication refreshes the epoch");
            f.KeysReady = true;
            f.Activate();
            var original = f.Run.ReadNativeDeadlines().Value;
            Check(f.Count("Poll") == 2 && f.Count("PROVE SIGN") == 1 && f.Count("Prove") == 1
                && f.Count("RegisterHost") == 1 && f.Count("BEGIN") == 1 && f.PollKeys.Distinct().Count() == 1,
                "proof starts after the matching repoll and mutating operations are one shot");
            Check(original.NativeUntil == f.ProvedAt + 30_000 && original.HardUntil == f.HardElapsed
                && original.Sequence < f.Run.ReadNativeDeadlines().Value.Sequence, "ordered independent native deadlines");
            Check(!f.Run.CanUseMedia(original.Run, 0) && !f.Run.ReadTransportDeadlines(original.Run, 0).HasValue
                && f.Grant(original.Run), "host must supply the independent transport grant");
            var authorized = f.Run.ReadTransportDeadlines(original.Run, f.GrantSequence);
            Check(authorized.HasValue && authorized.Value.GrantSequence == f.GrantSequence
                && authorized.Value.Bounds.Run == original.Run && authorized.Value.Bounds.Sequence > original.Sequence
                && authorized.Value.TransportUntil == f.Now + 2800 && authorized.Value.TransportUntilUnix == f.Unix + 2800
                && authorized.Value.Until == Math.Min(authorized.Value.Bounds.Until, authorized.Value.TransportUntil)
                && !f.Run.ReadTransportDeadlines(new string('f', 32), f.GrantSequence).HasValue,
                "transport evidence atomically carries exact run, sequence and effective bounds");
            var firstGrant = f.GrantSequence;
            for (var second = 1; second <= 42; ++second)
            {
                f.Advance(1000);
                f.Drive();
                Check(f.Grant(original.Run), "bounded independent pulse and web grant");
            }
            var renewed = f.Run.ReadNativeDeadlines().Value;
            Check(f.Count("RenewMedia") == 2 && renewed.NativeUntil == f.RenewedAt + 30_000
                && renewed.HardUntil == original.HardUntil && f.Count("Poll") > 4, "two fake-clock renewals and immutable hard deadline");
            Check(!f.Run.CanUseMedia(original.Run, firstGrant) && !f.Run.ReadTransportDeadlines(original.Run, firstGrant).HasValue
                && f.Run.CanUseMedia(original.Run, f.GrantSequence), "old transport sequence cannot authorize work");
        }

        using (var f = new RunFixture())
        {
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            f.Advance(1000);
            f.Drive();
            Check(f.Grant(run, ttl: 3000, sourceLag: 1500), "delayed transport grant has a shorter remaining lifetime");
            f.Advance(1000);
            f.Drive();
            f.Advance(499);
            var remaining = f.Run.ReadTransportDeadlines(run, f.GrantSequence);
            Check(f.Run.CanUseMedia(run, f.GrantSequence) && remaining.HasValue && remaining.Value.TransportUntil == f.Now + 1,
                "transport deadline is half-open after subtracting source delay");
            f.Advance(1);
            Check(!f.Run.CanUseMedia(run, f.GrantSequence) && !f.Run.ReadTransportDeadlines(run, f.GrantSequence).HasValue
                && !f.Grant(run), "a later grant cannot revive expired media");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            Check(f.Grant(run), "renewal delay starts with a joined run");
            f.Hold = "RenewMedia";
            for (var second = 1; second <= 25; ++second)
            {
                f.Advance(1000);
                f.Drive();
                Check(f.Grant(run), "transport remains independently current during delayed renewal");
            }
            Check(f.HasHeldWork && f.Now - f.RenewedAt == 5000, "delayed renewal is still in flight");
            var oldGrant = f.Run.ReadNativeDeadlines().Value.NativeUntil;
            Check(oldGrant == f.ProvedAt + 30_000, "polls and CHECK cannot extend the in-flight renewal grant");
            f.Release();
            Check(f.Run.ReadNativeDeadlines().Value.NativeUntil == f.RenewedAt + 30_000,
                "the renewal grant deducts the time taken by its signed request");
        }
    }

    private static void RunInvalidOffersAndProofs()
    {
        foreach (var change in new[] { "attempt", "role", "user_id", "challenge", "missing" })
        {
            using (var f = new RunFixture())
            {
                f.RepollChange = change;
                f.Activate(requireActive: false);
                Check(f.Count("PROVE SIGN") == 0 && f.Count("Prove") == 0, "repoll rejects " + change);
            }
        }
        using (var f = new RunFixture())
        {
            f.Drive();
            Check(!f.Run.ObserveOffer(null) && !f.Run.ObserveOffer(Offer(f.Now)) && f.Run.Retired,
                "an offer gap permanently retires the epoch even when the same identity returns");
            Check(!f.Run.CanReleaseEpoch(false), "release requires positive broker registration expiry");
            f.Drive();
            Check(f.Run.CanReleaseEpoch(true), "release requires drained work and independent broker expiry");
        }
        using (var f = new RunFixture())
        {
            f.Drive();
            Check(!f.Run.ObserveOffer(Offer(f.Now, "synthetic-replacement")) && f.Run.Retired, "credential change retires epoch");
        }
        using (var f = new RunFixture())
        {
            f.Drive();
            var earlier = f.Now - 1;
            Check(f.Run.ObserveOffer(Offer(f.Now)) && !f.Run.ObserveOffer(Offer(earlier)), "older matching heartbeat retires epoch");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            f.WallOffset = -1;
            Check(!f.Run.ReadNativeDeadlines().HasValue && f.Run.Retired, "UTC rollback retires the epoch");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            f.Advance(-1);
            Check(!f.Run.ReadNativeDeadlines().HasValue && f.Run.Retired, "monotonic rollback retires the epoch");
        }
        using (var f = new RunFixture())
        {
            f.ReplyOverride["Prove"] = Encoding.ASCII.GetBytes("{\"protocol\":1,\"protocol\":1}");
            f.Activate(requireActive: false);
            Check(f.Count("Prove") == 1 && f.Count("RegisterHost") == 0 && f.Finished == 1,
                "malformed or duplicate registration members fail without retry and finish the signature");
            Check(f.Run.ConfirmBrokerExpiry(f.AttemptId) && f.Run.Retired,
                "uncertain prove waits for broker expiry after drain and retires the old wire");
        }
        using (var f = new RunFixture())
        {
            f.ReplyOverride["BEGIN"] = new byte[0];
            f.Activate(requireActive: false);
            Check(f.Count("BEGIN") == 1 && !f.Run.ReadNativeDeadlines().HasValue, "missing BEGIN receipt cannot activate");
        }
        using (var f = new RunFixture())
        {
            f.Drive();
            f.Advance(1000);
            for (var step = 0; step < 6; ++step) Check(f.Run.StepAsync().GetAwaiter().GetResult(), "advance to verified bootstrap");
            Check(f.Count("RegisterHost") == 1 && f.Count("BEGIN") == 0, "host bootstrap verified before sending BEGIN");
            f.Advance(1000);
            Check(f.Run.StepAsync().GetAwaiter().GetResult() && f.Count("CHECK") == 3, "stay visible before delayed BEGIN");
            f.Advance(1000);
            f.Drive();
            Check(f.Count("BEGIN") == 0 && !f.Run.ReadNativeDeadlines().HasValue,
                "BEGIN cannot refresh the timestamp of a stale but valid bootstrap");
        }
    }

    private static void RunCanceledCompletions()
    {
        foreach (var phase in new[] { "PRESENT", "PREPARE", "REPOLL", "PROVE SIGN", "Prove", "REGISTER SIGN", "RegisterHost",
            "BEGIN", "ChallengeMedia", "RENEW SIGN", "RenewMedia" })
        {
            using (var f = new RunFixture())
            {
                f.Hold = phase;
                f.Drive();
                f.Advance(1000);
                f.Drive();
                if (phase == "ChallengeMedia" || phase == "RENEW SIGN" || phase == "RenewMedia")
                {
                    var run = f.Run.ReadNativeDeadlines().Value.Run;
                    Check(f.Grant(run), "held renewal starts with a joined transport");
                    for (var i = 0; i < 21 && !f.HasHeldWork; i++)
                    {
                        f.Advance(1000);
                        f.Drive();
                        Check(f.Grant(run), "held renewal keeps the independent transport grant current");
                    }
                }
                Check(f.HasHeldWork, "fixture held " + phase);
                var signatureExpected = f.Count("PROVE SIGN") == 1;
                var count = f.CompletedSends;
                f.Run.Stop();
                Check(f.HeldCancellation.IsCancellationRequested && !f.Run.ReadNativeDeadlines().HasValue,
                    "Stop revokes immediately while " + phase + " is suppressed");
                f.Drive();
                Check(f.Count("DRAIN") == 1 && !f.Run.ReadNativeDeadlines().HasValue, "drain is independent of pending " + phase);
                f.Release();
                f.Drive();
                Check(!f.Run.ReadNativeDeadlines().HasValue && f.CompletedSends == count && f.Finished == (signatureExpected ? 1 : 0),
                    "late " + phase + " cannot resume work and a successful signature is finished once");
            }
        }
        using (var f = new RunFixture())
        {
            f.Hold = "PRESENT";
            f.Drive();
            f.Advance(5000);
            f.Drive();
            Check(f.HeldCancellation.IsCancellationRequested, "a suppressed presentation loses authority at startup expiry");
            f.Release();
            f.Drive();
        }
        using (var f = new RunFixture())
        {
            f.Hold = "Poll";
            f.Drive();
            f.Run.Stop();
            Check(f.HeldCancellation.IsCancellationRequested, "Stop cancels the first poll before an attempt exists");
            f.Release();
            f.Advance(10_000);
            f.Drive();
            Check(f.Count("PRESENT") == 0, "the canceled discovery cannot dispatch its late launch or replay");
            f.NextAttempt();
            f.Advance(10_000);
            f.Activate();
            Check(f.Count("PRESENT") == 1, "a different authenticated launch may still dispatch");
        }
        foreach (var canceled in new[] { false, true })
        {
            using (var f = new RunFixture())
            {
                f.PostSignFailure = canceled ? "cancel" : "fault";
                f.Activate(requireActive: false);
                Check(f.Finished == 1 && f.Count("Prove") == 0, "finish signing ownership even when its asynchronous publication fails");
                f.PostSignFailure = null;
                f.NextAttempt();
                f.Advance(10_000);
                f.Activate();
                Check(f.Count("Prove") == 1 && f.PollKeys.Distinct().Count() == 1, "same signer can be used after post-sign failure");
            }
        }
    }

    private static void RunStopEvidence()
    {
        using (var f = new RunFixture())
        {
            f.Activate();
            var nonce = f.Run.ReadNativeDeadlines().Value.Run;
            Check(!f.Run.RecordSignedStop(new string('c', 32), f.Now - 1) && f.Run.ReadNativeDeadlines().HasValue,
                "wrong-run signed Stop cannot revoke the current attempt");
            Check(!f.Run.RecordSignedStop(nonce, f.Now) && !f.Run.ReadNativeDeadlines().HasValue
                && !f.Run.RecordSignedStop(nonce, f.Now + 3000), "late matching signed Stop revokes immediately without confirmation or replay");
            f.Drive();
            Check(!f.Run.StopReceipt && !f.Run.StopDrained, "local drain cannot upgrade a late signed Stop");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            var nonce = f.Run.ReadNativeDeadlines().Value.Run;
            f.Run.Stop();
            f.Drive();
            Check(!f.Run.StopReceipt && !f.Run.StopDrained, "a local drain cannot prove signed Stop");
            f.Advance(500);
            Check(f.Run.RecordSignedStop(nonce, f.Now + 2500) && f.Run.StopReceipt && f.Run.StopDrained
                && !f.Run.RecordSignedStop(nonce, f.Now + 2500), "a signed receipt can arrive after a proven drain exactly once");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            var nonce = f.Run.ReadNativeDeadlines().Value.Run;
            f.Hold = "DRAIN";
            Check(f.Run.RecordSignedStop(nonce, f.Now + 3000) && f.Run.StopReceipt && !f.Run.StopDrained,
                "signed Stop receipt remains separate from the drain result");
            f.Drive();
            f.Advance(2999);
            f.Release();
            Check(f.Run.StopDrained && f.Finished == 1, "positive cleanup clears all work, inputs and buffers in the signed window");
            f.NextAttempt();
            f.Advance(10_000);
            f.Drive();
            f.Advance(1000);
            f.Drive();
            Check(f.Run.ReadNativeDeadlines().HasValue && f.PollKeys.Distinct().Count() == 1 && f.Count("BEGIN") == 2,
                "successive attempts under the same continuous offer retain the signer");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            var nonce = f.Run.ReadNativeDeadlines().Value.Run;
            f.Hold = "DRAIN";
            Check(f.Run.RecordSignedStop(nonce, f.Now + 3000), "signed cleanup starts");
            f.Drive();
            f.Advance(3000);
            f.Release();
            Check(f.Run.StopReceipt && !f.Run.StopDrained, "a drain at the exact exclusive stop deadline stays unconfirmed");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            f.Drain = new FronteraTunnelRunDrain(true, false, true);
            Check(f.Run.RecordSignedStop(run, f.Now + 1000), "verified Stop invalidates the run");
            f.Drive();
            Check(f.Run.StopReceipt && !f.Run.StopDrained, "held inputs forbid cleanup confirmation");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            Foreground.TryEncode(Foreground.Kind.Stop, new string('d', 32), null, out var stop);
            Check(!f.Run.ReceiveStop(new string('d', 32), f.ConnectionId, stop)
                && !f.Run.ReceiveStop(f.AttemptId, new string('e', 32), stop)
                && f.Run.ReadNativeDeadlines().HasValue, "Stop must be from the exact attached attempt and connection");
            f.Visible = false;
            Check(f.Run.ReceiveStop(f.AttemptId, f.ConnectionId, stop), "authenticated foreground Stop works after visibility is lost");
            f.Drive();
            Check(f.Count("STOP_ACK") == 1 && !f.Run.StopReceipt && !f.Run.StopDrained,
                "foreground acknowledgement alone establishes neither signed receipt nor cleanup");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            Foreground.TryEncode(Foreground.Kind.Stop, new string('e', 32), null, out var stop);
            f.Hold = "STOP_ACK";
            Check(f.Run.ReceiveStop(stop), "authenticate stop before holding its acknowledgement");
            f.Drive();
            Check(f.Count("DRAIN") == 1 && f.HasHeldWork, "drain runs even when the acknowledgement is held");
            f.Advance(3000);
            f.Drive();
            Check(f.HeldCancellation.IsCancellationRequested && !f.Run.StopReceipt && !f.Run.StopDrained,
                "stop acknowledgement is independently canceled at its deadline");
            f.Release();
            Check(!f.Run.StopReceipt && !f.Run.StopDrained, "a late write cannot confirm cleanup");
        }
    }

    private static void RunGrantExpiry()
    {
        using (var f = new RunFixture())
        {
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value;
            Check(f.Grant(run.Run, ttl: 2500), "wall expiry fixture begins with both grants");
            f.WallOffset = 2499;
            Check(f.Run.CanUseMedia(run.Run, f.GrantSequence), "grant remains live one millisecond before its wall cutoff");
            f.WallOffset++;
            Check(f.Now < run.NativeUntil && f.Now < run.HardUntil && !f.Run.CanUseMedia(run.Run, f.GrantSequence)
                && !f.Grant(run.Run), "a pure UTC jump through transport expiry revokes with native and hard bounds still live");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            Check(f.Grant(run, ttl: 2500), "replacement fixture starts with a live grant");
            f.WallOffset = 2500;
            Check(!f.Grant(run) && !f.Run.CanUseMedia(run, f.GrantSequence),
                "a fresh replacement cannot bypass the previous absolute wall deadline");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            Check(f.Grant(run), "renderer clock rollback fixture admits first grant");
            f.Advance(100);
            Check(!f.Run.ReceiveTransportGrant(run, 1, f.Now - f.PrepareAt, f.Unix + 2500, 2500)
                && f.Run.CanUseMedia(run, 1), "a duplicate sequence cannot replace the previous live grant");
            Check(!f.Grant(run, sourceLag: 101) && !f.Run.CanUseMedia(run, 1) && !f.Grant(run),
                "correctly sequenced renderer elapsed rollback permanently revokes the attempt");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            for (var second = 1; second < 12; second++)
            {
                f.Advance(1000);
                f.Drive();
            }
            var joinUntil = f.ProvedAt + 12_000;
            var waiting = f.Run.ReadNativeDeadlines().Value;
            Check(f.Now == f.ProvedAt + 11_000 && waiting.NativeUntil == f.ProvedAt + 30_000
                && waiting.VisibleUntil == f.ProvedAt + 13_000 && waiting.JoinUntil == joinUntil && waiting.Until == joinUntil,
                "native snapshot exposes the remaining join cap even when native grant and visibility outlive it");
            f.Advance(999);
            Check(f.Run.ReadNativeDeadlines().Value.Until == joinUntil && !f.Run.CanUseMedia(run, 0),
                "native snapshot remains connection-only one millisecond before a missed first grant");
            f.Advance(1);
            f.Drive();
            Check(!f.Run.ReadNativeDeadlines().HasValue && !f.Grant(run) && f.Finished == 1,
                "BEGUN without an effective first transport grant expires at the join deadline");
        }
        using (var f = new RunFixture())
        {
            f.Activate();
            var run = f.Run.ReadNativeDeadlines().Value.Run;
            for (var second = 1; second < 12; second++) { f.Advance(1000); f.Drive(); }
            f.Advance(999);
            var joinUntil = f.ProvedAt + 12_000;
            Check(f.Run.ReadNativeDeadlines().Value.Until == joinUntil && f.Grant(run),
                "a first effective grant one millisecond before join expiry completes joining");
            var joined = f.Run.ReadNativeDeadlines().Value;
            Check(!joined.JoinUntil.HasValue && joined.Until > joinUntil && joined.NativeUntil == f.ProvedAt + 30_000,
                "a valid first grant releases the snapshot join cap and preserves the native grant");
            f.Advance(1);
            f.Drive();
            Check(f.Run.CanUseMedia(run, 1) && f.Run.ReadNativeDeadlines().Value.Until > joinUntil,
                "the completed join no longer imposes its startup deadline");
        }
    }

    private static void RunStagingAndPreparation()
    {
        using (var f = new RunFixture())
        {
            Check(!f.Run.ReadStagingDeadlines(f.AttemptId, "early", "early").HasValue, "no staging before launch");
            f.KeysReady = false;
            f.Drive();
            for (var second = 1; second <= 6; second++) { f.Advance(1000); f.Drive(); }
            Check(f.Count("CHECK") == 7 && f.Count("Prove") == 0 && f.Count("DRAIN") == 0,
                "preparation may remain pending beyond five seconds while CHECK stays current");
            Check(!f.Run.ReadStagingDeadlines(f.AttemptId, f.PrepareNonce, "not-yet").HasValue, "PENDING is not BEGIN staging");
            f.KeysReady = true;
            f.Hold = "BEGIN";
            f.Advance(1000);
            f.Drive();
            var staged = f.Run.ReadStagingDeadlines(f.AttemptId, f.PrepareNonce, f.BeginNonce).Value;
            Check(f.Staging.HasValue && staged.Bounds.Sequence > f.Staging.Value.Bounds.Sequence
                && staged.Bounds.ObservedAt == f.Now && staged.Bounds.ObservedUnix == f.Unix
                && staged.BeginUntil <= f.Now + 2000 && staged.Until <= staged.Bounds.VisibleUntil
                && staged.Bounds.JoinUntil == f.ProvedAt + 12_000,
                "exact BEGIN staging carries fresh bounded observations in the shared sequence");
            Check(!f.Run.ReadStagingDeadlines(f.AttemptId, f.PrepareNonce, new string('b', 32)).HasValue
                && !f.Run.ReadStagingDeadlines(f.AttemptId, f.BeginNonce, f.BeginNonce).HasValue
                && !f.Run.ReadStagingDeadlines(new string('b', 32), f.PrepareNonce, f.BeginNonce).HasValue
                && !f.Run.ReadNativeDeadlines().HasValue && !f.Run.CanUseMedia(f.PrepareNonce, 0),
                "the exact attempt, preparation and BEGIN identity are required before delivering staging");
            f.Release();
            Check(!f.Run.ReadStagingDeadlines(f.AttemptId, f.PrepareNonce, f.BeginNonce).HasValue
                && f.Run.ReadNativeDeadlines().Value.Sequence > staged.Bounds.Sequence,
                "BEGUN removes staging and carries the snapshot sequence into active state");
        }
        using (var f = new RunFixture())
        {
            f.Hold = "BEGIN";
            f.Activate(requireActive: false);
            Check(f.Staging.HasValue, "BEGIN staging may exist while its receipt is held");
            f.Advance(2000);
            Check(!f.Run.ReadStagingDeadlines(f.AttemptId, f.PrepareNonce, f.BeginNonce).HasValue,
                "expired prior visibility or BEGIN deadline invalidates staging before delivery");
            f.Release();
            Check(!f.Run.ReadNativeDeadlines().HasValue, "late BEGUN cannot activate a missing staging window");
        }
        using (var f = new RunFixture())
        {
            f.Hold = "BEGIN";
            f.Activate(requireActive: false);
            f.Run.Stop();
            Check(!f.Run.ReadStagingDeadlines(f.AttemptId, f.PrepareNonce, f.BeginNonce).HasValue,
                "Stop makes an outstanding BEGIN snapshot unavailable before its deadline");
            f.Release();
        }
        using (var f = new RunFixture())
        {
            f.Hold = "BEGIN";
            f.Activate(requireActive: false);
            f.Visible = false;
            Check(!f.Run.ReadStagingDeadlines(f.AttemptId, f.PrepareNonce, f.BeginNonce).HasValue,
                "BEGIN staging is checked against the current foreground peer before each delivery");
            f.Release();
        }
        using (var f = new RunFixture())
        {
            f.Hold = "CHECK";
            f.Drive();
            f.Advance(2000);
            f.Drive();
            Check(f.HeldCancellation.IsCancellationRequested && f.Count("PREPARE") == 0,
                "missing first visibility expires even with a longer pending launch");
            f.Release();
        }
    }

    private static void RunFullLifetime()
    {
        using (var f = new RunFixture())
        {
            f.HardDuration = Foreground.MaximumRunMilliseconds;
            f.Activate();
            var nonce = f.Run.ReadNativeDeadlines().Value.Run;
            Check(f.Grant(nonce), "full run begins with live grants");
            for (var second = 1; second < 1800; second++)
            {
                f.Advance(1000);
                if (second % 40 == 0) Check(f.Run.ObserveOffer(Offer(f.Now)), "continuous offer refreshed at full-run cadence");
                f.Drive();
                Check(f.Grant(nonce), "full run maintains visibility and transport within caps");
            }
            Check(f.Count("RenewMedia") == 89 && f.Run.ReadNativeDeadlines().Value.HardUntil == f.HardElapsed, "89 renewals before the fixed cap");
            f.Advance(1000);
            Check(!f.Run.ReadNativeDeadlines().HasValue && !f.Grant(nonce), "fresh leases never move the immutable full-run cap");
            f.Drive();
            Check(f.Finished == 1, "full-run expiry closes the signing context once");
        }
    }

    private sealed class RecordingMediaObserver : IFronteraTunnelRunMediaObserver
    {
        internal readonly Action<FronteraTunnelRunRevocation> OnRevoked;
        internal int CommitNotifications;
        internal int DeadlineNotifications;
        internal string LastCommittedBeginNonce;

        internal RecordingMediaObserver(Action<FronteraTunnelRunRevocation> onRevoked)
        {
            OnRevoked = onRevoked;
        }

        public void OnAttemptRevoked(FronteraTunnelRunRevocation revocation) => OnRevoked(revocation);

        public void OnAttemptCommitted(string attempt, string prepareNonce, string beginNonce)
        {
            LastCommittedBeginNonce = beginNonce;
            Interlocked.Increment(ref CommitNotifications);
        }

        public void OnDeadlinesChanged(string attempt, string prepareNonce) => Interlocked.Increment(ref DeadlineNotifications);
    }

    private static void RunRevocationOrderingAndScopedStop()
    {
        using (var f = new RunFixture(new OwnerProofProvider()))
        {
            var events = new List<string>();
            FronteraTunnelRunRevocation? observedRevocation = null;
            var observer = new RecordingMediaObserver(rev =>
            {
                Check(f.Run.IsAttemptLiveDisabled(f.AttemptId) && !f.Run.ReadNativeDeadlines().HasValue,
                    "live-disabled latch is set and Run.Change lock is released before revoke notification");
                observedRevocation = rev;
                events.Add("REVOKE");
            });
            var duplicateObserver = new RecordingMediaObserver(_ => events.Add("DUPLICATE_REVOKE"));

            f.Hold = "PRESENT";
            f.Drive();
            Check(f.Run.TryAttachMediaObserver(f.AttemptId, observer), "attach media observer to pending attempt");
            Check(!f.Run.TryAttachMediaObserver(f.AttemptId, duplicateObserver)
                && !f.Run.TryAttachMediaObserver(f.AttemptId, observer),
                "TryAttachMediaObserver rejects duplicate observers before stop proof exists");
            f.Release();
            f.Activate();
            Check(Volatile.Read(ref observer.CommitNotifications) == 1
                && observer.LastCommittedBeginNonce == f.BeginNonce
                && Volatile.Read(ref observer.DeadlineNotifications) >= 1 && f.Run.IsHoldingStopProof,
                "owner commit sends explicit commit notification, notifies deadlines changed, and holds stop proof observation");

            f.Hold = "CHECK";
            f.Advance(1000);
            f.Drive();
            Check(f.HasHeldWork, "CHECK held before testing revoke-before-cancel order");
            using (f.HeldCancellation.Register(() => events.Add("CANCEL")))
            {
                f.Run.Stop();
            }
            Check(events.Count == 2 && events[0] == "REVOKE" && events[1] == "CANCEL",
                "revoke notification flushes strictly BEFORE attempt cancellation callbacks without firing rejected duplicate");
            Check(observedRevocation.HasValue && observedRevocation.Value.Attempt == f.AttemptId
                && observedRevocation.Value.PrepareNonce == f.PrepareNonce
                && observedRevocation.Value.Connection == f.ConnectionId
                && !observedRevocation.Value.FromHelperStop,
                "revocation carries exact attempt, PREPARE nonce and peer connection");

            f.Release();
            f.Drive();
            Check(f.Run.IsHoldingStopProof && f.Run.IsHoldingHostCompletion,
                "stop proof and host completion holds persist across local drain");
            Check(!f.Run.ObserveOffer(null) && f.Run.Retired && !f.Run.CanReleaseEpoch(true),
                "epoch cannot be released while stop proof observation is held");
            Check(f.Run.DisposeStopProof(OwnerIdentity(f), f.BeginNonce)
                && !f.Run.IsHoldingStopProof && f.Run.IsHoldingHostCompletion && !f.Run.CanReleaseEpoch(true),
                "disposing stop proof alone still holds epoch until exact host observer completion");
            f.Run.DetachMediaObserver(observer);
            Check(!f.Run.IsHoldingHostCompletion && f.Run.CanReleaseEpoch(true),
                "detaching host observer completes host lifecycle and allows epoch release");
        }

        // Next attempt admission stays held through exact host completion both with and without stop proof.
        using (var f = new RunFixture(new OwnerProofProvider()))
        {
            var observer = new RecordingMediaObserver(_ => { });
            f.Hold = "PRESENT";
            f.Drive();
            Check(f.Run.TryAttachMediaObserver(f.AttemptId, observer), "attach observer for post-proof admission test");
            f.Release();
            f.Activate();
            f.Run.Stop();
            f.Drive();
            Check(f.Count("PRESENT") == 1 && f.Run.DisposeStopProof(OwnerIdentity(f), f.BeginNonce)
                && !f.Run.IsHoldingStopProof && f.Run.IsHoldingHostCompletion,
                "after stop proof disposal, attached observer still holds host completion");
            f.NextAttempt();
            f.Advance(10_000);
            f.Drive();
            Check(f.Count("PRESENT") == 1 && !f.Run.ReadNativeDeadlines().HasValue,
                "next attempt admission is held while host observer has not detached after proof disposal");
            f.Run.DetachMediaObserver(observer);
            f.Advance(10_000);
            f.Activate();
            Check(f.Count("PRESENT") == 2 && f.Run.ReadNativeDeadlines().HasValue,
                "next attempt admission succeeds only after exact host completion");
        }

        using (var f = new RunFixture(new OwnerProofProvider()))
        {
            var observer = new RecordingMediaObserver(_ => { });
            f.Hold = "PRESENT";
            f.Drive();
            Check(f.Run.TryAttachMediaObserver(f.AttemptId, observer), "attach observer for pre-proof stop test");
            f.Release();
            f.Hold = "PREPARE";
            f.Drive();
            f.Run.Stop();
            f.Release();
            f.Drive();
            Check(!f.Run.IsHoldingStopProof && f.Run.IsHoldingHostCompletion && f.Count("DRAIN") == 1,
                "pre-proof stop still holds host completion across local drain while observer attached");
            f.NextAttempt();
            f.Advance(10_000);
            f.Drive();
            Check(f.Count("PRESENT") == 1 && !f.Run.ReadNativeDeadlines().HasValue,
                "pre-proof host observer holds next attempt admission even without stop proof");
            f.Run.DetachMediaObserver(observer);
            f.Advance(10_000);
            f.Activate();
            Check(f.Count("PRESENT") == 2 && f.Run.ReadNativeDeadlines().HasValue,
                "pre-proof host observer detachment unblocks next attempt admission");
        }

        using (var f = new RunFixture(new OwnerProofProvider()))
        {
            f.Activate();
            Check(!f.Run.StopScoped(Int("generation") + 1, f.AttemptId, f.PrepareNonce, f.ConnectionId)
                && !f.Run.StopScoped(Int("generation"), new string('f', 32), f.PrepareNonce, f.ConnectionId)
                && !f.Run.StopScoped(Int("generation"), f.AttemptId, new string('f', 32), f.ConnectionId)
                && !f.Run.StopScoped(Int("generation"), f.AttemptId, f.PrepareNonce, new string('f', 32))
                && !f.Run.StopScoped(Int("generation"), f.AttemptId, null, f.ConnectionId)
                && f.Run.ReadNativeDeadlines().HasValue,
                "StopScoped rejects any mismatched or null generation/attempt/PREPARE/connection without side effects");
            var receiptAnchor = f.CurrentTime;
            f.Advance(25);
            Check(f.Run.StopScoped(Int("generation"), f.AttemptId, f.PrepareNonce, f.ConnectionId, receiptAnchor)
                && !f.Run.ReadNativeDeadlines().HasValue && f.Run.IsAttemptLiveDisabled(f.AttemptId)
                && !f.Run.StopScoped(Int("generation"), f.AttemptId, f.PrepareNonce, f.ConnectionId),
                "exact StopScoped revokes matching live attempt once and anchors to actual receipt time");
            Check(f.Run.RecordStopProofSettlement(OwnerIdentity(f), f.BeginNonce, receiptAnchor,
                new FronteraTunnelRunDrain(true, true, true))
                && f.Run.ReadStopProof(OwnerIdentity(f), f.BeginNonce).Value.TimelyDrain,
                "first terminal StopScoped anchored to receipt time accepts settlement at that exact receipt time");
            f.Run.DisposeStopProof(OwnerIdentity(f), f.BeginNonce);
        }
    }

    private sealed class RunFixture : IFronteraTunnelRunIo, IFronteraTunnelRunSigner, IDisposable
    {
        private readonly List<string> _calls = new List<string>();
        private Proof _proof;
        private FronteraTunnelRunProofSigner _signer;
        private Task<bool> _pending;
        private Action _release;
        private int _nonce, _connection, _renewal;
        private long _dispatched;
        private byte[] _launch;
        private string _binding;
        private readonly string _registrationLease = new string('c', 64);
        private bool _prepared, _proven, _begun;
        internal readonly FronteraTunnelRun Run;
        internal readonly List<string> PollKeys = new List<string>();
        internal readonly Dictionary<string, byte[]> ReplyOverride = new Dictionary<string, byte[]>();
        internal long Now = 10, WallOffset, ProvedAt, RenewedAt, PrepareAt, HardElapsed, GrantSequence;
        internal long HardDuration = 120_000;
        internal string AttemptId = Text("attempt"), Hold, RepollChange, PrepareNonce, BeginNonce, PostSignFailure;
        internal FronteraTunnelRunStagingDeadlines? Staging;
        internal int Finished;
        internal bool Visible = true, KeysReady = true;
        internal FronteraTunnelRunDrain Drain = new FronteraTunnelRunDrain(true, true, true);
        internal CancellationToken HeldCancellation;

        internal Func<FronteraTunnelRunTime> ReadTimeOverride;

        // Only for sessions that follow the Windows screen: what this PC says about itself, and what the played broker has heard.
        internal FronteraConsoleReport Windows = new FronteraConsoleReport("locked", 7);
        internal readonly List<FronteraConsoleReport> Said = new List<FronteraConsoleReport>();
        internal bool LaunchAnyway, ReportFails;
        internal Func<FronteraConsoleReport, Dictionary<string, object>> FleetReply;
        internal string PollChange;
        private long _askedUnder;
        private bool _ended;

        private readonly bool _policy, _console;
        internal long Generation { get; }
        internal RunFixture(IFronteraStopSignatureVerifier stopVerifier = null, bool policy = false, bool console = false, FronteraTunnelOffer fleet = null)
        {
            _policy = policy;
            _console = console;
            var offer = fleet ?? (console ? ConsoleOffer() : Offer());
            if (policy) Check(FronteraTunnelOffer.TryRead(Heartbeat(PolicyGeneration, 90), Text("viewer"), Text("bearer"),
                Int("agent"), 1, out offer), "scoped fixture offer");
            Run = new FronteraTunnelRun(offer, () => ReadTimeOverride?.Invoke() ?? CurrentTime, Peer, () => Nonce(++_nonce), this,
                (wire, wall) =>
                {
                    _proof = new Proof(wire, wall);
                    _signer = new FronteraTunnelRunProofSigner(_proof);
                    return this;
                }, stopVerifier);
            Generation = offer.Generation;
            if (!console) return;
            Run.Report = () => ReportFails ? throw new InvalidOperationException() : Windows;
            Run.Admission = () => Windows.Admits ? Windows.Revision : (long?)null;
        }

        internal long Unix => Int("now") + Now + WallOffset;
        internal FronteraTunnelRunTime CurrentTime => new FronteraTunnelRunTime(Now, Unix);
        internal string Binding => _binding;
        internal string ConnectionId => Peer().Connection;
        public string PublicKey => _signer.PublicKey;
        internal bool HasHeldWork => _release != null;
        internal int CompletedSends => _calls.Count(call => call != "DRAIN" && call != "STOP_ACK");
        internal int Count(string call) => _calls.Count(entry => entry == call || (call == "Poll" && entry == "REPOLL"));
        internal void Advance(long delta) { Now += delta; }
        internal void NextAttempt(bool reuseForegroundNonces = false)
        {
            AttemptId = "101112131415161718191a1b1c1d1e20";
            if (reuseForegroundNonces) _nonce = 0;
            _proven = _prepared = _begun = _ended = false;
            _askedUnder = 0;
        }

        // The broker launches only under the number that it was told, and a session that was asked for ends with that number.
        private Dictionary<string, object> ConsolePoll(Dictionary<string, object> fields)
        {
            var said = new FronteraConsoleReport((string)fields["console_state"], (long)fields["admission_revision"], (long)fields["report_seq"], fields.TryGetValue("attempt", out var named) ? (string)named : null);
            Check(said.Valid && fields.Count == (said.Attempt == null ? 9 : 10) && (Said.Count == 0 || (said.Sequence > Said.Last().Sequence && said.Revision >= Said.Last().Revision)), "reports are exact and in order");
            Check(said.Attempt == null || said.Attempt == AttemptId, "and name the session that was launched");
            Said.Add(said);
            if (FleetReply != null) return FleetReply(said);
            _ended |= _askedUnder != 0 && said.Revision != _askedUnder && !_proven;
            var launches = !_proven && !_ended && (LaunchAnyway || said.Admits || said.State == "starting");
            if (launches) _askedUnder = said.Revision;
            _launch = ConsoleChallenge("launch", PublicKey);
            _launch[_launch.Length - 1] ^= (byte)(Hex(AttemptId).Last() ^ Hex(Text("attempt")).Last());
            var response = launches ? ConsoleLaunch(_launch, AttemptId, said.Revision, said.Sequence) : Reply("registered", "payload", Payload, "admission_revision", said.Revision, "report_seq", said.Sequence);
            if (PollChange == "support") response.Remove(PollChange);
            else if (PollChange != null) response[PollChange] = response[PollChange] is long number ? (object)(number + 1) : "x";
            return response;
        }

        private static string Nonce(int value) => value.ToString("x32", CultureInfo.InvariantCulture);
        private Foreground.Peer Peer() => new Foreground.Peer(Nonce(10000 + _connection), 42, 7, 7,
            _dispatched + 1, _dispatched + 2, true, true, Visible, Visible);

        internal void Activate(bool requireActive = true)
        {
            Drive();
            Advance(1000);
            Drive();
            if (requireActive) Check(Run.ReadNativeDeadlines().HasValue, "synthetic BEGIN reaches active");
        }

        internal void Drive()
        {
            for (var index = 0; index < 32; index++)
            {
                var next = Run.StepAsync();
                if (!next.IsCompleted)
                {
                    Check(_pending == null, "fixture holds one operation at a time");
                    _pending = next;
                    continue;
                }
                if (!next.GetAwaiter().GetResult()) return;
            }
            throw new InvalidOperationException("synthetic scheduler did not quiesce");
        }

        internal bool Grant(string run, long ttl = 2800, long sourceLag = 0)
            => Run.ReceiveTransportGrant(run, ++GrantSequence, Now - PrepareAt - sourceLag, Unix + ttl - sourceLag, ttl);

        internal void Release()
        {
            var release = _release;
            _release = null;
            Hold = null;
            release();
            _pending.GetAwaiter().GetResult();
            _pending = null;
        }

        private Task<T> Respond<T>(string action, T result, CancellationToken cancellation)
        {
            _calls.Add(action);
            if (Hold != action) return Task.FromResult(result);
            var completion = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
            Check(_release == null, "fixture operation not redispatched while unresolved");
            HeldCancellation = cancellation;
            _release = () => completion.SetResult(result);
            return completion.Task;
        }

        public Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation)
        {
            _dispatched = Now;
            _connection++;
            Now += 2;
            _proven = _prepared = _begun = false;
            GrantSequence = 0;
            Check(presentBy <= launchUntil && Now < presentBy, "dispatch is bounded independently of the pending launch");
            return Respond("PRESENT", new Foreground.Launch(attempt, 42, 7, _dispatched, launchUntil), cancellation);
        }

        public Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation)
        {
            Check(Foreground.TryDecode(request, out var frame), "foreground request is canonical");
            Foreground.Kind kind;
            string action, payload = null;
            switch (frame.Type)
            {
                case Foreground.Kind.Hello: action = "HELLO"; kind = Foreground.Kind.HelloAck; break;
                case Foreground.Kind.Prepare:
                    Check(_policy || _console ? string.Join(" ", frame.Fields) == "SUPPORT_V1 " + AttemptId + " 23 tech screen_and_control 1797264120000"
                        : frame.Fields.Length == 0, "foreground uses only the verified authority for this attempt");
                    action = "PREPARE";
                    kind = Foreground.Kind.PrepareAck;
                    _prepared = true;
                    PrepareNonce = frame.Nonce;
                    PrepareAt = Now;
                    break;
                case Foreground.Kind.Check:
                    action = "CHECK";
                    kind = !_prepared || _begun ? Foreground.Kind.Visible
                        : KeysReady ? Foreground.Kind.Prepared : Foreground.Kind.Pending;
                    if (kind == Foreground.Kind.Prepared) payload = Text("kx") + " " + Text("sign");
                    break;
                case Foreground.Kind.Begin:
                    action = "BEGIN";
                    kind = Foreground.Kind.Begun;
                    BeginNonce = frame.Nonce;
                    Staging = Run.ReadStagingDeadlines(AttemptId, PrepareNonce, BeginNonce);
                    Check(Staging.HasValue, "test transport revalidates staging at BEGIN delivery");
                    _begun = true;
                    break;
                default: throw new InvalidOperationException("unexpected foreground command");
            }
            Check(Foreground.TryEncode(kind, frame.Nonce, payload, out var response), "foreground response is canonical");
            return Respond(action, ReplyOverride.TryGetValue(action, out var replacement) ? replacement : response, cancellation);
        }

        public Task<byte[]> BrokerAsync(FronteraTunnelOperation operation, byte[] request, CancellationToken cancellation)
        {
            Check(FronteraTunnelWire.TryDecode(request, out var fields) && Equals(fields["public_key"], PublicKey), "broker uses same signer");
            var action = operation.ToString();
            Dictionary<string, object> response;
            switch (operation)
            {
                case FronteraTunnelOperation.RegistrationOpen:
                    response = Reply("opened", "lease", _registrationLease, "nonce", fields["nonce"],
                        "binding", Proof.Hex(Proof.Hash(Hex(PublicKey))), "generation", fields["generation"]);
                    if (_console) { response["payload"] = fields["payload"]; response["candidate_sha256"] = fields["candidate_sha256"]; }
                    break;
                case FronteraTunnelOperation.Poll when _console:
                    if (_prepared && !_proven) action = "REPOLL";
                    response = ConsolePoll(fields);
                    break;
                case FronteraTunnelOperation.Poll:
                    Check(Equals(fields["lease"], _registrationLease), "poll carries the exact lease accepted by the run");
                    PollKeys.Add((string)fields["public_key"]);
                    if (_proven) { response = Reply("registered"); break; }
                    if (_prepared) action = "REPOLL";
                    _launch = ReplaceFingerprint(Text("launch"), PublicKey);
                    if (_policy) UsePolicyGeneration(_launch);
                    _launch[_launch.Length - 1] ^= (byte)(Hex(AttemptId).Last() ^ Hex(Text("attempt")).Last());
                    response = Reply("launch", "attempt", AttemptId, "user_id", Int("staff"), "role", "tech", "challenge", Proof.Hex(_launch));
                    if (_policy) response["support"] = PolicyReceipt(response);
                    if (action != "REPOLL") break;
                    switch (RepollChange)
                    {
                        case "revoke": response.Remove("support"); break;
                        case "attempt": response["attempt"] = Nonce(19000); break;
                        case "role": response["role"] = "admin"; break;
                        case "user_id": response["user_id"] = Int("staff") + 1; break;
                        case "challenge": response["challenge"] = Proof.Hex(_launch.Take(_launch.Length - 1)
                            .Concat(new[] { (byte)(_launch.Last() ^ 1) }).ToArray()); break;
                        case "missing": response = Reply("registered"); break;
                    }
                    break;
                case FronteraTunnelOperation.Prove:
                    _proven = true;
                    ProvedAt = Now;
                    HardElapsed = Now + HardDuration;
                    FronteraTunnelWire.TryBase64Url(Text("session"), 16, out var sid);
                    FronteraTunnelWire.TryBase64Url(Text("authority"), 32, out var authority);
                    _binding = FronteraTunnelWire.Base64Url(Proof.BuildScopeBinding(_launch, 2, Hex(AttemptId), sid, authority,
                        Int("now") + HardElapsed, Text("viewer"), Text("host"), Text("socket"), _console ? Hex(ConsoleCandidate) : null, _askedUnder));
                    response = Reply("register_required", "attempt", AttemptId, "session", Text("session"), "registration",
                        Object("binding", _binding, "nonce", Text("registration_nonce"), "registerByMs", Unix + 12_000,
                            "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("now") + HardElapsed,
                            "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "hostSocketTarget", Text("socket")));
                    if (_console)
                    {
                        Check(Equals(fields["payload"], Payload), "proof of the right kind");
                        var registration = (Dictionary<string, object>)response["registration"];
                        registration["payload"] = Payload;
                        registration["admission_revision"] = _askedUnder;
                    }
                    break;
                case FronteraTunnelOperation.RegisterHost:
                    response = Reply("connected", "bootstrap", Object("role", "host", "sid", Text("session"), "binding", _binding,
                        "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "sourceOrigin", Text("host"),
                        "socketTarget", Text("socket"), "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("now") + HardElapsed,
                        "tickets", Object("control", Text("control"), "media", Text("media"))));
                    if (_console) ((Dictionary<string, object>)response["bootstrap"])["payload"] = Payload;
                    break;
                case FronteraTunnelOperation.ChallengeMedia:
                    var renewal = _console ? ConsoleChallenge("renew", PublicKey) : ReplaceFingerprint(Text("renew"), PublicKey);
                    if (_policy) UsePolicyGeneration(renewal);
                    renewal[renewal.Length - 1] ^= (byte)++_renewal;
                    response = Reply("renewal", "challenge", Proof.Hex(renewal));
                    break;
                case FronteraTunnelOperation.RenewMedia:
                    RenewedAt = Now;
                    response = Reply("renewed");
                    break;
                default: throw new InvalidOperationException("unexpected broker request");
            }
            var result = ReplyOverride.TryGetValue(action, out var replacement) ? replacement
                : Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(response));
            return Respond(action, result, cancellation);
        }

        public async Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation)
        {
            Check(Foreground.TryDecode(response, out var frame) && frame.Type == Foreground.Kind.StopAck, "exact foreground Stop acknowledgement");
            Check(until > Now && until - Now <= 3000, "stop acknowledgement has an independent deadline");
            await Respond("STOP_ACK", true, cancellation);
        }

        public Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation)
            => Respond("DRAIN", Drain, cancellation);

        public bool TryReadLaunch(Dictionary<string, object> reply, out Proof.Launch launch)
            => _signer.TryReadLaunch(reply, out launch);

        public Task<string> SignLaunchAsync(Proof.Launch launch, Action acquired, CancellationToken cancellation)
        {
            var signed = _signer.SignLaunchAsync(launch, acquired, cancellation).GetAwaiter().GetResult();
            var result = Respond("PROVE SIGN", signed, cancellation);
            if (PostSignFailure == "cancel") return Task.FromCanceled<string>(new CancellationToken(true));
            if (PostSignFailure == "fault") return Task.FromException<string>(new InvalidOperationException("synthetic publication fault"));
            return result;
        }

        public bool TryReadRegistration(Dictionary<string, object> reply, Proof.Launch launch, out Proof.Registration registration)
            => _signer.TryReadRegistration(reply, launch, out registration);

        public Task<string> SignRegistrationAsync(Proof.Registration registration, string kx, string sign, CancellationToken cancellation)
            => Respond("REGISTER SIGN", _signer.SignRegistrationAsync(registration, kx, sign, cancellation).GetAwaiter().GetResult(),
                cancellation);

        public bool TryReadHostBootstrap(Dictionary<string, object> reply, Proof.Registration registration,
            out Proof.HostBootstrap bootstrap) => _signer.TryReadHostBootstrap(reply, registration, out bootstrap);

        public Task<string> SignRenewalAsync(Dictionary<string, object> reply, Proof.HostBootstrap bootstrap, CancellationToken cancellation)
            => Respond("RENEW SIGN", _signer.SignRenewalAsync(reply, bootstrap, cancellation).GetAwaiter().GetResult(), cancellation);

        public bool FinishRun(Proof.Launch launch)
        {
            Finished++;
            return _signer.FinishRun(launch);
        }

        public void Dispose() { _proof.Dispose(); }
    }
}
