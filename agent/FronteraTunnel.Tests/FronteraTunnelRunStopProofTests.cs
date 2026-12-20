using System;
using System.Linq;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using EightWest.Agent;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Wire = EightWest.Agent.FronteraTunnelWire;

internal static partial class Program
{
    private static readonly FronteraTunnelRunDrain MediaSettled = new FronteraTunnelRunDrain(true, true, true);

    private static void RunOwnedStopProof()
    {
        RunPendingProofScope();
        RunOwnedProofOrdering();
        RunProofOwnerCutoff();
        RunProofReservationClockRollback();
        RunBlockedVerificationUntilHardCutoff();
        RunBlockedProofReplacement();
    }

    private static void RunPendingProofScope()
    {
        using (var f = new RunFixture(new OwnerProofProvider()))
        {
            f.Hold = "BEGIN";
            f.Activate(requireActive: false);
            var source = OwnerIdentity(f);
            var manifest = BuildOwnerEvidence(f).Manifest;
            var different = new string('e', 32);
            Check(!f.Run.ReceiveStopProofEvidence(new FronteraStopProofIdentity(source.Generation + 1,
                    source.Attempt, source.Run, source.Connection), manifest)
                && !f.Run.ReceiveStopProofEvidence(new FronteraStopProofIdentity(source.Generation,
                    different, source.Run, source.Connection), manifest)
                && !f.Run.ReceiveStopProofEvidence(new FronteraStopProofIdentity(source.Generation,
                    source.Attempt, different, source.Connection), manifest)
                && !f.Run.ReceiveStopProofEvidence(new FronteraStopProofIdentity(source.Generation,
                    source.Attempt, source.Run, different), manifest)
                && !f.Run.ReceiveStopProofEvidence(source, BuildOwnerEvidence(f, begin: different).Manifest),
                "pending proof rejects a different generation, attempt, run, connection or BEGIN nonce");
            Check(!f.Run.ReceiveStopProofEvidence(source, BuildOwnerEvidence(f).Stop)
                && f.Run.ReceiveStopProofEvidence(source, manifest) && !f.Run.ReceiveStopProofEvidence(source, manifest)
                && !f.Run.ReadStopProof(source, f.BeginNonce).HasValue,
                "only a single pending manifest can cross BEGIN, with no committed observation yet");
            Check(f.Run.ObserveOffer(Offer(f.Now)), "matching refreshed offer keeps the authenticated BEGIN epoch");
            f.Release();
            Check(f.Run.ReadStopProof(source, f.BeginNonce).HasValue && !f.Run.ReceiveStopProofEvidence(source, manifest)
                && f.Run.ReadNativeDeadlines().HasValue && !f.Run.DisposeStopProof(source, f.BeginNonce),
                "matching BEGUN imports the single manifest and active proof cannot be detached");
            f.Run.Stop();
            f.Run.DisposeStopProof(source, f.BeginNonce);
        }

        // Somebody else reads a newer time just while this one is read. That is no clock that goes back.
        using (var f = new RunFixture(new OwnerProofProvider()))
        {
            f.Hold = "BEGIN";
            f.Activate(requireActive: false);
            var source = OwnerIdentity(f);
            var manifest = BuildOwnerEvidence(f).Manifest;
            System.Threading.Tasks.Task other = null;
            f.ReadTimeOverride = () =>
            {
                f.ReadTimeOverride = null;
                var sample = f.CurrentTime;
                f.Now++;
                other = System.Threading.Tasks.Task.Run(() => f.Run.ObserveOffer(Offer(f.Now)));
                other.Wait(200); // It has to wait for its turn now.
                return sample;
            };
            Check(f.Run.ReceiveStopProofEvidence(source, manifest) && other.Wait(5000), "a manifest is taken while another thread moves the clock on");
            f.Release();
            Check(f.Run.ReadStopProof(source, f.BeginNonce).HasValue, "and BEGUN has it");
            f.Run.Stop();
            f.Run.DisposeStopProof(source, f.BeginNonce);
        }

        foreach (var stopFirst in new[] { false, true })
        {
            using (var f = new RunFixture(new OwnerProofProvider()))
            {
                if (!stopFirst)
                {
                    Foreground.TryEncode(Foreground.Kind.Begun, new string('e', 32), null, out var wrong);
                    f.ReplyOverride["BEGIN"] = wrong;
                }
                f.Hold = "BEGIN";
                f.Activate(requireActive: false);
                var source = OwnerIdentity(f);
                var frames = BuildOwnerEvidence(f);
                Check(f.Run.ReceiveStopProofEvidence(source, frames.Manifest), "pending manifest captured before the BEGIN result");
                if (stopFirst) f.Run.Stop();
                f.Release();
                Check(!f.Run.ReadStopProof(source, f.BeginNonce).HasValue && !f.Run.ReadNativeDeadlines().HasValue
                    && !f.Run.ReceiveStopProofEvidence(source, frames.Manifest),
                    "Stop before BEGUN or a mismatched BEGUN discards the pending manifest");
            }
        }
    }

    private static void RunOwnedProofOrdering()
    {
        foreach (var settlementFirst in new[] { false, true })
        {
            using (var f = new RunFixture(new OwnerProofProvider()))
            {
                f.Activate();
                var source = OwnerIdentity(f);
                var begin = f.BeginNonce;
                var frames = BuildOwnerEvidence(f);
                Check(f.Run.ReceiveStopProofEvidence(source, frames.Manifest)
                    && !f.Run.ReceiveStopProofEvidence(source, frames.Stop)
                    && !f.Run.RecordSignedStop(source.Run, f.Now + 2000) && f.Run.ReadNativeDeadlines().HasValue,
                    "media proof waits for local revoke, and the injected path rejects nonce-only receipts");
                if (settlementFirst)
                {
                    Foreground.TryEncode(Foreground.Kind.Stop, new string('d', 32), null, out var stop);
                    Check(f.Run.ReceiveStop(source.Attempt, source.Connection, stop), "exact foreground Stop starts media revocation");
                }
                else f.Run.Stop();
                f.Drive();
                Check(f.Finished == 1 && f.Count("DRAIN") == 1 && !f.Run.StopDrained
                    && !f.Run.ReadStopProof(source, begin).Value.LocalSettlementObserved,
                    "legacy foreground drain and owner completion leave the media observation independent");
                if (settlementFirst)
                    Check(f.Run.RecordStopProofSettlement(source, begin, f.CurrentTime, MediaSettled), "trusted settlement can finish first");

                Check(f.Run.ReceiveStopProofEvidence(source, frames.Stop) && f.Run.ReceiveStopProofEvidence(source, frames.Ended),
                    "matching signed Stop and Ended can arrive after FinishStoppedAttempt");
                var snapshot = WaitForOwnerProof(f, source, begin, state => state.SignedTerminal.HasValue);
                if (!settlementFirst)
                {
                    Check(snapshot.StopNoticeRecorded && !snapshot.Confirmed && !f.Run.StopDrained,
                        "a signed terminal receipt cannot stand in for native settlement");
                    Check(f.Run.RecordStopProofSettlement(source, begin, f.CurrentTime, MediaSettled), "trusted settlement can finish last");
                }
                Check(f.Run.ReadStopProof(source, begin).Value.Confirmed && f.Run.StopReceipt && f.Run.StopDrained,
                    "only timely settlement and the two signed receipts confirm cleanup");
                Check(!f.Run.RecordStopProofSettlement(source, begin, f.CurrentTime, MediaSettled)
                    && f.Run.DisposeStopProof(source, begin) && !f.Run.ReadStopProof(source, begin).HasValue,
                    "settlement is one-shot and disposal discards the observation");
            }
        }

        using (var f = new RunFixture(new OwnerProofProvider()))
        {
            f.Activate();
            var source = OwnerIdentity(f);
            var begin = f.BeginNonce;
            var frames = BuildOwnerEvidence(f);
            Check(f.Run.ReceiveStopProofEvidence(source, frames.Manifest), "manifest retained for an observation with missing Stop");
            f.Run.Stop();
            Check(f.Run.RecordStopProofSettlement(source, begin, f.CurrentTime, MediaSettled)
                && f.Run.ReceiveStopProofEvidence(source, frames.Ended), "trusted settlement and signed Ended can be recorded without Stop");
            var result = WaitForOwnerProof(f, source, begin, state => state.SignedTerminal.HasValue);
            Check(!result.Confirmed && !result.StopNoticeRecorded && !f.Run.StopReceipt && !f.Run.StopDrained
                && !f.Run.ReceiveStopProofEvidence(source, frames.Stop), "missing or reordered Stop never upgrades a terminal result");
            f.Run.DisposeStopProof(source, begin);
        }
    }

    private static void RunProofOwnerCutoff()
    {
        var provider = new OwnerProofProvider();
        using (var f = new RunFixture(provider))
        {
            f.Activate();
            var source = OwnerIdentity(f);
            var begin = f.BeginNonce;
            var signedUntil = f.Unix + 2000;
            var frames = BuildOwnerEvidence(f, signedUntil: signedUntil);
            var ownerReadHit = false;
            AtReservationClockRead(f, provider, sample =>
            {
                Volatile.Write(ref ownerReadHit, true);
                return new FronteraTunnelRunTime(sample.Elapsed, signedUntil);
            });
            Check(f.Run.ReceiveStopProofEvidence(source, frames.Manifest), "record manifest before testing the exact signed UTC cutoff");
            f.Run.Stop();
            Check(f.Run.ReceiveStopProofEvidence(source, frames.Stop), "queue Stop before either cutoff");
            var result = WaitForOwnerProof(f, source, begin, state => state.Uncertain);
            Check(Volatile.Read(ref ownerReadHit) && f.Unix < signedUntil && !result.StopNoticeRecorded && !f.Run.StopReceipt,
                "only the owner clock read reaches the exclusive signed UTC cutoff and rejects reservation");
            f.Run.DisposeStopProof(source, begin);
        }
    }

    private static void RunProofReservationClockRollback()
    {
        foreach (var delta in new[] { (Elapsed: 0L, Unix: 1L, Label: "UTC"), (Elapsed: 1L, Unix: 0L, Label: "elapsed") })
        {
            var provider = new OwnerProofProvider();
            using (var entered = new ManualResetEventSlim())
            using (var release = new ManualResetEventSlim())
            using (var callbackReturned = new ManualResetEventSlim())
            using (var f = new RunFixture(provider))
            {
                f.Activate();
                var source = OwnerIdentity(f);
                var begin = f.BeginNonce;
                var signedUntil = f.Unix + 2000;
                var frames = BuildOwnerEvidence(f, signedUntil: signedUntil);
                var ownerReadHit = false;
                AtReservationClockRead(f, provider, sample =>
                {
                    Volatile.Write(ref ownerReadHit, true);
                    return new FronteraTunnelRunTime(sample.Elapsed + delta.Elapsed, sample.Unix + delta.Unix);
                }, callbackReturned.Set, () =>
                {
                    entered.Set(); // The clock is read under the run's lock, so everything else arrives before that.
                    if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException();
                });
                Check(f.Run.ReceiveStopProofEvidence(source, frames.Manifest),
                    "record manifest before testing reservation " + delta.Label + " rollback");
                f.Run.Stop();
                Check(f.Run.ReceiveStopProofEvidence(source, frames.Stop) && entered.Wait(TimeSpan.FromSeconds(3)),
                    "signed Stop is being verified for " + delta.Label + " rollback");
                try
                {
                    Check(f.Run.ReceiveStopProofEvidence(source, frames.Ended)
                        && f.Run.RecordStopProofSettlement(source, begin, f.CurrentTime, MediaSettled),
                        "valid ENDED and timely settlement arrive before the rollback settles");
                }
                finally { release.Set(); }
                Check(callbackReturned.Wait(TimeSpan.FromSeconds(3)), "worker resumes after the owner reservation read");
                var result = WaitForOwnerProof(f, source, begin, state => state.Uncertain || state.Confirmed);
                Check(Volatile.Read(ref ownerReadHit) && f.Unix + delta.Unix < signedUntil && result.Uncertain
                    && !result.Confirmed && !result.StopNoticeRecorded && !result.TimelyDrain
                    && !result.SignedTerminal.HasValue && !f.Run.StopReceipt && !f.Run.StopDrained,
                    "post-reservation " + delta.Label + " rollback without owner refresh stays uncertain without confirmation or Stop receipt");
                f.Run.DisposeStopProof(source, begin);
            }
        }
    }

    private static void RunBlockedVerificationUntilHardCutoff()
    {
        var provider = new OwnerProofProvider();
        using (var entered = new ManualResetEventSlim())
        using (var release = new ManualResetEventSlim())
        using (var f = new RunFixture(provider))
        {
            f.HardDuration = 13_000;
            f.Activate();
            var source = OwnerIdentity(f);
            var begin = f.BeginNonce;
            Check(f.Grant(source.Run), "hard cutoff fixture receives its first transport grant");
            for (var step = 0; step < 11; ++step)
            {
                f.Advance(1000);
                f.Drive();
                Check(f.Grant(source.Run), "keep the proof fixture active until near the original hard cutoff");
            }
            var frames = BuildOwnerEvidence(f, signedUntil: Int("now") + f.HardElapsed);
            provider.OnStop = () =>
            {
                entered.Set();
                if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException();
            };
            Check(f.Run.ReceiveStopProofEvidence(source, frames.Manifest), "hard cutoff fixture owns the prepared manifest");
            f.Run.Stop();
            try
            {
                Check(f.Run.ReceiveStopProofEvidence(source, frames.Stop) && entered.Wait(TimeSpan.FromSeconds(3)),
                    "trusted verifier can be in flight before the hard cutoff");
                f.Drive();
                Check(f.Finished == 1 && f.Run.RecordStopProofSettlement(source, begin, f.CurrentTime, MediaSettled),
                    "local cleanup and trusted settlement do not wait for signature verification");
                f.Advance(f.HardElapsed - f.Now);
                release.Set();
                var result = WaitForOwnerProof(f, source, begin, state => state.Uncertain);
                Check(result.LocalSettlementObserved && !result.StopNoticeRecorded && !result.Confirmed && !f.Run.StopReceipt,
                    "signature verification finishing at the hard cutoff cannot confirm cleanup");
                f.Run.DisposeStopProof(source, begin);
            }
            finally { release.Set(); }
        }
    }

    private static void RunBlockedProofReplacement()
    {
        var provider = new OwnerProofProvider();
        using (var entered = new ManualResetEventSlim())
        using (var release = new ManualResetEventSlim())
        using (var callbackReturned = new ManualResetEventSlim())
        using (var f = new RunFixture(provider))
        {
            f.Activate();
            var original = OwnerIdentity(f);
            var begin = f.BeginNonce;
            Check(f.Grant(original.Run), "original run receives its first transport grant");
            for (var step = 0; step < 9; ++step)
            {
                f.Advance(1000);
                f.Drive();
                Check(f.Grant(original.Run), "keep the original run active until near its next broker poll");
            }
            var cutoff = f.CurrentTime;
            var frames = BuildOwnerEvidence(f, signedUntil: cutoff.Unix + 2999);
            AtReservationClockRead(f, provider, _ =>
            {
                entered.Set();
                if (!release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException();
                return f.CurrentTime;
            }, callbackReturned.Set);
            Check(f.Run.ReceiveStopProofEvidence(original, frames.Manifest), "original attempt owns its manifest");
            f.Run.Stop();
            Check(f.Run.ReceiveStopProofEvidence(original, frames.Stop) && entered.Wait(TimeSpan.FromSeconds(3)),
                "signed verification can pause at the owner handoff");
            try
            {
                f.Drive();
                Check(f.Finished == 1 && f.Count("DRAIN") == 1 && !f.Run.ReadNativeDeadlines().HasValue,
                    "blocked proof does not delay local cleanup or keep capture authorized");
                f.NextAttempt(reuseForegroundNonces: true);
                f.Advance(1000);
                f.Activate();
                var replacement = OwnerIdentity(f);
                Check(replacement.Run == original.Run && f.BeginNonce == begin && replacement.Connection != original.Connection
                    && replacement.Attempt != original.Attempt && !f.Run.ReadStopProof(original, begin).HasValue
                    && !f.Run.ReceiveStopProofEvidence(original, frames.Ended)
                    && !f.Run.RecordStopProofSettlement(original, begin, f.CurrentTime, MediaSettled)
                    && !f.Run.DisposeStopProof(original, begin), "replacement with identical nonces rejects old proof, settlement and disposal");
                release.Set();
                Check(callbackReturned.Wait(TimeSpan.FromSeconds(3)) && f.Now < cutoff.Elapsed + 2999
                    && f.Run.ReadStopProof(replacement, begin).HasValue && f.Run.ReadNativeDeadlines().HasValue
                    && !f.Run.StopReceipt && !f.Run.StopDrained,
                    "the old observer cannot reserve or revoke the replacement even before the original cutoff");
                f.Run.Stop();
                f.Run.DisposeStopProof(replacement, begin);
            }
            finally { release.Set(); }
        }
    }

    private static FronteraStopProofIdentity OwnerIdentity(RunFixture f)
        => new FronteraStopProofIdentity(f.Generation, f.AttemptId, f.PrepareNonce, f.ConnectionId);

    private static FronteraStopResultSnapshot WaitForOwnerProof(RunFixture f, FronteraStopProofIdentity source, string begin,
        Func<FronteraStopResultSnapshot, bool> ready)
    {
        FronteraStopResultSnapshot? result = null;
        Check(SpinWait.SpinUntil(() => (result = f.Run.ReadStopProof(source, begin)).HasValue && ready(result.Value), 3000),
            "serialized signed evidence reaches the expected observation");
        return result.Value;
    }

    // The manifest and Stop checks sample the worker clock before the separate owner reservation.
    private static void AtReservationClockRead(RunFixture f, OwnerProofProvider provider,
        Func<FronteraTunnelRunTime, FronteraTunnelRunTime> read, Action callbackReturned = null, Action before = null)
    {
        provider.OnStop = () =>
        {
            before?.Invoke();
            var worker = Thread.CurrentThread.ManagedThreadId;
            int reads = 0;
            f.ReadTimeOverride = () =>
            {
                var sample = f.CurrentTime;
                if (worker != Thread.CurrentThread.ManagedThreadId) return sample;
                if (++reads == 4) return read(sample);
                if (reads == 5) callbackReturned?.Invoke();
                return sample;
            };
        };
    }

    private static (FronteraStopEvidenceFrame Manifest, FronteraStopEvidenceFrame Stop, FronteraStopEvidenceFrame Ended)
        BuildOwnerEvidence(RunFixture f, long? signedUntil = null, string begin = null, bool console = false)
    {
        byte[] Encode(object payload) => Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(payload));
        string Key(byte fill) => Wire.Base64Url(Enumerable.Repeat(fill, 32).ToArray());
        FronteraStopEvidenceFrame Frame(string kind, byte[] body)
        {
            var envelope = Encode(Object("body", Wire.Base64Url(body), "signature", Wire.Base64Url(OwnerProofProvider.TestSignature(body))));
            var line = $"FRONTERA-MEDIA-2 EVIDENCE {f.AttemptId} {f.PrepareNonce} {begin ?? f.BeginNonce} {kind} {Wire.Base64Url(envelope)}\n";
            Check(FronteraStopEvidenceFrame.TryDecode(Encoding.ASCII.GetBytes(line), out var frame), "synthetic Stop evidence has the exact wire shape");
            return frame;
        }

        var fields = Object("type", "frontera-manifest-v2", "sid", Text("session"), "binding", f.Binding, "purpose", "staff",
            "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "viewerKx", Key(209), "hostKx", Text("kx"),
            "viewerSign", Key(214), "hostSign", Text("sign"), "hardExpiryMs", Int("now") + f.HardElapsed);
        if (console) fields["payload"] = Payload;
        var manifest = Encode(fields);
        var digest = Wire.Base64Url(Proof.Hash(manifest));
        if (console)
        {
            var pair = DirectPair(digest, f.Unix, f.Unix, Key(214), deadline: signedUntil);
            FronteraStopEvidenceFrame Direct(FronteraStopEvidenceKind kind, string value)
                => FronteraStopEvidenceFrame.FromPeer(f.AttemptId, f.PrepareNonce, begin ?? f.BeginNonce, kind, value);
            return (Frame("MANIFEST", manifest), Direct(FronteraStopEvidenceKind.Stop, pair.Stop), Direct(FronteraStopEvidenceKind.Ended, pair.Ended));
        }
        return (Frame("MANIFEST", manifest), Frame("STOP", Encode(Object("type", "frontera-stop-v2", "digest", digest,
            "challenge", Key(220), "deadlineMs", signedUntil ?? f.Unix + 2000))),
            Frame("ENDED", Encode(Object("type", "frontera-ended-v2", "digest", digest, "confirmed", true,
                "reason", "stop_confirmed", "endedMs", f.Unix))));
    }

    private sealed class OwnerProofProvider : IFronteraStopSignatureVerifier
    {
        internal Action OnStop;

        internal static byte[] TestSignature(byte[] body)
        {
            var hash = Proof.Hash(body);
            return hash.Concat(hash).ToArray();
        }

        public bool VerifyEd25519(byte[] key, byte[] body, byte[] signature)
        {
            if (Encoding.UTF8.GetString(body).Contains("\"type\":\"frontera-stop-v2\"")) OnStop?.Invoke();
            if (body.Length >= 6 && Encoding.ASCII.GetString(body, 0, 4) == "FC03")
                return signature.SequenceEqual(TestSignature(key.Concat(body).ToArray()));
            return Wire.Base64Url(key) == Text("authority") && signature.SequenceEqual(TestSignature(body));
        }
    }
}
