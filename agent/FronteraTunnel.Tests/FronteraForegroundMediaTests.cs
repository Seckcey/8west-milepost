using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;
using EightWest.FronteraLocal;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Wire = EightWest.Agent.FronteraTunnelWire;

internal static partial class Program
{
    private static void RunForegroundMediaBridgeTests()
    {
        RunForegroundMediaBridgeTestsAsync().GetAwaiter().GetResult();
    }

    private static async Task RunForegroundMediaBridgeTestsAsync()
    {
        await TestMediaHappyPathOrderedPumpAndChangedDeadlinesAsync().ConfigureAwait(false);
        await TestMediaOwnerCommitPausedAsync().ConfigureAwait(false);
        await TestMediaCrossedRevokeCheckCancellationAndStopAsync().ConfigureAwait(false);
        await TestStopDuringLiveWriteAsync().ConfigureAwait(false);
        await TestMediaDelayedEndAfterAckAndObservationBudgetsAsync().ConfigureAwait(false);
        await TestMediaBadAndMissingSettledAsync().ConfigureAwait(false);
        await TestMediaStaleEpochAndScopedCallbacksAsync().ConfigureAwait(false);
        await TestMediaExpiredVisibilityGrantAndQpcUtcJumpsAsync().ConfigureAwait(false);
        await TestMediaClosedPeerAndAmbiguousWriteAsync().ConfigureAwait(false);
        await TestMediaProviderMarkerAbsentAndLegacyAsync().ConfigureAwait(false);
        await TestMediaBarrierCommitPumpAndTerminalHardeningAsync().ConfigureAwait(false);
        await TestInstalledConsoleLockCleanupAsync().ConfigureAwait(false);
        await TestMediaPipeSettleAndInstalledWorkerLifecycleAsync().ConfigureAwait(false);
    }

    private static async Task TestMediaHappyPathOrderedPumpAndChangedDeadlinesAsync()
    {
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);

            Check(!string.IsNullOrEmpty(f.Media.PrepareNonce) && f.Media.PrepareNonce == f.PrepareNonce,
                "bridge captures exact PREPARE nonce at outbound PREPARE");
            Check(f.Media.RetainedStageUntil.HasValue && f.Media.RetainedStageUntil.Value > f.Now,
                "bridge retains original staging Until");
            Check(f.ReceivedStages.Count == 1, "single canonical STAGE frame sent with BEGIN");
            Check(f.StageCombinedWithBegin, "STAGE and BEGIN written together in a single pipe write");

            // Owner commit publishes ACTIVE then issues one pregrant ACTIVE.
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);
            Check(f.Media.Channel.ActivePublished, "committed owner explicitly published ACTIVE");
            Check(f.ReceivedActives[0].EndsWith(" 0 0 0", StringComparison.Ordinal),
                "first ACTIVE is one pregrant ACTIVE with zero grant triple");

            // Send GRANT #1 -> ReceiveTransportGrant -> granted ACTIVE (seq=1) with resampled QPC.
            f.QpcTicks += 2_000_000L; // +200ms QPC
            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            await f.WaitForActiveCountAsync(2).ConfigureAwait(false);
            Check(f.Run.CanUseMedia(f.PrepareNonce, 1) && f.ReceivedActives[1].Contains(" 15200 ")
                && f.ReceivedActives[1].Contains(" 0 1 "),
                "GRANT #1 commits via ReceiveTransportGrant and writes granted ACTIVE with resampled QPC");

            // Stale seq #1 and gap seq #3 must be ignored without writing ACTIVE or revoking grant #1.
            var activesBeforeStale = f.ReceivedActives.Count;
            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            f.SendGrant(3, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);

            // Follow with valid GRANT #2 -> strictly ordered granted ACTIVE (seq=2), confirming stale #1 and gap #3 produced no ACTIVE.
            f.Advance(100);
            f.QpcTicks += 1_000_000L; // +100ms QPC
            f.SendGrant(2, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            await f.WaitForActiveCountAsync(activesBeforeStale + 1).ConfigureAwait(false);
            Check(f.ReceivedActives.Count == activesBeforeStale + 1
                && f.ReceivedActives[activesBeforeStale].Contains(" 0 2 ")
                && f.Run.CanUseMedia(f.PrepareNonce, 2),
                "stale and gap grants produce zero ACTIVE frames while next exact GRANT #2 advances cleanly");

            // CHECK updates VisibleUntil -> pump sends updated ACTIVE with refreshed QPC and grant seq 2.
            var activesBeforeCheck = f.ReceivedActives.Count;
            f.Advance(900);
            f.QpcTicks += 9_000_000L;
            await f.DriveAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(activesBeforeCheck + 1).ConfigureAwait(false);
            Check(f.ReceivedActives[activesBeforeCheck].Contains(" 0 2 ")
                && f.ReceivedActives[activesBeforeCheck].Contains(" 16200 "),
                "changed VisibleUntil triggers updated ACTIVE with resampled QPC");

            // Helper STOP -> ReceiveStop + WakeScheduler -> STOP_ACK -> EVIDENCE STOP + SETTLED + EVIDENCE ENDED -> confirmed.
            var wakesBeforeStop = f.WakeCount;
            f.SendHelperStop();
            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            Check(f.WakeCount > wakesBeforeStop && f.Media.LiveDisabled, "helper STOP wake and live-disable latch");
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForStopAckCountAsync(1).ConfigureAwait(false);
            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendSettled(true, true, true);
            f.SendRaw(evidence.Ended);
            await f.WaitAsync(cleanup, "happy cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "happy observation").ConfigureAwait(false);

            Check(f.LastDrainResult.Confirmed, "local drain returns exact confirmed SETTLED flags");
            Check(f.Media.FinalStopProof.HasValue && f.Media.FinalStopProof.Value.Confirmed
                && f.Media.FinalStopProof.Value.StopNoticeRecorded && f.Media.FinalStopProof.Value.TimelyDrain
                && f.Media.FinalStopProof.Value.SignedTerminal == FronteraStopOutcome.Confirmed,
                "final stop proof captures confirmed signed terminal and timely local settlement");
            Check(!f.Media.Channel.Alive && !f.Run.IsHoldingStopProof && !f.ReadProof().HasValue,
                "pipe closes and stop proof disposes cleanly only after settlement");
            f.CheckNoFaults();
        }
    }

    private static async Task TestMediaOwnerCommitPausedAsync()
    {
        // 1. Owner commit paused after BEGUN wire arrives: no PublishActive, no pregrant ACTIVE, no GRANT processing until commit.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            f.PauseBeforeBeginCommit = Completion<bool>();
            await f.DriveAsync().ConfigureAwait(false);
            f.Advance(1000);
            var activateTask = f.DriveAsync();
            await f.WaitAsync(f.BeginWireReturned.Task, "BEGUN wire returned before owner commit").ConfigureAwait(false);

            Check(!f.Run.ReadNativeDeadlines().HasValue && !f.Media.Channel.ActivePublished && f.SnapshotActiveCount() == 0,
                "BEGUN wire alone never publishes ACTIVE or emits pregrant ACTIVE while owner commit is paused");

            // Send GRANT #1 while owner commit is paused -> must remain blocked until commit confirms!
            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            await f.WaitForInboundDrainedAsync("early GRANT consumed while commit paused").ConfigureAwait(false);
            await f.WaitForConditionAsync(() => f.Media.PendingGrantCount == 1 && !f.Media.IsPumpRunning,
                "queued GRANT waiting for owner commit").ConfigureAwait(false);
            Check(!f.Media.Channel.ActivePublished && f.SnapshotActiveCount() == 0 && !f.Run.CanUseMedia(f.PrepareNonce, 1),
                "queued GRANT never publishes ACTIVE or commits transport before owner confirms BEGUN");

            // Release owner commit -> PublishActive, then ONE pregrant ACTIVE, then GRANT #1 ACTIVE!
            f.PauseBeforeBeginCommit.TrySetResult(true);
            await f.WaitAsync(activateTask, "resumed owner commit").ConfigureAwait(false);
            await f.WaitForActiveCountAsync(2).ConfigureAwait(false);

            var actives = f.SnapshotActives();
            Check(f.Media.Channel.ActivePublished
                && actives[0].EndsWith(" 0 0 0", StringComparison.Ordinal)
                && actives[1].Contains(" 0 1 ")
                && f.Run.CanUseMedia(f.PrepareNonce, 1),
                "after owner commit resumes, pump publishes ACTIVE, sends pregrant ACTIVE, then processes queued GRANT #1");
            f.CheckNoFaults();
        }

        // 2a. Stop while owner commit is paused -> wait for matching REVOKE, send exact SETTLED -> zero ACTIVE before/after, no promotion.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            f.PauseBeforeBeginCommit = Completion<bool>();
            await f.DriveAsync().ConfigureAwait(false);
            f.Advance(1000);
            var activateTask = f.DriveAsync();
            await f.WaitAsync(f.BeginWireReturned.Task, "BEGUN wire returned before pause stop").ConfigureAwait(false);

            f.Run.Stop();
            f.PauseBeforeBeginCommit.TrySetResult(true);
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            var expectedRevoke = FronteraMediaProtocol.Prefix + " REVOKE " + f.AttemptId + " " + f.PrepareNonce + " " + f.BeginNonce;
            Check(f.SnapshotRevokes()[0] == expectedRevoke
                && !f.Media.Channel.ActivePublished && f.SnapshotActiveCount() == 0 && !f.Run.ReadNativeDeadlines().HasValue,
                "matching REVOKE emitted with zero ACTIVE before settlement on stopped paused commit");

            f.SendSettled(true, true, true);
            await f.WaitAsync(activateTask, "stopped paused commit").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "stopped paused commit observation").ConfigureAwait(false);
            Check(f.LastDrainResult.Confirmed
                && !f.Media.Channel.ActivePublished && f.SnapshotActiveCount() == 0
                && !f.Run.ReadNativeDeadlines().HasValue && !f.ReadProof().HasValue && !f.Media.StopProofConfirmed,
                "Stop while owner commit is paused prevents PublishActive, writes zero ACTIVE before/after, and never promotes");
            f.CheckNoFaults();
        }

        // 2b. Stop while owner commit is paused -> deliberately advance & notify local cutoff -> unconfirmed, zero ACTIVE, no promotion.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            f.PauseBeforeBeginCommit = Completion<bool>();
            await f.DriveAsync().ConfigureAwait(false);
            f.Advance(1000);
            var activateTask = f.DriveAsync();
            await f.WaitAsync(f.BeginWireReturned.Task, "BEGUN wire returned before pause stop cutoff").ConfigureAwait(false);

            f.Run.Stop();
            f.PauseBeforeBeginCommit.TrySetResult(true);
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            await f.WaitForConditionAsync(() => f.Media.LocalDrainEntered, "local drain entered on stopped paused commit").ConfigureAwait(false);
            Check(!f.Media.Channel.ActivePublished && f.SnapshotActiveCount() == 0,
                "zero ACTIVE before local cutoff on stopped paused commit");

            f.Advance(FronteraForegroundMedia.LocalDrainMilliseconds);
            f.Media.NotifyClockChanged();
            await f.WaitAsync(activateTask, "stopped paused commit local cutoff").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "stopped paused commit cutoff observation").ConfigureAwait(false);
            Check(!f.LastDrainResult.Confirmed
                && !f.Media.Channel.ActivePublished && f.SnapshotActiveCount() == 0
                && !f.Run.ReadNativeDeadlines().HasValue && !f.ReadProof().HasValue && !f.Media.StopProofConfirmed,
                "stopped paused commit hitting local cutoff stays unconfirmed with zero ACTIVE before/after and no promotion");
            f.CheckNoFaults();
        }
    }

    private static async Task TestMediaCrossedRevokeCheckCancellationAndStopAsync()
    {
        // 1. Revoke while CHECK is in flight: RevokeAsync latches synchronously BEFORE CHECK cancellation runs,
        //    so CancelExchange preserves the authenticated pipe and signed proof still confirms!
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.HoldNextCheck = true;
            f.Advance(1000);
            var checkStep = f.Run.StepAsync();
            await f.WaitAsync(f.CheckHeld.Task, "CHECK in flight").ConfigureAwait(false);

            // Trigger service Stop while CHECK is pending -> flushes RevokeAsync BEFORE cancelling run.Cancellation!
            f.Run.Stop();
            await f.WaitAsync(checkStep, "CHECK settled by revoke").ConfigureAwait(false);
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            Check(f.Media.Channel.Alive && f.Media.Channel.LiveDisabled,
                "REVOKE before CHECK cancellation preserves authenticated pipe for proof observation");

            var cleanup = f.StartCleanupStepsAsync();
            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendSettled(true, true, true);
            f.SendRaw(evidence.Ended);
            await f.WaitAsync(cleanup, "post-revoke-vs-check cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "post-revoke-vs-check observation").ConfigureAwait(false);
            Check(f.LastDrainResult.Confirmed && f.Media.StopProofConfirmed,
                "proof collected over pipe preserved across REVOKE/CHECK cancellation confirms cleanup");
        }

        // 2. Crossed service REVOKE and helper STOP: STOP crosses REVOKE in flight, proof reader stays alive!
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.Run.Stop();
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);

            // Helper simultaneously sends STOP followed by EVIDENCE STOP, SETTLED, EVIDENCE ENDED.
            var evidence = f.BuildEvidence();
            f.SendRaw(ConcatBytes(
                EncodeForeground(Foreground.Kind.Stop, new string('9', 32)),
                evidence.Stop,
                EncodeSettled(f.MediaScope, true, true, true),
                evidence.Ended));

            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForStopAckCountAsync(1).ConfigureAwait(false);
            await f.WaitAsync(cleanup, "crossed revoke+stop cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "crossed revoke+stop observation").ConfigureAwait(false);
            Check(f.LastDrainResult.Confirmed && f.Media.StopProofConfirmed,
                "crossed service REVOKE and helper STOP retains proof reader, orders STOP before terminal media, and confirms");
            f.CheckNoFaults();
        }

        // 3. Crossed REVOKE and helper STOP when Run.ReceiveStop returns false (peer already dropped): proof reader STILL retained!
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.Run.Stop();
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            f.Visible = false;
            f.DropReadPeer = true; // Forces Run.ReceiveStop to return false!

            var evidence = f.BuildEvidence();
            f.SendRaw(ConcatBytes(
                EncodeForeground(Foreground.Kind.Stop, new string('8', 32)),
                evidence.Stop,
                EncodeSettled(f.MediaScope, true, true, true),
                evidence.Ended));

            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitAsync(cleanup, "crossed unaccepted stop cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "crossed unaccepted stop observation").ConfigureAwait(false);
            Check(f.LastDrainResult.Confirmed && f.Media.StopProofConfirmed,
                "proof reader stays alive across crossed REVOKE/STOP even when Run.ReceiveStop returns false");
            f.CheckNoFaults();
        }

        // 4. Authenticated terminal media (EVIDENCE STOP + SETTLED + ENDED) arriving WITHOUT prior FRONTERA-TUNNEL-2 STOP:
        //    bridge latches scoped Run stop FIRST, then passes evidence/settlement so collector confirms!
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            var evidence = f.BuildEvidence();
            f.SendRaw(ConcatBytes(
                evidence.Stop,
                EncodeSettled(f.MediaScope, true, true, true),
                evidence.Ended));

            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitAsync(cleanup, "terminal-without-stop cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "terminal-without-stop observation").ConfigureAwait(false);
            Check(f.LastDrainResult.Confirmed && f.Media.StopProofConfirmed,
                "authenticated terminal media without prior STOP latches scoped Run stop before passing evidence");
        }
    }

    // A local STOP can cancel CHECK or ACTIVE after dispatch, with or without delivery.
    // Keep the writer pending until the owner has really canceled, independent of scheduling.
    private static async Task TestStopDuringLiveWriteAsync()
    {
        foreach (var active in new[] { false, true })
        foreach (var delivered in new[] { false, true })
        foreach (var outcome in new[] { "signed", "unsigned", "fault", "missing" })
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);
            var started = Completion<bool>();
            var pending = Completion<bool>();
            var writes = 0;
            f.Stream.OnWriteAsync = (bytes, ct) =>
            {
                if (Interlocked.Increment(ref writes) != 1) return Task.CompletedTask;
                var line = Encoding.ASCII.GetString(bytes);
                started.TrySetResult(line.Contains(active ? " ACTIVE " : " CHECK "));
                if (delivered) f.Stream.CompleteWrite(bytes);
                return pending.Task;
            };
            var check = Task.CompletedTask;
            if (active)
                f.SendGrant(1, f.Now - f.PrepareAt, f.Unix + 2800, 2800);
            else
            {
                f.HoldNextCheck = true;
                f.Advance(1000);
                check = f.Run.StepAsync();
            }

            try
            {
                Check(await f.WaitAsync(started.Task, "live write entered").ConfigureAwait(false), "expected live frame");
                f.SendHelperStop();
                await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
                await f.WaitForConditionAsync(() => f.Media.Channel.WriteAmbiguous, "live write canceled").ConfigureAwait(false);
                await f.WaitAsync(check, "CHECK cancellation").ConfigureAwait(false);
                var cleanup = f.StartCleanupStepsAsync();
                await f.WaitForConditionAsync(() => f.Media.LocalDrainEntered, "local drain starts").ConfigureAwait(false);
                Check(f.Media.Channel.Alive && f.Media.Channel.LiveDisabled && !f.Media.Channel.ActivePublished
                    && !f.Run.ReadNativeDeadlines().HasValue && !f.Media.Channel.PublishActive(f.MediaScope),
                    "after live cancellation only the scoped proof reader survives");
                if (outcome == "fault" || outcome == "missing")
                {
                    if (outcome == "fault") pending.SetException(new IOException("late write fault"));
                    else
                    {
                        pending.SetCanceled();
                        f.Advance(2500);
                        f.Media.NotifyClockChanged();
                    }
                    await f.WaitAsync(cleanup, "absent settlement").ConfigureAwait(false);
                    if (outcome == "fault") Check(!f.Media.Channel.Alive, "actual I/O fault closes proof reader");
                    f.Advance(9000);
                    f.Media.NotifyClockChanged();
                    await f.WaitAsync(f.Media.ObservationCompletion, "failed observation").ConfigureAwait(false);
                    Check(!f.LastDrainResult.Confirmed && !f.Media.StopProofConfirmed && !f.Media.Channel.Alive,
                        "neither a fault nor a missing settlement can confirm cleanup");
                    continue;
                }

                if (delivered) pending.SetResult(true);
                else pending.SetCanceled();
                var proof = f.BuildEvidence();
                if (outcome == "signed") f.SendRaw(proof.Stop);
                f.SendSettled(true, true, true);
                if (outcome == "signed") f.SendRaw(proof.Ended);
                await f.WaitAsync(cleanup, "local settlement").ConfigureAwait(false);
                Check(f.LastDrainResult.Confirmed, "local release arrives independently of signed confirmation");
                if (outcome == "unsigned")
                {
                    f.Advance(9000);
                    f.Media.NotifyClockChanged();
                }
                await f.WaitAsync(f.Media.ObservationCompletion, "bounded observation").ConfigureAwait(false);
                Check(f.Media.StopProofConfirmed == (outcome == "signed") && !f.Media.Channel.Alive
                    && f.Media.PipeSettled && !f.Run.IsHoldingHostCompletion && Volatile.Read(ref writes) == 1,
                    "signed result is truthful and no second write follows an uncertain dispatch");
                var oldConnection = f.ConnectionId;
                f.HoldNextCheck = false;
                f.NextAttempt();
                f.Advance(10_000);
                await f.ActivateAsync().ConfigureAwait(false);
                await f.WaitForActiveCountAsync(1).ConfigureAwait(false);
                Check(f.ConnectionId != oldConnection && f.Media.Channel.ActivePublished,
                    "next connection activates on the same Agent run");
                f.CheckNoFaults();
            }
            finally { pending.TrySetCanceled(); }
        }
    }

    private static async Task TestMediaDelayedEndAfterAckAndObservationBudgetsAsync()
    {
        // 1. Delayed ENDED within 3s confirmation window AFTER STOP_ACK and AFTER local DrainAsync returned (1,1,1).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.SendHelperStop();
            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForStopAckCountAsync(1).ConfigureAwait(false);

            f.Advance(200);
            f.SendSettled(true, true, true);
            await f.WaitAsync(cleanup, "local drain settles independently").ConfigureAwait(false);

            Check(f.LastDrainResult.Confirmed, "local drain finishes independently upon timely SETTLED");
            Check(f.Media.Channel.Alive && f.ReadProof().HasValue && f.Run.IsHoldingStopProof
                && !f.Media.ObservationCompletion.IsCompleted,
                "authenticated pipe, observer and proof stay alive after STOP_ACK and local drain until signed terminal");

            // Delayed signed STOP + ENDED arrives at +1500ms after ACK!
            f.Advance(1300);
            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendRaw(evidence.Ended);
            await f.WaitAsync(f.Media.ObservationCompletion, "delayed confirmed ENDED observation").ConfigureAwait(false);
            Check(f.Media.StopProofConfirmed && !f.Media.Channel.Alive && !f.ReadProof().HasValue && !f.Run.IsHoldingStopProof,
                "delayed ENDED after ACK confirms and then cleanly closes pipe and disposes proof");
            f.CheckNoFaults();
        }

        // 2. Delayed ENDED (Unconfirmed) arriving at +5000ms (past 3s confirm window, within 8s observation window).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.SendHelperStop();
            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForStopAckCountAsync(1).ConfigureAwait(false);
            f.Advance(200);
            var stopDeadlineUnix = f.Unix + 2000;
            var stopEvidence = f.BuildEvidence(confirmed: true, signedUntil: stopDeadlineUnix);
            f.SendRaw(stopEvidence.Stop);
            f.SendSettled(true, true, true);
            await f.WaitAsync(cleanup, "local drain before delayed unconfirmed END").ConfigureAwait(false);
            await f.WaitForConditionAsync(() => f.ReadProof()?.StopNoticeRecorded == true,
                "STOP notice recorded before advancing past 3s").ConfigureAwait(false);

            f.Advance(4800); // +5000ms since stop (past 3s, within 8s)
            f.Media.NotifyClockChanged();
            await f.WaitForConditionAsync(() => f.Media.LastObservedElapsed >= f.Now,
                "observer evaluated clock past 3s cutoff").ConfigureAwait(false);
            Check(f.Media.Channel.Alive && !f.Media.ObservationCompletion.IsCompleted,
                "observer stays alive past 3s confirmation cutoff until signed terminal or 8s cutoff");

            var unconfirmed = f.BuildEvidence(confirmed: false, signedUntil: stopDeadlineUnix, endedUnix: stopDeadlineUnix);
            f.SendRaw(unconfirmed.Ended);
            await f.WaitAsync(f.Media.ObservationCompletion, "delayed unconfirmed ENDED observation").ConfigureAwait(false);
            Check(f.Media.FinalStopProof.HasValue && !f.Media.StopProofConfirmed
                && f.Media.FinalStopProof.Value.SignedTerminal == FronteraStopOutcome.Unconfirmed
                && f.Media.FinalStopProof.Value.Uncertain && !f.Media.Channel.Alive,
                "delayed signed Unconfirmed ENDED within 8s terminates observation honestly");
            f.CheckNoFaults();
        }

        // 3. Missing ENDED times out at exact original 8s cutoff (stays alive at 7999ms, exits at 8000ms).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.Run.Stop();
            var cleanup = f.StartCleanupStepsAsync();
            f.Advance(100);
            f.SendSettled(true, true, true);
            await f.WaitAsync(cleanup, "local drain before 8s timeout").ConfigureAwait(false);

            f.Advance(7899); // +7999ms since stop
            f.Media.NotifyClockChanged();
            await f.WaitForConditionAsync(() => f.Media.LastObservedElapsed >= f.Now,
                "observer evaluated 1ms before 8s cutoff").ConfigureAwait(false);
            Check(f.Media.Channel.Alive && !f.Media.ObservationCompletion.IsCompleted && f.Run.IsHoldingStopProof,
                "observer remains alive one millisecond before 8s cutoff");

            f.Advance(1); // +8000ms since stop
            f.Media.NotifyClockChanged();
            await f.WaitAsync(f.Media.ObservationCompletion, "8s observation cutoff").ConfigureAwait(false);
            Check(!f.Media.StopProofConfirmed && !f.Media.Channel.Alive && !f.ReadProof().HasValue && !f.Run.IsHoldingStopProof,
                "observer closes pipe and disposes proof at exact 8s cutoff");
            f.CheckNoFaults();
        }

        // 4. Observation and local drain clipped by Hard cutoff when Hard < stoppedAt + 8000 (and < stoppedAt + 2500).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()) { HardDuration = 13_000 })
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);
            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            await f.WaitForGrantActiveAsync(1).ConfigureAwait(false);

            for (var sec = 1; sec <= 11; sec++)
            {
                f.Advance(1000);
                await f.DriveAsync().ConfigureAwait(false);
                f.SendGrant(sec + 1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
                await f.WaitForGrantActiveAsync(sec + 1).ConfigureAwait(false);
            }
            var remainingToHard = f.HardElapsed - f.Now;
            Check(remainingToHard > 500 && remainingToHard < 2500, "fixture positioned inside hard-clipped stop window");

            f.Run.Stop();
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForConditionAsync(() => f.Media.LocalDrainEntered, "hard-clipped drain entered").ConfigureAwait(false);
            f.Advance(remainingToHard - 1);
            f.Media.NotifyClockChanged();
            await f.WaitForConditionAsync(() => f.Media.LastDrainObservedElapsed >= f.Now && f.Media.LastObservedElapsed >= f.Now,
                "drain and observer evaluated 1ms before hard cutoff").ConfigureAwait(false);
            Check(!cleanup.IsCompleted && !f.Media.ObservationCompletion.IsCompleted && f.Media.Channel.Alive,
                "hard-clipped local drain and observation remain open one millisecond before hard cutoff");

            f.Advance(1); // exact Hard cutoff!
            f.Media.NotifyClockChanged();
            await f.WaitAsync(cleanup, "hard-clipped local drain").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "hard-clipped observation").ConfigureAwait(false);
            Check(!f.LastDrainResult.Confirmed && !f.Media.StopProofConfirmed && !f.Media.Channel.Alive,
                "both local drain and 8s observation are clipped by immutable Hard cutoff");
            f.CheckNoFaults();
        }
    }

    private static async Task TestMediaBadAndMissingSettledAsync()
    {
        // 1. Bad/partial SETTLED (1 0 1) -> unconfirmed drain; second SETTLED (1 1 1) ignored (exact once!).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.SendHelperStop();
            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForStopAckCountAsync(1).ConfigureAwait(false);

            var evidence = f.BuildEvidence();
            f.SendSettled(true, false, true); // HeldInputsReleased == false!
            f.SendSettled(true, true, true);  // Duplicate upgrade attempt MUST be ignored!
            f.SendRaw(evidence.Stop);
            f.SendRaw(evidence.Ended);

            await f.WaitAsync(cleanup, "partial settled cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "partial settled observation").ConfigureAwait(false);
            Check(f.LastDrainResult.WorkSettled && !f.LastDrainResult.HeldInputsReleased && f.LastDrainResult.BuffersReturned
                && !f.LastDrainResult.Confirmed,
                "exact three flags from first SETTLED returned to local Drain result");
            Check(f.Media.FinalStopProof.HasValue && !f.Media.StopProofConfirmed
                && !f.Media.FinalStopProof.Value.TimelyDrain && f.Media.FinalStopProof.Value.Uncertain,
                "duplicate SETTLED cannot upgrade partial first SETTLED even with signed Confirmed ENDED");
            f.CheckNoFaults();
        }

        // 2. Missing SETTLED -> STOP_ACK + signed STOP + signed Confirmed ENDED NEVER confirm local drain!
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.SendHelperStop();
            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForStopAckCountAsync(1).ConfigureAwait(false);
            await f.WaitForConditionAsync(() => f.Media.LocalDrainEntered, "missing SETTLED drain entered").ConfigureAwait(false);

            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendRaw(evidence.Ended);
            await f.WaitForConditionAsync(() => f.ReadProof()?.SignedTerminal == FronteraStopOutcome.Confirmed,
                "signed STOP and ENDED verified before advancing to 2.5s cutoff").ConfigureAwait(false);

            // Advance to exact 2.5s local drain budget without sending SETTLED.
            f.Advance(2499);
            f.Media.NotifyClockChanged();
            await f.WaitForConditionAsync(() => f.Media.LastDrainObservedElapsed >= f.Now,
                "local drain evaluated 1ms before 2.5s cutoff").ConfigureAwait(false);
            Check(!cleanup.IsCompleted && f.Media.Channel.Alive,
                "local drain waits full 2.5s budget for SETTLED even after STOP_ACK and signed ENDED");

            f.Advance(1); // +2500ms exact local drain budget
            f.Media.NotifyClockChanged();
            await f.WaitAsync(cleanup, "missing SETTLED local drain timeout").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "missing SETTLED observation end").ConfigureAwait(false);
            Check(!f.LastDrainResult.Confirmed && !f.Media.StopProofConfirmed,
                "missing SETTLED never infers drain confirmation from STOP_ACK or signed ENDED");
            f.CheckNoFaults();
        }

        // 3. Late SETTLED arriving at exact +2500ms boundary -> rejected as untimely.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.Run.Stop();
            var cleanup = f.StartCleanupStepsAsync();
            f.Advance(2500);
            f.SendSettled(true, true, true);
            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendRaw(evidence.Ended);

            await f.WaitAsync(cleanup, "late SETTLED cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "late SETTLED observation").ConfigureAwait(false);
            Check(!f.LastDrainResult.Confirmed && !f.Media.StopProofConfirmed,
                "SETTLED at exact exclusive 2.5s cutoff stays unconfirmed");
        }
    }

    private static async Task TestMediaStaleEpochAndScopedCallbacksAsync()
    {
        // Validate FronteraForegroundEpochBinding bounds.
        using (var f1 = new MediaBridgeFixture(new OwnerProofProvider()))
        using (var f2 = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            var threwBadGen = false;
            try { _ = new FronteraForegroundEpochBinding(f1.Run, 0, () => f1.CurrentTime, new OwnerProofProvider(), () => { }); }
            catch (ArgumentOutOfRangeException) { threwBadGen = true; }
            Check(threwBadGen, "epoch binding rejects zero generation");

            await f1.ActivateAsync().ConfigureAwait(false);
            await f1.WaitForActiveCountAsync(1).ConfigureAwait(false);
            await f2.ActivateAsync().ConfigureAwait(false);
            await f2.WaitForActiveCountAsync(1).ConfigureAwait(false);

            // Stale generation / attempt / prepareNonce / connection callbacks against live f2 must do NOTHING!
            Check(!f2.Run.StopScoped(f2.Binding.Generation + 1, f2.AttemptId, f2.PrepareNonce, f2.ConnectionId)
                && !f2.Run.StopScoped(f2.Binding.Generation, new string('e', 32), f2.PrepareNonce, f2.ConnectionId)
                && !f2.Run.StopScoped(f2.Binding.Generation, f2.AttemptId, new string('e', 32), f2.ConnectionId)
                && !f2.Run.StopScoped(f2.Binding.Generation, f2.AttemptId, f2.PrepareNonce, new string('e', 32))
                && f2.Run.ReadNativeDeadlines().HasValue,
                "StopScoped rejects wrong generation, attempt, PREPARE nonce or connection without affecting live run");

            // Stop f1 and verify f1 delayed callbacks / write ambiguity never affect f2.
            f1.Stream.OnWriteAsync = (a, b) => Task.FromException(new IOException("late stale epoch fault"));
            f1.Run.Stop();
            var cleanup1 = f1.StartCleanupStepsAsync();
            f1.Advance(8000);
            f1.Media.NotifyClockChanged();
            await f1.WaitAsync(cleanup1, "stale epoch f1 drain").ConfigureAwait(false);
            await f1.WaitAsync(f1.Media.ObservationCompletion, "stale epoch f1 observation").ConfigureAwait(false);

            // f2 must still be completely unaffected and able to accept grants!
            f2.SendGrant(1, elapsedSincePrepare: f2.Now - f2.PrepareAt, untilUnix: f2.Unix + 2800, ttlMs: 2800);
            await f2.WaitForActiveCountAsync(2).ConfigureAwait(false);
            Check(f2.Run.CanUseMedia(f2.PrepareNonce, 1) && f2.Media.Channel.ActivePublished,
                "stale epoch teardown and write ambiguity never disturb a distinct live epoch");

            // Also verify same-Run successive attempts reject stale attempt/prepare/connection callbacks.
            f2.SendHelperStop();
            await f2.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup2 = f2.StartCleanupStepsAsync();
            await f2.WaitForStopAckCountAsync(1).ConfigureAwait(false);
            var ev2 = f2.BuildEvidence();
            f2.SendRaw(ev2.Stop);
            f2.SendSettled(true, true, true);
            f2.SendRaw(ev2.Ended);
            await f2.WaitAsync(cleanup2, "first attempt cleanup").ConfigureAwait(false);
            await f2.WaitAsync(f2.Media.ObservationCompletion, "first attempt observation").ConfigureAwait(false);

            var oldAttempt = f2.AttemptId;
            var oldPrepare = f2.PrepareNonce;
            var oldConn = f2.ConnectionId;
            f2.NextAttempt();
            f2.Advance(10_000);
            await f2.ActivateAsync().ConfigureAwait(false);
            await f2.WaitForActiveCountAsync(1).ConfigureAwait(false);

            Check(!f2.Run.StopScoped(f2.Binding.Generation, oldAttempt, oldPrepare, oldConn)
                && f2.Run.ReadNativeDeadlines().HasValue,
                "delayed scoped callback from prior attempt never stops replacement attempt on same Run");
        }
    }

    private static async Task TestMediaExpiredVisibilityGrantAndQpcUtcJumpsAsync()
    {
        // 1. Expired visibility revokes attempt and suppresses subsequent GRANT/ACTIVE.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.Advance(Foreground.VisibilityMilliseconds);
            Check(!f.Run.ReadNativeDeadlines().HasValue, "expired visibility revokes owner");
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            var activesBefore = f.SnapshotActiveCount();
            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            await f.WaitForInboundDrainedAsync("revoked GRANT consumed after visibility expiry").ConfigureAwait(false);
            await f.WaitForConditionAsync(() => !f.Media.IsPumpRunning, "pump idle after visibility expiry GRANT").ConfigureAwait(false);
            Check(f.SnapshotActiveCount() == activesBefore && !f.Run.CanUseMedia(f.PrepareNonce, 1),
                "expired visibility suppresses later GRANT and writes zero ACTIVE");
            f.CheckNoFaults();
        }

        // 2. Expired grant + pure UTC jump past transport deadline revokes with native/hard still live.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2500, ttlMs: 2500);
            await f.WaitForActiveCountAsync(2).ConfigureAwait(false);
            Check(f.Run.CanUseMedia(f.PrepareNonce, 1), "grant #1 live before UTC jump");

            f.WallOffset += 2500; // Pure UTC forward jump past transportUntilUnix!
            f.SendGrant(2, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2500, ttlMs: 2500);
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            Check(!f.Run.CanUseMedia(f.PrepareNonce, 1) && !f.Run.CanUseMedia(f.PrepareNonce, 2)
                && f.ReceivedActives.Count == 2,
                "pure UTC jump past prior transport cutoff revokes and prevents replacement GRANT");
        }

        // 3. Pure UTC jump expires 2.5s local drain and 8s observation even when monotonic elapsed barely moves.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.Run.Stop();
            var cleanup = f.StartCleanupStepsAsync();
            f.WallOffset += 2500; // Pure UTC jump past 2.5s local drain budget
            f.Media.NotifyClockChanged();
            await f.WaitAsync(cleanup, "UTC jump expires local drain").ConfigureAwait(false);
            Check(!f.LastDrainResult.Confirmed && f.Media.Channel.Alive && !f.Media.ObservationCompletion.IsCompleted,
                "pure UTC jump expires 2.5s local drain while 8s observation remains open");

            f.WallOffset += 5500; // Total +8000ms UTC jump -> expires 8s observation cutoff!
            f.Media.NotifyClockChanged();
            await f.WaitAsync(f.Media.ObservationCompletion, "UTC jump expires 8s observation").ConfigureAwait(false);
            Check(!f.Media.StopProofConfirmed && !f.Media.Channel.Alive,
                "pure UTC jump past 8s observation cutoff terminates observation");
        }

        // 4. UTC rollback retires epoch and fails closed.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.WallOffset = -1;
            Check(!f.Run.ReadNativeDeadlines().HasValue && f.Run.Retired, "UTC rollback retires owner");
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitAsync(cleanup, "UTC rollback drain").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "UTC rollback observation").ConfigureAwait(false);
            Check(!f.LastDrainResult.Confirmed && !f.Media.StopProofConfirmed,
                "UTC rollback fails closed without confirming drain or proof");
        }

        // 5. QPC backward jump & overflow fail closed without writing ACTIVE and latch scoped Run stop!
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            // Inject backward QPC rollback before GRANT #1!
            f.QpcTicks -= 10_000_000L; // backward by 1000ms!
            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            Check(f.ReceivedActives.Count == 1 && !f.Run.ReadNativeDeadlines().HasValue,
                "backward QPC jump during SendActiveAsync writes zero ACTIVE and latches scoped Run stop");
        }

        // 6. Invalid QPC (zero/overflow) during BuildStage suppresses STAGE+BEGIN with zero bytes written.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            f.QpcTicksOverride = () => 0L; // Invalid zero QPC ticks!
            await f.DriveAsync().ConfigureAwait(false);
            f.Advance(1000);
            await f.DriveAsync().ConfigureAwait(false);
            Check(f.ReceivedStages.Count == 0 && !f.Run.ReadNativeDeadlines().HasValue && f.ReceivedActives.Count == 0,
                "invalid QPC during BuildStage suppresses STAGE+BEGIN cleanly");
        }
    }

    private static async Task TestMediaClosedPeerAndAmbiguousWriteAsync()
    {
        // 1. Peer closes pipe (EOF) after STOP + STOP_ACK with NO SETTLED / NO ENDED: never infer confirmation!
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.SendHelperStop();
            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForStopAckCountAsync(1).ConfigureAwait(false);
            f.Stream.CloseInboundEof();

            await f.WaitAsync(cleanup, "closed peer after ACK drain").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "closed peer after ACK observation").ConfigureAwait(false);
            Check(!f.LastDrainResult.Confirmed && !f.Media.StopProofConfirmed && !f.ReadProof().HasValue,
                "closed peer after STOP_ACK never infers drain or proof confirmation and disposes promptly");
            f.CheckNoFaults();
        }

        // 2. Peer sends EVIDENCE STOP + SETTLED(1,1,1) + EVIDENCE ENDED and IMMEDIATELY closes pipe (EOF):
        //    proof queue and async Ed25519 verification still complete and confirm!
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            var evidence = f.BuildEvidence();
            f.SendRaw(ConcatBytes(
                EncodeForeground(Foreground.Kind.Stop, new string('7', 32)),
                evidence.Stop,
                EncodeSettled(f.MediaScope, true, true, true),
                evidence.Ended));
            f.Stream.CloseInboundEof();

            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitAsync(cleanup, "proof-then-EOF drain").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "proof-then-EOF observation").ConfigureAwait(false);
            Check(f.LastDrainResult.Confirmed && f.Media.StopProofConfirmed,
                "frames received before immediate peer EOF still finish proof verification and confirm");
            f.CheckNoFaults();
        }

        // 3. Readiness loss (PeerCurrent flips false) suppresses ACTIVE writes and GRANT processing.
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.PeerCurrent = false;
            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            await f.WaitAsync(f.Stream.DisposedSignal.Task, "non-current peer closes channel").ConfigureAwait(false);
            Check(f.ReceivedActives.Count == 1 && !f.Run.CanUseMedia(f.PrepareNonce, 1),
                "readiness loss suppresses GRANT and ACTIVE with zero extra bytes written");
        }

        // 4. Write ambiguity (IOException during ACTIVE write) latches live-disabled and stops scoped Run!
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.Stream.OnWriteAsync = (bytes, _) => Task.FromException(new IOException("simulated partial pipe write"));
            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);

            await f.WaitForConditionAsync(() => f.Media.Channel.WriteAmbiguous && f.Media.LiveDisabled
                && !f.Run.ReadNativeDeadlines().HasValue, "write ambiguity scoped stop").ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitAsync(cleanup, "ambiguous write drain").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "ambiguous write observation").ConfigureAwait(false);
            Check(!f.LastDrainResult.Confirmed && !f.Media.StopProofConfirmed && !f.Media.Channel.Alive,
                "ambiguous write latches scoped stop, closes channel and reports unconfirmed drain");
        }
    }

    private static async Task TestMediaProviderMarkerAbsentAndLegacyAsync()
    {
        // 1. Provider absent (StopVerifier == null): FronteraForegroundMedia.TryCreate fails closed!
        using (var f = new MediaBridgeFixture(stopVerifier: null))
        using (var stream = new BridgeTestStream())
        {
            var binding = new FronteraForegroundEpochBinding(f.Run, Int("generation"), () => f.CurrentTime,
                stopVerifier: null, () => { });
            Check(!binding.HasVerifiedStopVerifier
                && !FronteraForegroundMedia.TryCreate(binding, Text("attempt"), new string('c', 32), stream,
                    new FronteraPipeReader(stream), () => true, () => true, () => f.Now, out var created)
                && created == null,
                "absent stop signature verifier prevents FronteraForegroundMedia creation");
            Check(!f.Run.ReceiveStopProofEvidence(
                new FronteraStopProofIdentity(Int("generation"), Text("attempt"), new string('a', 32), new string('b', 32)),
                null),
                "Run without stopVerifier rejects proof evidence");
        }

        // 2. Marker absent or corrupted fails closed; unchanged panel-only marker still matches.
        using (var empty = new MemoryStream())
        using (var nonPe = new MemoryStream(Encoding.ASCII.GetBytes("NOT-A-PE-IMAGE")))
        {
            Check(!FronteraPanelMarker.Matches(empty) && !FronteraPanelMarker.Matches(nonPe),
                "absent or non-PE panel marker fails closed");
        }
        using (var badMarker = BuildPanelMarkerImage("FRONTERA-TUNNEL-2 MEDIA-2    1"))
        using (var goodMarker = BuildPanelMarkerImage("FRONTERA-TUNNEL-2 PANEL-ONLY 1"))
        {
            Check(!FronteraPanelMarker.Matches(badMarker) && FronteraPanelMarker.Matches(goodMarker),
                "panel marker contract unchanged: non-panel marker rejected and panel-only marker accepted");
        }

        // 3. Legacy no-sharing path (media: null on FronteraForegroundChannel) still works and rejects PREPARED/BEGIN/media.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new BridgeTestStream())
        {
            long clock = 100;
            var stopArrived = Completion<bool>();
            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => { stopArrived.TrySetResult(true); return true; }, () => clock))
            {
                channel.Start();
                Check(!channel.MediaEnabled, "legacy channel leaves media disabled");

                var helloNonce = new string('1', 32);
                var hello = channel.ExchangeAsync(EncodeForeground(Foreground.Kind.Hello, helloNonce), cts.Token);
                Check(await stream.ReadOutboundLineAsync(cts.Token).ConfigureAwait(false) == TrimNewline(EncodeForeground(Foreground.Kind.Hello, helloNonce)),
                    "legacy HELLO written");
                stream.EnqueueInbound(EncodeForeground(Foreground.Kind.HelloAck, helloNonce));
                Check(await WaitBoundedTaskAsync(hello, cts.Token, "legacy HELLO_ACK").ConfigureAwait(false) != null,
                    "legacy HELLO->HELLO_ACK works");

                var checkNonce = new string('2', 32);
                var check = channel.ExchangeAsync(EncodeForeground(Foreground.Kind.Check, checkNonce), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token).ConfigureAwait(false);
                stream.EnqueueInbound(EncodeForeground(Foreground.Kind.Visible, checkNonce));
                Check(await WaitBoundedTaskAsync(check, cts.Token, "legacy VISIBLE").ConfigureAwait(false) != null,
                    "legacy CHECK->VISIBLE works");

                var prepNonce = new string('3', 32);
                var prep = channel.ExchangeAsync(EncodeForeground(Foreground.Kind.Prepare, prepNonce), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token).ConfigureAwait(false);
                stream.EnqueueInbound(EncodeForeground(Foreground.Kind.PrepareAck, prepNonce));
                Check(await WaitBoundedTaskAsync(prep, cts.Token, "legacy PREPARE_ACK").ConfigureAwait(false) != null,
                    "legacy PREPARE->PREPARE_ACK works");

                var pendNonce = new string('4', 32);
                var pend = channel.ExchangeAsync(EncodeForeground(Foreground.Kind.Check, pendNonce), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token).ConfigureAwait(false);
                stream.EnqueueInbound(EncodeForeground(Foreground.Kind.Pending, pendNonce));
                Check(await WaitBoundedTaskAsync(pend, cts.Token, "legacy PENDING").ConfigureAwait(false) != null,
                    "legacy CHECK->PENDING works");

                // BEGIN is rejected on legacy channel without writing or closing.
                var beginData = new Foreground.BeginData(Text("attempt"), Text("session"), Text("binding"),
                    Text("authority"), Int("hard_expiry"), Text("viewer"), Text("socket"), Text("control"), Text("media"));
                var beginWire = EncodeForeground(Foreground.Kind.Begin, new string('5', 32), beginData.Payload);
                var chunksBefore = stream.WriteChunkCount;
                Check(await WaitBoundedTaskAsync(channel.ExchangeAsync(beginWire, cts.Token), cts.Token, "legacy BEGIN").ConfigureAwait(false) == null
                    && stream.WriteChunkCount == chunksBefore && channel.Alive,
                    "legacy no-sharing channel still rejects BEGIN without writing");

                // Legacy STOP -> STOP_ACK -> CloseAndSettleAsync still succeeds.
                var stopNonce = new string('6', 32);
                stream.EnqueueInbound(EncodeForeground(Foreground.Kind.Stop, stopNonce));
                Check(await WaitBoundedTaskAsync(stopArrived.Task, cts.Token, "legacy STOP").ConfigureAwait(false),
                    "legacy STOP dispatched");
                var ackTask = channel.AckAsync(EncodeForeground(Foreground.Kind.StopAck, stopNonce), clock + 2000, cts.Token);
                Check(await stream.ReadOutboundLineAsync(cts.Token).ConfigureAwait(false) == TrimNewline(EncodeForeground(Foreground.Kind.StopAck, stopNonce)),
                    "legacy STOP_ACK written");
                await WaitBoundedTaskAsync(ackTask, cts.Token, "legacy ACK").ConfigureAwait(false);
                stream.CloseInboundEof();
                Check(await WaitBoundedTaskAsync(channel.CloseAndSettleAsync(clock + 2000, cts.Token), cts.Token, "legacy settle").ConfigureAwait(false),
                    "legacy no-sharing channel settles cleanly");
            }
        }
    }

    private static async Task TestMediaBarrierCommitPumpAndTerminalHardeningAsync()
    {
        // 1. Barrier test: early GRANT before owner commit, then owner commits right before pump stops (Media:696).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            f.PauseBeforeBeginCommit = Completion<bool>();
            await f.DriveAsync().ConfigureAwait(false);
            f.Advance(1000);
            var activateTask = f.DriveAsync();
            await f.WaitAsync(f.BeginWireReturned.Task, "BEGUN wire returned before exit barrier").ConfigureAwait(false);

            var pumpAtExitBarrier = Completion<bool>();
            var releaseExitBarrier = Completion<bool>();
            f.Media.OnBeforeCommitCheckExit = () =>
            {
                f.Media.OnBeforeCommitCheckExit = null;
                pumpAtExitBarrier.TrySetResult(true);
                releaseExitBarrier.Task.Wait(5000);
            };

            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            await f.WaitAsync(pumpAtExitBarrier.Task, "pump reached uncommitted exit barrier").ConfigureAwait(false);

            // Owner commits BEGUN while pump is paused right before exit.
            f.PauseBeforeBeginCommit.TrySetResult(true);
            await f.WaitAsync(activateTask, "owner commit while pump paused at exit barrier").ConfigureAwait(false);
            Check(f.Run.ReadNativeDeadlines().HasValue && f.SnapshotActiveCount() == 0,
                "owner committed while pump still paused at exit barrier");

            releaseExitBarrier.TrySetResult(true);
            await f.WaitForActiveCountAsync(2).ConfigureAwait(false);
            var actives = f.SnapshotActives();
            Check(f.Media.Channel.ActivePublished
                && actives[0].EndsWith(" 0 0 0", StringComparison.Ordinal)
                && actives[1].Contains(" 0 1 ")
                && f.Run.CanUseMedia(f.PrepareNonce, 1),
                "explicit commit notification and atomic exit recheck prevent lost wake for early GRANT");
            f.CheckNoFaults();
        }

        // 2. Barrier test: deadline changes arriving during delayed pregrant ACTIVE and delayed granted ACTIVE (Media:725/761).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            f.PauseBeforeBeginCommit = Completion<bool>();
            await f.DriveAsync().ConfigureAwait(false);
            f.Advance(1000);
            var activateTask = f.DriveAsync();
            await f.WaitAsync(f.BeginWireReturned.Task, "BEGUN wire returned before delayed ACTIVE barrier").ConfigureAwait(false);

            var pregrantStarted = Completion<bool>();
            var releasePregrant = Completion<bool>();
            var grantStarted = Completion<bool>();
            var releaseGrant = Completion<bool>();
            var holdPregrant = 1;
            var holdGrant = 0;

            f.Stream.OnWriteAsync = async (bytes, _) =>
            {
                var text = Encoding.ASCII.GetString(bytes);
                if (text.StartsWith(FronteraMediaProtocol.Prefix + " ACTIVE ", StringComparison.Ordinal))
                {
                    if (Interlocked.Exchange(ref holdPregrant, 0) == 1)
                    {
                        pregrantStarted.TrySetResult(true);
                        await releasePregrant.Task.ConfigureAwait(false);
                    }
                    else if (Interlocked.Exchange(ref holdGrant, 0) == 1)
                    {
                        grantStarted.TrySetResult(true);
                        await releaseGrant.Task.ConfigureAwait(false);
                    }
                }
                f.Stream.CompleteWrite(bytes);
            };

            f.PauseBeforeBeginCommit.TrySetResult(true);
            await f.WaitAsync(activateTask, "owner commit for delayed pregrant ACTIVE test").ConfigureAwait(false);
            await f.WaitAsync(pregrantStarted.Task, "delayed pregrant ACTIVE write started").ConfigureAwait(false);

            // Change OfferUntil while pregrant ACTIVE write is still in flight.
            f.Advance(250);
            f.QpcTicks += 2_500_000L;
            Check(f.Run.ObserveOffer(Offer(f.Now)), "offer refresh during delayed pregrant ACTIVE");
            releasePregrant.TrySetResult(true);

            await f.WaitForActiveCountAsync(2).ConfigureAwait(false);
            var activesAfterPregrant = f.SnapshotActives();
            Check(activesAfterPregrant[0].EndsWith(" 0 0 0", StringComparison.Ordinal)
                && activesAfterPregrant[1].EndsWith(" 0 0 0", StringComparison.Ordinal)
                && activesAfterPregrant[1].Contains(" 15250 "),
                "deadline update arriving during delayed pregrant ACTIVE is preserved and sent next");

            // Now hold granted ACTIVE write and refresh deadlines while it is in flight.
            Volatile.Write(ref holdGrant, 1);
            f.SendGrant(1, elapsedSincePrepare: f.Now - f.PrepareAt, untilUnix: f.Unix + 2800, ttlMs: 2800);
            await f.WaitAsync(grantStarted.Task, "delayed granted ACTIVE write started").ConfigureAwait(false);

            f.Advance(300);
            f.QpcTicks += 3_000_000L;
            Check(f.Run.ObserveOffer(Offer(f.Now)), "offer refresh during delayed granted ACTIVE");
            releaseGrant.TrySetResult(true);

            await f.WaitForActiveCountAsync(4).ConfigureAwait(false);
            var activesAfterGrant = f.SnapshotActives();
            Check(activesAfterGrant[2].Contains(" 0 1 ")
                && activesAfterGrant[3].Contains(" 0 1 ")
                && activesAfterGrant[3].Contains(" 15550 "),
                "deadline update arriving during delayed granted ACTIVE is preserved and sent next");
            f.CheckNoFaults();
        }

        // 3. Saturated duplicate intake: immediate scoped owner/channel revoke before queue work + guaranteed terminal first-order slots (Media:558-566).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()) { SendManifestOnBegin = false })
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            var proofStalled = Completion<bool>();
            var releaseProof = Completion<bool>();
            var stalledOnce = 0;
            f.Media.OnBeforeProofItemProcess = () =>
            {
                if (Interlocked.Exchange(ref stalledOnce, 1) == 0)
                {
                    proofStalled.TrySetResult(true);
                    releaseProof.Task.Wait(5000);
                }
            };

            var confirmedEv = f.BuildEvidence(confirmed: true);
            var dupUnconfirmedEv = f.BuildEvidence(confirmed: false);
            var burst = new List<byte[]>();
            for (var i = 0; i < 24; i++) burst.Add(confirmedEv.Manifest);
            burst.Add(confirmedEv.Stop);
            burst.Add(EncodeSettled(f.MediaScope, true, true, true));
            burst.Add(EncodeSettled(f.MediaScope, true, false, true)); // Duplicate SETTLED must not win
            burst.Add(confirmedEv.Ended);
            burst.Add(dupUnconfirmedEv.Ended); // Duplicate ENDED must not win

            f.SendRaw(ConcatBytes(burst.ToArray()));
            await f.WaitAsync(proofStalled.Task, "proof worker stalled on MANIFEST #1").ConfigureAwait(false);
            await f.WaitForInboundDrainedAsync("saturated terminal burst read").ConfigureAwait(false);

            // BEFORE proof queue even drains past MANIFEST #1, owner & channel revoke MUST already be latched!
            Check(f.Run.IsAttemptLiveDisabled(f.AttemptId) && !f.Run.ReadNativeDeadlines().HasValue
                && f.Media.LiveDisabled && f.Media.Channel.LiveDisabled,
                "authenticated terminal intake latches exact scoped owner and channel revoke immediately before queue work");
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);

            releaseProof.TrySetResult(true);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitAsync(cleanup, "saturated terminal cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "saturated terminal observation").ConfigureAwait(false);
            Check(f.LastDrainResult.Confirmed && f.Media.StopProofConfirmed,
                "guaranteed terminal slots preserve first STOP, SETTLED and ENDED in arrival order even under saturation");
            f.CheckNoFaults();
        }

        // 4a. First-terminal SETTLED anchors revocation to actual receipt even if clock advances before StopScoped (Media:993-1009).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.Media.OnBeforeTerminalRevoke = () =>
            {
                f.Media.OnBeforeTerminalRevoke = null;
                f.Advance(50);
            };

            f.SendSettled(true, true, true);
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendRaw(evidence.Ended);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitAsync(cleanup, "first-terminal SETTLED anchored cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "first-terminal SETTLED anchored observation").ConfigureAwait(false);
            Check(f.LastDrainResult.Confirmed && f.Media.StopProofConfirmed,
                "first-terminal SETTLED anchors revocation to actual receipt time without rewriting receipt timestamp");
            f.CheckNoFaults();
        }

        // 4b. Earlier SETTLED sample than concurrent revocation is NEVER rewritten to later revocation and marks uncertain (Media:993-1009).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            // Simulate concurrent Run.Stop() at a later timestamp T2 after SETTLED already sampled earlier T1.
            f.Media.OnBeforeTerminalRevoke = () =>
            {
                f.Media.OnBeforeTerminalRevoke = null;
                f.Advance(50);
                f.Run.Stop();
            };

            f.SendSettled(true, true, true);
            await f.WaitForRevokeCountAsync(1).ConfigureAwait(false);
            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendRaw(evidence.Ended);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitAsync(cleanup, "earlier-sample SETTLED cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "earlier-sample SETTLED observation").ConfigureAwait(false);
            Check(!f.LastDrainResult.Confirmed && !f.Media.StopProofConfirmed
                && f.Media.FinalStopProof.HasValue && f.Media.FinalStopProof.Value.Uncertain
                && !f.Media.FinalStopProof.Value.TimelyDrain,
                "earlier SETTLED sample is never rewritten to later revocation and is marked uncertain");
            f.CheckNoFaults();
        }

        // 5. Original 8s cutoff MUST win even when proof queue is not idle, and late work is fenced (Media:1193).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.Run.Stop();
            var cleanup = f.StartCleanupStepsAsync();
            f.Advance(100);
            f.SendSettled(true, true, true);
            await f.WaitAsync(cleanup, "local drain before non-idle 8s cutoff").ConfigureAwait(false);

            var workerStalled = Completion<bool>();
            var releaseWorker = Completion<bool>();
            var stalledOnce = 0;
            f.Media.OnBeforeProofItemProcess = () =>
            {
                if (Interlocked.Exchange(ref stalledOnce, 1) == 0)
                {
                    workerStalled.TrySetResult(true);
                    releaseWorker.Task.Wait(5000);
                }
            };

            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendRaw(evidence.Ended);
            await f.WaitAsync(workerStalled.Task, "proof worker stalled before 8s cutoff").ConfigureAwait(false);

            // Advance to exact 8s cutoff while proof queue is actively NOT idle.
            f.Advance(7900);
            f.Media.NotifyClockChanged();
            await f.WaitAsync(f.Media.ObservationCompletion, "8s cutoff wins with non-idle proof queue").ConfigureAwait(false);
            Check(!f.Media.StopProofConfirmed && !f.Media.Channel.Alive && !f.Run.IsHoldingStopProof,
                "original 8s observation cutoff wins immediately even while proof queue is not idle");

            releaseWorker.TrySetResult(true);
            Check(!f.Media.StopProofConfirmed && !f.ReadProof().HasValue,
                "fenced late proof worker cannot confirm after observation cutoff");
            f.CheckNoFaults();
        }
    }

    private static async Task TestInstalledConsoleLockCleanupAsync()
    {
        // The service can see the console lock before the ordinary desktop helper's
        // last cleanup report arrives. Drive this case by notification alone, with
        // the periodic monitor set well beyond the test deadline.
        using (var f = new SyntheticInstalledHostFixture(1000, 1000, manualWake: true))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            var media = f.Media;
            var ev = f.BuildEvidence();
            var writes = 0;
            f.Stream.OnWriteAsync = (_, __) => { Interlocked.Increment(ref writes); return Task.CompletedTask; };
            f.Peer.Verify = false;
            f.Peer.Locked = true;
            f.Host.SignalConsoleChange();
            await f.WaitForConditionAsync(() => media.LiveDisabled || !media.Channel.Alive,
                "console notification reached installed monitor").ConfigureAwait(false);
            Check(media.Channel.Alive && media.Channel.LiveDisabled && !media.Channel.ActivePublished,
                "lock stops active traffic while retaining the cleanup reader");
            await f.WaitForConditionAsync(() => !f.Run.ReadNativeDeadlines().HasValue,
                "lock revokes exact launch before accepting cleanup").ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            f.SendRaw(ev.Stop);
            f.SendSettled(false, true, true);
            f.SendRaw(ev.Ended);
            await f.WaitAsync(cleanup, "locked peer reported local release").ConfigureAwait(false);
            await f.WaitAsync(media.ObservationCompletion, "locked peer observation settled").ConfigureAwait(false);
            f.Run.ObserveOffer(null);
            Check(!f.Run.CanReleaseEpoch(true), "locked peer still alive prevents replacement");
            f.Peer.Exited = true;
            f.Host.NotifyClockChanged();
            await f.WaitAsync(f.Peer.DisposedSignal.Task, "locked helper exit observed").ConfigureAwait(false);
            Check(!f.Run.CanReleaseEpoch(false), "cleanup needs independent registration expiry");
            await f.WaitForConditionAsync(() => f.Run.CanReleaseEpoch(true),
                "recover on same Agent after local release, helper exit and broker expiry").ConfigureAwait(false);
            Check(Volatile.Read(ref writes) == 0 && !f.Run.StopDrained && f.Host.HasUnconfirmedStopOutcome,
                "locked reader cannot write or upgrade an incomplete Stop");
            f.CheckNoFaults();
        }

        // A monitor can atomically prohibit traffic before it calls into the
        // run owner. Hold it there while the reader authenticates a receipt.
        using (var f = new SyntheticInstalledHostFixture(1000, 1000))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            var media = f.Media;
            var stopping = Completion<bool>();
            var resume = Completion<bool>();
            var checkedReceipt = Completion<bool>();
            var accepted = Completion<bool>();
            var ev = f.BuildEvidence();
            media.OnBeforeConsoleStop = () => { stopping.TrySetResult(true); resume.Task.Wait(5000); };
            media.OnBeforeTerminalRevoke = () => accepted.TrySetResult(true);
            f.Peer.OnReceipt = () => checkedReceipt.TrySetResult(true);
            try
            {
                f.Peer.Locked = true;
                await f.WaitAsync(stopping.Task, "monitor latched lock before StopScoped").ConfigureAwait(false);
                f.SendRaw(ev.Stop);
                await f.WaitAsync(checkedReceipt.Task, "reader checked original helper").ConfigureAwait(false);
                await Task.WhenAny(accepted.Task, Task.Delay(100)).ConfigureAwait(false);
                Check(!accepted.Task.IsCompleted && media.Channel.LiveDisabled && !media.Channel.ActivePublished,
                    "receipt cannot race ahead of the owner's Stop");
            }
            finally { resume.TrySetResult(true); }
            await f.WaitAsync(accepted.Task, "receipt delivered after StopScoped").ConfigureAwait(false);
            Check(f.Run.IsAttemptLiveDisabled(f.MediaScope.Attempt), "same attempt stopped before receipt delivery");
            var cleanup = f.StartCleanupStepsAsync();
            f.SendSettled(true, true, true);
            f.SendRaw(ev.Ended);
            await f.WaitAsync(cleanup, "ordered lock drain").ConfigureAwait(false);
            await f.WaitAsync(media.ObservationCompletion, "ordered lock observation").ConfigureAwait(false);
            f.Peer.Exited = true;
            f.Host.NotifyClockChanged();
            await f.WaitAsync(f.Peer.DisposedSignal.Task, "ordered lock finalized").ConfigureAwait(false);
            f.CheckNoFaults();
        }

        // Verification runs outside the channel gate. Stop the verifier after
        // it sampled the unlocked identity and let the monitor win the race.
        using (var f = new SyntheticInstalledHostFixture(1000, 1000))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            var media = f.Media;
            var ev = f.BuildEvidence();
            var verified = Completion<bool>();
            var releaseRead = Completion<bool>();
            var monitor = Completion<bool>();
            var releaseStop = Completion<bool>();
            var readPath = Completion<bool>();
            f.Peer.AfterVerify = () => { verified.TrySetResult(true); releaseRead.Task.Wait(5000); };
            media.OnBeforeConsoleStop = () => { monitor.TrySetResult(true); releaseStop.Task.Wait(5000); };
            f.Peer.OnReceipt = () => readPath.TrySetResult(true);
            media.OnBeforeTerminalRevoke = () => readPath.TrySetResult(false);
            try
            {
                f.SendRaw(ev.Stop);
                await f.WaitAsync(verified.Task, "suspend verified ordinary frame").ConfigureAwait(false);
                f.Peer.Locked = true;
                await f.WaitAsync(monitor.Task, "monitor latches during sender verification").ConfigureAwait(false);
                releaseRead.TrySetResult(true);
                await f.WaitAsync(readPath.Task, "frame reaches delivery decision").ConfigureAwait(false);
                Check(readPath.Task.Result && media.Channel.LiveDisabled,
                    "an in-flight verification must use the locked receipt path after revocation");
            }
            finally { releaseRead.TrySetResult(true); releaseStop.TrySetResult(true); }
            await f.WaitForConditionAsync(() => media.LiveDisabled, "old user lost sharing").ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            f.SendSettled(true, true, true);
            f.SendRaw(ev.Ended);
            await f.WaitAsync(cleanup, "crossed verification cleanup").ConfigureAwait(false);
            await f.WaitAsync(media.ObservationCompletion, "crossed verification observer").ConfigureAwait(false);
            Check(media.SignedStopConfirmed, "crossed verification still checks original proof");
            f.Peer.Exited = true;
            f.Host.NotifyClockChanged();
            await f.WaitAsync(f.Peer.DisposedSignal.Task, "crossed verification finalized").ConfigureAwait(false);
            f.CheckNoFaults();
        }

        // Reader can see the transition before the periodic monitor. Hold the
        // monitor to force that ordering, including an already queued STOP.
        using (var f = new SyntheticInstalledHostFixture(1000, 1000))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            var media = f.Media;
            var entered = Completion<bool>();
            var resume = Completion<bool>();
            var ev = f.BuildEvidence();
            f.Peer.OnIsCurrentCalled = () => { entered.TrySetResult(true); resume.Task.Wait(5000); };
            try
            {
                await f.WaitAsync(entered.Task, "hold monitor before lock").ConfigureAwait(false);
                f.Peer.Locked = true;
                f.SendRaw(ConcatBytes(EncodeForeground(Foreground.Kind.Stop, new string('9', 32)),
                    ev.Manifest, EncodeForeground(Foreground.Kind.HelloAck, new string('8', 32))));
                await f.WaitForConditionAsync(() => media.LiveDisabled && media.Channel.LockCleanupOnly,
                    "reader revokes on locked console").ConfigureAwait(false);
                Check(!media.Channel.PublishActive(f.MediaScope) && !f.Run.ReadNativeDeadlines().HasValue,
                    "no ACTIVE can be published from a locked channel");
                var cleanup = f.StartCleanupStepsAsync();
                f.SendRaw(ev.Stop);
                f.SendSettled(true, true, true);
                f.SendRaw(ev.Ended);
                await f.WaitAsync(cleanup, "reader-first cleanup").ConfigureAwait(false);
                await f.WaitAsync(media.ObservationCompletion, "verified final messages survive lock").ConfigureAwait(false);
                Check(media.SignedStopConfirmed && f.Run.StopDrained, "complete signed evidence still required and recognized");
            }
            finally
            {
                f.Peer.Exited = true;
                resume.TrySetResult(true);
                f.Host.NotifyClockChanged();
            }
            await f.WaitAsync(f.Peer.DisposedSignal.Task, "reader-first peer disposed").ConfigureAwait(false);
            f.CheckNoFaults();
        }

        // An already requested service Stop may discover the lock while trying
        // to send REVOKE. No monitor or inbound activity can help the writer here.
        using (var f = new SyntheticInstalledHostFixture(1000, 1000))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            var media = f.Media;
            var entered = Completion<bool>();
            var resume = Completion<bool>();
            var ev = f.BuildEvidence();
            var calls = 0;
            var writes = f.Stream.WriteChunkCount;
            f.Peer.OnIsCurrentCalled = () =>
            {
                if (Interlocked.Increment(ref calls) == 1)
                {
                    entered.TrySetResult(true);
                    resume.Task.Wait(5000);
                }
            };
            try
            {
                await f.WaitAsync(entered.Task, "hold monitor for service Stop").ConfigureAwait(false);
                f.Peer.Locked = true;
                await f.WaitAsync(Task.Run(() => f.Run.Stop()), "service Stop returns during lock").ConfigureAwait(false);
                Check(media.Channel.LockCleanupOnly && media.Channel.Alive && media.LiveDisabled,
                    "writer-first stop preserves only the locked reader");
                var cleanup = f.StartCleanupStepsAsync();
                f.SendRaw(ev.Stop);
                f.SendSettled(true, true, true);
                f.SendRaw(ev.Ended);
                await f.WaitAsync(cleanup, "writer-first local drain").ConfigureAwait(false);
                await f.WaitAsync(media.ObservationCompletion, "writer-first observer").ConfigureAwait(false);
                Check(media.SignedStopConfirmed && f.Stream.WriteChunkCount == writes,
                    "writer-first lock cannot dispatch a new message");
            }
            finally
            {
                f.Peer.Exited = true;
                resume.TrySetResult(true);
                f.Host.NotifyClockChanged();
            }
            await f.WaitAsync(f.Peer.DisposedSignal.Task, "writer-first peer disposed").ConfigureAwait(false);
            f.CheckNoFaults();
        }

        // A very short lock can end while cleanup is still in flight. The
        // original verified sender may finish teardown but may never go live.
        using (var f = new SyntheticInstalledHostFixture(1000, 1000))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            var media = f.Media;
            var ev = f.BuildEvidence();
            var writes = f.Stream.WriteChunkCount;
            f.Peer.Locked = true;
            await f.WaitForConditionAsync(() => media.Channel.LockCleanupOnly && media.LiveDisabled,
                "brief lock ends live traffic").ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            f.Peer.Locked = false;
            Check(!media.Channel.PublishActive(f.MediaScope), "unlock never restores the original grant");
            f.SendRaw(ConcatBytes(ev.Stop, EncodeSettled(f.MediaScope, true, true, true), ev.Ended));
            await f.WaitAsync(cleanup, "same user rapid unlock cleanup").ConfigureAwait(false);
            await f.WaitAsync(media.ObservationCompletion, "same user rapid unlock observation").ConfigureAwait(false);
            Check(media.SignedStopConfirmed && f.Stream.WriteChunkCount == writes,
                "rapid unlock preserves original cleanup without any outbound message");
            f.Peer.Exited = true;
            f.Host.NotifyClockChanged();
            await f.WaitAsync(f.Peer.DisposedSignal.Task, "rapid unlock helper disposed").ConfigureAwait(false);
            f.CheckNoFaults();
        }

        foreach (var fault in new[] { "wrong sender", "wrong attempt", "expired", "new user", "lost identity", "early exit", "silent" })
        using (var f = new SyntheticInstalledHostFixture(500, 500))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            var media = f.Media;
            f.Peer.Locked = true;
            await f.WaitForConditionAsync(() => media.Channel.LockCleanupOnly && media.LiveDisabled, fault + " stop").ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            switch (fault)
            {
                case "wrong sender": f.Peer.ReceiptValid = false; f.SendSettled(true, true, true); break;
                case "wrong attempt":
                    var stale = new FronteraMediaScope(new string('a', 32), f.MediaScope.Run, f.MediaScope.BeginNonce);
                    f.SendRaw(EncodeSettled(stale, true, true, true)); break;
                case "expired": f.AdvanceRaw(FronteraForegroundMedia.LocalDrainMilliseconds); f.Host.NotifyClockChanged(); break;
                case "new user": f.Peer.Current = false; f.Peer.Locked = false; break;
                case "lost identity": f.Peer.Current = false; break;
                case "early exit":
                    var ev = f.BuildEvidence();
                    f.Peer.OnReceipt = () => f.Peer.Exited = true;
                    f.SendRaw(ConcatBytes(ev.Stop, EncodeSettled(f.MediaScope, true, true, true), ev.Ended));
                    break;
                case "silent":
                    // No clock advancement or messages. A real-time cutoff must still close the pipe.
                    break;
            }
            await f.WaitForConditionAsync(() => !media.Channel.Alive, fault + " closes the reader").ConfigureAwait(false);
            f.Peer.Exited = true;
            f.Host.NotifyClockChanged();
            await f.WaitAsync(cleanup, fault + " drain").ConfigureAwait(false);
            await f.WaitAsync(media.ObservationCompletion, fault + " observer ended").ConfigureAwait(false);
            await f.WaitAsync(f.Peer.DisposedSignal.Task, fault + " process released").ConfigureAwait(false);
            f.Run.ObserveOffer(null);
            Check(!media.Channel.ActivePublished && !media.SignedStopConfirmed && !f.Run.StopDrained
                && !f.Run.CanReleaseEpoch(true), fault + " cannot establish release, confirm Stop or reopen");
            f.CheckNoFaults();
        }
    }

    private static async Task TestMediaPipeSettleAndInstalledWorkerLifecycleAsync()
    {
        // 1a. PreserveProofHoldForFinalizer preserves proof hold past ObservationCompletion until explicit release (Media:1262).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()) { PreserveProofHoldForFinalizer = true })
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            f.SendHelperStop();
            await f.WaitForHelperStopHandledAsync().ConfigureAwait(false);
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForStopAckCountAsync(1).ConfigureAwait(false);
            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendSettled(true, true, true);
            f.SendRaw(evidence.Ended);
            await f.WaitAsync(cleanup, "finalizer-hold cleanup").ConfigureAwait(false);
            await f.WaitAsync(f.Media.ObservationCompletion, "finalizer-hold observation").ConfigureAwait(false);

            Check(f.Media.PipeSettled && f.Media.SignedStopConfirmed && f.Media.StopProofConfirmed
                && f.Run.IsHoldingStopProof && f.Run.IsHoldingHostCompletion && f.ReadProof().HasValue,
                "media bridge preserves proof hold and host completion to finalizer after CloseAndSettleAsync");

            f.Media.ReleaseProofHoldAndDetach();
            Check(!f.Run.IsHoldingStopProof && !f.Run.IsHoldingHostCompletion && !f.ReadProof().HasValue,
                "explicit finalizer release disposes stop proof and detaches observer");
            f.CheckNoFaults();
        }

        // 1b. Hung write makes CloseAndSettleAsync return false -> Media honors result, marks unconfirmed, preserves proof hold (Media:1262).
        using (var f = new MediaBridgeFixture(new OwnerProofProvider()))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            await f.WaitForActiveCountAsync(1).ConfigureAwait(false);

            var revokeWriteHeld = Completion<bool>();
            var releaseRevokeWrite = Completion<bool>();
            f.Stream.OnWriteAsync = async (bytes, _) =>
            {
                var text = Encoding.ASCII.GetString(bytes);
                if (text.StartsWith(FronteraMediaProtocol.Prefix + " REVOKE ", StringComparison.Ordinal))
                {
                    revokeWriteHeld.TrySetResult(true);
                    await releaseRevokeWrite.Task.ConfigureAwait(false);
                }
                f.Stream.CompleteWrite(bytes);
            };

            f.Run.Stop();
            await f.WaitAsync(revokeWriteHeld.Task, "hung REVOKE write started").ConfigureAwait(false);
            f.Advance(FronteraForegroundMedia.ObservationMilliseconds);
            f.Media.NotifyClockChanged();
            await f.WaitAsync(f.Media.ObservationCompletion, "observation finished with unsettled pipe").ConfigureAwait(false);

            Check(!f.Media.PipeSettled && !f.Media.StopProofConfirmed
                && f.Run.IsHoldingStopProof && f.Run.IsHoldingHostCompletion,
                "failed CloseAndSettleAsync keeps PipeSettled false, marks unconfirmed, and preserves proof hold");

            releaseRevokeWrite.TrySetResult(true);
            Check(await f.WaitAsync(f.Media.TrySettlePipeAsync(f.Now + 1000, CancellationToken.None), "retry pipe settle").ConfigureAwait(false)
                && f.Media.PipeSettled,
                "pipe settles once hung write finishes");
            f.Media.ReleaseProofHoldAndDetach();
            Check(!f.Run.IsHoldingStopProof && !f.Run.IsHoldingHostCompletion,
                "proof hold releases cleanly after delayed pipe settlement");
            f.CheckNoFaults();
        }

        // 2. Default production opt-in preserved (no production activation).
        using (var defaultInstalled = new FronteraInstalledForeground(() => 100, () => false))
        {
            Check(!defaultInstalled.MediaChannelOptIn && !defaultInstalled.StopVisible && !defaultInstalled.SignedCleanupSupported,
                "default FronteraInstalledForeground preserves disabled opt-in and legacy capabilities");
        }

        // 3. WorkerFronteraRun:172 keeps independent ACK/drain scheduling while stopping and observing stop proof.
        using (var wf = new SyntheticWorkerInstalledFixture(finalizeBudgetMs: 1000, disposeBudgetMs: 1000))
        {
            await wf.StartAndActivateAsync().ConfigureAwait(false);
            var media = wf.Media;

            var ackHeld = Completion<bool>();
            var releaseAck = Completion<bool>();
            wf.Stream.OnWriteAsync = async (bytes, _) =>
            {
                var text = Encoding.ASCII.GetString(bytes);
                if (text.StartsWith("FRONTERA-TUNNEL-2 STOP_ACK ", StringComparison.Ordinal))
                {
                    // Enter Stopping WHILE STOP_ACK is in flight and ObservingStopProof is true, BEFORE Drain runs.
                    wf.WorkerRun.Stop();
                    ackHeld.TrySetResult(true);
                    await releaseAck.Task.ConfigureAwait(false);
                }
                wf.Stream.CompleteWrite(bytes);
            };

            // A monotonic millisecond can pass before the next Windows wall
            // clock update. The two clocks have both stayed nondecreasing.
            wf.AdvanceBetweenUtcTicks();
            wf.SendHelperStop();
            await wf.WaitAsync(media.HelperStopHandled, "worker helper STOP handled").ConfigureAwait(false);
            await wf.WaitAsync(ackHeld.Task, "worker scheduled hung STOP_ACK while stopping").ConfigureAwait(false);

            // While STOP_ACK is still hung AND WorkerFronteraRun is Stopping + ObservingStopProof, DrainAsync MUST still schedule concurrently!
            await wf.WaitForConditionAsync(() => media.LocalDrainEntered,
                "WorkerFronteraRun schedules Drain concurrently with hung STOP_ACK while stopping").ConfigureAwait(false);

            var ev = wf.BuildEvidence();
            wf.SendSettled(true, true, true);
            await wf.WaitForConditionAsync(() => wf.ReadProof()?.LocalSettlementObserved == true,
                "local SETTLED processed independently while STOP_ACK still hung").ConfigureAwait(false);

            wf.SendRaw(ev.Stop);
            wf.SendRaw(ev.Ended);
            // An exited process cannot authenticate a still-buffered message.
            // Keep ACK blocked until the signed terminal report is actually verified.
            await wf.WaitForConditionAsync(() => wf.ReadProof()?.SignedTerminal == FronteraStopOutcome.Confirmed
                || media.FinalStopProof?.SignedTerminal == FronteraStopOutcome.Confirmed,
                "signed terminal authenticated before helper exit").ConfigureAwait(false);
            releaseAck.TrySetResult(true);
            wf.Peer.Exited = true;
            await wf.WaitAsync(wf.WorkerRun.Completion, "worker completion after concurrent ACK+drain").ConfigureAwait(false);
            Check(!wf.WorkerRun.HadUnconfirmedStopCleanup,
                "worker completes confirmed teardown after concurrent ACK, drain, signed proof and peer exit");
            wf.CheckNoFaults();
        }

        // 4. InstalledForeground:425-477 never Finalized on timeout/live peer/live monitor, never disposes Peer under live monitor,
        //    separates signed evidence, marks timeout unconfirmed, and clears sticky launch via scoped late-exit cleanup path.
        using (var hostFix = new SyntheticInstalledHostFixture(finalizeBudgetMs: 120, disposeBudgetMs: 120))
        {
            await hostFix.ActivateAsync().ConfigureAwait(false);
            var media = hostFix.Media;

            var finalizeEntered = Completion<bool>();
            hostFix.Host.OnBeforeFinalizeWait = () => finalizeEntered.TrySetResult(true);

            // Block MonitorAsync inside Peer.IsCurrent and keep Peer live (HasExited == false).
            var monitorEntered = Completion<bool>();
            var releaseMonitor = Completion<bool>();
            var holdMonitor = 1;
            hostFix.Peer.OnIsCurrentCalled = () =>
            {
                if (Interlocked.Exchange(ref holdMonitor, 0) == 1)
                {
                    monitorEntered.TrySetResult(true);
                    releaseMonitor.Task.Wait(5000);
                }
            };
            await hostFix.WaitAsync(monitorEntered.Task, "monitor held inside Peer.IsCurrent").ConfigureAwait(false);

            hostFix.Run.Stop();
            var cleanup = hostFix.StartCleanupStepsAsync();
            var ev = hostFix.BuildEvidence();
            hostFix.SendRaw(ev.Stop);
            hostFix.SendSettled(true, true, true);
            hostFix.SendRaw(ev.Ended);
            await hostFix.WaitAsync(cleanup, "installed live-peer local drain").ConfigureAwait(false);
            await hostFix.WaitAsync(media.ObservationCompletion, "installed live-peer observation").ConfigureAwait(false);
            await hostFix.WaitAsync(finalizeEntered.Task, "installed finalizer entered").ConfigureAwait(false);

            // Advance simulated clock past finalizer budget while Monitor and Peer remain live.
            hostFix.AdvanceRaw(200);
            hostFix.Host.NotifyClockChanged();
            await hostFix.WaitForConditionAsync(() =>
                hostFix.Host.TryGetLastStopOutcomeDetails(hostFix.Binding, out var o) && o.TimedOutOrFaulted,
                "installed finalizer timed out with live monitor and peer").ConfigureAwait(false);

            Check(hostFix.Host.TryGetLastStopOutcomeDetails(hostFix.Binding, out var timedOutOutcome)
                && !timedOutOutcome.Finalized
                && timedOutOutcome.SignedEvidenceConfirmed
                && timedOutOutcome.LocalDrainConfirmed
                && timedOutOutcome.PipeSettled
                && !timedOutOutcome.MonitorSettled
                && !timedOutOutcome.ProcessExited
                && timedOutOutcome.TimedOutOrFaulted
                && !timedOutOutcome.CleanupConfirmed,
                $"timeout with live monitor/peer: finalized={timedOutOutcome.Finalized}, signed={timedOutOutcome.SignedEvidenceConfirmed}, drain={timedOutOutcome.LocalDrainConfirmed}, pipe={timedOutOutcome.PipeSettled}, monitor={timedOutOutcome.MonitorSettled}, exited={timedOutOutcome.ProcessExited}, timeout={timedOutOutcome.TimedOutOrFaulted}");
            Check(!hostFix.Peer.Disposed && !hostFix.Peer.DisposedWhileMonitorRunning,
                "Peer is never disposed while Monitor is still live");
            Check(hostFix.Host.HasActiveLaunch && hostFix.Host.HasPendingObservation(hostFix.Binding)
                && hostFix.Run.IsHoldingStopProof && hostFix.Run.IsHoldingHostCompletion,
                "unsettled launch preserves proof hold and holds next admission");
            Check(!hostFix.Host.DetachEpoch(hostFix.Binding),
                "DetachEpoch defers while launch is unsettled");

            // Now let Monitor complete and Peer exit late -> scoped late-exit cleanup clears sticky launch without upgrading to confirmed.
            hostFix.Peer.Exited = true;
            releaseMonitor.TrySetResult(true);
            hostFix.Host.NotifyClockChanged();

            await hostFix.WaitForConditionAsync(() => !hostFix.Host.HasActiveLaunch && !hostFix.Host.HasPendingObservation(hostFix.Binding),
                "scoped late-exit cleanup cleared sticky launch").ConfigureAwait(false);
            await hostFix.WaitAsync(hostFix.Peer.DisposedSignal.Task, "Peer disposed after monitor completed").ConfigureAwait(false);

            Check(hostFix.Peer.Disposed && !hostFix.Peer.DisposedWhileMonitorRunning
                && !hostFix.Run.IsHoldingStopProof && !hostFix.Run.IsHoldingHostCompletion,
                "late-exit cleanup disposes Peer strictly after Monitor completion and releases proof hold");
            Check(hostFix.Host.TryGetLastStopOutcomeDetails(hostFix.Binding, out var lateOutcome)
                && lateOutcome.Finalized && lateOutcome.SignedEvidenceConfirmed
                && lateOutcome.TimedOutOrFaulted && !lateOutcome.CleanupConfirmed,
                "scoped late-exit cleanup finalizes launch without upgrading prior timeout to confirmed");

            // Verify no sticky launch: host accepts a new epoch binding cleanly after deferred detach completed!
            var replacementBinding = new FronteraForegroundEpochBinding(hostFix.Run, hostFix.Binding.Generation,
                () => hostFix.CurrentTime, new OwnerProofProvider(), () => { });
            Check(hostFix.Host.AttachEpoch(replacementBinding),
                "host accepts replacement epoch with zero sticky launch after late-exit cleanup");
            hostFix.CheckNoFaults();
        }

        // 5. InstalledForeground requires actual local drain for cleanup confirmation even when signed evidence confirmed.
        using (var hostFix = new SyntheticInstalledHostFixture(finalizeBudgetMs: 500, disposeBudgetMs: 500))
        {
            await hostFix.ActivateAsync().ConfigureAwait(false);
            var media = hostFix.Media;
            hostFix.Run.Stop();
            var cleanup = hostFix.StartCleanupStepsAsync();
            await hostFix.WaitForConditionAsync(() => media.LocalDrainEntered, "installed missing-SETTLED drain entered").ConfigureAwait(false);

            var ev = hostFix.BuildEvidence();
            hostFix.SendRaw(ev.Stop);
            hostFix.SendRaw(ev.Ended); // Signed confirmed, NO SETTLED!
            await hostFix.WaitForConditionAsync(() => hostFix.ReadProof()?.SignedTerminal == FronteraStopOutcome.Confirmed,
                "installed missing-SETTLED signed proof verified").ConfigureAwait(false);

            hostFix.AdvanceRaw(FronteraForegroundMedia.LocalDrainMilliseconds);
            hostFix.Host.NotifyClockChanged();
            await hostFix.WaitAsync(cleanup, "installed missing-SETTLED drain timeout").ConfigureAwait(false);
            await hostFix.WaitAsync(media.ObservationCompletion, "installed missing-SETTLED observation").ConfigureAwait(false);

            hostFix.Peer.Exited = true;
            hostFix.Host.NotifyClockChanged();
            await hostFix.WaitForConditionAsync(() => !hostFix.Host.HasActiveLaunch,
                "installed missing-SETTLED launch finalized").ConfigureAwait(false);

            Check(hostFix.Host.TryGetLastStopOutcomeDetails(hostFix.Binding, out var outcome)
                && outcome.Finalized && !outcome.LocalDrainConfirmed && !outcome.CleanupConfirmed
                && outcome.PipeSettled && outcome.MonitorSettled && outcome.ProcessExited,
                "missing local SETTLED prevents cleanup confirmation even when pipe, monitor and process exit settle");
            hostFix.Run.ObserveOffer(null);
            Check(!hostFix.Run.CanReleaseEpoch(true), "missing input release evidence holds the epoch after exit");
            hostFix.CheckNoFaults();
        }

        using (var f = new SyntheticInstalledHostFixture(500, 500))
        {
            await f.DriveAsync().ConfigureAwait(false);
            Check(f.Media != null && !f.Media.HasMediaScopeBound, "panel connected before media");
            f.Run.Stop();
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForConditionAsync(() => !f.Media.Channel.Alive, "pre-media pipe closed").ConfigureAwait(false);
            f.AdvanceRaw(3100);
            f.Host.NotifyClockChanged();
            await f.WaitAsync(cleanup, "pre-media drain timed out").ConfigureAwait(false);
            Check(f.Run.Retired && !f.Run.CanReleaseEpoch(true), "live panel holds timed out registration");
            f.Peer.Exited = true;
            f.Host.NotifyClockChanged();
            await f.WaitAsync(f.Peer.DisposedSignal.Task, "late panel exit").ConfigureAwait(false);
            Check(!f.Run.CanReleaseEpoch(false), "pre-media recovery waits for independent expiry");
            await f.WaitForConditionAsync(() => f.Run.CanReleaseEpoch(true),
                "pre-media launch released after late exit").ConfigureAwait(false);
            Check(!f.Run.StopDrained && !f.Run.StopReceipt, "late panel exit never confirms Stop");
            f.CheckNoFaults();
        }

        // A partial SETTLED is never a successful Stop. A retired registration can be
        // replaced only after independent expiry, local teardown and explicit input release.
        foreach (var released in new[] { false, true })
        using (var f = new SyntheticInstalledHostFixture(500, 500))
        {
            await f.ActivateAsync().ConfigureAwait(false);
            var media = f.Media;
            f.Run.Stop();
            var cleanup = f.StartCleanupStepsAsync();
            await f.WaitForConditionAsync(() => media.LocalDrainEntered, "partial drain entered").ConfigureAwait(false);
            var evidence = f.BuildEvidence();
            f.SendRaw(evidence.Stop);
            f.SendSettled(false, released, true);
            f.SendRaw(evidence.Ended);
            await f.WaitAsync(cleanup, "partial drain finished").ConfigureAwait(false);
            await f.WaitAsync(media.ObservationCompletion, "partial observation finished").ConfigureAwait(false);
            f.Run.ObserveOffer(null);
            Check(!f.Run.CanReleaseEpoch(true), "a live peer holds the retired epoch");
            f.Peer.Exited = true;
            f.Host.NotifyClockChanged();
            await f.WaitAsync(f.Peer.DisposedSignal.Task, "partial peer disposed").ConfigureAwait(false);
            await f.WaitForConditionAsync(() => !f.Host.HasActiveLaunch && !f.Run.IsHoldingHostCompletion,
                "partial launch released").ConfigureAwait(false);
            Check(!f.Run.CanReleaseEpoch(false), "retirement still requires registration expiry");
            if (released)
                await f.WaitForConditionAsync(() => f.Run.CanReleaseEpoch(true),
                    "retired epoch released after teardown and independent expiry").ConfigureAwait(false);
            else
                Check(!f.Run.CanReleaseEpoch(true), "unreleased inputs hold the retired epoch");
            Check(!f.Run.StopDrained && f.Host.HasUnconfirmedStopOutcome, "retirement never upgrades Stop");
            f.CheckNoFaults();
        }

        // 6. InstalledForeground.Dispose under live monitor bounds shutdown wait and never disposes Peer until monitor finishes.
        using (var hostFix = new SyntheticInstalledHostFixture(finalizeBudgetMs: 100, disposeBudgetMs: 80))
        {
            await hostFix.ActivateAsync().ConfigureAwait(false);
            var media = hostFix.Media;
            var monitorHeld = Completion<bool>();
            var releaseMonitor = Completion<bool>();
            var holdOnce = 1;
            hostFix.Peer.OnIsCurrentCalled = () =>
            {
                if (Interlocked.Exchange(ref holdOnce, 0) == 1)
                {
                    monitorHeld.TrySetResult(true);
                    releaseMonitor.Task.Wait(5000);
                }
            };
            await hostFix.WaitAsync(monitorHeld.Task, "monitor held before Host.Dispose").ConfigureAwait(false);

            hostFix.Host.Dispose();
            await hostFix.WaitAsync(media.ObservationCompletion, "dispose closed observation").ConfigureAwait(false);
            await hostFix.WaitForConditionAsync(() => !hostFix.Run.IsHoldingHostCompletion,
                "bounded Host.Dispose finished shutdown budget without blocking on hung monitor").ConfigureAwait(false);
            Check(!hostFix.Peer.Disposed && !hostFix.Peer.DisposedWhileMonitorRunning,
                "Host.Dispose never disposes Peer under a live monitor even after shutdown budget elapses");

            releaseMonitor.TrySetResult(true);
            await hostFix.WaitAsync(hostFix.Peer.DisposedSignal.Task, "Peer disposed once live monitor exited").ConfigureAwait(false);
            Check(hostFix.Peer.Disposed && !hostFix.Peer.DisposedWhileMonitorRunning,
                "Peer disposes cleanly via continuation strictly after live monitor exits");
            hostFix.CheckNoFaults();
        }
    }

    private sealed class SyntheticInstalledPeer : FronteraInstalledForeground.IHelperPeer
    {
        private int _inIsCurrent;
        private int _ticks;
        internal Action OnIsCurrentCalled;
        internal Action OnMonitorTick;
        internal volatile bool Exited;
        internal volatile bool Current = true;
        internal volatile bool Locked;
        internal volatile bool ReceiptValid = true;
        public bool OriginalConsoleLocked => Locked && Current && !Exited;
        internal Action OnReceipt;
        public bool VerifyLockedReceipt()
        {
            OnReceipt?.Invoke();
            return OriginalConsoleLocked && ReceiptValid;
        }
        internal volatile bool Verify = true;
        internal volatile bool Disposed;
        internal volatile bool DisposedWhileMonitorRunning;
        internal readonly TaskCompletionSource<bool> DisposedSignal = Completion<bool>();

        public uint ProcessId => 42;
        public uint Session => 7;
        public bool HasExited => Exited;
        internal int MonitorTicks => Volatile.Read(ref _ticks);

        public bool IsCurrent
        {
            get
            {
                Interlocked.Increment(ref _inIsCurrent);
                try
                {
                    OnIsCurrentCalled?.Invoke();
                    Interlocked.Increment(ref _ticks);
                    OnMonitorTick?.Invoke();
                    return Current && !Locked;
                }
                finally
                {
                    Interlocked.Decrement(ref _inIsCurrent);
                }
            }
        }

        internal Action AfterVerify;
        public bool VerifyMessage()
        {
            var authorized = !Locked && Current && !Exited && Verify;
            AfterVerify?.Invoke();
            return authorized;
        }

        public void Dispose()
        {
            if (Volatile.Read(ref _inIsCurrent) > 0) DisposedWhileMonitorRunning = true;
            Disposed = true;
            DisposedSignal.TrySetResult(true);
        }
    }

    private sealed class SyntheticInstalledHostFixture : IFronteraTunnelRunSigner, IDisposable
    {
        private readonly object _sync = new object();
        private readonly CancellationTokenSource _lifetime = new CancellationTokenSource(15_000);
        private readonly SemaphoreSlim _stateSignal = new SemaphoreSlim(0, 1);
        private readonly TaskCompletionSource<bool> _faultSignal = Completion<bool>();
        private readonly string _registrationLease = new string('c', 64);
        private Proof _proof;
        private FronteraTunnelRunProofSigner _signer;
        private int _nonce, _renewal;
        private byte[] _launch;
        private string _binding;
        private bool _prepared, _proven, _begun;
        private Task _helperLoop = Task.CompletedTask;
        private Exception _fault;

        internal readonly FronteraInstalledForeground Host;
        internal readonly FronteraTunnelRun Run;
        internal readonly FronteraForegroundEpochBinding Binding;
        internal BridgeTestStream Stream;
        internal SyntheticInstalledPeer Peer;
        internal FronteraForegroundMedia Media => Host.CurrentMedia;

        internal long Now = 10, HardElapsed;
        internal long HardDuration = 120_000;
        internal long QpcTicks = 150_000_000L;
        internal const long QpcFrequency = 10_000_000L;
        internal string AttemptId = Text("attempt"), PrepareNonce, BeginNonce;

        private readonly bool _manualWake;

        internal SyntheticInstalledHostFixture(int finalizeBudgetMs, int disposeBudgetMs, bool manualWake = false)
        {
            _manualWake = manualWake;
            var offer = Offer();
            var verifier = new OwnerProofProvider();
            Host = FronteraInstalledForeground.CreateSyntheticForTests(
                now: () => Volatile.Read(ref Now),
                offer: () => true,
                enableMediaChannel: true,
                trustedHelperReady: () => true,
                syntheticPresent: PresentSyntheticAsync,
                finalizeBudgetMs: finalizeBudgetMs,
                disposeBudgetMs: disposeBudgetMs,
                monitorPollMs: manualWake ? 30000 : 5,
                exitPollMs: 5);
            Host.StateChanged += NotifyState;
            Run = new FronteraTunnelRun(offer, () => CurrentTime, Host.ReadPeer, () => Nonce(++_nonce), Host,
                (wire, wall) =>
                {
                    _proof = new Proof(wire, wall);
                    _signer = new FronteraTunnelRunProofSigner(_proof);
                    return this;
                },
                (_, request, token) => BrokerAsync(request.Operation, request.CopyBody(), token),
                () => offer, null, verifier);
            Binding = new FronteraForegroundEpochBinding(Run, offer.Generation, () => CurrentTime, verifier, NotifyState);
            Check(Host.AttachEpoch(Binding), "synthetic host attaches epoch");
        }

        internal long Unix => Int("now") + Volatile.Read(ref Now);
        internal FronteraTunnelRunTime CurrentTime => new FronteraTunnelRunTime(Volatile.Read(ref Now), Unix);
        internal FronteraMediaScope MediaScope => new FronteraMediaScope(AttemptId, PrepareNonce, BeginNonce);
        public string PublicKey => _signer.PublicKey;

        internal FronteraStopResultSnapshot? ReadProof()
        {
            var media = Media;
            if (media == null || !media.TryGetProofIdentity(out var id, out var beginNonce)) return null;
            return Run.ReadStopProof(id, beginNonce);
        }

        internal void AdvanceRaw(long delta) => Interlocked.Add(ref Now, delta);

        internal async Task AdvanceKeepingFreshAsync(long totalDelta)
        {
            long remaining = totalDelta;
            while (remaining > 0)
            {
                var step = Math.Min(200, remaining);
                Interlocked.Add(ref Now, step);
                remaining -= step;
                if (Peer != null)
                {
                    var targetTick = Peer.MonitorTicks + 3;
                    if (_manualWake)
                    {
                        while (Peer.MonitorTicks < targetTick)
                        {
                            var prior = Peer.MonitorTicks;
                            Host.SignalConsoleChange();
                            await WaitForConditionAsync(() => Peer.MonitorTicks > prior, "manual monitor wake").ConfigureAwait(false);
                        }
                    }
                    else await WaitForConditionAsync(() => Peer.MonitorTicks >= targetTick, "monitor tick refresh").ConfigureAwait(false);
                }
            }
        }

        private Task<FronteraInstalledForeground.SyntheticLaunchContext> PresentSyntheticAsync(
            string attempt, string rendezvous, long until, long launchUntil, CancellationToken cancellation)
        {
            var dispatchedAt = Volatile.Read(ref Now);
            Interlocked.Add(ref Now, 2);
            var stream = new BridgeTestStream();
            stream.StateChanged += NotifyState;
            var peer = new SyntheticInstalledPeer { OnMonitorTick = NotifyState };
            Stream = stream;
            Peer = peer;
            _helperLoop = Task.Run(() => RunFakeHelperAsync(stream));
            return Task.FromResult(new FronteraInstalledForeground.SyntheticLaunchContext(
                stream, new FronteraPipeReader(stream), peer, stream,
                dispatchedAt, dispatchedAt + 1, dispatchedAt + 2,
                dispatched: true, qpcTicks: () => QpcTicks, qpcFrequency: QpcFrequency));
        }

        internal async Task ActivateAsync()
        {
            await DriveAsync().ConfigureAwait(false);
            await AdvanceKeepingFreshAsync(1000).ConfigureAwait(false);
            await DriveAsync().ConfigureAwait(false);
            Check(Run.ReadNativeDeadlines().HasValue && Media != null, "synthetic installed host reached Active");
            Media.StateChanged += NotifyState;
            await WaitForConditionAsync(() => Media.Channel.ActivePublished && !Media.IsPumpRunning, "installed host published ACTIVE").ConfigureAwait(false);
        }

        internal async Task DriveAsync()
        {
            for (var i = 0; i < 40; i++)
            {
                var didWork = await WaitAsync(Run.StepAsync(), "InstalledHost DriveAsync step " + i).ConfigureAwait(false);
                if (!didWork) return;
            }
            throw new InvalidOperationException("SyntheticInstalledHostFixture did not quiesce.");
        }

        internal Task StartCleanupStepsAsync()
        {
            ThrowIfFaulted();
            Check(!Run.ReadNativeDeadlines().HasValue, "owner stopped before installed host cleanup");
            return Task.Run(async () =>
            {
                var steps = new List<Task<bool>>();
                for (var i = 0; i < 6; i++)
                {
                    var step = Run.StepAsync();
                    if (step.IsCompleted)
                    {
                        if (!await step.ConfigureAwait(false)) break;
                    }
                    else
                    {
                        steps.Add(step);
                    }
                }
                if (steps.Count > 0) await Task.WhenAll(steps).ConfigureAwait(false);
                ThrowIfFaulted();
            });
        }

        internal void SendRaw(byte[] bytes) => Stream.EnqueueInbound(bytes);
        internal void SendSettled(bool work, bool inputs, bool buffers) => Stream.EnqueueInbound(EncodeSettled(MediaScope, work, inputs, buffers));

        internal (byte[] Manifest, byte[] Stop, byte[] Ended) BuildEvidence(bool confirmed = true)
        {
            byte[] EncodeJson(object payload) => Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(payload));
            string Key(byte fill) => Wire.Base64Url(Enumerable.Repeat(fill, 32).ToArray());
            byte[] Line(string kind, byte[] body)
            {
                var envelope = EncodeJson(Object("body", Wire.Base64Url(body),
                    "signature", Wire.Base64Url(OwnerProofProvider.TestSignature(body))));
                var text = $"FRONTERA-MEDIA-2 EVIDENCE {AttemptId} {PrepareNonce} {BeginNonce} {kind} {Wire.Base64Url(envelope)}\n";
                return Encoding.ASCII.GetBytes(text);
            }

            var manifest = EncodeJson(Object("type", "frontera-manifest-v2", "sid", Text("session"), "binding", _binding,
                "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"),
                "viewerKx", Key(209), "hostKx", Text("kx"), "viewerSign", Key(214), "hostSign", Text("sign"),
                "hardExpiryMs", Int("now") + HardElapsed));
            var digest = Wire.Base64Url(Proof.Hash(manifest));
            var stopBody = EncodeJson(Object("type", "frontera-stop-v2", "digest", digest,
                "challenge", Key(220), "deadlineMs", Unix + 2000));
            var endedBody = EncodeJson(Object("type", "frontera-ended-v2", "digest", digest,
                "confirmed", confirmed, "reason", confirmed ? "stop_confirmed" : "stop_unconfirmed",
                "endedMs", Unix));
            return (Line("MANIFEST", manifest), Line("STOP", stopBody), Line("ENDED", endedBody));
        }

        private async Task RunFakeHelperAsync(BridgeTestStream stream)
        {
            try
            {
                while (!_lifetime.IsCancellationRequested)
                {
                    var line = await stream.ReadOutboundLineAsync(_lifetime.Token).ConfigureAwait(false);
                    if (line == null) return;
                    if (line.StartsWith(FronteraMediaProtocol.Prefix + " ", StringComparison.Ordinal))
                    {
                        NotifyState();
                        continue;
                    }
                    var raw = Encoding.ASCII.GetBytes(line + "\n");
                    if (!Foreground.TryDecode(raw, out var frame)) continue;
                    switch (frame.Type)
                    {
                        case Foreground.Kind.Hello:
                            stream.EnqueueInbound(EncodeForeground(Foreground.Kind.HelloAck, frame.Nonce));
                            break;
                        case Foreground.Kind.Prepare:
                            _prepared = true;
                            PrepareNonce = frame.Nonce;
                            stream.EnqueueInbound(EncodeForeground(Foreground.Kind.PrepareAck, frame.Nonce));
                            break;
                        case Foreground.Kind.Check:
                            var replyKind = !_prepared || _begun ? Foreground.Kind.Visible : Foreground.Kind.Prepared;
                            var payload = replyKind == Foreground.Kind.Prepared ? Text("kx") + " " + Text("sign") : null;
                            stream.EnqueueInbound(EncodeForeground(replyKind, frame.Nonce, payload));
                            break;
                        case Foreground.Kind.Begin:
                            BeginNonce = frame.Nonce;
                            _begun = true;
                            var ev = BuildEvidence();
                            stream.EnqueueInbound(ConcatBytes(ev.Manifest, EncodeForeground(Foreground.Kind.Begun, frame.Nonce)));
                            break;
                    }
                }
            }
            catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (_lifetime.IsCancellationRequested) { }
            catch (Exception ex)
            {
                if (!_lifetime.IsCancellationRequested) RecordFault(ex);
            }
        }

        private Task<byte[]> BrokerAsync(FronteraTunnelOperation operation, byte[] request, CancellationToken cancellation)
        {
            Check(FronteraTunnelWire.TryDecode(request, out var fields), "installed host broker request valid");
            Dictionary<string, object> response;
            switch (operation)
            {
                case FronteraTunnelOperation.RegistrationOpen:
                    response = Reply("opened", "lease", _registrationLease, "nonce", fields["nonce"],
                        "binding", Proof.Hex(Proof.Hash(Hex(PublicKey))), "generation", fields["generation"]);
                    break;
                case FronteraTunnelOperation.Poll:
                    if (_proven) { response = Reply("registered"); break; }
                    _launch = ReplaceFingerprint(Text("launch"), PublicKey);
                    _launch[_launch.Length - 1] ^= (byte)(Hex(AttemptId).Last() ^ Hex(Text("attempt")).Last());
                    response = Reply("launch", "attempt", AttemptId, "user_id", Int("staff"), "role", "tech",
                        "challenge", Proof.Hex(_launch));
                    break;
                case FronteraTunnelOperation.Prove:
                    _proven = true;
                    HardElapsed = Volatile.Read(ref Now) + HardDuration;
                    FronteraTunnelWire.TryBase64Url(Text("session"), 16, out var sid);
                    FronteraTunnelWire.TryBase64Url(Text("authority"), 32, out var authority);
                    _binding = FronteraTunnelWire.Base64Url(Proof.BuildScopeBinding(_launch, 2, Hex(AttemptId), sid, authority,
                        Int("now") + HardElapsed, Text("viewer"), Text("host"), Text("socket")));
                    response = Reply("register_required", "attempt", AttemptId, "session", Text("session"), "registration",
                        Object("binding", _binding, "nonce", Text("registration_nonce"), "registerByMs", Unix + 12_000,
                            "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("now") + HardElapsed,
                            "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "hostSocketTarget", Text("socket")));
                    break;
                case FronteraTunnelOperation.RegisterHost:
                    response = Reply("connected", "bootstrap", Object("role", "host", "sid", Text("session"), "binding", _binding,
                        "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "sourceOrigin", Text("host"),
                        "socketTarget", Text("socket"), "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("now") + HardElapsed,
                        "tickets", Object("control", Text("control"), "media", Text("media"))));
                    break;
                case FronteraTunnelOperation.ChallengeMedia:
                    var renewal = ReplaceFingerprint(Text("renew"), PublicKey);
                    renewal[renewal.Length - 1] ^= (byte)++_renewal;
                    response = Reply("renewal", "challenge", Proof.Hex(renewal));
                    break;
                case FronteraTunnelOperation.RenewMedia:
                    response = Reply("renewed");
                    break;
                default:
                    throw new InvalidOperationException("Unexpected installed host broker op.");
            }
            return Task.FromResult(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(response)));
        }

        private void NotifyState()
        {
            try { _stateSignal.Release(); }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private void RecordFault(Exception ex)
        {
            lock (_sync) { if (_fault == null) _fault = ex; }
            _faultSignal.TrySetResult(true);
            NotifyState();
        }

        internal void ThrowIfFaulted()
        {
            Exception fault;
            lock (_sync) fault = _fault;
            if (fault != null) ExceptionDispatchInfo.Capture(fault).Throw();
        }

        internal void CheckNoFaults() => ThrowIfFaulted();

        internal async Task WaitForConditionAsync(Func<bool> predicate, string label)
        {
            var deadline = Environment.TickCount + 5000;
            while (true)
            {
                ThrowIfFaulted();
                if (predicate()) return;
                if (Environment.TickCount - deadline >= 0 || _lifetime.IsCancellationRequested)
                    throw new TimeoutException("Condition timed out: " + label);
                try { await _stateSignal.WaitAsync(15, _lifetime.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
            }
        }

        internal async Task WaitAsync(Task task, string label)
        {
            ThrowIfFaulted();
            var winner = await Task.WhenAny(task, _faultSignal.Task, Task.Delay(5000, _lifetime.Token)).ConfigureAwait(false);
            ThrowIfFaulted();
            if (winner != task) throw new TimeoutException("Media bridge test timed out: " + label);
            await task.ConfigureAwait(false);
        }

        internal async Task<T> WaitAsync<T>(Task<T> task, string label)
        {
            ThrowIfFaulted();
            var winner = await Task.WhenAny(task, _faultSignal.Task, Task.Delay(5000, _lifetime.Token)).ConfigureAwait(false);
            ThrowIfFaulted();
            if (winner != task) throw new TimeoutException("Media bridge test timed out: " + label);
            return await task.ConfigureAwait(false);
        }

        public bool TryReadLaunch(Dictionary<string, object> reply, out Proof.Launch launch) => _signer.TryReadLaunch(reply, out launch);
        public Task<string> SignLaunchAsync(Proof.Launch launch, Action acquired, CancellationToken cancellation) => _signer.SignLaunchAsync(launch, acquired, cancellation);
        public bool TryReadRegistration(Dictionary<string, object> reply, Proof.Launch launch, out Proof.Registration registration) => _signer.TryReadRegistration(reply, launch, out registration);
        public Task<string> SignRegistrationAsync(Proof.Registration registration, string kx, string sign, CancellationToken cancellation) => _signer.SignRegistrationAsync(registration, kx, sign, cancellation);
        public bool TryReadHostBootstrap(Dictionary<string, object> reply, Proof.Registration registration, out Proof.HostBootstrap bootstrap) => _signer.TryReadHostBootstrap(reply, registration, out bootstrap);
        public Task<string> SignRenewalAsync(Dictionary<string, object> reply, Proof.HostBootstrap bootstrap, CancellationToken cancellation) => _signer.SignRenewalAsync(reply, bootstrap, cancellation);
        public bool FinishRun(Proof.Launch launch) => _signer.FinishRun(launch);

        private static string Nonce(int value) => value.ToString("x32", CultureInfo.InvariantCulture);

        public void Dispose()
        {
            _lifetime.Cancel();
            Host.Dispose();
            Stream?.Dispose();
            _proof?.Dispose();
            try { _helperLoop.Wait(500); } catch (Exception) { }
            _lifetime.Dispose();
            _stateSignal.Dispose();
        }
    }

    private sealed class SyntheticWorkerInstalledFixture : IDisposable
    {
        private readonly object _sync = new object();
        private readonly CancellationTokenSource _lifetime = new CancellationTokenSource(15_000);
        private readonly SemaphoreSlim _stateSignal = new SemaphoreSlim(0, 1);
        private readonly TaskCompletionSource<bool> _faultSignal = Completion<bool>();
        private readonly string _registrationLease = new string('c', 64);
        private readonly FronteraTunnelOffer _offer;
        private byte[] _launch;
        private string _binding;
        private bool _prepared, _proven, _begun;
        private int _renewal;
        private Task _helperLoop = Task.CompletedTask;
        private Exception _fault;

        internal readonly FronteraInstalledForeground Host;
        internal readonly WorkerFronteraRun WorkerRun;
        internal BridgeTestStream Stream;
        internal SyntheticInstalledPeer Peer;
        internal FronteraForegroundMedia Media => Host.CurrentMedia;

        internal long Now = 10, HardElapsed;
        internal long HardDuration = 120_000;
        internal long QpcTicks = 150_000_000L;
        internal const long QpcFrequency = 10_000_000L;
        internal string AttemptId = Text("attempt"), PrepareNonce, BeginNonce;

        internal SyntheticWorkerInstalledFixture(int finalizeBudgetMs, int disposeBudgetMs)
        {
            _offer = Offer();
            Host = FronteraInstalledForeground.CreateSyntheticForTests(
                now: () => Volatile.Read(ref Now),
                offer: () => true,
                enableMediaChannel: true,
                trustedHelperReady: () => true,
                syntheticPresent: PresentSyntheticAsync,
                stopVisible: true,
                signedCleanupSupported: true,
                finalizeBudgetMs: finalizeBudgetMs,
                disposeBudgetMs: disposeBudgetMs,
                monitorPollMs: 5,
                exitPollMs: 5);
            Host.StateChanged += NotifyState;
            WorkerRun = new WorkerFronteraRun(Host, () => _offer, () => CurrentTime, BrokerExchange,
                expirySource: null, stopVerifier: new OwnerProofProvider());
        }

        private long _wallAt = long.MaxValue;
        internal void AdvanceBetweenUtcTicks()
        {
            Interlocked.Exchange(ref _wallAt, Interlocked.Read(ref Now));
            Interlocked.Increment(ref Now);
        }

        internal long Unix => CurrentTime.Unix;
        internal FronteraTunnelRunTime CurrentTime
        {
            get
            {
                var elapsed = Interlocked.Read(ref Now);
                return new FronteraTunnelRunTime(elapsed, Int("now") + Math.Min(elapsed, Interlocked.Read(ref _wallAt)));
            }
        }
        internal FronteraMediaScope MediaScope => new FronteraMediaScope(AttemptId, PrepareNonce, BeginNonce);

        internal FronteraStopResultSnapshot? ReadProof()
        {
            var media = Media;
            if (media == null || !media.TryGetProofIdentity(out var id, out var beginNonce)) return null;
            return media.Binding.Run.ReadStopProof(id, beginNonce);
        }

        internal async Task StartAndActivateAsync()
        {
            WorkerRun.Start();
            await WaitForConditionAsync(() => PrepareNonce != null && Media != null, "worker reached PREPARE").ConfigureAwait(false);
            Media.StateChanged += NotifyState;
            for (var i = 0; i < 5; i++)
            {
                Interlocked.Add(ref Now, 200);
                var targetTick = Peer.MonitorTicks + 3;
                await WaitForConditionAsync(() => Peer.MonitorTicks >= targetTick, "worker monitor refresh").ConfigureAwait(false);
                WorkerRun.Signal();
            }
            await WaitForConditionAsync(() => Media != null && Media.Channel.ActivePublished && !Media.IsPumpRunning, "worker reached Active").ConfigureAwait(false);
        }

        private Task<FronteraInstalledForeground.SyntheticLaunchContext> PresentSyntheticAsync(
            string attempt, string rendezvous, long until, long launchUntil, CancellationToken cancellation)
        {
            var dispatchedAt = Volatile.Read(ref Now);
            Interlocked.Add(ref Now, 2);
            var stream = new BridgeTestStream();
            stream.StateChanged += NotifyState;
            var peer = new SyntheticInstalledPeer { OnMonitorTick = NotifyState };
            Stream = stream;
            Peer = peer;
            _helperLoop = Task.Run(() => RunFakeHelperAsync(stream));
            return Task.FromResult(new FronteraInstalledForeground.SyntheticLaunchContext(
                stream, new FronteraPipeReader(stream), peer, stream,
                dispatchedAt, dispatchedAt + 1, dispatchedAt + 2,
                dispatched: true, qpcTicks: () => QpcTicks, qpcFrequency: QpcFrequency));
        }

        internal void SendRaw(byte[] bytes) => Stream.EnqueueInbound(bytes);
        internal void SendHelperStop() => Stream.EnqueueInbound(EncodeForeground(Foreground.Kind.Stop, new string('b', 32)));
        internal void SendSettled(bool work, bool inputs, bool buffers) => Stream.EnqueueInbound(EncodeSettled(MediaScope, work, inputs, buffers));

        internal (byte[] Manifest, byte[] Stop, byte[] Ended) BuildEvidence(bool confirmed = true)
        {
            byte[] EncodeJson(object payload) => Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(payload));
            string Key(byte fill) => Wire.Base64Url(Enumerable.Repeat(fill, 32).ToArray());
            byte[] Line(string kind, byte[] body)
            {
                var envelope = EncodeJson(Object("body", Wire.Base64Url(body),
                    "signature", Wire.Base64Url(OwnerProofProvider.TestSignature(body))));
                var text = $"FRONTERA-MEDIA-2 EVIDENCE {AttemptId} {PrepareNonce} {BeginNonce} {kind} {Wire.Base64Url(envelope)}\n";
                return Encoding.ASCII.GetBytes(text);
            }

            var manifest = EncodeJson(Object("type", "frontera-manifest-v2", "sid", Text("session"), "binding", _binding,
                "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"),
                "viewerKx", Key(209), "hostKx", Text("kx"), "viewerSign", Key(214), "hostSign", Text("sign"),
                "hardExpiryMs", Int("now") + HardElapsed));
            var digest = Wire.Base64Url(Proof.Hash(manifest));
            var stopBody = EncodeJson(Object("type", "frontera-stop-v2", "digest", digest,
                "challenge", Key(220), "deadlineMs", Unix + 2000));
            var endedBody = EncodeJson(Object("type", "frontera-ended-v2", "digest", digest,
                "confirmed", confirmed, "reason", confirmed ? "stop_confirmed" : "stop_unconfirmed",
                "endedMs", Unix));
            return (Line("MANIFEST", manifest), Line("STOP", stopBody), Line("ENDED", endedBody));
        }

        private async Task RunFakeHelperAsync(BridgeTestStream stream)
        {
            try
            {
                while (!_lifetime.IsCancellationRequested)
                {
                    var line = await stream.ReadOutboundLineAsync(_lifetime.Token).ConfigureAwait(false);
                    if (line == null) return;
                    if (line.StartsWith(FronteraMediaProtocol.Prefix + " ", StringComparison.Ordinal))
                    {
                        NotifyState();
                        continue;
                    }
                    var raw = Encoding.ASCII.GetBytes(line + "\n");
                    if (!Foreground.TryDecode(raw, out var frame)) continue;
                    switch (frame.Type)
                    {
                        case Foreground.Kind.Hello:
                            stream.EnqueueInbound(EncodeForeground(Foreground.Kind.HelloAck, frame.Nonce));
                            break;
                        case Foreground.Kind.Prepare:
                            _prepared = true;
                            PrepareNonce = frame.Nonce;
                            stream.EnqueueInbound(EncodeForeground(Foreground.Kind.PrepareAck, frame.Nonce));
                            NotifyState();
                            break;
                        case Foreground.Kind.Check:
                            var replyKind = !_prepared || _begun ? Foreground.Kind.Visible : Foreground.Kind.Prepared;
                            var payload = replyKind == Foreground.Kind.Prepared ? Text("kx") + " " + Text("sign") : null;
                            stream.EnqueueInbound(EncodeForeground(replyKind, frame.Nonce, payload));
                            break;
                        case Foreground.Kind.Begin:
                            BeginNonce = frame.Nonce;
                            _begun = true;
                            var ev = BuildEvidence();
                            stream.EnqueueInbound(ConcatBytes(ev.Manifest, EncodeForeground(Foreground.Kind.Begun, frame.Nonce)));
                            NotifyState();
                            break;
                    }
                }
            }
            catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (_lifetime.IsCancellationRequested) { }
            catch (Exception ex)
            {
                if (!_lifetime.IsCancellationRequested) RecordFault(ex);
            }
        }

        private Wire.ExchangeReply BrokerExchange(Wire.Request request, CancellationToken cancellation)
        {
            var bodyBytes = request.CopyBody();
            Check(FronteraTunnelWire.TryDecode(bodyBytes, out var fields), "worker broker request valid");
            var publicKey = request.PublicKey;
            Dictionary<string, object> response;
            switch (request.Operation)
            {
                case FronteraTunnelOperation.RegistrationOpen:
                    response = Reply("opened", "lease", _registrationLease, "nonce", fields["nonce"],
                        "binding", Proof.Hex(Proof.Hash(Hex(publicKey))), "generation", fields["generation"]);
                    break;
                case FronteraTunnelOperation.Poll:
                    if (_proven) { response = Reply("registered"); break; }
                    _launch = ReplaceFingerprint(Text("launch"), publicKey);
                    _launch[_launch.Length - 1] ^= (byte)(Hex(AttemptId).Last() ^ Hex(Text("attempt")).Last());
                    response = Reply("launch", "attempt", AttemptId, "user_id", Int("staff"), "role", "tech",
                        "challenge", Proof.Hex(_launch));
                    break;
                case FronteraTunnelOperation.Prove:
                    _proven = true;
                    HardElapsed = Volatile.Read(ref Now) + HardDuration;
                    FronteraTunnelWire.TryBase64Url(Text("session"), 16, out var sid);
                    FronteraTunnelWire.TryBase64Url(Text("authority"), 32, out var authority);
                    _binding = FronteraTunnelWire.Base64Url(Proof.BuildScopeBinding(_launch, 2, Hex(AttemptId), sid, authority,
                        Int("now") + HardElapsed, Text("viewer"), Text("host"), Text("socket")));
                    response = Reply("register_required", "attempt", AttemptId, "session", Text("session"), "registration",
                        Object("binding", _binding, "nonce", Text("registration_nonce"), "registerByMs", Unix + 12_000,
                            "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("now") + HardElapsed,
                            "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "hostSocketTarget", Text("socket")));
                    break;
                case FronteraTunnelOperation.RegisterHost:
                    response = Reply("connected", "bootstrap", Object("role", "host", "sid", Text("session"), "binding", _binding,
                        "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "sourceOrigin", Text("host"),
                        "socketTarget", Text("socket"), "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("now") + HardElapsed,
                        "tickets", Object("control", Text("control"), "media", Text("media"))));
                    break;
                case FronteraTunnelOperation.ChallengeMedia:
                    var renewal = ReplaceFingerprint(Text("renew"), publicKey);
                    renewal[renewal.Length - 1] ^= (byte)++_renewal;
                    response = Reply("renewal", "challenge", Proof.Hex(renewal));
                    break;
                case FronteraTunnelOperation.RenewMedia:
                    response = Reply("renewed");
                    break;
                default:
                    throw new InvalidOperationException("Unexpected worker broker op.");
            }
            return new Wire.ExchangeReply(HttpStatusCode.OK, Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(response)));
        }

        private void NotifyState()
        {
            try { _stateSignal.Release(); }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private void RecordFault(Exception ex)
        {
            lock (_sync) { if (_fault == null) _fault = ex; }
            _faultSignal.TrySetResult(true);
            NotifyState();
        }

        internal void ThrowIfFaulted()
        {
            Exception fault;
            lock (_sync) fault = _fault;
            if (fault != null) ExceptionDispatchInfo.Capture(fault).Throw();
        }

        internal void CheckNoFaults() => ThrowIfFaulted();

        internal async Task WaitForConditionAsync(Func<bool> predicate, string label)
        {
            var deadline = Environment.TickCount + 5000;
            while (true)
            {
                ThrowIfFaulted();
                if (predicate()) return;
                if (Environment.TickCount - deadline >= 0 || _lifetime.IsCancellationRequested)
                    throw new TimeoutException("Condition timed out: " + label);
                try { await _stateSignal.WaitAsync(15, _lifetime.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
            }
        }

        internal async Task WaitAsync(Task task, string label)
        {
            ThrowIfFaulted();
            var winner = await Task.WhenAny(task, _faultSignal.Task, Task.Delay(5000, _lifetime.Token)).ConfigureAwait(false);
            ThrowIfFaulted();
            if (winner != task) throw new TimeoutException("Media bridge test timed out: " + label);
            await task.ConfigureAwait(false);
        }

        public void Dispose()
        {
            _lifetime.Cancel();
            WorkerRun.Stop();
            Host.Dispose();
            Stream?.Dispose();
            try { WorkerRun.Completion?.Wait(500); } catch (Exception) { }
            try { _helperLoop.Wait(500); } catch (Exception) { }
            _lifetime.Dispose();
            _stateSignal.Dispose();
        }
    }

    private static MemoryStream BuildPanelMarkerImage(string markerText)
    {
        var image = new MemoryStream(new byte[1024]);
        using (var writer = new BinaryWriter(image, Encoding.ASCII, leaveOpen: true))
        {
            void Put(long position, uint value) { image.Position = position; writer.Write(value); }
            Put(0, 0x5a4d); Put(60, 0x40); Put(0x40, 0x00004550);
            Put(0x44, 0x00018664); Put(0x54, 0x00f0);
            Put(0x58, 0x20b); Put(0xc4, 16); Put(0xd8, 0x1000); Put(0xdc, 0x180);
            Put(0x150, 0x200); Put(0x154, 0x1000); Put(0x158, 0x200); Put(0x15c, 0x200);
            Put(0x20c, 0x00010000); Put(0x210, 10); Put(0x214, 0x80000018);
            Put(0x224, 0x00010000); Put(0x228, 42002); Put(0x22c, 0x80000030);
            Put(0x23c, 0x00010000); Put(0x240, 0); Put(0x244, 0x48);
            var bytes = Encoding.ASCII.GetBytes(markerText);
            Put(0x248, 0x1060); Put(0x24c, (uint)bytes.Length);
            image.Position = 0x260;
            writer.Write(bytes);
        }
        return image;
    }

    private static byte[] EncodeForeground(Foreground.Kind kind, string nonce, string payload = null)
    {
        if (!Foreground.TryEncode(kind, nonce, payload, out var bytes))
            throw new InvalidOperationException("Failed to encode test foreground frame.");
        return bytes;
    }

    private static byte[] EncodeSettled(FronteraMediaScope scope, bool work, bool inputs, bool buffers)
        => Encoding.ASCII.GetBytes(
            FronteraMediaProtocol.Prefix + " SETTLED " + scope.Attempt + " " + scope.Run + " " + scope.BeginNonce
            + " " + (work ? "1" : "0") + " " + (inputs ? "1" : "0") + " " + (buffers ? "1" : "0") + "\n");

    private static byte[] ConcatBytes(params byte[][] parts)
    {
        var total = 0;
        for (var i = 0; i < parts.Length; i++) total += parts[i].Length;
        var combined = new byte[total];
        var offset = 0;
        for (var i = 0; i < parts.Length; i++)
        {
            Buffer.BlockCopy(parts[i], 0, combined, offset, parts[i].Length);
            offset += parts[i].Length;
        }
        return combined;
    }

    private static string TrimNewline(byte[] bytes)
        => Encoding.ASCII.GetString(bytes, 0, bytes.Length - 1);

    private static TaskCompletionSource<T> Completion<T>()
        => new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);

    private static async Task<T> WaitBoundedTaskAsync<T>(Task<T> task, CancellationToken token, string label)
    {
        var winner = await Task.WhenAny(task, Task.Delay(5000, token)).ConfigureAwait(false);
        if (winner != task) throw new TimeoutException("Media bridge test timed out: " + label);
        return await task.ConfigureAwait(false);
    }

    private static async Task WaitBoundedTaskAsync(Task task, CancellationToken token, string label)
    {
        var winner = await Task.WhenAny(task, Task.Delay(5000, token)).ConfigureAwait(false);
        if (winner != task) throw new TimeoutException("Media bridge test timed out: " + label);
        await task.ConfigureAwait(false);
    }

    private sealed class MediaBridgeFixture : IFronteraTunnelRunIo, IFronteraTunnelRunSigner, IDisposable
    {
        private readonly object _sync = new object();
        private readonly CancellationTokenSource _lifetime = new CancellationTokenSource(15_000);
        private readonly SemaphoreSlim _stateSignal = new SemaphoreSlim(0, 1);
        private readonly TaskCompletionSource<bool> _faultSignal = Completion<bool>();
        private readonly string _registrationLease = new string('c', 64);
        private Proof _proof;
        private FronteraTunnelRunProofSigner _signer;
        private int _nonce, _connection, _renewal;
        private long _dispatched;
        private byte[] _launch;
        private string _binding;
        private bool _prepared, _proven, _begun;
        private Task _helperLoop = Task.CompletedTask;
        private Exception _fault;

        internal readonly FronteraTunnelRun Run;
        internal readonly FronteraForegroundEpochBinding Binding;
        internal BridgeTestStream Stream;
        internal FronteraForegroundMedia Media;

        internal readonly List<string> ReceivedStages = new List<string>();
        internal readonly List<string> ReceivedActives = new List<string>();
        internal readonly List<string> ReceivedRevokes = new List<string>();
        internal readonly List<string> ReceivedStopAcks = new List<string>();

        internal long Now = 10, WallOffset, PrepareAt, HardElapsed;
        internal long HardDuration = 120_000;
        internal long QpcTicks = 150_000_000L;
        internal const long QpcFrequency = 10_000_000L;
        internal Func<long> QpcTicksOverride;
        internal string AttemptId = Text("attempt"), PrepareNonce, BeginNonce;
        internal bool Visible = true, PeerCurrent = true, VerifyMessage = true, KeysReady = true, DropReadPeer;
        internal bool HoldNextCheck, SendManifestOnBegin = true, StageCombinedWithBegin, PreserveProofHoldForFinalizer;
        internal TaskCompletionSource<bool> PauseBeforeBeginCommit;
        internal TaskCompletionSource<bool> BeginWireReturned = Completion<bool>();
        internal TaskCompletionSource<bool> CheckHeld = Completion<bool>();
        internal FronteraTunnelRunDrain LastDrainResult;
        internal int WakeCount;

        internal MediaBridgeFixture(IFronteraStopSignatureVerifier stopVerifier)
        {
            var offer = Offer();
            Run = new FronteraTunnelRun(offer, () => CurrentTime, ReadPeerSnapshot, () => Nonce(++_nonce), this,
                (wire, wall) =>
                {
                    _proof = new Proof(wire, wall);
                    _signer = new FronteraTunnelRunProofSigner(_proof);
                    return this;
                }, stopVerifier);
            Binding = new FronteraForegroundEpochBinding(Run, offer.Generation, () => CurrentTime,
                stopVerifier, () => { Interlocked.Increment(ref WakeCount); NotifyState(); });
        }

        internal long Unix => Int("now") + Now + WallOffset;
        internal FronteraTunnelRunTime CurrentTime => new FronteraTunnelRunTime(Now, Unix);
        internal string ConnectionId => Nonce(10000 + _connection);
        internal FronteraMediaScope MediaScope => new FronteraMediaScope(AttemptId, PrepareNonce, BeginNonce);
        internal FronteraStopProofIdentity ProofIdentity
            => new FronteraStopProofIdentity(Binding.Generation, AttemptId, PrepareNonce, ConnectionId);
        public string PublicKey => _signer.PublicKey;

        internal void Advance(long delta) => Now += delta;

        internal void NextAttempt()
        {
            AttemptId = "101112131415161718191a1b1c1d1e20";
            _proven = _prepared = _begun = false;
            PrepareNonce = null;
            BeginNonce = null;
            ReceivedStages.Clear();
            ReceivedActives.Clear();
            ReceivedRevokes.Clear();
            ReceivedStopAcks.Clear();
            BeginWireReturned = Completion<bool>();
            CheckHeld = Completion<bool>();
        }

        internal FronteraStopResultSnapshot? ReadProof()
            => Run.ReadStopProof(ProofIdentity, BeginNonce);

        private long ReadQpcTicks() => QpcTicksOverride != null ? QpcTicksOverride() : QpcTicks;

        private Foreground.Peer ReadPeerSnapshot()
        {
            if (DropReadPeer) return default;
            return new Foreground.Peer(ConnectionId, 42, 7, 7, _dispatched + 1, _dispatched + 2,
                true, true, Visible, Visible);
        }

        internal async Task ActivateAsync()
        {
            await DriveAsync().ConfigureAwait(false);
            Advance(1000);
            await DriveAsync().ConfigureAwait(false);
            Check(Run.ReadNativeDeadlines().HasValue, "media bridge fixture reached Active");
        }

        internal async Task DriveAsync()
        {
            for (var i = 0; i < 40; i++)
            {
                var didWork = await WaitAsync(Run.StepAsync(), "DriveAsync step " + i).ConfigureAwait(false);
                if (!didWork) return;
            }
            throw new InvalidOperationException("MediaBridgeFixture did not quiesce.");
        }

        internal Task StartCleanupStepsAsync()
        {
            ThrowIfFaulted();
            Check(!Run.ReadNativeDeadlines().HasValue, "owner must be stopped before starting cleanup steps");
            return Task.Run(async () =>
            {
                var steps = new List<Task<bool>>();
                for (var i = 0; i < 6; i++)
                {
                    var step = Run.StepAsync();
                    if (step.IsCompleted)
                    {
                        if (!await step.ConfigureAwait(false)) break;
                    }
                    else
                    {
                        steps.Add(step);
                    }
                }
                if (steps.Count > 0) await Task.WhenAll(steps).ConfigureAwait(false);
                ThrowIfFaulted();
            });
        }

        internal async Task WaitForHelperStopHandledAsync()
        {
            await WaitAsync(Media.HelperStopHandled, "helper STOP handled").ConfigureAwait(false);
            Check(!Run.ReadNativeDeadlines().HasValue, "owner stopped after helper STOP handling");
        }

        internal Task WaitForInboundDrainedAsync(string label)
        {
            var target = Stream.InboundGeneration;
            return WaitForConditionAsync(() => Stream.DrainedGeneration >= target || !Media.Channel.Alive, label);
        }

        internal int SnapshotActiveCount() { lock (_sync) return ReceivedActives.Count; }
        internal List<string> SnapshotActives() { lock (_sync) return new List<string>(ReceivedActives); }
        internal List<string> SnapshotRevokes() { lock (_sync) return new List<string>(ReceivedRevokes); }

        private void NotifyState()
        {
            try { _stateSignal.Release(); }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private void RecordFault(Exception ex)
        {
            lock (_sync) { if (_fault == null) _fault = ex; }
            _faultSignal.TrySetResult(true);
            NotifyState();
        }

        internal void ThrowIfFaulted()
        {
            Exception fault;
            lock (_sync) fault = _fault;
            if (fault != null) ExceptionDispatchInfo.Capture(fault).Throw();
        }

        internal void CheckNoFaults() => ThrowIfFaulted();

        internal void SendRaw(byte[] bytes) => Stream.EnqueueInbound(bytes);

        internal void SendHelperStop(string nonce = null)
            => Stream.EnqueueInbound(EncodeForeground(Foreground.Kind.Stop, nonce ?? new string('d', 32)));

        internal void SendGrant(long seq, long elapsedSincePrepare, long untilUnix, long ttlMs)
        {
            var line = FronteraMediaProtocol.Prefix + " GRANT " + AttemptId + " " + PrepareNonce + " " + BeginNonce
                + " " + seq.ToString(CultureInfo.InvariantCulture)
                + " " + elapsedSincePrepare.ToString(CultureInfo.InvariantCulture)
                + " " + untilUnix.ToString(CultureInfo.InvariantCulture)
                + " " + ttlMs.ToString(CultureInfo.InvariantCulture) + "\n";
            Stream.EnqueueInbound(Encoding.ASCII.GetBytes(line));
        }

        internal void SendSettled(bool work, bool inputs, bool buffers)
            => Stream.EnqueueInbound(EncodeSettled(MediaScope, work, inputs, buffers));

        internal (byte[] Manifest, byte[] Stop, byte[] Ended) BuildEvidence(bool confirmed = true, long? signedUntil = null,
            long? endedUnix = null)
        {
            byte[] EncodeJson(object payload) => Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(payload));
            string Key(byte fill) => Wire.Base64Url(Enumerable.Repeat(fill, 32).ToArray());
            byte[] Line(string kind, byte[] body)
            {
                var envelope = EncodeJson(Object("body", Wire.Base64Url(body),
                    "signature", Wire.Base64Url(OwnerProofProvider.TestSignature(body))));
                var text = $"FRONTERA-MEDIA-2 EVIDENCE {AttemptId} {PrepareNonce} {BeginNonce} {kind} {Wire.Base64Url(envelope)}\n";
                return Encoding.ASCII.GetBytes(text);
            }

            var manifest = EncodeJson(Object("type", "frontera-manifest-v2", "sid", Text("session"), "binding", _binding,
                "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"),
                "viewerKx", Key(209), "hostKx", Text("kx"), "viewerSign", Key(214), "hostSign", Text("sign"),
                "hardExpiryMs", Int("now") + HardElapsed));
            var digest = Wire.Base64Url(Proof.Hash(manifest));
            var stopBody = EncodeJson(Object("type", "frontera-stop-v2", "digest", digest,
                "challenge", Key(220), "deadlineMs", signedUntil ?? Unix + 2000));
            var endedBody = EncodeJson(Object("type", "frontera-ended-v2", "digest", digest,
                "confirmed", confirmed, "reason", confirmed ? "stop_confirmed" : "stop_unconfirmed",
                "endedMs", endedUnix ?? Unix));
            return (Line("MANIFEST", manifest), Line("STOP", stopBody), Line("ENDED", endedBody));
        }

        internal Task WaitForActiveCountAsync(int expected)
            => WaitForConditionAsync(() =>
            {
                // The fake stream records bytes before the writer continuation commits.
                // Explicit in-flight tests use the write hooks instead of this barrier.
                lock (_sync) if (ReceivedActives.Count < expected) return false;
                return !Media.IsPumpRunning;
            }, "committed ACTIVE count " + expected);

        internal Task WaitForGrantActiveAsync(long grantSeq)
        {
            var marker = " 0 " + grantSeq.ToString(CultureInfo.InvariantCulture) + " ";
            return WaitForConditionAsync(() =>
            {
                lock (_sync)
                {
                    for (var i = ReceivedActives.Count - 1; i >= 0; i--)
                        if (ReceivedActives[i].IndexOf(marker, StringComparison.Ordinal) >= 0) return true;
                    return false;
                }
            }, "ACTIVE grantSeq " + grantSeq);
        }

        internal Task WaitForRevokeCountAsync(int expected)
            => WaitForConditionAsync(() => { lock (_sync) return ReceivedRevokes.Count >= expected; }, "REVOKE count " + expected);

        internal Task WaitForStopAckCountAsync(int expected)
            => WaitForConditionAsync(() => { lock (_sync) return ReceivedStopAcks.Count >= expected; }, "STOP_ACK count " + expected);

        internal async Task WaitForConditionAsync(Func<bool> predicate, string label)
        {
            var deadline = Environment.TickCount + 5000;
            while (true)
            {
                ThrowIfFaulted();
                if (predicate()) return;
                if (Environment.TickCount - deadline >= 0 || _lifetime.IsCancellationRequested)
                    throw new TimeoutException("Condition timed out: " + label);
                try { await _stateSignal.WaitAsync(15, _lifetime.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
            }
        }

        internal async Task WaitAsync(Task task, string label)
        {
            ThrowIfFaulted();
            var winner = await Task.WhenAny(task, _faultSignal.Task, Task.Delay(5000, _lifetime.Token)).ConfigureAwait(false);
            ThrowIfFaulted();
            if (winner != task) throw new TimeoutException("Media bridge test timed out: " + label);
            await task.ConfigureAwait(false);
        }

        internal async Task<T> WaitAsync<T>(Task<T> task, string label)
        {
            ThrowIfFaulted();
            var winner = await Task.WhenAny(task, _faultSignal.Task, Task.Delay(5000, _lifetime.Token)).ConfigureAwait(false);
            ThrowIfFaulted();
            if (winner != task) throw new TimeoutException("Media bridge test timed out: " + label);
            return await task.ConfigureAwait(false);
        }

        public Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation)
        {
            _dispatched = Now;
            _connection++;
            Now += 2;
            _proven = _prepared = _begun = false;

            Media?.Dispose();
            Stream?.Dispose();
            Stream = new BridgeTestStream();
            Stream.StateChanged += NotifyState;
            Check(FronteraForegroundMedia.TryCreate(Binding, attempt, ConnectionId, Stream, new FronteraPipeReader(Stream),
                () => PeerCurrent, () => VerifyMessage, () => Now, out Media,
                qpcTicks: ReadQpcTicks, qpcFrequency: QpcFrequency,
                preserveProofHoldForFinalizer: PreserveProofHoldForFinalizer),
                "MediaBridgeFixture creates FronteraForegroundMedia");
            Media.StateChanged += NotifyState;
            Media.Channel.Start();
            var localStream = Stream;
            _helperLoop = Task.Run(() => RunFakeHelperAsync(localStream));
            return Task.FromResult(new Foreground.Launch(attempt, 42, 7, _dispatched, launchUntil));
        }

        public async Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation)
        {
            var isBegin = Foreground.TryDecode(request, out var decoded) && decoded.Type == Foreground.Kind.Begin;
            var reply = await Media.ExchangeAsync(request, cancellation).ConfigureAwait(false);
            if (isBegin && reply != null && PauseBeforeBeginCommit != null)
            {
                BeginWireReturned.TrySetResult(true);
                await PauseBeforeBeginCommit.Task.ConfigureAwait(false);
            }
            return reply;
        }

        public Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation)
            => Media.Channel.AckAsync(response, until, cancellation);

        public async Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation)
        {
            LastDrainResult = await Media.DrainAsync(until, cancellation).ConfigureAwait(false);
            return LastDrainResult;
        }

        private async Task RunFakeHelperAsync(BridgeTestStream stream)
        {
            try
            {
                while (!_lifetime.IsCancellationRequested)
                {
                    var line = await stream.ReadOutboundLineAsync(_lifetime.Token).ConfigureAwait(false);
                    if (line == null) return;

                    if (line.StartsWith(FronteraMediaProtocol.Prefix + " ", StringComparison.Ordinal))
                    {
                        var tokens = line.Split(' ');
                        if (tokens.Length >= 2)
                        {
                            lock (_sync)
                            {
                                if (tokens[1] == "STAGE") ReceivedStages.Add(line);
                                else if (tokens[1] == "ACTIVE") ReceivedActives.Add(line);
                                else if (tokens[1] == "REVOKE") ReceivedRevokes.Add(line);
                            }
                            NotifyState();
                        }
                        continue;
                    }

                    var raw = Encoding.ASCII.GetBytes(line + "\n");
                    if (!Foreground.TryDecode(raw, out var frame)) continue;

                    switch (frame.Type)
                    {
                        case Foreground.Kind.Hello:
                            stream.EnqueueInbound(EncodeForeground(Foreground.Kind.HelloAck, frame.Nonce));
                            break;
                        case Foreground.Kind.Prepare:
                            _prepared = true;
                            PrepareNonce = frame.Nonce;
                            PrepareAt = Now;
                            stream.EnqueueInbound(EncodeForeground(Foreground.Kind.PrepareAck, frame.Nonce));
                            break;
                        case Foreground.Kind.Check:
                            if (HoldNextCheck)
                            {
                                HoldNextCheck = false;
                                CheckHeld.TrySetResult(true);
                                break;
                            }
                            var replyKind = !_prepared || _begun ? Foreground.Kind.Visible
                                : KeysReady ? Foreground.Kind.Prepared : Foreground.Kind.Pending;
                            var payload = replyKind == Foreground.Kind.Prepared ? Text("kx") + " " + Text("sign") : null;
                            stream.EnqueueInbound(EncodeForeground(replyKind, frame.Nonce, payload));
                            break;
                        case Foreground.Kind.Begin:
                            BeginNonce = frame.Nonce;
                            _begun = true;
                            var chunks = stream.SnapshotWriteChunks();
                            if (chunks.Count > 0)
                            {
                                var lastChunk = Encoding.ASCII.GetString(chunks[chunks.Count - 1]);
                                StageCombinedWithBegin = lastChunk.StartsWith(FronteraMediaProtocol.Prefix + " STAGE ", StringComparison.Ordinal)
                                    && lastChunk.IndexOf("\nFRONTERA-TUNNEL-2 BEGIN ", StringComparison.Ordinal) > 0;
                            }
                            if (SendManifestOnBegin)
                            {
                                var ev = BuildEvidence();
                                stream.EnqueueInbound(ConcatBytes(ev.Manifest, EncodeForeground(Foreground.Kind.Begun, frame.Nonce)));
                            }
                            else
                            {
                                stream.EnqueueInbound(EncodeForeground(Foreground.Kind.Begun, frame.Nonce));
                            }
                            break;
                        case Foreground.Kind.StopAck:
                            lock (_sync) ReceivedStopAcks.Add(line);
                            NotifyState();
                            break;
                    }
                }
            }
            catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (_lifetime.IsCancellationRequested) { }
            catch (Exception ex)
            {
                if (!_lifetime.IsCancellationRequested)
                    RecordFault(ex);
            }
        }

        public Task<byte[]> BrokerAsync(FronteraTunnelOperation operation, byte[] request, CancellationToken cancellation)
        {
            Check(FronteraTunnelWire.TryDecode(request, out var fields) && Equals(fields["public_key"], PublicKey),
                "broker uses same signer");
            Dictionary<string, object> response;
            switch (operation)
            {
                case FronteraTunnelOperation.RegistrationOpen:
                    response = Reply("opened", "lease", _registrationLease, "nonce", fields["nonce"],
                        "binding", Proof.Hex(Proof.Hash(Hex(PublicKey))), "generation", fields["generation"]);
                    break;
                case FronteraTunnelOperation.Poll:
                    if (_proven) { response = Reply("registered"); break; }
                    _launch = ReplaceFingerprint(Text("launch"), PublicKey);
                    _launch[_launch.Length - 1] ^= (byte)(Hex(AttemptId).Last() ^ Hex(Text("attempt")).Last());
                    response = Reply("launch", "attempt", AttemptId, "user_id", Int("staff"), "role", "tech",
                        "challenge", Proof.Hex(_launch));
                    break;
                case FronteraTunnelOperation.Prove:
                    _proven = true;
                    HardElapsed = Now + HardDuration;
                    FronteraTunnelWire.TryBase64Url(Text("session"), 16, out var sid);
                    FronteraTunnelWire.TryBase64Url(Text("authority"), 32, out var authority);
                    _binding = FronteraTunnelWire.Base64Url(Proof.BuildScopeBinding(_launch, 2, Hex(AttemptId), sid, authority,
                        Int("now") + HardElapsed, Text("viewer"), Text("host"), Text("socket")));
                    response = Reply("register_required", "attempt", AttemptId, "session", Text("session"), "registration",
                        Object("binding", _binding, "nonce", Text("registration_nonce"), "registerByMs", Unix + 12_000,
                            "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("now") + HardElapsed,
                            "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "hostSocketTarget", Text("socket")));
                    break;
                case FronteraTunnelOperation.RegisterHost:
                    response = Reply("connected", "bootstrap", Object("role", "host", "sid", Text("session"), "binding", _binding,
                        "purpose", "staff", "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "sourceOrigin", Text("host"),
                        "socketTarget", Text("socket"), "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("now") + HardElapsed,
                        "tickets", Object("control", Text("control"), "media", Text("media"))));
                    break;
                case FronteraTunnelOperation.ChallengeMedia:
                    var renewal = ReplaceFingerprint(Text("renew"), PublicKey);
                    renewal[renewal.Length - 1] ^= (byte)++_renewal;
                    response = Reply("renewal", "challenge", Proof.Hex(renewal));
                    break;
                case FronteraTunnelOperation.RenewMedia:
                    response = Reply("renewed");
                    break;
                default:
                    throw new InvalidOperationException("Unexpected broker operation.");
            }
            return Task.FromResult(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(response)));
        }

        public bool TryReadLaunch(Dictionary<string, object> reply, out Proof.Launch launch)
            => _signer.TryReadLaunch(reply, out launch);
        public Task<string> SignLaunchAsync(Proof.Launch launch, Action acquired, CancellationToken cancellation)
            => _signer.SignLaunchAsync(launch, acquired, cancellation);
        public bool TryReadRegistration(Dictionary<string, object> reply, Proof.Launch launch, out Proof.Registration registration)
            => _signer.TryReadRegistration(reply, launch, out registration);
        public Task<string> SignRegistrationAsync(Proof.Registration registration, string kx, string sign, CancellationToken cancellation)
            => _signer.SignRegistrationAsync(registration, kx, sign, cancellation);
        public bool TryReadHostBootstrap(Dictionary<string, object> reply, Proof.Registration registration, out Proof.HostBootstrap bootstrap)
            => _signer.TryReadHostBootstrap(reply, registration, out bootstrap);
        public Task<string> SignRenewalAsync(Dictionary<string, object> reply, Proof.HostBootstrap bootstrap, CancellationToken cancellation)
            => _signer.SignRenewalAsync(reply, bootstrap, cancellation);
        public bool FinishRun(Proof.Launch launch) => _signer.FinishRun(launch);

        private static string Nonce(int value) => value.ToString("x32", CultureInfo.InvariantCulture);

        public void Dispose()
        {
            _lifetime.Cancel();
            PauseBeforeBeginCommit?.TrySetResult(true);
            Media?.Dispose();
            Stream?.Dispose();
            _proof?.Dispose();
            try { _helperLoop.Wait(500); } catch (Exception) { }
            _lifetime.Dispose();
            _stateSignal.Dispose();
        }
    }

    private sealed class BridgeTestStream : Stream
    {
        private readonly object _sync = new object();
        private readonly List<byte> _inbound = new List<byte>();
        private readonly List<byte[]> _writeChunks = new List<byte[]>();
        private readonly List<byte> _outbound = new List<byte>();
        private int _readOffset;
        private int _outboundOffset;
        private long _inboundGeneration;
        private long _drainedGeneration;
        private bool _readEof;
        private bool _disposed;
        private TaskCompletionSource<bool> _readWaiter;
        private TaskCompletionSource<bool> _outboundWaiter;

        internal event Action StateChanged;
        internal Func<byte[], CancellationToken, Task> OnWriteAsync;
        internal readonly TaskCompletionSource<bool> DisposedSignal = Completion<bool>();

        internal int WriteChunkCount { get { lock (_sync) return _writeChunks.Count; } }
        internal long InboundGeneration { get { lock (_sync) return _inboundGeneration; } }
        internal long DrainedGeneration { get { lock (_sync) return _drainedGeneration; } }

        private void NotifyState()
        {
            var handler = StateChanged;
            if (handler == null) return;
            try { handler(); }
            catch (Exception) { }
        }

        internal List<byte[]> SnapshotWriteChunks()
        {
            lock (_sync) return new List<byte[]>(_writeChunks);
        }

        internal void EnqueueInbound(byte[] bytes)
        {
            TaskCompletionSource<bool> waiter;
            lock (_sync)
            {
                if (_disposed || _readEof) return;
                if (bytes.Length > 0) _inboundGeneration++;
                _inbound.AddRange(bytes);
                waiter = _readWaiter;
                _readWaiter = null;
            }
            waiter?.TrySetResult(true);
            NotifyState();
        }

        internal void CloseInboundEof()
        {
            TaskCompletionSource<bool> waiter;
            lock (_sync)
            {
                _readEof = true;
                waiter = _readWaiter;
                _readWaiter = null;
            }
            waiter?.TrySetResult(true);
            NotifyState();
        }

        internal void CompleteWrite(byte[] bytes)
        {
            lock (_sync)
            {
                if (_disposed) throw new ObjectDisposedException(nameof(BridgeTestStream));
            }
            RecordOutbound(bytes);
        }

        private void RecordOutbound(byte[] bytes)
        {
            TaskCompletionSource<bool> waiter;
            lock (_sync)
            {
                _writeChunks.Add((byte[])bytes.Clone());
                _outbound.AddRange(bytes);
                waiter = _outboundWaiter;
                _outboundWaiter = null;
            }
            waiter?.TrySetResult(true);
            NotifyState();
        }

        internal async Task<string> ReadOutboundLineAsync(CancellationToken cancellation)
        {
            while (true)
            {
                TaskCompletionSource<bool> waiter;
                lock (_sync)
                {
                    for (var i = _outboundOffset; i < _outbound.Count; i++)
                    {
                        if (_outbound[i] == (byte)'\n')
                        {
                            var len = i - _outboundOffset;
                            var line = new byte[len];
                            _outbound.CopyTo(_outboundOffset, line, 0, len);
                            _outboundOffset = i + 1;
                            return Encoding.ASCII.GetString(line);
                        }
                    }
                    if (_disposed) return null;
                    if (_outboundWaiter == null || _outboundWaiter.Task.IsCompleted)
                        _outboundWaiter = Completion<bool>();
                    waiter = _outboundWaiter;
                }
                using (cancellation.Register(() => waiter.TrySetResult(false)))
                {
                    await waiter.Task.ConfigureAwait(false);
                    if (cancellation.IsCancellationRequested) return null;
                }
            }
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            while (true)
            {
                TaskCompletionSource<bool> waiter;
                var drainedAdvanced = false;
                lock (_sync)
                {
                    if (_disposed) throw new ObjectDisposedException(nameof(BridgeTestStream));
                    if (cancellationToken.IsCancellationRequested)
                        throw new OperationCanceledException(cancellationToken);
                    var available = _inbound.Count - _readOffset;
                    if (available > 0)
                    {
                        var take = Math.Min(count, available);
                        _inbound.CopyTo(_readOffset, buffer, offset, take);
                        _readOffset += take;
                        if (_readOffset == _inbound.Count)
                        {
                            _inbound.Clear();
                            _readOffset = 0;
                        }
                        return take;
                    }
                    if (_drainedGeneration < _inboundGeneration)
                    {
                        _drainedGeneration = _inboundGeneration;
                        drainedAdvanced = true;
                    }
                    if (_readEof)
                    {
                        if (drainedAdvanced) NotifyState();
                        return 0;
                    }
                    if (_readWaiter == null || _readWaiter.Task.IsCompleted)
                        _readWaiter = Completion<bool>();
                    waiter = _readWaiter;
                }
                if (drainedAdvanced) NotifyState();
                using (cancellationToken.Register(() => waiter.TrySetResult(false)))
                    await waiter.Task.ConfigureAwait(false);
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            var copy = new byte[count];
            Buffer.BlockCopy(buffer, offset, copy, 0, count);
            var hook = OnWriteAsync;
            if (hook != null) return hook(copy, cancellationToken);
            CompleteWrite(copy);
            return Task.CompletedTask;
        }

        protected override void Dispose(bool disposing)
        {
            TaskCompletionSource<bool> readWaiter, outboundWaiter;
            lock (_sync)
            {
                _disposed = true;
                readWaiter = _readWaiter;
                _readWaiter = null;
                outboundWaiter = _outboundWaiter;
                _outboundWaiter = null;
            }
            readWaiter?.TrySetResult(false);
            outboundWaiter?.TrySetResult(false);
            DisposedSignal.TrySetResult(true);
            NotifyState();
            base.Dispose(disposing);
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

namespace EightWest.Agent
{
    internal static class Log
    {
        internal static void Warn(string message) { }
    }
}

namespace EightWest.DesktopSecurity
{
    internal static class DesktopPairingIdentity
    {
        internal static string ReadLogonSid(System.Security.Principal.WindowsIdentity identity) => null;
    }
}
