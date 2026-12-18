using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using EightWest.FronteraLocal;
using Foreground = EightWest.Agent.FronteraTunnelForeground;

internal static class FronteraMediaChannelTests
{
    private const string Attempt = "101112131415161718191a1b1c1d1e1f";
    private const string RunId = "202122232425262728292a2b2c2d2e2f";
    private const string BeginNonce = "303132333435363738393a3b3c3d3e3f";
    private const string HelloNonce = "404142434445464748494a4b4c4d4e4f";
    private const string CheckNonce1 = "505152535455565758595a5b5c5d5e5f";
    private const string CheckNonce2 = "5152535455565758595a5b5c5d5e5f60";
    private const string CheckNonce3 = "52535455565758595a5b5c5d5e5f6061";
    private const string StopNonce = "606162636465666768696a6b6c6d6e6f";
    private const string OtherId = "707172737475767778797a7b7c7d7e7f";

    private const string Kx = "az7mdGNYPL49wI_p0HZcJmb_UhDdUnydhwXkSSfIDVU";
    private const string Sign = "dPyio7OJ-xpk2b9SzA3UwpZPOATAz3x1XoUTxtuBmNw";
    private const string SessionId = "ICEiIyQlJicoKSorLC0uLw";
    private const string Binding = "Pk0_LqNw-qu_ZyXib1-Xxf2M4SsTD1wvjttW0RjtfP8";
    private const string Authority = "0uuZO2MUNSjnDc3H65yiEBDddpvpUlDCxbq_rRXUWOI";
    private const string ControlTicket = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
    private const string MediaTicket = "AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE";
    private const long ObservedUnix = 1797264000000L;
    private const long HardExpiryUnix = 1797264030000L;

    private static readonly FronteraMediaScope ValidScope = new FronteraMediaScope(Attempt, RunId, BeginNonce);
    private static int _checks;

    internal static async Task<int> RunAsync()
    {
        _checks = 0;
        await PanelOnlyRejectionsAsync();
        await V2ProtocolAndPublishGateAsync();
        await FragmentedCoalescedAndInterleavedAsync();
        await BadScopeAndAuthVerificationAsync();
        await StopPreemptionAndDisableLiveAsync();
        await ProofAfterStopAckAndRevokeAsync();
        await StaleQueuedWritesAndPriorityRevokeAsync();
        await StalledAndPartialWritesAmbiguityAsync();
        await StopWithQueuedAckAsync();
        await DispatchClaimDuringFinalPredicateAsync();
        await StageDeadlineThroughReplyAndCommitAsync();
        return _checks;
    }

    private static async Task PanelOnlyRejectionsAsync()
    {
        // Existing 6-arg constructor and 7-arg overload with media: null must both reject BEGIN, PREPARED, and media.
        foreach (var useOverloadWithNull in new[] { false, true })
        {
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                using (var channel = useOverloadWithNull
                    ? new FronteraForegroundChannel(stream, new FronteraPipeReader(stream), () => true, () => true,
                        _ => true, () => clock.ElapsedMilliseconds, media: null)
                    : new FronteraForegroundChannel(stream, new FronteraPipeReader(stream), () => true, () => true,
                        _ => true, () => clock.ElapsedMilliseconds))
                {
                    channel.Start();
                    Check(!channel.MediaEnabled && !channel.TryGetBoundScope(out _), "panel-only channel does not enable media");
                    Check(await WaitAsync(channel.ExchangeAsync(BeginWire(), cts.Token), cts.Token, "panel-only BEGIN") == null
                        && stream.WriteChunkCount == 0 && channel.Alive,
                        "panel-only channel rejects BEGIN without writing or closing");

                    var activeCalled = false;
                    Check(!channel.PublishActive(ValidScope), "panel-only channel refuses PublishActive");
                    Check(await WaitAsync(channel.SendActiveAsync(ValidScope, _ => { activeCalled = true; return ActiveJoinWire(ValidScope, 1); },
                        clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "panel-only ACTIVE") == FronteraMediaWriteStatus.Suppressed
                        && !activeCalled && stream.WriteChunkCount == 0,
                        "panel-only channel suppresses ACTIVE without invoking callback or writing");
                    Check(await WaitAsync(channel.RevokeAsync(clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "panel-only REVOKE")
                        == FronteraMediaWriteStatus.Suppressed && stream.WriteChunkCount == 0,
                        "panel-only channel suppresses REVOKE without writing");

                    // Panel-only rejects FRONTERA-MEDIA-2 records from helper and closes.
                    var checkTask = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token);
                    Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(Wire(Foreground.Kind.Check, CheckNonce1)),
                        "panel-only CHECK written");
                    stream.EnqueueInbound(GrantWire(ValidScope, 1));
                    Check(await WaitAsync(checkTask, cts.Token, "panel-only media reject") == null,
                        "panel-only rejects helper media frame and fails pending CHECK");
                    await WaitAsync(stream.DisposedSignal.Task, cts.Token, "panel-only media reject close");
                    Check(!channel.Alive, "panel-only closes channel on helper media frame");
                }
            }

            // Panel-only overload with media: null still rejects CHECK->PREPARED.
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream), () => true, () => true,
                    _ => true, () => clock.ElapsedMilliseconds, media: null))
                {
                    channel.Start();
                    var checkTask = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token);
                    await stream.ReadOutboundLineAsync(cts.Token);
                    stream.EnqueueInbound(PreparedWire(CheckNonce1));
                    Check(await WaitAsync(checkTask, cts.Token, "panel-only PREPARED reject") == null,
                        "media:null overload rejects CHECK->PREPARED");
                    await WaitAsync(stream.DisposedSignal.Task, cts.Token, "panel-only PREPARED close");
                }
            }
        }
    }

    private static async Task V2ProtocolAndPublishGateAsync()
    {
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var current = true;
            var received = new List<FronteraMediaHelperMessage>();
            string seenAttempt = null, seenBeginNonce = null;
            var stageCalls = 0;
            var stageWire = StageWire(ValidScope, 1);

            var callbacks = new FronteraMediaCallbacks(
                (attempt, beginNonce) =>
                {
                    stageCalls++;
                    seenAttempt = attempt;
                    seenBeginNonce = beginNonce;
                    return new FronteraMediaStage(ValidScope, stageWire);
                },
                msg => received.Add(msg));

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => current, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                Check(channel.MediaEnabled && !channel.TryGetBoundScope(out _) && !channel.ActivePublished,
                    "media channel starts opt-in with unbound scope and inactive publish gate");

                // HELLO -> HELLO_ACK
                var hello = channel.ExchangeAsync(Wire(Foreground.Kind.Hello, HelloNonce), cts.Token);
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(Wire(Foreground.Kind.Hello, HelloNonce)), "V2 HELLO written");
                stream.EnqueueInbound(Wire(Foreground.Kind.HelloAck, HelloNonce));
                Check(await WaitAsync(hello, cts.Token, "V2 HELLO_ACK") != null, "V2 HELLO->HELLO_ACK accepted");

                // PREPARE -> PREPARE_ACK
                var prepare = channel.ExchangeAsync(Wire(Foreground.Kind.Prepare, RunId), cts.Token);
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(Wire(Foreground.Kind.Prepare, RunId)), "V2 PREPARE written");
                stream.EnqueueInbound(Wire(Foreground.Kind.PrepareAck, RunId));
                Check(await WaitAsync(prepare, cts.Token, "V2 PREPARE_ACK") != null, "V2 PREPARE->PREPARE_ACK accepted");

                // CHECK -> PENDING then CHECK -> PREPARED
                var checkPending = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token);
                stream.EnqueueInbound(Wire(Foreground.Kind.Pending, CheckNonce1));
                Check(await WaitAsync(checkPending, cts.Token, "V2 PENDING") != null, "V2 CHECK->PENDING accepted");

                var checkPrepared = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce2), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token);
                stream.EnqueueInbound(PreparedWire(CheckNonce2));
                var preparedReply = await WaitAsync(checkPrepared, cts.Token, "V2 PREPARED");
                Check(preparedReply != null && Foreground.TryDecode(preparedReply, out var prepFrame)
                    && prepFrame.Type == Foreground.Kind.Prepared && prepFrame.Fields[0] == Kx && prepFrame.Fields[1] == Sign,
                    "V2 permits CHECK->PREPARED");

                var stageBounds = new FronteraTunnelRunDeadlines(RunId, 1, 1000, ObservedUnix,
                    26_000, 41_000, 81_000, 121_000, 2_500, 11_000);
                var stagingDeadlines = new FronteraTunnelRunStagingDeadlines(Attempt, BeginNonce, 2_500, stageBounds);
                Check(FronteraMediaStage.TryCreate(stagingDeadlines, 5000, out var createdStage)
                    && createdStage.Scope.Matches(ValidScope) && createdStage.Until == stagingDeadlines.Until
                    && createdStage.Frame.SequenceEqual(stageWire),
                    "FronteraMediaStage.TryCreate encodes canonical STAGE with bound scope and owner deadline");
                var expiredStaging = new FronteraTunnelRunStagingDeadlines(Attempt, BeginNonce, 1000, stageBounds);
                Check(!FronteraMediaStage.TryCreate(expiredStaging, 5000, out _),
                    "FronteraMediaStage.TryCreate rejects expired staging deadlines");

                // BEGIN prepends STAGE immediately before BEGIN in ONE single bounded write.
                var chunksBeforeBegin = stream.WriteChunkCount;
                var beginWire = BeginWire();
                var beginTask = channel.ExchangeAsync(beginWire, clock.ElapsedMilliseconds + 2000, cts.Token);

                var outStage = await stream.ReadOutboundLineAsync(cts.Token);
                var outBegin = await stream.ReadOutboundLineAsync(cts.Token);
                var chunks = stream.SnapshotWriteChunks();
                Check(chunks.Count == chunksBeforeBegin + 1, "STAGE and BEGIN are sent in a single WriteAsync call");
                Check(outStage == TrimLf(stageWire) && outBegin == TrimLf(beginWire),
                    "STAGE is immediately prepended before BEGIN");
                var combinedExpected = Concat(stageWire, beginWire);
                Check(chunks[chunksBeforeBegin].SequenceEqual(combinedExpected),
                    "single write chunk equals exact STAGE + BEGIN bytes");
                Check(stageCalls == 1 && seenAttempt == Attempt && seenBeginNonce == BeginNonce,
                    "STAGE owner callback receives exact BEGIN attempt and nonce");
                Check(channel.TryGetBoundScope(out var bound) && bound.Matches(ValidScope),
                    "immutable scope is bound on BEGIN");

                // ACTIVE and PublishActive remain blocked while BEGUN is still pending.
                var activeCallbackCount = 0;
                Check(!channel.PublishActive(ValidScope), "PublishActive rejected before BEGUN arrives");
                Check(await WaitAsync(channel.SendActiveAsync(ValidScope, _ => { activeCallbackCount++; return ActiveJoinWire(ValidScope, 2); },
                    clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "ACTIVE before BEGUN") == FronteraMediaWriteStatus.Suppressed
                    && activeCallbackCount == 0,
                    "ACTIVE disallowed before BEGUN without invoking callback");

                // Complete BEGIN with BEGUN.
                stream.EnqueueInbound(Wire(Foreground.Kind.Begun, BeginNonce));
                var begunReply = await WaitAsync(beginTask, cts.Token, "V2 BEGUN");
                Check(begunReply != null && Foreground.TryDecode(begunReply, out var begunFrame)
                    && begunFrame.Type == Foreground.Kind.Begun && begunFrame.Nonce == BeginNonce,
                    "V2 permits BEGIN->BEGUN");

                // ACTIVE remains disallowed AFTER BEGUN until committed owner explicitly publishes!
                Check(!channel.ActivePublished, "BEGUN alone does not publish ACTIVE");
                Check(await WaitAsync(channel.SendActiveAsync(ValidScope, _ => { activeCallbackCount++; return ActiveJoinWire(ValidScope, 2); },
                    clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "ACTIVE before PublishActive") == FronteraMediaWriteStatus.Suppressed
                    && activeCallbackCount == 0,
                    "ACTIVE disallowed until committed owner explicitly publishes");

                // PublishActive validates scope and current auth.
                var wrongScope = new FronteraMediaScope(Attempt, RunId, OtherId);
                Check(!channel.PublishActive(wrongScope) && !channel.ActivePublished, "PublishActive rejects wrong scope");
                current = false;
                Check(!channel.PublishActive(ValidScope) && !channel.ActivePublished, "PublishActive rejects non-current auth");
                current = true;
                Check(channel.PublishActive(ValidScope) && channel.ActivePublished, "committed owner explicitly publishes ACTIVE");

                // Second BEGIN on same channel is rejected without writing.
                var chunksBeforeDupBegin = stream.WriteChunkCount;
                Check(await WaitAsync(channel.ExchangeAsync(BeginWire(), cts.Token), cts.Token, "second BEGIN") == null
                    && stream.WriteChunkCount == chunksBeforeDupBegin && channel.Alive,
                    "second BEGIN rejected without writing or disturbing active channel");

                // ACTIVE rejects wrong scope, null, invalid frames, and embedded-LF smuggling without closing channel.
                Check(await WaitAsync(channel.SendActiveAsync(wrongScope, _ => { activeCallbackCount++; return ActiveJoinWire(wrongScope, 2); },
                    clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "wrong scope ACTIVE") == FronteraMediaWriteStatus.Suppressed
                    && activeCallbackCount == 0,
                    "SendActiveAsync rejects wrong scope before calling owner");

                foreach (var badActive in new[]
                {
                    null,
                    StageWire(ValidScope, 2),
                    ActiveJoinWire(wrongScope, 2),
                    Concat(ActiveJoinWire(ValidScope, 2), Wire(Foreground.Kind.Check, CheckNonce3)),
                })
                {
                    Check(await WaitAsync(channel.SendActiveAsync(ValidScope, _ => badActive,
                        clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "invalid ACTIVE") == FronteraMediaWriteStatus.Suppressed,
                        "SendActiveAsync rejects invalid, mismatched, or smuggled ACTIVE bytes");
                }
                Check(stream.WriteChunkCount == chunksBeforeDupBegin && channel.Alive,
                    "suppressed invalid ACTIVE writes zero bytes and preserves channel");

                // Valid join-pending and transport-joined ACTIVE writes succeed.
                var joinActive = ActiveJoinWire(ValidScope, 2);
                var transportActive = ActiveTransportWire(ValidScope, 3, grantSeq: 1);
                Check(await WaitAsync(channel.SendActiveAsync(ValidScope, s => { Check(s.Matches(ValidScope), "scope passed to callback"); return joinActive; },
                    clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "join ACTIVE") == FronteraMediaWriteStatus.Sent,
                    "join-pending ACTIVE sent after PublishActive");
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(joinActive), "exact join-pending ACTIVE bytes written");

                Check(await WaitAsync(channel.SendActiveAsync(ValidScope, _ => transportActive,
                    clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "transport ACTIVE") == FronteraMediaWriteStatus.Sent,
                    "transport-joined ACTIVE sent");
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(transportActive), "exact transport-joined ACTIVE bytes written");
            }
        }

        // Disallowed V2 replies: CHECK->BEGUN, BEGIN->VISIBLE, BEGIN->PREPARED, and pre-BEGIN media.
        await AssertDisallowedV2Async(Wire(Foreground.Kind.Check, CheckNonce1), Wire(Foreground.Kind.Begun, CheckNonce1), "CHECK->BEGUN");
        await AssertDisallowedV2Async(BeginWire(), Wire(Foreground.Kind.Visible, BeginNonce), "BEGIN->VISIBLE");
        await AssertDisallowedV2Async(BeginWire(), PreparedWire(BeginNonce), "BEGIN->PREPARED");
        await AssertPreBeginMediaRejectedAsync();
    }

    private static async Task AssertDisallowedV2Async(byte[] request, byte[] badReply, string label)
    {
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                _ => { });
            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                var exchange = channel.ExchangeAsync(request, cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token);
                if (Foreground.TryDecode(request, out var decoded) && decoded.Type == Foreground.Kind.Begin)
                    await stream.ReadOutboundLineAsync(cts.Token);
                stream.EnqueueInbound(badReply);
                Check(await WaitAsync(exchange, cts.Token, label) == null, "V2 rejects disallowed reply " + label);
                await WaitAsync(stream.DisposedSignal.Task, cts.Token, label + " close");
                Check(!channel.Alive, "disallowed V2 reply closes channel: " + label);
            }
        }
    }

    private static async Task AssertPreBeginMediaRejectedAsync()
    {
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var received = 0;
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                _ => Interlocked.Increment(ref received));
            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                var check = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token);
                stream.EnqueueInbound(EvidenceWire(ValidScope, "MANIFEST", "{\"stage\":\"early\"}"));
                Check(await WaitAsync(check, cts.Token, "pre-BEGIN media") == null && Volatile.Read(ref received) == 0,
                    "media frames arriving before BEGIN scope binding are rejected and never dispatched");
                await WaitAsync(stream.DisposedSignal.Task, cts.Token, "pre-BEGIN media close");
            }
        }
    }

    private static async Task FragmentedCoalescedAndInterleavedAsync()
    {
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream { ReadChunkLimit = 3 })
        {
            var clock = Stopwatch.StartNew();
            var events = new List<string>();
            var eventsLock = new object();
            var manifestArrived = Completion<FronteraMediaHelperMessage>();
            var secondGrantArrived = Completion<bool>();
            var grantCount = 0;
            FronteraForegroundChannel channelRef = null;

            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg =>
                {
                    // Re-enter channel query inside callback to prove no monitor is held while calling owner.
                    Check(channelRef.Alive && channelRef.TryGetBoundScope(out var s) && s.Matches(ValidScope),
                        "owner callback runs without holding channel monitor");
                    lock (eventsLock) events.Add("MEDIA:" + msg.Kind);
                    if (msg.Kind == FronteraMediaHelperKind.Evidence)
                        manifestArrived.TrySetResult(msg);
                    else if (msg.Kind == FronteraMediaHelperKind.Grant && Interlocked.Increment(ref grantCount) == 2)
                        secondGrantArrived.TrySetResult(true);
                });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channelRef = channel;
                channel.Start();

                // Coalesced EVIDENCE MANIFEST + BEGUN delivered in 3-byte fragments.
                var beginTask = channel.ExchangeAsync(BeginWire(), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token); // STAGE
                await stream.ReadOutboundLineAsync(cts.Token); // BEGIN

                var manifestWire = EvidenceWire(ValidScope, "MANIFEST", "{\"m\":1}");
                var begunWire = Wire(Foreground.Kind.Begun, BeginNonce);
                stream.EnqueueInbound(Concat(manifestWire, begunWire));

                var manifestMsg = await WaitAsync(manifestArrived.Task, cts.Token, "fragmented MANIFEST");
                var begunReply = await WaitAsync(beginTask, cts.Token, "fragmented BEGUN");
                Check(manifestMsg.Kind == FronteraMediaHelperKind.Evidence
                    && manifestMsg.Evidence.Kind == FronteraStopEvidenceKind.Manifest
                    && manifestMsg.Scope.Matches(ValidScope),
                    "fragmented coalesced MANIFEST decoded with bound scope");
                Check(begunReply != null && Foreground.TryDecode(begunReply, out var begunFrame)
                    && begunFrame.Type == Foreground.Kind.Begun,
                    "interleaved MANIFEST never satisfies N2 BEGIN; following BEGUN satisfies BEGIN");

                Check(channel.PublishActive(ValidScope), "publish active after fragmented BEGUN");

                // Coalesced GRANT #1 + GRANT #2 + VISIBLE delivered in 5-byte fragments while CHECK is pending.
                stream.ReadChunkLimit = 5;
                var checkTask = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token);
                stream.EnqueueInbound(Concat(
                    GrantWire(ValidScope, 1),
                    GrantWire(ValidScope, 2),
                    Wire(Foreground.Kind.Visible, CheckNonce1)));

                await WaitAsync(secondGrantArrived.Task, cts.Token, "interleaved GRANTs");
                var visibleReply = await WaitAsync(checkTask, cts.Token, "interleaved VISIBLE");
                Check(visibleReply != null && Foreground.TryDecode(visibleReply, out var visFrame)
                    && visFrame.Type == Foreground.Kind.Visible && visFrame.Nonce == CheckNonce1,
                    "interleaved fragmented GRANTs dispatch before _reply and never satisfy N2 CHECK");

                lock (eventsLock)
                {
                    Check(events.Count == 3 && events[0] == "MEDIA:Evidence" && events[1] == "MEDIA:Grant" && events[2] == "MEDIA:Grant",
                        "interleaved media messages dispatched in exact wire order");
                }
            }
        }
    }

    private static async Task BadScopeAndAuthVerificationAsync()
    {
        var wrongAttempt = new FronteraMediaScope(OtherId, RunId, BeginNonce);
        var wrongRun = new FronteraMediaScope(Attempt, OtherId, BeginNonce);
        var wrongBegin = new FronteraMediaScope(Attempt, RunId, OtherId);

        // Bad scope in GRANT, EVIDENCE, SETTLED and wrong-direction media verbs must all close without dispatching.
        var badFrames = new[]
        {
            new KeyValuePair<string, byte[]>("GRANT wrong attempt", GrantWire(wrongAttempt, 1)),
            new KeyValuePair<string, byte[]>("GRANT wrong run", GrantWire(wrongRun, 1)),
            new KeyValuePair<string, byte[]>("GRANT wrong beginNonce", GrantWire(wrongBegin, 1)),
            new KeyValuePair<string, byte[]>("EVIDENCE wrong beginNonce", EvidenceWire(wrongBegin, "MANIFEST", "{\"bad\":1}")),
            new KeyValuePair<string, byte[]>("SETTLED wrong run", SettledWire(wrongRun, true, true, true)),
            new KeyValuePair<string, byte[]>("helper STAGE wrong direction", StageWire(ValidScope, 1)),
            new KeyValuePair<string, byte[]>("helper ACTIVE wrong direction", ActiveJoinWire(ValidScope, 1)),
            new KeyValuePair<string, byte[]>("helper REVOKE wrong direction", RevokeWire(ValidScope)),
        };

        foreach (var entry in badFrames)
        {
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                var mediaDelivered = 0;
                var callbacks = new FronteraMediaCallbacks(
                    (a, n) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                    _ => Interlocked.Increment(ref mediaDelivered));
                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                    () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
                {
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    var check = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token);
                    await stream.ReadOutboundLineAsync(cts.Token);
                    stream.EnqueueInbound(entry.Value);
                    Check(await WaitAsync(check, cts.Token, entry.Key) == null && Volatile.Read(ref mediaDelivered) == 0,
                        "bad scope or direction rejected without dispatching: " + entry.Key);
                    await WaitAsync(stream.DisposedSignal.Task, cts.Token, entry.Key + " close");
                    Check(!channel.Alive, "channel closed on " + entry.Key);
                }
            }
        }

        // Unauthenticated peer (_verifyMessage == false) rejects media record before accepting.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var verified = true;
            var mediaDelivered = 0;
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                _ => Interlocked.Increment(ref mediaDelivered));
            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => Volatile.Read(ref verified), _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                Volatile.Write(ref verified, false);
                stream.EnqueueInbound(GrantWire(ValidScope, 1));
                await WaitAsync(stream.DisposedSignal.Task, cts.Token, "unverified GRANT close");
                Check(Volatile.Read(ref mediaDelivered) == 0 && !channel.Alive,
                    "unauthenticated GRANT closes channel without dispatching");
            }
        }

        // Non-current auth (_current == false) rejects live GRANT.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var current = true;
            var mediaDelivered = 0;
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                _ => Interlocked.Increment(ref mediaDelivered));
            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => Volatile.Read(ref current), () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                Volatile.Write(ref current, false);
                stream.EnqueueInbound(GrantWire(ValidScope, 1));
                await WaitAsync(stream.DisposedSignal.Task, cts.Token, "non-current GRANT close");
                Check(Volatile.Read(ref mediaDelivered) == 0 && !channel.Alive,
                    "non-current live GRANT closes channel without dispatching");
            }
        }

        // Invalid BuildStage results (null, wrong beginNonce, wrong attempt, wrong verb) write zero bytes and bind no scope.
        var badStages = new Func<FronteraMediaStage?>[]
        {
            () => null,
            () => new FronteraMediaStage(wrongBegin, StageWire(wrongBegin, 1)),
            () => new FronteraMediaStage(wrongAttempt, StageWire(wrongAttempt, 1)),
            () => new FronteraMediaStage(ValidScope, ActiveJoinWire(ValidScope, 1)),
        };

        for (var i = 0; i < badStages.Length; i++)
        {
            var provider = badStages[i];
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                var callbacks = new FronteraMediaCallbacks((a, b) => provider(), _ => { });
                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                    () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
                {
                    channel.Start();
                    Check(await WaitAsync(channel.ExchangeAsync(BeginWire(), cts.Token), cts.Token, "bad STAGE " + i) == null
                        && stream.WriteChunkCount == 0 && !channel.TryGetBoundScope(out _) && !channel.WriteAmbiguous,
                        "invalid STAGE suppresses BEGIN before writing or binding scope #" + i);
                }
            }
        }
    }

    private static async Task StopPreemptionAndDisableLiveAsync()
    {
        // 1. Helper STOP preempts pending CHECK reply AND queued ACTIVE write, dispatches local Stop BEFORE proof processing.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var order = new List<string>();
            var orderLock = new object();
            var checkWriteEntered = Completion<bool>();
            var releaseCheckWrite = Completion<bool>();
            var settledArrived = Completion<bool>();
            var stopDispatched = Completion<bool>();
            var activeCallbackRan = 0;

            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg =>
                {
                    lock (orderLock) order.Add("MEDIA:" + msg.Kind);
                    if (msg.Kind == FronteraMediaHelperKind.Settled) settledArrived.TrySetResult(true);
                });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true,
                _ =>
                {
                    lock (orderLock) order.Add("STOP");
                    stopDispatched.TrySetResult(true);
                    return true;
                },
                () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                Check(channel.PublishActive(ValidScope), "publish active before stop preemption test");

                // Hold the next CHECK write in stream.WriteAsync so an ACTIVE write queues behind it.
                stream.OnWriteAsync = async (bytes, _) =>
                {
                    stream.RecordOutbound(bytes);
                    checkWriteEntered.TrySetResult(true);
                    await releaseCheckWrite.Task.ConfigureAwait(false);
                };

                var pendingCheck = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token);
                await WaitAsync(checkWriteEntered.Task, cts.Token, "CHECK write entered");

                var queuedActive = channel.SendActiveAsync(ValidScope, _ =>
                {
                    Interlocked.Increment(ref activeCallbackRan);
                    return ActiveJoinWire(ValidScope, 2);
                }, clock.ElapsedMilliseconds + 3000, cts.Token);

                // Helper sends coalesced STOP + EVIDENCE STOP + SETTLED while CHECK write is held and ACTIVE is queued.
                stream.EnqueueInbound(Concat(
                    Wire(Foreground.Kind.Stop, StopNonce),
                    EvidenceWire(ValidScope, "STOP", "{\"stop\":1}"),
                    SettledWire(ValidScope, true, true, true)));

                await WaitAsync(stopDispatched.Task, cts.Token, "STOP dispatched immediately");
                Check(await WaitAsync(queuedActive, cts.Token, "queued ACTIVE preempted") == FronteraMediaWriteStatus.Suppressed
                    && Volatile.Read(ref activeCallbackRan) == 0,
                    "STOP immediately preempts queued ACTIVE without calling owner or waiting for held write");

                // Proof frames coalesced behind STOP still arrive strictly AFTER local Stop dispatch.
                await WaitAsync(settledArrived.Task, cts.Token, "post-STOP SETTLED");
                releaseCheckWrite.TrySetResult(true);
                stream.OnWriteAsync = null;
                Check(await WaitAsync(pendingCheck, cts.Token, "preempted CHECK") == null,
                    "STOP settles pending CHECK with null");

                lock (orderLock)
                {
                    Check(order.Count == 3 && order[0] == "STOP" && order[1] == "MEDIA:Evidence" && order[2] == "MEDIA:Settled",
                        "local Stop dispatched strictly before proof processing");
                }

                // Further live work disabled in outbound direction.
                Check(channel.LiveDisabled && !channel.ActivePublished && channel.Alive,
                    "live disabled after STOP while authenticated read side remains alive");
                Check(await WaitAsync(channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce2), cts.Token), cts.Token, "post-STOP CHECK") == null,
                    "post-STOP CHECK rejected");
                Check(await WaitAsync(channel.SendActiveAsync(ValidScope, _ => { Interlocked.Increment(ref activeCallbackRan); return ActiveJoinWire(ValidScope, 3); },
                    clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "post-STOP ACTIVE") == FronteraMediaWriteStatus.Suppressed
                    && Volatile.Read(ref activeCallbackRan) == 0,
                    "post-STOP ACTIVE suppressed");
                Check(!channel.PublishActive(ValidScope), "post-STOP PublishActive rejected");

                // Further live work disabled in inbound direction: GRANT after helper STOP is rejected & closes channel.
                var grantDeliveredAfterStop = false;
                stream.EnqueueInbound(GrantWire(ValidScope, 1));
                await WaitAsync(stream.DisposedSignal.Task, cts.Token, "post-STOP GRANT close");
                lock (orderLock) grantDeliveredAfterStop = order.Contains("MEDIA:Grant");
                Check(!grantDeliveredAfterStop && !channel.Alive,
                    "inbound GRANT after helper STOP is never dispatched and closes channel");
            }
        }

        // 2. Helper STOP arriving while buildActive callback is running suppresses the ACTIVE write before touching pipe.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var enteredBuildActive = Completion<bool>();
            var releaseBuildActive = Completion<bool>();
            var stopArrived = Completion<bool>();

            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => { stopArrived.TrySetResult(true); return true; },
                () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                Check(channel.PublishActive(ValidScope), "publish active");
                var chunksBeforeActive = stream.WriteChunkCount;

                var activeTask = Task.Run(() => channel.SendActiveAsync(ValidScope, _ =>
                {
                    enteredBuildActive.TrySetResult(true);
                    releaseBuildActive.Task.GetAwaiter().GetResult();
                    return ActiveJoinWire(ValidScope, 2);
                }, clock.ElapsedMilliseconds + 3000, cts.Token));

                await WaitAsync(enteredBuildActive.Task, cts.Token, "buildActive entered");
                stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                // STOP callback completes while buildActive is still running -> proves no monitor is held!
                await WaitAsync(stopArrived.Task, cts.Token, "STOP runs while buildActive executing");
                releaseBuildActive.TrySetResult(true);

                Check(await WaitAsync(activeTask, cts.Token, "ACTIVE suppressed after STOP during callback")
                    == FronteraMediaWriteStatus.Suppressed && stream.WriteChunkCount == chunksBeforeActive,
                    "STOP during buildActive suppresses write before touching pipe");
            }
        }

        // 3. Helper STOP overtaking pending BEGIN preempts BEGIN and keeps proof read side alive.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var stopArrived = Completion<bool>();
            var evidenceArrived = Completion<bool>();
            Task<byte[]> beginTaskRef = null;
            var callbacks = new FronteraMediaCallbacks(
                (a, n) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg => { if (msg.Kind == FronteraMediaHelperKind.Evidence) evidenceArrived.TrySetResult(true); });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true,
                _ =>
                {
                    Check(beginTaskRef != null && !beginTaskRef.IsCompleted,
                        "local Stop dispatches before pending BEGIN settles");
                    stopArrived.TrySetResult(true);
                    return true;
                },
                () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                var beginTask = channel.ExchangeAsync(BeginWire(), cts.Token);
                beginTaskRef = beginTask;
                await stream.ReadOutboundLineAsync(cts.Token); // STAGE
                await stream.ReadOutboundLineAsync(cts.Token); // BEGIN

                stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                await WaitAsync(stopArrived.Task, cts.Token, "STOP during BEGIN");
                Check(await WaitAsync(beginTask, cts.Token, "BEGIN preempted by STOP") == null,
                    "STOP preempts pending BEGIN");
                Check(!channel.PublishActive(ValidScope) && channel.Alive,
                    "PublishActive rejected after STOP during BEGIN while read side stays alive");
                stream.EnqueueInbound(EvidenceWire(ValidScope, "STOP", "{\"from\":\"begin\"}"));
                await WaitAsync(evidenceArrived.Task, cts.Token, "EVIDENCE after BEGIN STOP");
                Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "settle BEGIN STOP"),
                    "owner closes post-BEGIN STOP channel cleanly");
            }
        }
    }

    private static async Task ProofAfterStopAckAndRevokeAsync()
    {
        // 1. Real NamedPipe test: keep authenticated read side alive for EVIDENCE and SETTLED across STOP_ACK until owner closes.
        using (var pipe = new MediaPipeFixture())
        {
            await pipe.OpenAsync();
            var stopArrived = Completion<bool>();
            var stopEvidence = Completion<FronteraMediaHelperMessage>();
            var settledMsg = Completion<FronteraMediaHelperMessage>();
            var endedEvidence = Completion<FronteraMediaHelperMessage>();

            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg =>
                {
                    if (msg.Kind == FronteraMediaHelperKind.Evidence && msg.Evidence.Kind == FronteraStopEvidenceKind.Stop)
                        stopEvidence.TrySetResult(msg);
                    else if (msg.Kind == FronteraMediaHelperKind.Settled)
                        settledMsg.TrySetResult(msg);
                    else if (msg.Kind == FronteraMediaHelperKind.Evidence && msg.Evidence.Kind == FronteraStopEvidenceKind.Ended)
                        endedEvidence.TrySetResult(msg);
                });

            using (var channel = pipe.CreateChannel(() => true, () => true, _ => { stopArrived.TrySetResult(true); return true; }, callbacks))
            {
                var beginTask = channel.ExchangeAsync(BeginWire(), pipe.Token);
                Check(await pipe.ReadLineAsync() == TrimLf(StageWire(ValidScope, 1)), "pipe received prepended STAGE");
                Check(await pipe.ReadLineAsync() == TrimLf(BeginWire()), "pipe received BEGIN");
                await pipe.SendAsync(Wire(Foreground.Kind.Begun, BeginNonce));
                Check(await WaitAsync(beginTask, pipe.Token, "pipe BEGUN") != null && channel.PublishActive(ValidScope),
                    "pipe channel reaches published active");

                await pipe.SendAsync(Wire(Foreground.Kind.Stop, StopNonce));
                await WaitAsync(stopArrived.Task, pipe.Token, "pipe STOP");

                var ackDeadline = pipe.Now + 2000;
                var ackTask = channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce), ackDeadline, pipe.Token);
                Check(await pipe.ReadLineAsync() == TrimLf(Wire(Foreground.Kind.StopAck, StopNonce)), "pipe received STOP_ACK");
                await WaitAsync(ackTask, pipe.Token, "pipe AckAsync settled");
                Check(channel.Alive, "media channel stays alive AFTER STOP_ACK for proof observation");

                // Send EVIDENCE STOP, SETTLED, and EVIDENCE ENDED strictly AFTER STOP_ACK completed!
                await pipe.SendAsync(EvidenceWire(ValidScope, "STOP", "{\"after_ack\":true}"));
                var evStop = await WaitAsync(stopEvidence.Task, pipe.Token, "EVIDENCE STOP after ACK");
                Check(evStop.Scope.Matches(ValidScope) && evStop.Evidence.Kind == FronteraStopEvidenceKind.Stop,
                    "EVIDENCE STOP delivered after STOP_ACK");

                await pipe.SendAsync(SettledWire(ValidScope, true, true, true));
                var settled = await WaitAsync(settledMsg.Task, pipe.Token, "SETTLED after ACK");
                Check(settled.Settled.Confirmed, "SETTLED delivered after STOP_ACK");

                await pipe.SendAsync(EvidenceWire(ValidScope, "ENDED", "{\"confirmed\":true}"));
                var evEnded = await WaitAsync(endedEvidence.Task, pipe.Token, "EVIDENCE ENDED after ACK");
                Check(evEnded.Evidence.Kind == FronteraStopEvidenceKind.Ended && channel.Alive,
                    "EVIDENCE ENDED delivered after STOP_ACK and channel remains open until owner closes");

                // Owner closes while helper pipe is still open -> settles cleanly!
                Check(await WaitAsync(channel.CloseAndSettleAsync(pipe.Now + 2000, pipe.Token), pipe.Token, "owner close after proof")
                    && !channel.Alive,
                    "owner CloseAndSettleAsync terminates proof reader cleanly without waiting for helper EOF");
            }
        }

        // 2. Post-STOP_ACK auth loss closes channel without dispatching unverified proof.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var verified = true;
            var stopArrived = Completion<bool>();
            var mediaCount = 0;
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                _ => Interlocked.Increment(ref mediaCount));

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => Volatile.Read(ref verified), _ => { stopArrived.TrySetResult(true); return true; },
                () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                await WaitAsync(stopArrived.Task, cts.Token, "STOP before auth loss");
                await WaitAsync(channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce), clock.ElapsedMilliseconds + 2000, cts.Token),
                    cts.Token, "STOP_ACK before auth loss");
                Volatile.Write(ref verified, false);
                stream.EnqueueInbound(SettledWire(ValidScope, true, true, true));
                await WaitAsync(stream.DisposedSignal.Task, cts.Token, "post-ACK unverified close");
                Check(Volatile.Read(ref mediaCount) == 0 && !channel.Alive,
                    "unverified post-ACK SETTLED is rejected and closes channel");
            }
        }

        // 3. Late AckAsync (expired before writing) in post-BEGIN media mode does NOT close proof reading.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var stopArrived = Completion<bool>();
            var settledArrived = Completion<bool>();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg => { if (msg.Kind == FronteraMediaHelperKind.Settled) settledArrived.TrySetResult(true); });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => { stopArrived.TrySetResult(true); return true; },
                () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                await WaitAsync(stopArrived.Task, cts.Token, "STOP for late ACK");
                await WaitAsync(channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce), clock.ElapsedMilliseconds, cts.Token),
                    cts.Token, "expired AckAsync");
                Check(channel.Alive && !channel.WriteAmbiguous, "pre-write expired ACK keeps post-BEGIN proof reader alive");
                stream.EnqueueInbound(SettledWire(ValidScope, true, true, true));
                await WaitAsync(settledArrived.Task, cts.Token, "SETTLED after pre-write expired ACK");
                Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "close after late ACK"),
                    "owner closes channel cleanly");
            }
        }

        // 4. Service-initiated REVOKE: one-way irreversible, suppresses racing in-flight reply/GRANT, keeps proof reads alive across racing STOP+ACK.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var grantCount = 0;
            var stopArrived = Completion<bool>();
            var endedArrived = Completion<bool>();
            var settledArrived = Completion<bool>();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg =>
                {
                    if (msg.Kind == FronteraMediaHelperKind.Grant) Interlocked.Increment(ref grantCount);
                    else if (msg.Kind == FronteraMediaHelperKind.Settled) settledArrived.TrySetResult(true);
                    else if (msg.Kind == FronteraMediaHelperKind.Evidence && msg.Evidence.Kind == FronteraStopEvidenceKind.Ended)
                        endedArrived.TrySetResult(true);
                });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => { stopArrived.TrySetResult(true); return true; },
                () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                Check(channel.PublishActive(ValidScope), "publish active before REVOKE");

                var pendingCheck = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token);

                var revokeStatus = await WaitAsync(channel.RevokeAsync(ValidScope, clock.ElapsedMilliseconds + 2000, cts.Token),
                    cts.Token, "REVOKE send");
                Check(revokeStatus == FronteraMediaWriteStatus.Sent, "REVOKE sent");
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(RevokeWire(ValidScope)), "exact REVOKE wire frame written");
                Check(await WaitAsync(pendingCheck, cts.Token, "CHECK settled by REVOKE") == null,
                    "REVOKE immediately settles pending CHECK without closing proof channel");
                Check(channel.Alive && channel.LiveDisabled && !channel.ActivePublished,
                    "REVOKE disables live work irreversibly while keeping read side alive");

                // One-way irreversible: duplicate REVOKE and subsequent ACTIVE/CHECK are suppressed.
                var chunksAfterRevoke = stream.WriteChunkCount;
                Check(await WaitAsync(channel.RevokeAsync(ValidScope, clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "dup REVOKE")
                    == FronteraMediaWriteStatus.Suppressed && stream.WriteChunkCount == chunksAfterRevoke,
                    "REVOKE is one-way and does not write a duplicate frame");
                Check(await WaitAsync(channel.SendActiveAsync(ValidScope, _ => ActiveJoinWire(ValidScope, 2),
                    clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "ACTIVE after REVOKE") == FronteraMediaWriteStatus.Suppressed,
                    "ACTIVE permanently disabled after REVOKE");

                // Racing in-flight VISIBLE and GRANT are suppressed without breaking proof reading.
                stream.EnqueueInbound(Concat(
                    Wire(Foreground.Kind.Visible, CheckNonce1),
                    GrantWire(ValidScope, 1),
                    Wire(Foreground.Kind.Stop, StopNonce)));
                await WaitAsync(stopArrived.Task, cts.Token, "racing STOP after REVOKE");
                Check(Volatile.Read(ref grantCount) == 0 && channel.Alive,
                    "racing GRANT and reply after REVOKE are suppressed without breaking proof stream");

                await WaitAsync(channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce), clock.ElapsedMilliseconds + 2000, cts.Token),
                    cts.Token, "STOP_ACK after REVOKE+STOP");
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(Wire(Foreground.Kind.StopAck, StopNonce)),
                    "STOP_ACK written after racing STOP");

                stream.EnqueueInbound(Concat(
                    SettledWire(ValidScope, true, true, true),
                    EvidenceWire(ValidScope, "ENDED", "{\"after_revoke\":true}")));
                await WaitAsync(settledArrived.Task, cts.Token, "SETTLED after REVOKE");
                await WaitAsync(endedArrived.Task, cts.Token, "ENDED after REVOKE");
                Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "close after REVOKE proof"),
                    "owner closes channel after REVOKE proof");
            }
        }
    }

    private static async Task StaleQueuedWritesAndPriorityRevokeAsync()
    {
        // 1. Queued ACTIVE re-evaluates callback AFTER write wait and sends fresh owner bytes.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                Check(channel.PublishActive(ValidScope), "publish active for queued fresh test");

                var checkWriteEntered = Completion<bool>();
                var releaseCheckWrite = Completion<bool>();
                stream.OnWriteAsync = async (bytes, _) =>
                {
                    stream.RecordOutbound(bytes);
                    checkWriteEntered.TrySetResult(true);
                    await releaseCheckWrite.Task.ConfigureAwait(false);
                };

                var checkTask = channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token);
                await WaitAsync(checkWriteEntered.Task, cts.Token, "held CHECK entered");

                var ownerSnapshot = 1L;
                var buildActiveCalls = 0;
                var queuedActive = channel.SendActiveAsync(ValidScope, scope =>
                {
                    Interlocked.Increment(ref buildActiveCalls);
                    return ActiveJoinWire(scope, Volatile.Read(ref ownerSnapshot));
                }, clock.ElapsedMilliseconds + 3000, cts.Token);

                // Callback must NOT run until after the write wait!
                await Task.Delay(25, cts.Token);
                Check(Volatile.Read(ref buildActiveCalls) == 0 && !queuedActive.IsCompleted,
                    "ACTIVE callback is deferred until after write wait");

                // Owner state updates while ACTIVE is waiting.
                Volatile.Write(ref ownerSnapshot, 42);
                stream.OnWriteAsync = null;
                releaseCheckWrite.TrySetResult(true);
                stream.EnqueueInbound(Wire(Foreground.Kind.Visible, CheckNonce1));

                Check(await WaitAsync(checkTask, cts.Token, "CHECK after release") != null, "CHECK completes");
                Check(await WaitAsync(queuedActive, cts.Token, "queued fresh ACTIVE") == FronteraMediaWriteStatus.Sent
                    && Volatile.Read(ref buildActiveCalls) == 1,
                    "queued ACTIVE evaluates callback once after write wait and sends");
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(Wire(Foreground.Kind.Check, CheckNonce1)), "CHECK first");
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(ActiveJoinWire(ValidScope, 42)),
                    "ACTIVE writes fresh snapshot 42 read after write wait");
            }
        }

        // 2. Stale queued ACTIVE (callback returns null, or _current flips false while waiting) is suppressed without writing.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var current = true;
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => Volatile.Read(ref current), () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                Check(channel.PublishActive(ValidScope), "publish active for stale queued test");

                var writeEntered = Completion<bool>();
                var releaseWrite = Completion<bool>();
                stream.OnWriteAsync = async (bytes, _) =>
                {
                    stream.RecordOutbound(bytes);
                    writeEntered.TrySetResult(true);
                    await releaseWrite.Task.ConfigureAwait(false);
                };

                var inFlight = channel.SendActiveAsync(ValidScope, s => ActiveJoinWire(s, 10),
                    clock.ElapsedMilliseconds + 3000, cts.Token);
                await WaitAsync(writeEntered.Task, cts.Token, "in-flight ACTIVE entered");

                var staleNullCalled = 0;
                var staleNull = channel.SendActiveAsync(ValidScope, _ =>
                {
                    Interlocked.Increment(ref staleNullCalled);
                    Volatile.Write(ref current, false);
                    return null;
                }, clock.ElapsedMilliseconds + 3000, cts.Token);
                var staleAuthCalled = 0;
                var staleAuth = channel.SendActiveAsync(ValidScope, s =>
                {
                    Interlocked.Increment(ref staleAuthCalled);
                    return ActiveJoinWire(s, 11);
                }, clock.ElapsedMilliseconds + 3000, cts.Token);

                var chunksBeforeRelease = stream.WriteChunkCount;
                stream.OnWriteAsync = null;
                releaseWrite.TrySetResult(true);

                Check(await WaitAsync(inFlight, cts.Token, "in-flight ACTIVE") == FronteraMediaWriteStatus.Sent,
                    "in-flight ACTIVE finishes cleanly");
                Check(await WaitAsync(staleNull, cts.Token, "stale null ACTIVE") == FronteraMediaWriteStatus.Suppressed
                    && Volatile.Read(ref staleNullCalled) == 1
                    && await WaitAsync(staleAuth, cts.Token, "stale auth ACTIVE") == FronteraMediaWriteStatus.Suppressed
                    && Volatile.Read(ref staleAuthCalled) == 0 && stream.WriteChunkCount == chunksBeforeRelease,
                    "stale queued ACTIVE writes (null callback and stale auth) are suppressed after wait with zero bytes written");
            }
        }

        // 3. Priority REVOKE overtakes and immediately suppresses queued ACTIVE writes; wrong-scope REVOKE does not revoke.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, cts.Token);
                Check(channel.PublishActive(ValidScope), "publish active for priority REVOKE");

                // Wrong-scope REVOKE must not revoke the channel.
                var wrongScope = new FronteraMediaScope(Attempt, RunId, OtherId);
                Check(await WaitAsync(channel.RevokeAsync(wrongScope, clock.ElapsedMilliseconds + 2000, cts.Token),
                    cts.Token, "wrong-scope REVOKE") == FronteraMediaWriteStatus.Suppressed && !channel.LiveDisabled,
                    "wrong-scope REVOKE does not disable live channel");

                var writeEntered = Completion<bool>();
                var releaseWrite = Completion<bool>();
                stream.OnWriteAsync = async (bytes, _) =>
                {
                    stream.RecordOutbound(bytes);
                    writeEntered.TrySetResult(true);
                    await releaseWrite.Task.ConfigureAwait(false);
                };

                var active1 = channel.SendActiveAsync(ValidScope, s => ActiveJoinWire(s, 20),
                    clock.ElapsedMilliseconds + 3000, cts.Token);
                await WaitAsync(writeEntered.Task, cts.Token, "active1 entered");

                var queuedCallbacks = 0;
                var queued2 = channel.SendActiveAsync(ValidScope, s =>
                {
                    Interlocked.Increment(ref queuedCallbacks);
                    return ActiveJoinWire(s, 21);
                }, clock.ElapsedMilliseconds + 3000, cts.Token);
                var queued3 = channel.SendActiveAsync(ValidScope, s =>
                {
                    Interlocked.Increment(ref queuedCallbacks);
                    return ActiveJoinWire(s, 22);
                }, clock.ElapsedMilliseconds + 3000, cts.Token);

                var revokeTask = channel.RevokeAsync(ValidScope, clock.ElapsedMilliseconds + 3000, cts.Token);

                // Queued live writes must be suppressed IMMEDIATELY, even before active1 finishes!
                Check(await WaitAsync(queued2, cts.Token, "queued2 suppressed") == FronteraMediaWriteStatus.Suppressed
                    && await WaitAsync(queued3, cts.Token, "queued3 suppressed") == FronteraMediaWriteStatus.Suppressed
                    && Volatile.Read(ref queuedCallbacks) == 0,
                    "priority REVOKE immediately suppresses all queued ACTIVE writes before held write releases");

                stream.OnWriteAsync = null;
                releaseWrite.TrySetResult(true);

                Check(await WaitAsync(active1, cts.Token, "active1 finish") == FronteraMediaWriteStatus.Sent, "active1 finishes");
                Check(await WaitAsync(revokeTask, cts.Token, "priority REVOKE sent") == FronteraMediaWriteStatus.Sent, "priority REVOKE sent");
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(ActiveJoinWire(ValidScope, 20)), "active1 on wire");
                Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(RevokeWire(ValidScope)),
                    "REVOKE is the exact next frame written; suppressed ACTIVE writes never hit wire");
            }
        }
    }

    private static async Task StalledAndPartialWritesAmbiguityAsync()
    {
        var unobserved = 0;
        EventHandler<UnobservedTaskExceptionEventArgs> onUnobserved = (_, args) =>
        {
            Interlocked.Increment(ref unobserved);
            args.SetObserved();
        };
        TaskScheduler.UnobservedTaskException += onUnobserved;
        try
        {
            // 1. Partial write (throws IOException after partial bytes) closes, suppresses queued work, reports ambiguity once.
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                var ambiguityCount = 0;
                FronteraForegroundChannel channelRef = null;
                var callbacks = new FronteraMediaCallbacks(
                    (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                    _ => { },
                    () =>
                    {
                        Check(!channelRef.Alive && channelRef.WriteAmbiguous,
                            "ambiguity callback sees closed ambiguous channel without monitor deadlock");
                        Interlocked.Increment(ref ambiguityCount);
                    });

                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                    () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
                {
                    channelRef = channel;
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    Check(channel.PublishActive(ValidScope), "publish active for partial write");

                    var entered = Completion<bool>();
                    var failNow = Completion<bool>();
                    stream.OnWriteAsync = async (bytes, _) =>
                    {
                        // Simulate partial write of 10 bytes followed by IOException.
                        var partial = new byte[Math.Min(10, bytes.Length)];
                        Buffer.BlockCopy(bytes, 0, partial, 0, partial.Length);
                        stream.RecordOutbound(partial);
                        entered.TrySetResult(true);
                        await failNow.Task.ConfigureAwait(false);
                        throw new IOException("partial write fault");
                    };

                    var failing = channel.SendActiveAsync(ValidScope, s => ActiveJoinWire(s, 30),
                        clock.ElapsedMilliseconds + 3000, cts.Token);
                    await WaitAsync(entered.Task, cts.Token, "partial write entered");

                    var queuedCallbackCount = 0;
                    var queued = channel.SendActiveAsync(ValidScope, s =>
                    {
                        Interlocked.Increment(ref queuedCallbackCount);
                        return ActiveJoinWire(s, 31);
                    }, clock.ElapsedMilliseconds + 3000, cts.Token);

                    failNow.TrySetResult(true);

                    Check(await WaitAsync(failing, cts.Token, "partial write result") == FronteraMediaWriteStatus.Ambiguous,
                        "partial write reports Ambiguous");
                    Check(await WaitAsync(queued, cts.Token, "queued after partial write") == FronteraMediaWriteStatus.Suppressed
                        && Volatile.Read(ref queuedCallbackCount) == 0,
                        "partial write suppresses queued work without invoking owner");
                    Check(!channel.Alive && channel.WriteAmbiguous && stream.IsDisposed && Volatile.Read(ref ambiguityCount) == 1,
                        "partial write closes pipe and reports ambiguity exactly once");
                    Check(await WaitAsync(channel.RevokeAsync(ValidScope, clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "post-ambiguity REVOKE")
                        == FronteraMediaWriteStatus.Suppressed && Volatile.Read(ref ambiguityCount) == 1,
                        "subsequent calls after ambiguity are suppressed without double-reporting");
                }
            }

            // 2. Stalled ACTIVE write (ignores CancellationToken AND Dispose(), faults later) -> bounded Ambiguous, queued suppressed, no unobserved task.
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                var ambiguityCount = 0;
                var callbacks = new FronteraMediaCallbacks(
                    (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                    _ => { },
                    () => Interlocked.Increment(ref ambiguityCount));

                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                    () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
                {
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    Check(channel.PublishActive(ValidScope), "publish active for stalled write");

                    var entered = Completion<bool>();
                    var stalled = Completion<bool>();
                    stream.OnWriteAsync = (a, b) =>
                    {
                        entered.TrySetResult(true);
                        return stalled.Task; // Ignores CancellationToken and Dispose!
                    };

                    var stalledWrite = channel.SendActiveAsync(ValidScope, s => ActiveJoinWire(s, 40),
                        clock.ElapsedMilliseconds + 60, cts.Token);
                    await WaitAsync(entered.Task, cts.Token, "stalled write entered");

                    var queuedCalls = 0;
                    var queued = channel.SendActiveAsync(ValidScope, s =>
                    {
                        Interlocked.Increment(ref queuedCalls);
                        return ActiveJoinWire(s, 41);
                    }, clock.ElapsedMilliseconds + 3000, cts.Token);

                    Check(await WaitAsync(stalledWrite, cts.Token, "stalled ACTIVE bounded return") == FronteraMediaWriteStatus.Ambiguous,
                        "stalled ACTIVE hits deadline and returns Ambiguous promptly");
                    Check(await WaitAsync(queued, cts.Token, "queued behind stalled ACTIVE") == FronteraMediaWriteStatus.Suppressed
                        && Volatile.Read(ref queuedCalls) == 0,
                        "queued ACTIVE suppressed immediately when stalled write trips");
                    Check(!channel.Alive && channel.WriteAmbiguous && stream.IsDisposed && Volatile.Read(ref ambiguityCount) == 1,
                        "stalled write closes pipe and reports ambiguity once");

                    // While underlying Stream.WriteAsync is still stuck, CloseAndSettleAsync accurately reports false.
                    Check(!await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 40, cts.Token), cts.Token, "unsettled stalled write"),
                        "CloseAndSettleAsync returns false while underlying stalled write has not exited");

                    // Fault the detached stalled task later -> must be observed and unblock CloseAndSettleAsync!
                    stalled.SetException(new IOException("late fault from stalled write"));
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 1000, cts.Token), cts.Token, "settled stalled write"),
                        "CloseAndSettleAsync succeeds once detached stalled write exits");
                }
            }

            // 3. Stalled STAGE+BEGIN single bounded write (bounded by FronteraMediaStage.Until).
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                var ambiguityCount = 0;
                var stalledBegin = Completion<bool>();
                var callbacks = new FronteraMediaCallbacks(
                    (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1), clock.ElapsedMilliseconds + 60),
                    _ => { },
                    () => Interlocked.Increment(ref ambiguityCount));

                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                    () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
                {
                    channel.Start();
                    stream.OnWriteAsync = (a, b) => stalledBegin.Task;
                    Check(await WaitAsync(channel.ExchangeAsync(BeginWire(), cts.Token), cts.Token, "stalled STAGE+BEGIN") == null,
                        "stalled STAGE+BEGIN bounded by stage Until returns null promptly");
                    Check(!channel.Alive && channel.WriteAmbiguous && stream.IsDisposed && Volatile.Read(ref ambiguityCount) == 1,
                        "stalled STAGE+BEGIN closes channel and reports ambiguity");
                    stalledBegin.SetException(new IOException("late STAGE+BEGIN fault"));
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 1000, cts.Token), cts.Token, "settle stalled BEGIN"),
                        "stalled STAGE+BEGIN settles cleanly after late fault");
                }
            }

            // 4. Priority REVOKE timing out behind a long-deadline stalled ACTIVE write aborts BOTH and reports ambiguity once.
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                var ambiguityCount = 0;
                var callbacks = new FronteraMediaCallbacks(
                    (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                    _ => { },
                    () => Interlocked.Increment(ref ambiguityCount));

                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                    () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
                {
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    Check(channel.PublishActive(ValidScope), "publish active for revoke-vs-stalled test");

                    var entered = Completion<bool>();
                    var stalled = Completion<bool>();
                    stream.OnWriteAsync = (a, b) =>
                    {
                        entered.TrySetResult(true);
                        return stalled.Task;
                    };

                    var longActive = channel.SendActiveAsync(ValidScope, s => ActiveJoinWire(s, 50),
                        clock.ElapsedMilliseconds + 4000, cts.Token);
                    await WaitAsync(entered.Task, cts.Token, "long stalled ACTIVE entered");

                    var shortRevoke = channel.RevokeAsync(ValidScope, clock.ElapsedMilliseconds + 60, cts.Token);
                    Check(await WaitAsync(shortRevoke, cts.Token, "short REVOKE behind stalled ACTIVE") == FronteraMediaWriteStatus.Ambiguous,
                        "REVOKE timing out behind stalled write closes and returns Ambiguous");
                    Check(await WaitAsync(longActive, cts.Token, "long stalled ACTIVE woken immediately") == FronteraMediaWriteStatus.Ambiguous,
                        "stalled ACTIVE wakes immediately when REVOKE aborts channel");
                    Check(!channel.Alive && channel.WriteAmbiguous && Volatile.Read(ref ambiguityCount) == 1,
                        "ambiguity reported exactly once across REVOKE and aborted stalled write");
                    stalled.SetException(new IOException("late stalled fault after REVOKE abort"));
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 1000, cts.Token), cts.Token, "settle REVOKE abort"),
                        "channel settles after late stalled fault");
                }
            }

            // 5. Stalled STOP_ACK in post-BEGIN media mode closes unconditionally and reports ambiguity.
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                var ambiguityCount = 0;
                var stopArrived = Completion<bool>();
                var stalledAck = Completion<bool>();
                var callbacks = new FronteraMediaCallbacks(
                    (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                    _ => { },
                    () => Interlocked.Increment(ref ambiguityCount));

                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                    () => true, () => true, _ => { stopArrived.TrySetResult(true); return true; },
                    () => clock.ElapsedMilliseconds, callbacks))
                {
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                    await WaitAsync(stopArrived.Task, cts.Token, "STOP for stalled ACK");

                    stream.OnWriteAsync = (a, b) => stalledAck.Task;
                    await WaitAsync(channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce), clock.ElapsedMilliseconds + 60, cts.Token),
                        cts.Token, "stalled STOP_ACK");
                    Check(!channel.Alive && channel.WriteAmbiguous && stream.IsDisposed && Volatile.Read(ref ambiguityCount) == 1,
                        "stalled STOP_ACK closes channel unconditionally and reports ambiguity");
                    stalledAck.SetException(new IOException("late stalled STOP_ACK fault"));
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 1000, cts.Token), cts.Token, "settle stalled ACK"),
                        "stalled STOP_ACK settles after late fault");
                }
            }

            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
            Check(Volatile.Read(ref unobserved) == 0, "no unobserved task exceptions from stalled or partial writes");
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= onUnobserved;
        }
    }

    private static async Task StopWithQueuedAckAsync()
    {
        foreach (var atDeadline in new[] { false, true })
        using (var lifetime = new CancellationTokenSource(5000))
        using (var live = new CancellationTokenSource())
        using (var stream = new DuplexTestStream())
        {
            var stop = Completion<bool>();
            var pending = Completion<bool>();
            var settlement = Completion<bool>();
            var now = 10L;
            var writes = 0;
            var ambiguities = 0;
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                m => { if (m.Kind == FronteraMediaHelperKind.Settled) settlement.TrySetResult(true); },
                () => Interlocked.Increment(ref ambiguities));
            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => { stop.TrySetResult(true); return true; },
                () => Interlocked.Read(ref now), callbacks))
            {
                channel.Start();
                await CompleteBeginAsync(channel, stream, lifetime.Token);
                Check(channel.PublishActive(ValidScope), "activate before queued ACK");
                stream.OnWriteAsync = (bytes, token) =>
                {
                    Interlocked.Increment(ref writes);
                    return pending.Task;
                };
                var writing = channel.SendActiveAsync(ValidScope, s => ActiveJoinWire(s, 1), 3000, live.Token);
                Check(writes == 1, "live dispatch in flight");
                stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                await WaitAsync(stop.Task, lifetime.Token, "verified STOP");
                var ack = channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce), 4000, lifetime.Token);
                Check(!ack.IsCompleted, "ACK queued behind live write");
                if (atDeadline) Interlocked.Exchange(ref now, 3000);
                live.Cancel();
                await WaitAsync(ack, lifetime.Token, "ACK released without writing");
                Check(await WaitAsync(writing, lifetime.Token, "live dispatch canceled") == FronteraMediaWriteStatus.Ambiguous
                    && channel.LiveDisabled && channel.WriteAmbiguous && channel.Alive == !atDeadline
                    && writes == 1 && ambiguities == 1, "only a pre-deadline cancellation permits proof reads");
                if (!atDeadline)
                {
                    stream.EnqueueInbound(SettledWire(ValidScope, true, true, true));
                    await WaitAsync(settlement.Task, lifetime.Token, "reader still verifies local settlement");
                }
                pending.TrySetCanceled();
                Check(await channel.CloseAndSettleAsync(5000, lifetime.Token), "canceled writer and reader settled");
            }
        }
    }

    private static async Task DispatchClaimDuringFinalPredicateAsync()
    {
        // 1. ACTIVE: RevokeAsync latches during final _current() AFTER buildActive and scope checks -> stale ACTIVE suppressed, REVOKE sent.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var activeBuilt = 0;
            var predicateTriggered = 0;
            var enteredFinalPredicate = Completion<bool>();
            var releaseFinalPredicate = Completion<bool>();
            var settledArrived = Completion<bool>();

            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg => { if (msg.Kind == FronteraMediaHelperKind.Settled) settledArrived.TrySetResult(true); });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () =>
                {
                    if (Volatile.Read(ref activeBuilt) == 1
                        && Interlocked.CompareExchange(ref predicateTriggered, 1, 0) == 0)
                    {
                        enteredFinalPredicate.TrySetResult(true);
                        releaseFinalPredicate.Task.GetAwaiter().GetResult();
                    }
                    return true;
                },
                () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                try
                {
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    Check(channel.PublishActive(ValidScope), "publish active before final-predicate revoke test");
                    var chunksBefore = stream.WriteChunkCount;

                    var activeTask = Task.Run(() => channel.SendActiveAsync(ValidScope, s =>
                    {
                        Volatile.Write(ref activeBuilt, 1);
                        return ActiveJoinWire(s, 60);
                    }, clock.ElapsedMilliseconds + 3000, cts.Token));

                    await WaitAsync(enteredFinalPredicate.Task, cts.Token, "ACTIVE entered final _current after scope check");
                    var revokeTask = channel.RevokeAsync(ValidScope, clock.ElapsedMilliseconds + 3000, cts.Token);
                    Check(channel.LiveDisabled, "RevokeAsync latches immediately while ACTIVE final predicate is paused");
                    releaseFinalPredicate.TrySetResult(true);

                    Check(await WaitAsync(activeTask, cts.Token, "ACTIVE suppressed after revoke in final predicate")
                        == FronteraMediaWriteStatus.Suppressed,
                        "ACTIVE is suppressed when RevokeAsync latches during final predicate after scope checks");
                    Check(await WaitAsync(revokeTask, cts.Token, "REVOKE sent after ACTIVE suppressed")
                        == FronteraMediaWriteStatus.Sent,
                        "REVOKE proceeds after suppressed ACTIVE releases write slot");
                    Check(stream.WriteChunkCount == chunksBefore + 1
                        && await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(RevokeWire(ValidScope)),
                        "stale ACTIVE never hits pipe; REVOKE is the sole outbound frame");
                    Check(channel.Alive && !channel.WriteAmbiguous, "revoked proof channel remains alive without ambiguity");
                    stream.EnqueueInbound(SettledWire(ValidScope, true, true, true));
                    await WaitAsync(settledArrived.Task, cts.Token, "SETTLED after ACTIVE final-predicate revoke");
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 2000, cts.Token),
                        cts.Token, "close after ACTIVE final-predicate revoke"),
                        "channel settles cleanly after ACTIVE final-predicate revoke");
                }
                finally
                {
                    releaseFinalPredicate.TrySetResult(true);
                }
            }
        }

        // 2. ACTIVE: Helper STOP latches during final _current() AFTER buildActive and scope checks -> stale ACTIVE suppressed, reader unblocked.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var activeBuilt = 0;
            var predicateTriggered = 0;
            var enteredFinalPredicate = Completion<bool>();
            var releaseFinalPredicate = Completion<bool>();
            var stopArrived = Completion<bool>();
            var settledArrived = Completion<bool>();

            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg => { if (msg.Kind == FronteraMediaHelperKind.Settled) settledArrived.TrySetResult(true); });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () =>
                {
                    if (Volatile.Read(ref activeBuilt) == 1
                        && Interlocked.CompareExchange(ref predicateTriggered, 1, 0) == 0)
                    {
                        enteredFinalPredicate.TrySetResult(true);
                        releaseFinalPredicate.Task.GetAwaiter().GetResult();
                    }
                    return true;
                },
                () => true, _ => { stopArrived.TrySetResult(true); return true; }, () => clock.ElapsedMilliseconds, callbacks))
            {
                try
                {
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    Check(channel.PublishActive(ValidScope), "publish active before final-predicate STOP test");
                    var chunksBefore = stream.WriteChunkCount;

                    var activeTask = Task.Run(() => channel.SendActiveAsync(ValidScope, s =>
                    {
                        Volatile.Write(ref activeBuilt, 1);
                        return ActiveJoinWire(s, 61);
                    }, clock.ElapsedMilliseconds + 3000, cts.Token));

                    await WaitAsync(enteredFinalPredicate.Task, cts.Token, "ACTIVE entered final _current for STOP");
                    stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                    // Sole reader must dispatch STOP while final _current() is blocked.
                    await WaitAsync(stopArrived.Task, cts.Token, "STOP dispatched while ACTIVE final predicate paused");
                    releaseFinalPredicate.TrySetResult(true);

                    Check(await WaitAsync(activeTask, cts.Token, "ACTIVE suppressed after STOP in final predicate")
                        == FronteraMediaWriteStatus.Suppressed && stream.WriteChunkCount == chunksBefore,
                        "STOP during ACTIVE final predicate suppresses write with zero bytes sent");
                    Check(channel.Alive && !channel.WriteAmbiguous, "post-STOP proof channel remains alive");
                    await WaitAsync(channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce),
                        clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "STOP_ACK after suppressed ACTIVE");
                    Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(Wire(Foreground.Kind.StopAck, StopNonce)),
                        "STOP_ACK is the exact next frame after suppressed ACTIVE");
                    stream.EnqueueInbound(SettledWire(ValidScope, true, true, true));
                    await WaitAsync(settledArrived.Task, cts.Token, "SETTLED after ACTIVE final-predicate STOP");
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 2000, cts.Token),
                        cts.Token, "close after ACTIVE final-predicate STOP"),
                        "channel settles cleanly after ACTIVE final-predicate STOP");
                }
                finally
                {
                    releaseFinalPredicate.TrySetResult(true);
                }
            }
        }

        // 3. Exchange (CHECK): RevokeAsync latches during final _current() -> stale CHECK suppressed, REVOKE sent.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var armed = 0;
            var predicateTriggered = 0;
            var enteredFinalPredicate = Completion<bool>();
            var releaseFinalPredicate = Completion<bool>();
            var settledArrived = Completion<bool>();

            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg => { if (msg.Kind == FronteraMediaHelperKind.Settled) settledArrived.TrySetResult(true); });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () =>
                {
                    if (Volatile.Read(ref armed) == 1
                        && Interlocked.CompareExchange(ref predicateTriggered, 1, 0) == 0)
                    {
                        enteredFinalPredicate.TrySetResult(true);
                        releaseFinalPredicate.Task.GetAwaiter().GetResult();
                    }
                    return true;
                },
                () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                try
                {
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    Check(channel.PublishActive(ValidScope), "publish active before CHECK final-predicate revoke test");
                    var chunksBefore = stream.WriteChunkCount;

                    Volatile.Write(ref armed, 1);
                    var checkTask = Task.Run(() => channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token));
                    await WaitAsync(enteredFinalPredicate.Task, cts.Token, "CHECK entered final _current for revoke");

                    var revokeTask = channel.RevokeAsync(ValidScope, clock.ElapsedMilliseconds + 3000, cts.Token);
                    Check(channel.LiveDisabled, "RevokeAsync latches immediately while CHECK predicate is paused");
                    releaseFinalPredicate.TrySetResult(true);

                    Check(await WaitAsync(checkTask, cts.Token, "CHECK suppressed after revoke in predicate") == null,
                        "CHECK exchange is suppressed when RevokeAsync latches during final predicate");
                    Check(await WaitAsync(revokeTask, cts.Token, "REVOKE sent after CHECK suppressed")
                        == FronteraMediaWriteStatus.Sent,
                        "REVOKE writes cleanly after suppressed CHECK releases write slot");
                    Check(stream.WriteChunkCount == chunksBefore + 1
                        && await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(RevokeWire(ValidScope)),
                        "stale CHECK never hits pipe; REVOKE is the sole outbound frame");
                    Check(channel.Alive && !channel.WriteAmbiguous, "revoked proof channel preserved after suppressed CHECK");
                    stream.EnqueueInbound(SettledWire(ValidScope, true, true, true));
                    await WaitAsync(settledArrived.Task, cts.Token, "SETTLED after CHECK final-predicate revoke");
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 2000, cts.Token),
                        cts.Token, "close after CHECK final-predicate revoke"),
                        "channel settles cleanly after CHECK final-predicate revoke");
                }
                finally
                {
                    releaseFinalPredicate.TrySetResult(true);
                }
            }
        }

        // 4. Exchange (CHECK): Helper STOP latches during final _current() -> stale CHECK suppressed, reader unblocked.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var armed = 0;
            var predicateTriggered = 0;
            var enteredFinalPredicate = Completion<bool>();
            var releaseFinalPredicate = Completion<bool>();
            var stopArrived = Completion<bool>();
            var settledArrived = Completion<bool>();

            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg => { if (msg.Kind == FronteraMediaHelperKind.Settled) settledArrived.TrySetResult(true); });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () =>
                {
                    if (Volatile.Read(ref armed) == 1
                        && Interlocked.CompareExchange(ref predicateTriggered, 1, 0) == 0)
                    {
                        enteredFinalPredicate.TrySetResult(true);
                        releaseFinalPredicate.Task.GetAwaiter().GetResult();
                    }
                    return true;
                },
                () => true, _ => { stopArrived.TrySetResult(true); return true; }, () => clock.ElapsedMilliseconds, callbacks))
            {
                try
                {
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    Check(channel.PublishActive(ValidScope), "publish active before CHECK final-predicate STOP test");
                    var chunksBefore = stream.WriteChunkCount;

                    Volatile.Write(ref armed, 1);
                    var checkTask = Task.Run(() => channel.ExchangeAsync(Wire(Foreground.Kind.Check, CheckNonce1), cts.Token));
                    await WaitAsync(enteredFinalPredicate.Task, cts.Token, "CHECK entered final _current for STOP");

                    stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                    await WaitAsync(stopArrived.Task, cts.Token, "STOP dispatched while CHECK predicate paused");
                    releaseFinalPredicate.TrySetResult(true);

                    Check(await WaitAsync(checkTask, cts.Token, "CHECK suppressed after STOP in predicate") == null
                        && stream.WriteChunkCount == chunksBefore,
                        "STOP during CHECK predicate suppresses write with zero bytes sent");
                    Check(channel.Alive && !channel.WriteAmbiguous, "post-STOP proof channel preserved after suppressed CHECK");
                    await WaitAsync(channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce),
                        clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "STOP_ACK after suppressed CHECK");
                    Check(await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(Wire(Foreground.Kind.StopAck, StopNonce)),
                        "STOP_ACK is the exact next frame after suppressed CHECK");
                    stream.EnqueueInbound(SettledWire(ValidScope, true, true, true));
                    await WaitAsync(settledArrived.Task, cts.Token, "SETTLED after CHECK final-predicate STOP");
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 2000, cts.Token),
                        cts.Token, "close after CHECK final-predicate STOP"),
                        "channel settles cleanly after CHECK final-predicate STOP");
                }
                finally
                {
                    releaseFinalPredicate.TrySetResult(true);
                }
            }
        }

        // 5. Exchange (BEGIN): RevokeAsync latches during final _current() AFTER BuildStage and scope checks -> zero bytes, scope unbound.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var stageBuilt = 0;
            var predicateTriggered = 0;
            var enteredFinalPredicate = Completion<bool>();
            var releaseFinalPredicate = Completion<bool>();

            var callbacks = new FronteraMediaCallbacks(
                (a, b) =>
                {
                    Volatile.Write(ref stageBuilt, 1);
                    return new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1));
                },
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () =>
                {
                    if (Volatile.Read(ref stageBuilt) == 1
                        && Interlocked.CompareExchange(ref predicateTriggered, 1, 0) == 0)
                    {
                        enteredFinalPredicate.TrySetResult(true);
                        releaseFinalPredicate.Task.GetAwaiter().GetResult();
                    }
                    return true;
                },
                () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                try
                {
                    channel.Start();
                    var beginTask = Task.Run(() => channel.ExchangeAsync(BeginWire(), cts.Token));
                    await WaitAsync(enteredFinalPredicate.Task, cts.Token, "BEGIN entered final _current after BuildStage");

                    Check(await WaitAsync(channel.RevokeAsync(clock.ElapsedMilliseconds + 2000, cts.Token),
                        cts.Token, "unscoped RevokeAsync during BEGIN final predicate") == FronteraMediaWriteStatus.Suppressed
                        && channel.LiveDisabled,
                        "unscoped RevokeAsync latches immediately while BEGIN final predicate is paused");
                    releaseFinalPredicate.TrySetResult(true);

                    Check(await WaitAsync(beginTask, cts.Token, "BEGIN suppressed after revoke in final predicate") == null
                        && stream.WriteChunkCount == 0 && !channel.TryGetBoundScope(out _) && !channel.WriteAmbiguous,
                        "RevokeAsync during BEGIN final predicate suppresses STAGE+BEGIN without writing or binding scope");
                }
                finally
                {
                    releaseFinalPredicate.TrySetResult(true);
                }
            }
        }

        // 6. Exchange (BEGIN): Helper STOP latches during final _current() AFTER BuildStage and scope checks -> zero bytes, scope unbound, STOP_ACK works.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var stageBuilt = 0;
            var predicateTriggered = 0;
            var enteredFinalPredicate = Completion<bool>();
            var releaseFinalPredicate = Completion<bool>();
            var stopArrived = Completion<bool>();

            var callbacks = new FronteraMediaCallbacks(
                (a, b) =>
                {
                    Volatile.Write(ref stageBuilt, 1);
                    return new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1));
                },
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () =>
                {
                    if (Volatile.Read(ref stageBuilt) == 1
                        && Interlocked.CompareExchange(ref predicateTriggered, 1, 0) == 0)
                    {
                        enteredFinalPredicate.TrySetResult(true);
                        releaseFinalPredicate.Task.GetAwaiter().GetResult();
                    }
                    return true;
                },
                () => true, _ => { stopArrived.TrySetResult(true); return true; }, () => clock.ElapsedMilliseconds, callbacks))
            {
                try
                {
                    channel.Start();
                    var beginTask = Task.Run(() => channel.ExchangeAsync(BeginWire(), cts.Token));
                    await WaitAsync(enteredFinalPredicate.Task, cts.Token, "BEGIN entered final _current for STOP");

                    stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                    await WaitAsync(stopArrived.Task, cts.Token, "STOP dispatched while BEGIN final predicate paused");
                    releaseFinalPredicate.TrySetResult(true);

                    Check(await WaitAsync(beginTask, cts.Token, "BEGIN suppressed after STOP in final predicate") == null
                        && stream.WriteChunkCount == 0 && !channel.TryGetBoundScope(out _) && !channel.WriteAmbiguous,
                        "STOP during BEGIN final predicate suppresses STAGE+BEGIN without writing or binding scope");

                    await WaitAsync(channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce),
                        clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "STOP_ACK after suppressed BEGIN");
                    Check(stream.WriteChunkCount == 1
                        && await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(Wire(Foreground.Kind.StopAck, StopNonce)),
                        "STOP_ACK succeeds as the only outbound frame after BEGIN suppressed by STOP");
                }
                finally
                {
                    releaseFinalPredicate.TrySetResult(true);
                }
            }
        }

        // 7. Revoke: Helper STOP latches during final _current() -> REVOKE suppressed (Stop priority), STOP_ACK and proof preserved.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var armed = 0;
            var predicateTriggered = 0;
            var enteredFinalPredicate = Completion<bool>();
            var releaseFinalPredicate = Completion<bool>();
            var stopArrived = Completion<bool>();
            var settledArrived = Completion<bool>();

            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1)),
                msg => { if (msg.Kind == FronteraMediaHelperKind.Settled) settledArrived.TrySetResult(true); });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () =>
                {
                    if (Volatile.Read(ref armed) == 1
                        && Interlocked.CompareExchange(ref predicateTriggered, 1, 0) == 0)
                    {
                        enteredFinalPredicate.TrySetResult(true);
                        releaseFinalPredicate.Task.GetAwaiter().GetResult();
                    }
                    return true;
                },
                () => true, _ => { stopArrived.TrySetResult(true); return true; }, () => clock.ElapsedMilliseconds, callbacks))
            {
                try
                {
                    channel.Start();
                    await CompleteBeginAsync(channel, stream, cts.Token);
                    Check(channel.PublishActive(ValidScope), "publish active before REVOKE final-predicate STOP test");
                    var chunksBefore = stream.WriteChunkCount;

                    Volatile.Write(ref armed, 1);
                    var revokeTask = Task.Run(() => channel.RevokeAsync(ValidScope, clock.ElapsedMilliseconds + 3000, cts.Token));
                    await WaitAsync(enteredFinalPredicate.Task, cts.Token, "REVOKE entered final _current for STOP");

                    stream.EnqueueInbound(Wire(Foreground.Kind.Stop, StopNonce));
                    await WaitAsync(stopArrived.Task, cts.Token, "STOP dispatched while REVOKE predicate paused");
                    releaseFinalPredicate.TrySetResult(true);

                    Check(await WaitAsync(revokeTask, cts.Token, "REVOKE suppressed after STOP in final predicate")
                        == FronteraMediaWriteStatus.Suppressed && stream.WriteChunkCount == chunksBefore,
                        "STOP during REVOKE final predicate suppresses REVOKE write in favor of Stop priority");
                    Check(channel.Alive && !channel.WriteAmbiguous, "post-STOP proof channel preserved when REVOKE yields to STOP");
                    await WaitAsync(channel.AckAsync(Wire(Foreground.Kind.StopAck, StopNonce),
                        clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "STOP_ACK after suppressed REVOKE");
                    Check(stream.WriteChunkCount == chunksBefore + 1
                        && await stream.ReadOutboundLineAsync(cts.Token) == TrimLf(Wire(Foreground.Kind.StopAck, StopNonce)),
                        "STOP_ACK is the exact next frame after REVOKE yields to STOP");
                    stream.EnqueueInbound(SettledWire(ValidScope, true, true, true));
                    await WaitAsync(settledArrived.Task, cts.Token, "SETTLED after REVOKE yields to STOP");
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 2000, cts.Token),
                        cts.Token, "close after REVOKE yields to STOP"),
                        "channel settles cleanly after REVOKE yields to STOP");
                }
                finally
                {
                    releaseFinalPredicate.TrySetResult(true);
                }
            }
        }
    }

    private static async Task StageDeadlineThroughReplyAndCommitAsync()
    {
        // 1. Reply stall bounded by FronteraMediaStage.Until when ExchangeAsync has no outer until.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1), clock.ElapsedMilliseconds + 100),
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                var started = clock.ElapsedMilliseconds;
                var beginTask = channel.ExchangeAsync(BeginWire(), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token); // STAGE
                await stream.ReadOutboundLineAsync(cts.Token); // BEGIN

                Check(await WaitAsync(beginTask, cts.Token, "stalled BEGUN bounded by stage Until") == null,
                    "stalled BEGUN with no outer until times out at stage Until without hanging");
                Check(clock.ElapsedMilliseconds - started < 2000
                    && !channel.Alive && !channel.WriteAmbiguous && !channel.PublishActive(ValidScope) && stream.IsDisposed,
                    "stalled BEGUN closes channel promptly at stage Until without write ambiguity");
            }
        }

        // 2. Reply stall bounded by minimum(outer until, stage.Until) in both directions.
        foreach (var stageTighter in new[] { true, false })
        {
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                var callbacks = new FronteraMediaCallbacks(
                    (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1),
                        clock.ElapsedMilliseconds + (stageTighter ? 100 : 4000)),
                    _ => { });

                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                    () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
                {
                    channel.Start();
                    var started = clock.ElapsedMilliseconds;
                    var outerUntil = clock.ElapsedMilliseconds + (stageTighter ? 4000 : 100);
                    var beginTask = channel.ExchangeAsync(BeginWire(), outerUntil, cts.Token);
                    await stream.ReadOutboundLineAsync(cts.Token); // STAGE
                    await stream.ReadOutboundLineAsync(cts.Token); // BEGIN

                    Check(await WaitAsync(beginTask, cts.Token, "stalled BEGUN min deadline stageTighter=" + stageTighter) == null,
                        "stalled BEGUN bounded by minimum deadline when stageTighter=" + stageTighter);
                    Check(clock.ElapsedMilliseconds - started < 2000
                        && !channel.Alive && !channel.WriteAmbiguous && !channel.PublishActive(ValidScope) && stream.IsDisposed,
                        "minimum deadline enforces prompt reply timeout when stageTighter=" + stageTighter);
                }
            }
        }

        // 3. Write stall bounded by minimum(outer until, stage.Until) in both directions.
        foreach (var stageTighter in new[] { true, false })
        {
            using (var cts = new CancellationTokenSource(5000))
            using (var stream = new DuplexTestStream())
            {
                var clock = Stopwatch.StartNew();
                var ambiguityCount = 0;
                var stalledWrite = Completion<bool>();
                var callbacks = new FronteraMediaCallbacks(
                    (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1),
                        clock.ElapsedMilliseconds + (stageTighter ? 60 : 4000)),
                    _ => { },
                    () => Interlocked.Increment(ref ambiguityCount));

                using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                    () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
                {
                    channel.Start();
                    stream.OnWriteAsync = (a, b) => stalledWrite.Task;
                    var started = clock.ElapsedMilliseconds;
                    var outerUntil = clock.ElapsedMilliseconds + (stageTighter ? 4000 : 60);
                    Check(await WaitAsync(channel.ExchangeAsync(BeginWire(), outerUntil, cts.Token),
                        cts.Token, "stalled STAGE+BEGIN min deadline stageTighter=" + stageTighter) == null,
                        "stalled STAGE+BEGIN write bounded by minimum deadline when stageTighter=" + stageTighter);
                    Check(clock.ElapsedMilliseconds - started < 2000
                        && !channel.Alive && channel.WriteAmbiguous && stream.IsDisposed
                        && Volatile.Read(ref ambiguityCount) == 1,
                        "stalled STAGE+BEGIN write closes with ambiguity at minimum deadline when stageTighter=" + stageTighter);
                    stalledWrite.SetException(new IOException("late stalled min-deadline STAGE+BEGIN fault"));
                    Check(await WaitAsync(channel.CloseAndSettleAsync(clock.ElapsedMilliseconds + 1000, cts.Token),
                        cts.Token, "settle stalled min-deadline STAGE+BEGIN"),
                        "stalled STAGE+BEGIN settles cleanly after late fault");
                }
            }
        }

        // 4. Late BEGUN arriving at/after stage.Until (before outer until and wall timer) is rejected without committing.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            long fakeNow = 1000;
            var wall = Stopwatch.StartNew();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1), 4000),
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => Interlocked.Read(ref fakeNow), callbacks))
            {
                channel.Start();
                var beginTask = channel.ExchangeAsync(BeginWire(), 8000, cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token); // STAGE
                await stream.ReadOutboundLineAsync(cts.Token); // BEGIN

                Interlocked.Exchange(ref fakeNow, 4000);
                stream.EnqueueInbound(Wire(Foreground.Kind.Begun, BeginNonce));

                Check(await WaitAsync(beginTask, cts.Token, "late BEGUN rejected at stage Until") == null,
                    "late BEGUN arriving at stage Until is rejected even before outer until");
                Check(wall.ElapsedMilliseconds < 1500
                    && !channel.PublishActive(ValidScope) && !channel.Alive && !channel.WriteAmbiguous && stream.IsDisposed,
                    "late BEGUN rejection does not commit BEGIN and closes channel immediately");
            }
        }

        // 5. Clock moves to/past stage.Until during BuildStage callback -> zero bytes written, scope unbound.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            long fakeNow = 1000;
            var callbacks = new FronteraMediaCallbacks(
                (a, b) =>
                {
                    Interlocked.Exchange(ref fakeNow, 2500);
                    return new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1), 2500);
                },
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => Interlocked.Read(ref fakeNow), callbacks))
            {
                channel.Start();
                Check(await WaitAsync(channel.ExchangeAsync(BeginWire(), 8000, cts.Token),
                    cts.Token, "clock expired during BuildStage") == null
                    && stream.WriteChunkCount == 0 && !channel.TryGetBoundScope(out _) && !channel.WriteAmbiguous,
                    "clock moving to stage Until during BuildStage suppresses write without binding scope");
            }
        }

        // 6. Clock moves to/past outer until during BuildStage callback (even when stage.Until is later) -> zero bytes written.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            long fakeNow = 1000;
            var callbacks = new FronteraMediaCallbacks(
                (a, b) =>
                {
                    Interlocked.Exchange(ref fakeNow, 2000);
                    return new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1), 5000);
                },
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => Interlocked.Read(ref fakeNow), callbacks))
            {
                channel.Start();
                Check(await WaitAsync(channel.ExchangeAsync(BeginWire(), 2000, cts.Token),
                    cts.Token, "outer until expired during BuildStage") == null
                    && stream.WriteChunkCount == 0 && !channel.TryGetBoundScope(out _) && !channel.WriteAmbiguous,
                    "clock moving to outer until during BuildStage suppresses write even if stage Until is later");
            }
        }

        // 7. Clock moves close to stage.Until during BuildStage, then BEGUN stalls -> timer arms against post-callback clock.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            long fakeNow = 1000;
            var wall = Stopwatch.StartNew();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) =>
                {
                    Interlocked.Exchange(ref fakeNow, 4900);
                    return new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1), 5000);
                },
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => Interlocked.Read(ref fakeNow), callbacks))
            {
                channel.Start();
                var started = wall.ElapsedMilliseconds;
                var beginTask = channel.ExchangeAsync(BeginWire(), 8000, cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token); // STAGE
                await stream.ReadOutboundLineAsync(cts.Token); // BEGIN

                Check(await WaitAsync(beginTask, cts.Token, "tightened stall after clock move in BuildStage") == null,
                    "BEGUN stall times out against remaining budget after clock advances in BuildStage");
                Check(wall.ElapsedMilliseconds - started < 2000
                    && !channel.Alive && !channel.WriteAmbiguous && !channel.PublishActive(ValidScope),
                    "tightened post-BuildStage timer completes promptly without waiting for original budget");
            }
        }

        // 8. Clock moves to stage.Until during final _current() BEFORE STAGE+BEGIN write -> zero bytes, scope unbound.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            long fakeNow = 1000;
            var stageBuilt = 0;
            var callbacks = new FronteraMediaCallbacks(
                (a, b) =>
                {
                    Volatile.Write(ref stageBuilt, 1);
                    return new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1), 4000);
                },
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () =>
                {
                    if (Volatile.Read(ref stageBuilt) == 1)
                        Interlocked.Exchange(ref fakeNow, 4000);
                    return true;
                },
                () => true, _ => true, () => Interlocked.Read(ref fakeNow), callbacks))
            {
                channel.Start();
                Check(await WaitAsync(channel.ExchangeAsync(BeginWire(), 8000, cts.Token),
                    cts.Token, "clock move in pre-write _current") == null
                    && stream.WriteChunkCount == 0 && !channel.TryGetBoundScope(out _) && !channel.WriteAmbiguous,
                    "clock moving to stage Until during pre-write _current suppresses write without binding scope");
            }
        }

        // 9. Clock moves to stage.Until during post-BEGUN _current() BEFORE final commit -> commit rejected.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            long fakeNow = 1000;
            var begunSent = 0;
            var wall = Stopwatch.StartNew();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1), 4000),
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () =>
                {
                    if (Volatile.Read(ref begunSent) == 1)
                        Interlocked.Exchange(ref fakeNow, 4000);
                    return true;
                },
                () => true, _ => true, () => Interlocked.Read(ref fakeNow), callbacks))
            {
                channel.Start();
                var beginTask = channel.ExchangeAsync(BeginWire(), 8000, cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token); // STAGE
                await stream.ReadOutboundLineAsync(cts.Token); // BEGIN

                Volatile.Write(ref begunSent, 1);
                stream.EnqueueInbound(Wire(Foreground.Kind.Begun, BeginNonce));

                Check(await WaitAsync(beginTask, cts.Token, "clock move in pre-commit _current") == null,
                    "clock moving to stage Until during post-BEGUN _current rejects final commit");
                Check(wall.ElapsedMilliseconds < 1500
                    && !channel.PublishActive(ValidScope) && !channel.Alive && !channel.WriteAmbiguous && stream.IsDisposed,
                    "rejected post-BEGUN commit leaves PublishActive disallowed and closes channel immediately");
            }
        }

        // 10. On-time BEGUN commit disarms stage.Until timer so channel stays healthy after stage.Until elapses.
        using (var cts = new CancellationTokenSource(5000))
        using (var stream = new DuplexTestStream())
        {
            var clock = Stopwatch.StartNew();
            var callbacks = new FronteraMediaCallbacks(
                (a, b) => new FronteraMediaStage(ValidScope, StageWire(ValidScope, 1), clock.ElapsedMilliseconds + 100),
                _ => { });

            using (var channel = new FronteraForegroundChannel(stream, new FronteraPipeReader(stream),
                () => true, () => true, _ => true, () => clock.ElapsedMilliseconds, callbacks))
            {
                channel.Start();
                var beginTask = channel.ExchangeAsync(BeginWire(), cts.Token);
                await stream.ReadOutboundLineAsync(cts.Token); // STAGE
                await stream.ReadOutboundLineAsync(cts.Token); // BEGIN
                stream.EnqueueInbound(Wire(Foreground.Kind.Begun, BeginNonce));

                Check(await WaitAsync(beginTask, cts.Token, "on-time BEGUN with stage Until") != null
                    && channel.PublishActive(ValidScope),
                    "on-time BEGUN commits and publishes ACTIVE");
                await Task.Delay(180, cts.Token);
                Check(channel.Alive && channel.ActivePublished,
                    "committed BEGIN channel remains alive after stage Until elapses");
                Check(await WaitAsync(channel.SendActiveAsync(ValidScope, s => ActiveJoinWire(s, 70),
                    clock.ElapsedMilliseconds + 2000, cts.Token), cts.Token, "ACTIVE after stage Until elapsed")
                    == FronteraMediaWriteStatus.Sent,
                    "live ACTIVE writes continue working after stage Until elapses");
            }
        }
    }

    private static async Task CompleteBeginAsync(FronteraForegroundChannel channel, DuplexTestStream stream, CancellationToken token)
    {
        var beginTask = channel.ExchangeAsync(BeginWire(), token);
        await stream.ReadOutboundLineAsync(token); // STAGE
        await stream.ReadOutboundLineAsync(token); // BEGIN
        stream.EnqueueInbound(Wire(Foreground.Kind.Begun, BeginNonce));
        Check(await WaitAsync(beginTask, token, "helper BEGIN->BEGUN") != null, "fixture BEGIN->BEGUN succeeded");
    }

    private static byte[] Wire(Foreground.Kind kind, string nonce, string payload = null)
    {
        if (!Foreground.TryEncode(kind, nonce, payload, out var result))
            throw new InvalidOperationException("Invalid foreground test frame.");
        return result;
    }

    private static byte[] PreparedWire(string nonce) => Wire(Foreground.Kind.Prepared, nonce, Kx + " " + Sign);

    private static byte[] BeginWire()
    {
        var data = new Foreground.BeginData(Attempt, SessionId, Binding, Authority, HardExpiryUnix,
            "https://viewer.frontera.test", "wss://relay.frontera.test:8443", ControlTicket, MediaTicket);
        return Wire(Foreground.Kind.Begin, BeginNonce, data.Payload);
    }

    private static byte[] StageWire(FronteraMediaScope scope, long sequence)
    {
        var bounds = new FronteraTunnelRunDeadlines(scope.Run, sequence, 1000, ObservedUnix,
            26_000, 41_000, 81_000, 121_000, 2_500, 11_000);
        var staging = new FronteraTunnelRunStagingDeadlines(scope.Attempt, scope.BeginNonce, 2_500, bounds);
        if (!FronteraMediaProtocol.TryEncodeStage(scope, staging, 5000, out var frame))
            throw new InvalidOperationException("Invalid STAGE test fixture.");
        return frame;
    }

    private static byte[] ActiveJoinWire(FronteraMediaScope scope, long sequence)
    {
        var bounds = new FronteraTunnelRunDeadlines(scope.Run, sequence, 1000, ObservedUnix,
            26_000, 41_000, 81_000, 121_000, 2_500, 11_000);
        if (!FronteraMediaProtocol.TryEncodeActive(scope, bounds, 5010, out var frame))
            throw new InvalidOperationException("Invalid join-pending ACTIVE test fixture.");
        return frame;
    }

    private static byte[] ActiveTransportWire(FronteraMediaScope scope, long sequence, long grantSeq)
    {
        var bounds = new FronteraTunnelRunDeadlines(scope.Run, sequence, 1000, ObservedUnix,
            26_000, 41_000, 81_000, 121_000, 2_500, null);
        var transport = new FronteraTunnelRunTransportDeadlines(bounds, grantSeq, 3_500, ObservedUnix + 2_500);
        if (!FronteraMediaProtocol.TryEncodeActive(scope, transport, 5020, out var frame))
            throw new InvalidOperationException("Invalid transport ACTIVE test fixture.");
        return frame;
    }

    private static byte[] RevokeWire(FronteraMediaScope scope)
    {
        if (!FronteraMediaProtocol.TryEncodeRevoke(scope, out var frame))
            throw new InvalidOperationException("Invalid REVOKE test fixture.");
        return frame;
    }

    private static byte[] GrantWire(FronteraMediaScope scope, long grantSequence)
        => Encoding.ASCII.GetBytes(
            FronteraMediaProtocol.Prefix + " GRANT " + scope.Attempt + " " + scope.Run + " " + scope.BeginNonce
            + " " + grantSequence + " 250 " + (ObservedUnix + 2800) + " 2800\n");

    private static byte[] EvidenceWire(FronteraMediaScope scope, string kind, string jsonPayload)
    {
        var encoded = FronteraTunnelWire.Base64Url(Encoding.UTF8.GetBytes(jsonPayload));
        return Encoding.ASCII.GetBytes(
            FronteraMediaProtocol.Prefix + " EVIDENCE " + scope.Attempt + " " + scope.Run + " " + scope.BeginNonce
            + " " + kind + " " + encoded + "\n");
    }

    private static byte[] SettledWire(FronteraMediaScope scope, bool work, bool inputs, bool buffers)
        => Encoding.ASCII.GetBytes(
            FronteraMediaProtocol.Prefix + " SETTLED " + scope.Attempt + " " + scope.Run + " " + scope.BeginNonce
            + " " + (work ? "1" : "0") + " " + (inputs ? "1" : "0") + " " + (buffers ? "1" : "0") + "\n");

    private static byte[] Concat(params byte[][] parts)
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

    private static string TrimLf(byte[] frame) => Encoding.ASCII.GetString(frame, 0, frame.Length - 1);

    private static TaskCompletionSource<T> Completion<T>()
        => new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);

    private static async Task<T> WaitAsync<T>(Task<T> task, CancellationToken token, string context)
    {
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            try
            {
                if (await Task.WhenAny(task, Task.Delay(Timeout.Infinite, timeout.Token)).ConfigureAwait(false) != task)
                    throw new TimeoutException("Media channel test timed out: " + context);
                return await task.ConfigureAwait(false);
            }
            finally { timeout.Cancel(); }
        }
    }

    private static async Task WaitAsync(Task task, CancellationToken token, string context)
    {
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            try
            {
                if (await Task.WhenAny(task, Task.Delay(Timeout.Infinite, timeout.Token)).ConfigureAwait(false) != task)
                    throw new TimeoutException("Media channel test timed out: " + context);
                await task.ConfigureAwait(false);
            }
            finally { timeout.Cancel(); }
        }
    }

    private static void Check(bool passed, string message)
    {
        if (!passed) throw new InvalidOperationException(message);
        _checks++;
    }

    private sealed class MediaPipeFixture : IDisposable
    {
        private readonly CancellationTokenSource _deadline = new CancellationTokenSource(5000);
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly NamedPipeServerStream _server;
        private readonly NamedPipeClientStream _client;
        private readonly FronteraPipeReader _clientReader;

        internal CancellationToken Token => _deadline.Token;
        internal long Now => _clock.ElapsedMilliseconds;

        internal MediaPipeFixture()
        {
            var name = "8West.Frontera.Media.Tests." + Guid.NewGuid().ToString("N");
            _server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            _client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            _clientReader = new FronteraPipeReader(_client);
        }

        internal async Task OpenAsync()
        {
            var accept = _server.WaitForConnectionAsync(Token);
            await _client.ConnectAsync(2000, Token);
            await accept;
        }

        internal FronteraForegroundChannel CreateChannel(Func<bool> current, Func<bool> verify,
            Func<byte[], bool> receiveStop, FronteraMediaCallbacks callbacks)
        {
            var channel = new FronteraForegroundChannel(_server, new FronteraPipeReader(_server),
                current, verify, receiveStop, () => Now, callbacks);
            channel.Start();
            return channel;
        }

        internal async Task<string> ReadLineAsync()
        {
            var frame = await WaitAsync(_clientReader.ReadAsync(Foreground.MaximumFrame, Token), Token, "pipe read");
            return frame == null ? null : TrimLf(frame);
        }

        internal Task SendAsync(byte[] bytes) => _client.WriteAsync(bytes, 0, bytes.Length, Token);

        public void Dispose() { _client.Dispose(); _server.Dispose(); _deadline.Dispose(); }
    }

    private sealed class DuplexTestStream : Stream
    {
        private readonly object _sync = new object();
        private readonly List<byte> _inbound = new List<byte>();
        private readonly List<byte[]> _writeChunks = new List<byte[]>();
        private readonly List<byte> _outbound = new List<byte>();
        private int _readOffset;
        private int _outboundOffset;
        private bool _readEof;
        private bool _disposed;
        private TaskCompletionSource<bool> _readWaiter;
        private TaskCompletionSource<bool> _outboundWaiter;

        internal int ReadChunkLimit = int.MaxValue;
        internal Func<byte[], CancellationToken, Task> OnWriteAsync;
        internal readonly TaskCompletionSource<bool> DisposedSignal = Completion<bool>();

        internal bool IsDisposed { get { lock (_sync) return _disposed; } }

        internal List<byte[]> SnapshotWriteChunks()
        {
            lock (_sync) return new List<byte[]>(_writeChunks);
        }

        internal int WriteChunkCount
        {
            get { lock (_sync) return _writeChunks.Count; }
        }

        internal void EnqueueInbound(byte[] bytes)
        {
            TaskCompletionSource<bool> waiter;
            lock (_sync)
            {
                if (_disposed || _readEof) return;
                _inbound.AddRange(bytes);
                waiter = _readWaiter;
                _readWaiter = null;
            }
            waiter?.TrySetResult(true);
        }

        internal void RecordOutbound(byte[] bytes)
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
                    if (cancellation.IsCancellationRequested)
                        throw new OperationCanceledException(cancellation);
                }
            }
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            while (true)
            {
                TaskCompletionSource<bool> waiter;
                lock (_sync)
                {
                    if (_disposed) throw new ObjectDisposedException(nameof(DuplexTestStream));
                    if (cancellationToken.IsCancellationRequested)
                        throw new OperationCanceledException(cancellationToken);
                    var available = _inbound.Count - _readOffset;
                    if (available > 0)
                    {
                        var take = Math.Min(Math.Min(count, ReadChunkLimit), available);
                        _inbound.CopyTo(_readOffset, buffer, offset, take);
                        _readOffset += take;
                        if (_readOffset == _inbound.Count)
                        {
                            _inbound.Clear();
                            _readOffset = 0;
                        }
                        return take;
                    }
                    if (_readEof) return 0;
                    if (_readWaiter == null || _readWaiter.Task.IsCompleted)
                        _readWaiter = Completion<bool>();
                    waiter = _readWaiter;
                }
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
            lock (_sync)
            {
                if (_disposed) throw new ObjectDisposedException(nameof(DuplexTestStream));
            }
            RecordOutbound(copy);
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
