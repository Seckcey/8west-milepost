using System;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Wire = EightWest.Agent.FronteraTunnelWire;

internal static class CollectorChecks
{
    private const string Begin = "fedcba9876543210fedcba9876543210";
    private const long Epoch = 1700000000000, Start = 100;
    private static readonly FronteraTunnelRunTime Stopped = Time(0);

    internal static void Run(IFronteraStopSignatureVerifier provider, FronteraStopProofScope scope,
        Func<long, FronteraStopProofScope> scopeWithHardUntil, Func<string, byte[]> vector, Action<bool, string> check)
    {
        VerifyFrames(scope.Identity, check);
        VerifyOrderAndIdentity(provider, scope, vector, check);
        VerifySettlement(provider, scope, vector, check);
        VerifyWindows(provider, scope, vector, check);
        VerifyHardCutoff(provider, scopeWithHardUntil(Start + 450), vector, check);
        VerifyRaces(provider, scope, vector, check);
        VerifyJointClock(provider, scope, vector, check);
    }

    private static void VerifyFrames(FronteraStopProofIdentity id, Action<bool, string> check)
    {
        var raw = new byte[] { 0x00 };
        var text = Encoding.ASCII.GetString(Encode(id, Begin, "MANIFEST", raw));
        check(FronteraStopEvidenceFrame.TryDecode(Encoding.ASCII.GetBytes(text), out var frame)
            && frame.Attempt == id.Attempt && frame.Run == id.Run && frame.BeginNonce == Begin
            && frame.Kind == FronteraStopEvidenceKind.Manifest && frame.CopyEnvelope().SequenceEqual(raw), "carrier preserves exact bytes");
        var full = Enumerable.Range(0, 2048).Select(i => (byte)i).ToArray();
        check(FronteraStopEvidenceFrame.TryDecode(Encode(id, Begin, "ENDED", full), out frame)
            && frame.CopyEnvelope().SequenceEqual(full), "maximum evidence envelope preserved");
        check(!FronteraStopEvidenceFrame.TryDecode(Encode(id, Begin, "STOP", new byte[2049]), out _),
            "oversized envelope rejected");
        check(!FronteraStopEvidenceFrame.TryDecode(new byte[4097], out _), "oversized carrier rejected");
        foreach (string bad in new[]
        {
            text.TrimEnd('\n'), text + "\n", text.Replace("\n", "\r\n"), text.Replace(" EVIDENCE ", "  EVIDENCE "),
            text.Replace(" EVIDENCE ", "\tEVIDENCE "), text.Replace("EVIDENCE", "evidence"),
            text.Replace("MANIFEST", "STOPPED"), text.Replace(id.Attempt, id.Attempt.ToUpperInvariant()),
            text.Replace(Begin, new string('0', 32)), text.Replace(" AA\n", " AB\n"),
            text.Replace(" AA\n", " AA=\n"), text.Replace(" AA\n", " A+\n"),
            text.Replace(" AA\n", " \n"), text.Replace(" AA\n", " A\u00a1\n"),
        })
            check(!FronteraStopEvidenceFrame.TryDecode(Encoding.UTF8.GetBytes(bad), out _), "noncanonical evidence carrier rejected");
    }

    private static void VerifyOrderAndIdentity(IFronteraStopSignatureVerifier provider, FronteraStopProofScope scope,
        Func<string, byte[]> vector, Action<bool, string> check)
    {
        var id = scope.Identity;
        var clock = new TestClock();
        using (var collector = New(scope, provider, clock, (_, __, ___) => true))
        {
            var manifest = Decode(id, "MANIFEST", vector("manifest"));
            var stop = Decode(id, "STOP", vector("stop"));
            var ended = Decode(id, "ENDED", vector("ended"));
            var alternate = new string('e', 32);
            foreach (var wrong in new[]
            {
                new FronteraStopProofIdentity(id.Generation + 1, id.Attempt, id.Run, id.Connection),
                new FronteraStopProofIdentity(id.Generation, alternate, id.Run, id.Connection),
                new FronteraStopProofIdentity(id.Generation, id.Attempt, alternate, id.Connection),
                new FronteraStopProofIdentity(id.Generation, id.Attempt, id.Run, alternate),
            })
            {
                check(!collector.TryAccept(wrong, manifest) && !collector.RecordLocalSettlement(wrong, Time(10), true, true, true),
                    "authenticated run identity cannot be swapped");
            }
            check(!collector.TryAccept(id, Decode(id, "MANIFEST", vector("manifest"), alternate))
                && !collector.TryAccept(id, Decode(new FronteraStopProofIdentity(id.Generation, alternate, id.Run, id.Connection),
                    "MANIFEST", vector("manifest"))), "carrier identity and BEGIN match authentic owner");
            check(!collector.TryAccept(id, stop) && !collector.TryAccept(id, ended), "Stop and Ended require a manifest and revocation");
            check(collector.TryAccept(id, manifest) && !collector.TryAccept(id, manifest), "manifest accepted exactly once");
            check(!collector.TryAccept(id, stop) && !collector.TryAccept(id, ended), "manifest does not revoke local authority");
            check(!collector.RecordLocalSettlement(id, Time(199), true, true, true), "settlement requires local revocation");
            check(collector.Revoke(Stopped) && !collector.Revoke(Time(300)), "original revocation accepted exactly once");
            clock.Set(300);
            check(collector.TryAccept(id, ended) && !collector.TryAccept(id, stop) && !collector.TryAccept(id, ended),
                "lost Stop allows one independent terminal");
            var result = Wait(collector, id, state => state.SignedTerminal.HasValue);
            check(result.SignedTerminal == FronteraStopOutcome.Confirmed && !result.Confirmed && !result.StopNoticeRecorded,
                "independent signed terminal does not imply recorded Stop or aggregate confirmation");
            check(!collector.ReadSnapshot(new FronteraStopProofIdentity(id.Generation, id.Attempt, id.Run, alternate)).SignedTerminal.HasValue,
                "terminal is scoped to the authenticated connection");
        }
    }

    private static void VerifySettlement(IFronteraStopSignatureVerifier provider, FronteraStopProofScope scope,
        Func<string, byte[]> vector, Action<bool, string> check)
    {
        var id = scope.Identity;
        foreach (bool localFirst in new[] { true, false })
        {
            var clock = new TestClock();
            FronteraStopResultCollector collector = null;
            int callbacks = 0;
            bool reentered = false;
            collector = New(scope, provider, clock, (source, until, token) =>
            {
                var state = collector.ReadSnapshot(source);
                reentered = !state.StopNoticeRecorded && !collector.Revoke(Time(900)) && !token.IsCancellationRequested;
                Interlocked.Increment(ref callbacks);
                return until == Start + 2200 && source.Matches(id);
            });
            using (collector)
            {
                BeginStop(collector, id, vector, check);
                clock.Set(300);
                if (localFirst)
                    check(Settle(collector, id, 300), "local settlement accepted before signed receipt");
                check(collector.TryAccept(id, Decode(id, "STOP", vector("stop")))
                    && collector.TryAccept(id, Decode(id, "ENDED", vector("ended"))), "signed Stop and Ended enqueued");
                var terminal = Wait(collector, id, state => state.SignedTerminal.HasValue);
                if (!localFirst)
                    check(!terminal.Confirmed && Settle(collector, id, 300), "local settlement accepted after signed receipt");
                var result = collector.ReadSnapshot(id);
                check(reentered && callbacks == 1 && result.LocalSettlementObserved && result.WorkSettled
                    && result.HeldInputsReleased && result.BuffersReturned && result.TimelyDrain && result.StopNoticeRecorded
                    && result.SignedTerminal == FronteraStopOutcome.Confirmed && result.Confirmed && !result.Uncertain,
                    "all confirmations converge in either order and callback can reenter");
                check(!collector.TryAccept(id, Decode(id, "STOP", vector("stop")))
                    && !Settle(collector, id, 301), "replayed receipt and settlement rejected");
            }
        }

        var partialClock = new TestClock();
        using (var partial = New(scope, provider, partialClock, (_, __, ___) => true))
        {
            BeginStop(partial, id, vector, check);
            partialClock.Set(300);
            check(partial.RecordLocalSettlement(id, Time(300), true, false, true)
                && !Settle(partial, id, 301), "partial settlement recorded once without repair by replay");
            check(partial.TryAccept(id, Decode(id, "STOP", vector("stop")))
                && partial.TryAccept(id, Decode(id, "ENDED", vector("ended"))), "partial path signed evidence queued");
            var state = Wait(partial, id, snapshot => snapshot.SignedTerminal.HasValue);
            check(state.LocalSettlementObserved && state.WorkSettled && !state.HeldInputsReleased && state.BuffersReturned
                && !state.TimelyDrain && state.StopNoticeRecorded && !state.Confirmed && state.Uncertain,
                "partial local cleanup never becomes confirmed");
        }
    }

    private static void VerifyWindows(IFronteraStopSignatureVerifier provider, FronteraStopProofScope scope,
        Func<string, byte[]> vector, Action<bool, string> check)
    {
        var id = scope.Identity;
        foreach (int elapsed in new[] { 2499, 2500 })
        {
            var clock = new TestClock();
            using (var collector = New(scope, provider, clock, (_, __, ___) => true))
            {
                BeginStop(collector, id, vector, check);
                check(Settle(collector, id, elapsed) && collector.ReadSnapshot(id).TimelyDrain == (elapsed == 2499),
                    "local drain cutoff is exclusive");
            }
        }
        foreach (int elapsed in new[] { 2199, 2200 })
        {
            var clock = new TestClock();
            using (var collector = New(scope, provider, clock, (_, __, ___) => true))
            {
                BeginStop(collector, id, vector, check);
                clock.Set(300);
                check(collector.TryAccept(id, Decode(id, "STOP", vector("stop"))), "signed cutoff initialized");
                Wait(collector, id, snapshot => snapshot.StopNoticeRecorded);
                clock.Set(elapsed);
                check(Settle(collector, id, elapsed)
                    && collector.TryAccept(id, Decode(id, "ENDED", vector("ended"))), "signed cutoff evidence enqueued");
                var state = Wait(collector, id, snapshot => snapshot.SignedTerminal.HasValue);
                check(state.TimelyDrain == (elapsed == 2199) && state.Confirmed == (elapsed == 2199),
                    "earlier signed cutoff is exclusive for drain and aggregate");
            }
        }
        foreach (int elapsed in new[] { 2999, 3000 })
        {
            var clock = new TestClock();
            using (var collector = New(scope, provider, clock, (_, __, ___) => true))
            {
                BeginStop(collector, id, vector, check);
                clock.Set(elapsed);
                check(collector.TryAccept(id, Decode(id, "ENDED", vector("ended"))), "terminal-only event enqueued");
                var state = Wait(collector, id, snapshot => snapshot.SignedTerminal.HasValue || snapshot.Uncertain);
                check(state.SignedTerminal.HasValue == (elapsed == 2999) && !state.Confirmed,
                    "confirmed terminal closes at original three seconds");
            }
        }
        foreach (int elapsed in new[] { 7999, 8000 })
        {
            var clock = new TestClock();
            using (var collector = New(scope, provider, clock, (_, __, ___) => true))
            {
                BeginStop(collector, id, vector, check);
                clock.Set(300);
                check(collector.TryAccept(id, Decode(id, "STOP", vector("stopLong"))), "unconfirmed observation uses authenticated Stop");
                Wait(collector, id, snapshot => snapshot.StopNoticeRecorded);
                clock.Set(elapsed);
                check(collector.TryAccept(id, Decode(id, "ENDED", vector("unconfirmedBefore"))), "unconfirmed terminal enqueued");
                var state = Wait(collector, id, snapshot => snapshot.SignedTerminal.HasValue || snapshot.Uncertain);
                check(state.SignedTerminal == (elapsed == 7999 ? FronteraStopOutcome.Unconfirmed : (FronteraStopOutcome?)null)
                    && !state.Confirmed, "unconfirmed observation is exclusive at eight seconds");
            }
        }
    }

    private static void VerifyHardCutoff(IFronteraStopSignatureVerifier provider, FronteraStopProofScope scope,
        Func<string, byte[]> vector, Action<bool, string> check)
    {
        var id = scope.Identity;
        foreach (int elapsed in new[] { 449, 450 })
        {
            var clock = new TestClock();
            using (var collector = New(scope, provider, clock, (_, __, ___) => true))
            {
                BeginStop(collector, id, vector, check);
                clock.Set(elapsed);
                if (collector.TryAccept(id, Decode(id, "ENDED", vector("ended"))))
                {
                    var state = Wait(collector, id, snapshot => snapshot.SignedTerminal.HasValue || snapshot.Uncertain);
                    check(state.SignedTerminal.HasValue == (elapsed == 449), "hard cutoff is exclusive");
                }
                else check(elapsed == 450, "timer may reject delivery at the hard cutoff");
            }
        }
    }

    private static void VerifyRaces(IFronteraStopSignatureVerifier provider, FronteraStopProofScope scope,
        Func<string, byte[]> vector, Action<bool, string> check)
    {
        var id = scope.Identity;
        foreach (bool dispose in new[] { false, true })
        {
            var clock = new TestClock();
            using (var entered = new ManualResetEventSlim())
            using (var release = new ManualResetEventSlim())
            using (var returned = new ManualResetEventSlim())
            {
                int calls = 0, recorded = 0;
                var wrapped = new ObservingProvider(provider, () =>
                {
                    if (Interlocked.Increment(ref calls) != 1) return;
                    entered.Set();
                    if (!release.Wait(10000)) throw new TimeoutException();
                    returned.Set();
                });
                using (var collector = New(scope, wrapped, clock, (_, __, ___) => { Interlocked.Increment(ref recorded); return true; }))
                {
                    BeginStop(collector, id, vector, check);
                    clock.Set(300);
                    check(collector.TryAccept(id, Decode(id, "STOP", vector("stop"))) && entered.Wait(5000),
                        "worker entered blocked crypto");
                    try
                    {
                        check(Settle(collector, id, 300) && collector.TryAccept(id, Decode(id, "ENDED", vector("ended")))
                            && !collector.Revoke(Time(1000)), "local drain and terminal enqueue do not wait for the provider");
                        if (dispose) collector.Dispose();
                        else clock.Set(2200);
                    }
                    finally { release.Set(); }
                    check(returned.Wait(5000), "blocked provider returned");
                    if (!dispose) Wait(collector, id, state => state.SignedTerminal.HasValue);
                    check(Volatile.Read(ref recorded) == 0 && !collector.ReadSnapshot(id).Confirmed,
                        "late or canceled verification cannot record a Stop");
                }
            }
        }

        var callbackClock = new TestClock();
        using (var entered = new ManualResetEventSlim())
        using (var release = new ManualResetEventSlim())
        using (var collector = New(scope, provider, callbackClock, (_, __, ___) =>
        {
            entered.Set();
            return release.Wait(10000);
        }))
        {
            BeginStop(collector, id, vector, check);
            callbackClock.Set(300);
            check(collector.TryAccept(id, Decode(id, "STOP", vector("stop"))) && entered.Wait(5000),
                "owner callback is pending on the worker");
            try
            {
                check(Settle(collector, id, 300) && collector.TryAccept(id, Decode(id, "ENDED", vector("ended"))),
                    "evidence and local settlement do not wait for owner handoff");
                callbackClock.Set(2200);
            }
            finally { release.Set(); }
            var result = Wait(collector, id, state => state.SignedTerminal.HasValue);
            check(!result.StopNoticeRecorded && !result.Confirmed && result.Uncertain,
                "owner handoff crossing the signed deadline does not earn confirmation");
        }

        var raceClock = new TestClock();
        using (var collector = New(scope, provider, raceClock, (_, __, ___) => true))
        {
            var calls = new[] { Task.Run(() => collector.Revoke(Stopped)), Task.Run(() => collector.Revoke(Stopped)) };
            Task.WaitAll(calls);
            check(calls.Count(call => call.Result) == 1
                && Settle(collector, id, 2499) && collector.ReadSnapshot(id).TimelyDrain,
                "concurrent revocation latches exactly one original deadline");
        }
    }

    private static void VerifyJointClock(IFronteraStopSignatureVerifier provider, FronteraStopProofScope scope,
        Func<string, byte[]> vector, Action<bool, string> check)
    {
        var id = scope.Identity;
        foreach (bool localFirst in new[] { true, false })
        {
            var clock = new TestClock();
            using (var collector = New(scope, provider, clock, (_, __, ___) => true))
            {
                BeginStop(collector, id, vector, check);
                clock.Set(300);
                check(collector.TryAccept(id, Decode(id, "STOP", vector("stop"))), "joint clock Stop enqueued");
                Wait(collector, id, state => state.StopNoticeRecorded);

                if (localFirst)
                    check(collector.RecordLocalSettlement(id, Time(400, 1800), true, true, true), "forward local UTC observed");
                clock.Set(500);
                check(collector.TryAccept(id, Decode(id, "ENDED", vector("ended"))), "joint clock terminal enqueued");
                Wait(collector, id, state => state.SignedTerminal.HasValue || state.Uncertain);
                if (!localFirst)
                    check(collector.RecordLocalSettlement(id, Time(400, 1800), true, true, true), "older local observation accepted as facts");

                var stateAfterClockFault = collector.ReadSnapshot(id);
                check(stateAfterClockFault.StopNoticeRecorded && stateAfterClockFault.LocalSettlementObserved
                    && stateAfterClockFault.WorkSettled && stateAfterClockFault.HeldInputsReleased && stateAfterClockFault.BuffersReturned
                    && !stateAfterClockFault.TimelyDrain && !stateAfterClockFault.Confirmed && stateAfterClockFault.Uncertain,
                    "UTC rollback across local and signed observations poisons confirmation in either delivery order");
                clock.Set(2200);
                check(!collector.Revoke(Time(2200)) && !collector.TryAccept(id, Decode(id, "ENDED", vector("ended")))
                    && !collector.ReadSnapshot(id).Confirmed, "clock fault never restarts evidence intake");
            }
        }

        foreach (int end in new[] { 1099, 1100 })
        {
            var clock = new TestClock();
            using (var collector = New(scope, provider, clock, (_, __, ___) => true))
            {
                BeginStop(collector, id, vector, check);
                clock.Set(300);
                check(collector.TryAccept(id, Decode(id, "STOP", vector("stop"))), "projection Stop enqueued");
                Wait(collector, id, state => state.StopNoticeRecorded);
                check(collector.RecordLocalSettlement(id, Time(400, 1500), true, true, true), "projection records local wall jump");
                clock.Set(end, 1600);
                check(collector.TryAccept(id, Decode(id, "ENDED", vector("ended"))), "projection terminal enqueued");
                var result = Wait(collector, id, state => state.SignedTerminal.HasValue);
                check(result.TimelyDrain && result.Confirmed == (end == 1099),
                    "joint clock projects monotonic time from a forward UTC jump across both sources");
            }
        }

        foreach (var handoff in new[] { Time(300, 301), Time(301, 300) })
        {
            var clock = new TestClock();
            FronteraStopResultCollector collector = null;
            bool endedAccepted = false;
            collector = New(scope, provider, clock, (_, __, ___, ____) =>
            {
                endedAccepted = collector.TryAccept(id, Decode(id, "ENDED", vector("ended")));
                return new FronteraStopNoticeReservation(true, handoff);
            });
            using (collector)
            {
                BeginStop(collector, id, vector, check);
                clock.Set(300);
                check(Settle(collector, id, 300) && collector.TryAccept(id, Decode(id, "STOP", vector("stop"))),
                    "handoff rollback evidence enqueued");
                var result = Wait(collector, id, state => state.Uncertain || state.Confirmed);
                check(endedAccepted && result.Uncertain && !result.Confirmed && !result.StopNoticeRecorded
                    && !result.TimelyDrain && !result.SignedTerminal.HasValue,
                    "rollback after owner handoff poisons confirmation and Stop receipt");
            }
        }

        foreach (int end in new[] { 999, 1000 })
        {
            var clock = new TestClock();
            using (var collector = New(scope, provider, clock, (_, __, ___, ____) =>
            {
                clock.Set(end, 1500);
                return new FronteraStopNoticeReservation(true, Time(300, 1500));
            }))
            {
                BeginStop(collector, id, vector, check);
                clock.Set(300);
                check(Settle(collector, id, 300) && collector.TryAccept(id, Decode(id, "STOP", vector("stop"))),
                    "handoff projection Stop enqueued");
                Wait(collector, id, state => state.StopNoticeRecorded || state.Uncertain);
                check(collector.TryAccept(id, Decode(id, "ENDED", vector("ended"))), "handoff projection terminal enqueued");
                var result = Wait(collector, id, state => state.SignedTerminal.HasValue);
                check(result.StopNoticeRecorded == (end == 999) && result.Confirmed == (end == 999)
                    && result.Uncertain == (end == 1000),
                    "owner handoff forward UTC jump projects through post-reservation publication");
            }
        }
    }

    private static void BeginStop(FronteraStopResultCollector collector, FronteraStopProofIdentity id,
        Func<string, byte[]> vector, Action<bool, string> check)
        => check(collector.TryAccept(id, Decode(id, "MANIFEST", vector("manifest"))) && collector.Revoke(Stopped),
            "exact manifest and original revocation accepted");

    private static FronteraStopResultCollector New(FronteraStopProofScope scope, IFronteraStopSignatureVerifier provider,
        TestClock clock, Func<FronteraStopProofIdentity, long, CancellationToken, bool> record)
        => New(scope, provider, clock, (source, until, _, token) =>
            new FronteraStopNoticeReservation(record(source, until, token), clock.Read()));

    private static FronteraStopResultCollector New(FronteraStopProofScope scope, IFronteraStopSignatureVerifier provider,
        TestClock clock, Func<FronteraStopProofIdentity, long, long, CancellationToken, FronteraStopNoticeReservation> record)
        => new FronteraStopResultCollector(scope, Begin, provider, clock.Read, record);

    private static bool Settle(FronteraStopResultCollector collector, FronteraStopProofIdentity id, long elapsed)
        => collector.RecordLocalSettlement(id, Time(elapsed), true, true, true);

    private static FronteraStopResultSnapshot Wait(FronteraStopResultCollector collector, FronteraStopProofIdentity id,
        Func<FronteraStopResultSnapshot, bool> ready)
    {
        FronteraStopResultSnapshot result = default;
        if (!SpinWait.SpinUntil(() => ready(result = collector.ReadSnapshot(id)), 5000))
            throw new InvalidOperationException("Timed out observing synthetic Stop collector.");
        return result;
    }

    private static FronteraStopEvidenceFrame Decode(FronteraStopProofIdentity id, string type, byte[] envelope, string begin = Begin)
        => FronteraStopEvidenceFrame.TryDecode(Encode(id, begin, type, envelope), out var frame)
            ? frame : throw new InvalidOperationException("Invalid synthetic evidence frame.");

    private static byte[] Encode(FronteraStopProofIdentity id, string begin, string type, byte[] envelope)
        => Encoding.ASCII.GetBytes("FRONTERA-MEDIA-2 EVIDENCE " + id.Attempt + " " + id.Run + " " + begin + " " + type
            + " " + Wire.Base64Url(envelope) + "\n");

    private static FronteraTunnelRunTime Time(long elapsed) => Time(elapsed, elapsed);
    private static FronteraTunnelRunTime Time(long elapsed, long wall) => new FronteraTunnelRunTime(Start + elapsed, Epoch + wall);

    private sealed class TestClock
    {
        private readonly object _gate = new object();
        private FronteraTunnelRunTime _sample = Time(0);
        internal void Set(long elapsed) => Set(elapsed, elapsed);
        internal void Set(long elapsed, long wall) { lock (_gate) _sample = Time(elapsed, wall); }
        internal FronteraTunnelRunTime Read() { lock (_gate) return _sample; }
    }

    private sealed class ObservingProvider : IFronteraStopSignatureVerifier
    {
        private readonly IFronteraStopSignatureVerifier _provider;
        private readonly Action _entered;
        internal ObservingProvider(IFronteraStopSignatureVerifier provider, Action entered) { _provider = provider; _entered = entered; }
        public bool VerifyEd25519(byte[] key, byte[] body, byte[] signature)
        {
            _entered();
            return _provider.VerifyEd25519(key, body, signature);
        }
    }
}
