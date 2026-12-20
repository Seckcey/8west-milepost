using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using static EightWest.Agent.FronteraTunnelRunClock;

namespace EightWest.Agent
{
    internal readonly struct FronteraStopResultSnapshot
    {
        internal readonly bool LocalSettlementObserved, WorkSettled, HeldInputsReleased, BuffersReturned;
        internal readonly bool StopNoticeRecorded, TimelyDrain, Confirmed, Uncertain;
        internal readonly FronteraStopOutcome? SignedTerminal;
        internal readonly long SignedEndedUnix; // The time in that signature, or zero.

        internal FronteraStopResultSnapshot(bool localSettlementObserved, bool workSettled, bool heldInputsReleased,
            bool buffersReturned, bool stopNoticeRecorded, bool timelyDrain, FronteraStopOutcome? signedTerminal,
            bool confirmed, bool uncertain, long signedEndedUnix = 0)
        {
            SignedEndedUnix = signedEndedUnix;
            LocalSettlementObserved = localSettlementObserved;
            WorkSettled = workSettled;
            HeldInputsReleased = heldInputsReleased;
            BuffersReturned = buffersReturned;
            StopNoticeRecorded = stopNoticeRecorded;
            TimelyDrain = timelyDrain;
            SignedTerminal = signedTerminal;
            Confirmed = confirmed;
            Uncertain = uncertain;
        }
    }

    internal readonly struct FronteraStopNoticeReservation
    {
        internal readonly bool Reserved;
        internal readonly FronteraTunnelRunTime? ObservedAt;

        internal FronteraStopNoticeReservation(bool reserved, FronteraTunnelRunTime? observedAt = null)
        {
            Reserved = reserved;
            ObservedAt = observedAt;
        }
    }

    // Receives authenticated foreground IPC and independently signed proof for one frozen run.
    internal sealed class FronteraStopResultCollector : IDisposable
    {
        private const long DrainBudget = FronteraStopLimits.Settle, ConfirmBudget = FronteraStopLimits.Confirm, ObserveBudget = FronteraStopLimits.Observe;
        private readonly object _gate = new object();
        private readonly FronteraStopProofScope _scope;
        private readonly string _beginNonce;
        private readonly IFronteraStopSignatureVerifier _provider;
        private readonly Func<FronteraTunnelRunTime> _readTime;
        private readonly Func<FronteraStopProofIdentity, long, long, CancellationToken, FronteraStopNoticeReservation> _recordNotice;
        private readonly CancellationTokenSource _cancellation = new CancellationTokenSource();
        private readonly CancellationToken _token;
        private readonly Timer _expiryTimer;
        // At most one settlement, one owner handoff, and the bounded samples from the one Stop and Ended verification.
        private readonly List<FronteraTunnelRunTime> _observations = new List<FronteraTunnelRunTime>();
        private FronteraTunnelRunTime _latest, _settledProjected;
        // Only the serialized worker accesses these after revocation.
        private FronteraTunnelRunTime _workerRaw, _workerSample;
        private FronteraStopEvidence _evidence;
        private byte[] _manifest, _stop, _ended;
        private bool _manifestSeen, _stopSeen, _endedSeen, _workerScheduled, _closed, _disposed;
        private byte[] _firstNotice, _firstEnd;
        private bool _localObserved, _workSettled, _inputsReleased, _buffersReturned, _recorded, _confirmed, _uncertain;
        private bool _revoked, _clockFault, _cancellationCompleted;
        private FronteraTunnelRunTime _stoppedAt, _settledAt;
        private long _signedUntil, _signedUnix;
        private FronteraStopOutcome? _terminal;
        private long _terminalUnix;

        internal FronteraStopResultCollector(FronteraStopProofScope scope, string beginNonce, IFronteraStopSignatureVerifier provider,
            Func<FronteraTunnelRunTime> readTime,
            Func<FronteraStopProofIdentity, long, long, CancellationToken, FronteraStopNoticeReservation> recordNotice)
        {
            _scope = scope ?? throw new ArgumentNullException(nameof(scope));
            if (!FronteraStopEvidenceFrame.IsIdentity(beginNonce)) throw new ArgumentException(nameof(beginNonce));
            _beginNonce = beginNonce;
            _provider = provider ?? throw new ArgumentNullException(nameof(provider));
            _readTime = readTime ?? throw new ArgumentNullException(nameof(readTime));
            _recordNotice = recordNotice ?? throw new ArgumentNullException(nameof(recordNotice));
            _token = _cancellation.Token;
            var begin = new FronteraTunnelRunTime(scope.BeginElapsed, scope.BeginUnix);
            _expiryTimer = new Timer(Expire);
            _expiryTimer.Change(TimerDelay(Remaining(begin)), Timeout.Infinite);
        }

        internal bool Revoke(FronteraTunnelRunTime stoppedAt)
        {
            bool accepted, cancel = false;
            lock (_gate)
            {
                if (_closed || _revoked) return false;
                _revoked = true;
                _stoppedAt = stoppedAt;
                accepted = Valid(stoppedAt) && stoppedAt.Elapsed >= _scope.BeginElapsed && stoppedAt.Unix >= _scope.BeginUnix
                    && Remaining(stoppedAt) > 0;
                if (accepted)
                {
                    _workerRaw = _workerSample = _latest = stoppedAt;
                    _observations.Add(stoppedAt);
                    _evidence = new FronteraStopEvidence(_scope, new SamplingVerifier(this), stoppedAt, () => _workerSample);
                    _expiryTimer.Change(TimerDelay(Remaining(stoppedAt)), Timeout.Infinite);
                }
                else cancel = CloseLocked();
            }
            if (cancel) _ = Task.Run(Cancel);
            return accepted;
        }

        // True means the frame was queued. Only the worker can authenticate the signed content.
        internal bool TryAccept(FronteraStopProofIdentity source, FronteraStopEvidenceFrame frame)
        {
            if (frame == null || !_scope.Identity.Matches(source) || frame.Attempt != source.Attempt
                || frame.Run != source.Run || frame.BeginNonce != _beginNonce) return false;
            lock (_gate)
            {
                if (_closed || _confirmed) return false;
                if (_scope.Direct)
                {
                    var prior = frame.Kind == FronteraStopEvidenceKind.Stop ? _firstNotice :
                        frame.Kind == FronteraStopEvidenceKind.Ended ? _firstEnd : null;
                    if (prior != null)
                    {
                        if (System.Linq.Enumerable.SequenceEqual(prior, frame.CopyEnvelope())) return true;
                        _uncertain = true;
                        return false;
                    }
                }
                switch (frame.Kind)
                {
                    case FronteraStopEvidenceKind.Manifest:
                        if (_manifestSeen) return false;
                        _manifest = frame.CopyEnvelope();
                        _manifestSeen = true;
                        return true;
                    case FronteraStopEvidenceKind.Stop:
                        if (!_revoked || !_manifestSeen || _stopSeen || _endedSeen) return false;
                        _stop = frame.CopyEnvelope();
                        if (_scope.Direct) _firstNotice = (byte[])_stop.Clone();
                        _stopSeen = true;
                        break;
                    case FronteraStopEvidenceKind.Ended:
                        if (!_revoked || !_manifestSeen || _endedSeen) return false;
                        _ended = frame.CopyEnvelope();
                        if (_scope.Direct) _firstEnd = (byte[])_ended.Clone();
                        _endedSeen = true;
                        break;
                    default: return false;
                }
                ScheduleLocked();
                return true;
            }
        }

        internal bool RecordLocalSettlement(FronteraStopProofIdentity source, FronteraTunnelRunTime observedAt,
            bool workSettled, bool heldInputsReleased, bool buffersReturned)
        {
            if (!_scope.Identity.Matches(source)) return false;
            bool cancel = false;
            lock (_gate)
            {
                if (_disposed || !_revoked || _localObserved || !Valid(observedAt)
                    || observedAt.Elapsed < _stoppedAt.Elapsed) return false;
                _localObserved = true;
                _workSettled = workSettled;
                _inputsReleased = heldInputsReleased;
                _buffersReturned = buffersReturned;
                _settledAt = observedAt;
                if (!_closed && !ObserveLocked(observedAt))
                {
                    _clockFault = true;
                    cancel = CloseLocked();
                }
                else if (!_closed && Remaining(_latest) <= 0) cancel = CloseLocked();

                if (!TimelyDrainLocked()) _uncertain = true;
                EvaluateLocked();
            }
            if (cancel) _ = Task.Run(Cancel);
            return true;
        }

        internal FronteraStopResultSnapshot ReadSnapshot(FronteraStopProofIdentity source)
        {
            if (!_scope.Identity.Matches(source)) return default;
            lock (_gate)
            {
                if (_disposed) return default;
                return new FronteraStopResultSnapshot(_localObserved, _workSettled, _inputsReleased, _buffersReturned,
                    _recorded, TimelyDrainLocked(), _terminal, _confirmed, _uncertain, _terminalUnix);
            }
        }

        private void ScheduleLocked()
        {
            if (_closed || _workerScheduled || (_stop == null && _ended == null)) return;
            _workerScheduled = true;
            _ = Task.Run(Process);
        }

        private void Process()
        {
            try
            {
                while (TakeWork(out var evidence, out var kind, out var manifest, out var envelope))
                {
                    try
                    {
                        if (!SampleWorkerClock() || !CanProcess(kind)) { MarkUncertain(); continue; }
                        if (kind == FronteraStopEvidenceKind.Stop) RecordStop(evidence, manifest, envelope);
                        else RecordEnded(evidence, manifest, envelope);
                    }
                    catch (Exception)
                    {
                        MarkUncertain();
                    }
                    finally
                    {
                        Clear(ref manifest);
                        Clear(ref envelope);
                    }
                }
            }
            finally
            {
                lock (_gate)
                {
                    _workerScheduled = false;
                    if (_cancellationCompleted) _cancellation.Dispose();
                    else ScheduleLocked();
                }
            }
        }

        private bool TakeWork(out FronteraStopEvidence evidence, out FronteraStopEvidenceKind kind,
            out byte[] manifest, out byte[] envelope)
        {
            lock (_gate)
            {
                kind = default;
                evidence = _evidence;
                manifest = envelope = null;
                if (_closed || _manifest == null || (_stop == null && _ended == null)) return false;
                if (_stop != null)
                {
                    kind = FronteraStopEvidenceKind.Stop;
                    manifest = (byte[])_manifest.Clone();
                    envelope = _stop;
                    _stop = null;
                }
                else
                {
                    kind = FronteraStopEvidenceKind.Ended;
                    manifest = _manifest;
                    envelope = _ended;
                    _manifest = _ended = null;
                    _evidence = null;
                }
                return true;
            }
        }

        private void RecordStop(FronteraStopEvidence evidence, byte[] manifest, byte[] envelope)
        {
            var receipt = evidence.VerifyStop(_scope.Identity, manifest, envelope, _token);
            if (receipt == null || !SampleWorkerClock()) { MarkUncertain(); return; }
            lock (_gate)
            {
                if (_closed) return;
                _signedUntil = receipt.Until;
                _signedUnix = receipt.DeadlineUnix;
                if (_localObserved && !TimelyDrainLocked()) _uncertain = true;
                if (!Within(_latest, ConfirmBudget)) { _uncertain = true; return; }
            }
            var recorded = evidence.TryRecordNotice(_scope.Identity, receipt, (_, until) =>
            {
                if (!SampleWorkerClock() || !TryGetRecordCutoff(until, receipt.DeadlineUnix, out var cutoff)) return false;
                var reservation = _recordNotice(_scope.Identity, cutoff, receipt.DeadlineUnix, _token);
                if (reservation.ObservedAt.HasValue && !ObserveWorkerClock(reservation.ObservedAt.Value)) return false;
                return reservation.Reserved && reservation.ObservedAt.HasValue;
            }, _token);
            var fresh = SampleWorkerClock();
            lock (_gate)
            {
                if (_closed) return;
                _recorded = recorded && fresh && Within(_latest, ConfirmBudget);
                if (!_recorded || (_localObserved && !TimelyDrainLocked())) _uncertain = true;
                EvaluateLocked();
            }
        }

        private void RecordEnded(FronteraStopEvidence evidence, byte[] manifest, byte[] envelope)
        {
            var terminal = evidence.VerifyEnded(_scope.Identity, manifest, envelope, _token);
            var fresh = SampleWorkerClock();
            lock (_gate)
            {
                if (_closed) return;
                if (terminal == null || !fresh || Remaining(_latest) <= 0
                    || (terminal.Outcome == FronteraStopOutcome.Confirmed && !Within(_latest, ConfirmBudget, signed: false)))
                {
                    _uncertain = true;
                    return;
                }
                _terminal = terminal.Outcome;
                _terminalUnix = terminal.EndedUnix;
                if (terminal.Outcome != FronteraStopOutcome.Confirmed || !Within(_latest, ConfirmBudget)) _uncertain = true;
                EvaluateLocked();
            }
        }

        private bool TryGetRecordCutoff(long currentCutoff, long signedUnix, out long cutoff)
        {
            cutoff = 0;
            lock (_gate)
            {
                if (_closed || !Within(_latest, ConfirmBudget)) return false;
                cutoff = Math.Min(currentCutoff, Add(_latest.Elapsed, signedUnix - _latest.Unix));
                return true;
            }
        }

        private bool CanProcess(FronteraStopEvidenceKind kind)
        {
            lock (_gate)
                return !_closed && !_clockFault && Remaining(_latest) > 0
                    && (kind == FronteraStopEvidenceKind.Ended || Within(_latest, ConfirmBudget));
        }

        private bool SampleWorkerClock() => ObserveWorkerClock(ReadTime());

        private bool ObserveWorkerClock(FronteraTunnelRunTime sample)
        {
            bool cancel;
            lock (_gate)
            {
                if (_closed) { _workerSample = default; return false; }
                _clockFault = !Valid(sample) || sample.Elapsed < _workerRaw.Elapsed || sample.Unix < _workerRaw.Unix
                    || !ObserveLocked(sample);
                if (!_clockFault && Remaining(_latest) > 0)
                {
                    _workerRaw = sample;
                    _workerSample = _latest;
                    return true;
                }
                _workerSample = default;
                cancel = CloseLocked();
            }
            if (cancel) Cancel();
            return false;
        }

        // A trusted settlement can be delivered after newer worker reads. Insert it at the
        // owner's elapsed time and check both neighbors, then project wall time over the full order.
        private bool ObserveLocked(FronteraTunnelRunTime sample)
        {
            int position = _observations.Count;
            while (position != 0 && _observations[position - 1].Elapsed > sample.Elapsed) position--;
            _observations.Insert(position, sample);

            var clock = new FronteraTunnelRunClock();
            foreach (var observed in _observations)
            {
                if (!clock.Read(observed) || clock.Unix > FronteraStopProofScope.MaxUnix) return false;
                if (_localObserved && observed.Elapsed == _settledAt.Elapsed && observed.Unix == _settledAt.Unix)
                    _settledProjected = new FronteraTunnelRunTime(clock.Now, clock.Unix);
            }
            _latest = new FronteraTunnelRunTime(clock.Now, clock.Unix);
            return true;
        }

        private FronteraTunnelRunTime ReadTime()
        {
            try { return _readTime(); }
            catch (Exception) { return default; }
        }

        private void MarkUncertain()
        {
            lock (_gate)
                if (!_closed) _uncertain = true;
        }

        private bool TimelyDrainLocked() => !_clockFault && _localObserved && _workSettled && _inputsReleased && _buffersReturned
            && Within(_settledProjected, DrainBudget);

        private void EvaluateLocked()
        {
            if (!_closed && !_uncertain && _recorded && TimelyDrainLocked() && _terminal == FronteraStopOutcome.Confirmed
                && Within(_latest, ConfirmBudget))
                _confirmed = true;
        }

        private bool Within(FronteraTunnelRunTime time, long interval, bool signed = true)
            => Valid(time) && time.Elapsed >= _stoppedAt.Elapsed && time.Elapsed < Add(_stoppedAt.Elapsed, interval)
                && time.Unix >= _stoppedAt.Unix && ((_scope.Direct && interval == ConfirmBudget) || time.Unix < Add(_stoppedAt.Unix, interval))
                && time.Elapsed < _scope.HardUntil && time.Unix < _scope.HardUnix
                && (!signed || _signedUntil == 0 || (time.Elapsed < _signedUntil && time.Unix < _signedUnix));

        private static bool Valid(FronteraTunnelRunTime time)
            => time.Elapsed >= 0 && time.Unix > 0 && time.Unix <= FronteraStopProofScope.MaxUnix;

        private long Remaining(FronteraTunnelRunTime time)
        {
            if (!Valid(time)) return 0;
            long hard = Math.Min(_scope.HardUntil - time.Elapsed, _scope.HardUnix - time.Unix);
            return !_revoked ? hard : Math.Min(hard, Math.Min(Add(_stoppedAt.Elapsed, ObserveBudget) - time.Elapsed,
                Add(_stoppedAt.Unix, ObserveBudget) - time.Unix));
        }

        private void Expire(object ignored)
        {
            bool cancel;
            lock (_gate) { cancel = CloseLocked(); }
            if (cancel) Cancel();
        }

        private static int TimerDelay(long remaining) => (int)Math.Max(1, Math.Min(remaining, int.MaxValue));

        private bool CloseLocked()
        {
            if (_closed) return false;
            _closed = true;
            if (!_confirmed) _uncertain = true;
            _expiryTimer.Dispose();
            Clear(ref _manifest);
            Clear(ref _stop);
            Clear(ref _ended);
            Clear(ref _firstNotice);
            Clear(ref _firstEnd);
            _evidence = null;
            return true;
        }

        private void Cancel()
        {
            try { _cancellation.Cancel(); }
            catch (AggregateException) { /* Cancellation cannot change the observed outcome. */ }
            finally
            {
                lock (_gate)
                {
                    _cancellationCompleted = true;
                    if (!_workerScheduled) _cancellation.Dispose();
                }
            }
        }

        public void Dispose()
        {
            bool cancel;
            lock (_gate)
            {
                _disposed = true;
                cancel = CloseLocked();
            }
            // Disposing from the pipe or owner loop does not run cancellation callbacks there.
            if (cancel) _ = Task.Run(Cancel);
        }

        private static void Clear(ref byte[] bytes)
        {
            if (bytes == null) return;
            Array.Clear(bytes, 0, bytes.Length);
            bytes = null;
        }

        private sealed class SamplingVerifier : IFronteraStopSignatureVerifier
        {
            private readonly FronteraStopResultCollector _collector;
            internal SamplingVerifier(FronteraStopResultCollector collector) { _collector = collector; }

            public bool VerifyEd25519(byte[] publicKey, byte[] body, byte[] signature)
            {
                if (_collector._token.IsCancellationRequested) return false;
                try { return _collector._provider.VerifyEd25519(publicKey, body, signature); }
                finally { _collector.SampleWorkerClock(); }
            }
        }
    }
}
