using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Frontera.StopProof
{
    public readonly struct StopProofTime
    {
        public long ElapsedMs { get; }
        public long UnixMs { get; }

        public StopProofTime(long elapsedMs, long unixMs)
        {
            ElapsedMs = elapsedMs;
            UnixMs = unixMs;
        }
    }

    // Construct exclusively from the trusted owner's accepted PREPARED and BEGIN,
    // before consuming the separately observed signed envelopes.
    public sealed class StopProofScope
    {
        internal const long MaxUnixMs = (1L << 53) - 1;
        internal string Run { get; }
        internal long HardExpiryUnixMs { get; }
        internal long HardUntilMs { get; }
        internal byte[] Wire { get; }

        public StopProofScope(string run, string session, string binding, string viewerOrigin, string hostOrigin,
            string authorityPublicKey, string hostKx, string hostSign, long hardExpiryUnixMs, long hardUntilMs)
        {
            if (!ValidRun(run) || !ValidOrigin(viewerOrigin) || hostOrigin != "https://frontera-host.invalid"
                || viewerOrigin == hostOrigin || !ValidKey(session, 22) || !ValidKey(binding, 43)
                || !ValidKey(authorityPublicKey, 43) || !ValidKey(hostKx, 43) || !ValidKey(hostSign, 43)
                || hardExpiryUnixMs <= 0 || hardExpiryUnixMs > MaxUnixMs || hardUntilMs <= 0)
                throw new ArgumentException("The synthetic Stop proof requires independently accepted scope.");
            Run = run;
            HardExpiryUnixMs = hardExpiryUnixMs;
            HardUntilMs = hardUntilMs;
            Wire = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(new
            {
                sid = session,
                binding,
                viewerOrigin,
                hostOrigin,
                authorityPublicKey,
                hostKx,
                hostSign,
                hardExpiryMs = hardExpiryUnixMs
            }));
        }

        private static bool ValidRun(string value)
        {
            if (value == null || value.Length != 32 || value == new string('0', 32)) return false;
            foreach (var ch in value)
                if (!(ch >= '0' && ch <= '9') && !(ch >= 'a' && ch <= 'f')) return false;
            return true;
        }

        private static bool ValidKey(string value, int length)
        {
            if (value == null || value.Length != length) return false;
            foreach (var ch in value)
                if (!(ch >= '0' && ch <= '9') && !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z')
                    && ch != '-' && ch != '_') return false;
            return true;
        }

        private static bool ValidOrigin(string value)
        {
            if (value == null || value.Length > 320 || !value.StartsWith("https://", StringComparison.Ordinal)
                || !Uri.TryCreate(value, UriKind.Absolute, out var origin)) return false;
            return origin.UserInfo.Length == 0 && value == origin.GetLeftPart(UriPartial.Authority);
        }
    }

    public sealed class StopProofReceipt
    {
        public string Run { get; }
        public long Until { get; }
        internal long DeadlineUnixMs { get; }
        internal StopProofAttempt Attempt { get; }
        private int _used;

        internal StopProofReceipt(StopProofAttempt attempt, string run, long until, long deadlineUnixMs)
        {
            Attempt = attempt;
            Run = run;
            Until = until;
            DeadlineUnixMs = deadlineUnixMs;
        }

        internal bool TryUse() => Interlocked.CompareExchange(ref _used, 1, 0) == 0;
    }

    // One evidence collector for one already-revoked synthetic run. Revocation
    // and draining are owned by the caller and must proceed without this proof.
    public sealed class StopProofAttempt
    {
        public const int MaxEnvelopeBytes = 8192;
        private const int MaxBodyBytes = 4096;
        private const int StopBudgetMs = 3000;
        private const int UnconfirmedObservationMs = 8000;
        private const byte Stop = (byte)'S', Ended = (byte)'E', UnconfirmedEnded = (byte)'U';
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        private readonly string _verifierExe;
        private readonly StopProofScope _scope;
        private readonly Func<StopProofTime> _ownerClock;
        private readonly long _stopUntil, _unconfirmedUntil;
        private readonly object _clockGate = new object();
        private StopProofTime _last;
        private long _projectedUnix;
        private bool _clockClosed, _stopExpired;
        private int _stopSeen, _endedSeen;
        private VerifiedStop _verifiedStop;

        private sealed class VerifiedStop
        {
            internal readonly byte[] Manifest;
            internal readonly long Deadline;

            internal VerifiedStop(byte[] manifest, long deadline)
            {
                Manifest = manifest;
                Deadline = deadline;
            }
        }

        public StopProofAttempt(string verifierExe, StopProofScope scope, long originalStopElapsedMs, long originalStopUnixMs,
            Func<StopProofTime> ownerClock)
        {
            if (string.IsNullOrEmpty(verifierExe) || !Path.IsPathRooted(verifierExe)
                || verifierExe.StartsWith("\\\\", StringComparison.Ordinal) || verifierExe != Path.GetFullPath(verifierExe) || !string.Equals(Path.GetExtension(verifierExe), ".exe",
                    StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Use the absolute local path to the built synthetic Go verifier.", nameof(verifierExe));
            if (originalStopElapsedMs < 0 || originalStopElapsedMs > long.MaxValue - UnconfirmedObservationMs
                || originalStopUnixMs <= 0 || originalStopUnixMs > StopProofScope.MaxUnixMs)
                throw new ArgumentOutOfRangeException(nameof(originalStopElapsedMs));
            _verifierExe = verifierExe;
            _scope = scope ?? throw new ArgumentNullException(nameof(scope));
            _ownerClock = ownerClock ?? throw new ArgumentNullException(nameof(ownerClock));
            _stopUntil = Math.Min(scope.HardUntilMs, originalStopElapsedMs + StopBudgetMs);
            _stopUntil = Project(originalStopElapsedMs, originalStopUnixMs, scope.HardExpiryUnixMs, _stopUntil);
            _unconfirmedUntil = Project(originalStopElapsedMs, originalStopUnixMs, scope.HardExpiryUnixMs,
                Math.Min(scope.HardUntilMs, originalStopElapsedMs + UnconfirmedObservationMs));
            _last = new StopProofTime(originalStopElapsedMs, originalStopUnixMs);
            _projectedUnix = originalStopUnixMs;
        }

        public async Task<StopProofReceipt> VerifyStopAsync(byte[] manifest, byte[] stop, CancellationToken cancellation)
        {
            if (!Bounded(manifest) || !Bounded(stop) || cancellation.IsCancellationRequested
                || !ReadTime(out var observed, out var observedUnix)
                || Interlocked.CompareExchange(ref _stopSeen, 1, 0) != 0) return null;
            manifest = (byte[])manifest.Clone();
            stop = (byte[])stop.Clone();

            // This unsigned hint can only reduce the budget. The Go verifier
            // must authenticate and return the same deadline before acceptance.
            var deadline = StopDeadlineHint(stop);
            if (deadline <= observedUnix || deadline > _scope.HardExpiryUnixMs) return null;
            var until = Project(observed.ElapsedMs, observedUnix, deadline, _stopUntil);
            var verified = await Task.Run(() => Verify(Stop, manifest, stop, until, deadline, cancellation))
                .ConfigureAwait(false);
            if (verified != deadline || !TryProject(until, deadline, cancellation, out _, out var verifiedUntil))
                return null;
            Volatile.Write(ref _verifiedStop, new VerifiedStop(manifest, deadline));
            return new StopProofReceipt(this, _scope.Run, verifiedUntil, deadline);
        }

        // Call at the owner handoff so delayed continuations also recheck the
        // monotonic and signed wall-clock cutoffs before RecordSignedStop.
        public bool TryRecordStop(StopProofReceipt receipt, Func<string, long, bool> record)
        {
            if (record == null) throw new ArgumentNullException(nameof(record));
            return receipt?.Attempt == this && receipt.TryUse()
                && TryProject(receipt.Until, receipt.DeadlineUnixMs, CancellationToken.None, out _, out var until)
                && record(receipt.Run, until);
        }

        public async Task<bool> VerifyConfirmedEndedAsync(byte[] manifest, byte[] ended, CancellationToken cancellation)
        {
            if (!Bounded(manifest) || !Bounded(ended) || !Within(_stopUntil, _scope.HardExpiryUnixMs, cancellation)
                || Interlocked.CompareExchange(ref _endedSeen, 1, 0) != 0) return false;
            manifest = (byte[])manifest.Clone();
            ended = (byte[])ended.Clone();
            var verified = await Task.Run(() => Verify(Ended, manifest, ended, _stopUntil, _scope.HardExpiryUnixMs, cancellation))
                .ConfigureAwait(false);
            return verified > 0 && Within(_stopUntil, _scope.HardExpiryUnixMs, cancellation);
        }

        // Observe the signed terminal outcome after the Stop budget has closed.
        // This operation can never supply a receipt or extend the Stop budget.
        public async Task<bool> VerifyUnconfirmedEndedAsync(byte[] manifest, byte[] ended, CancellationToken cancellation)
        {
            var stop = Volatile.Read(ref _verifiedStop);
            if (stop == null || !Bounded(manifest) || !Bounded(ended) || !manifest.SequenceEqual(stop.Manifest)
                || !Within(_unconfirmedUntil, _scope.HardExpiryUnixMs, cancellation, unconfirmed: true)
                || Interlocked.CompareExchange(ref _endedSeen, 1, 0) != 0) return false;
            ended = (byte[])ended.Clone();
            var verified = await Task.Run(() => Verify(UnconfirmedEnded, stop.Manifest, ended, _unconfirmedUntil,
                _scope.HardExpiryUnixMs, cancellation)).ConfigureAwait(false);
            return verified > 0 && verified >= stop.Deadline - StopBudgetMs && verified <= stop.Deadline
                && Within(_unconfirmedUntil, _scope.HardExpiryUnixMs, cancellation, unconfirmed: true);
        }

        private bool ReadTime(out StopProofTime now, out long projectedUnix, bool unconfirmed = false)
        {
            lock (_clockGate)
            {
                now = default;
                projectedUnix = 0;
                if (_clockClosed || (_stopExpired && !unconfirmed)) return false;
                now = _ownerClock();
                if (now.ElapsedMs < _last.ElapsedMs || now.UnixMs < _last.UnixMs
                    || now.UnixMs > StopProofScope.MaxUnixMs)
                {
                    _clockClosed = true;
                    return false;
                }
                _projectedUnix = Math.Max(now.UnixMs, _projectedUnix + (now.ElapsedMs - _last.ElapsedMs));
                _last = now;
                projectedUnix = _projectedUnix;
                _clockClosed = projectedUnix >= _scope.HardExpiryUnixMs || now.ElapsedMs >= _unconfirmedUntil;
                _stopExpired |= now.ElapsedMs >= _stopUntil;
                return !_clockClosed && (!_stopExpired || unconfirmed);
            }
        }

        private bool TryProject(long until, long wallDeadline, CancellationToken cancellation, out long elapsed,
            out long cutoff, bool unconfirmed = false)
        {
            elapsed = cutoff = 0;
            if (cancellation.IsCancellationRequested || !ReadTime(out var now, out var nowUnix, unconfirmed)) return false;
            elapsed = now.ElapsedMs;
            var limit = unconfirmed ? _unconfirmedUntil : _stopUntil;
            cutoff = Project(elapsed, nowUnix, Math.Min(wallDeadline, _scope.HardExpiryUnixMs), Math.Min(until, limit));
            return cutoff > elapsed;
        }

        private int Remaining(long until, long wallDeadline, CancellationToken cancellation, bool unconfirmed)
            => TryProject(until, wallDeadline, cancellation, out var elapsed, out var cutoff, unconfirmed) ? (int)(cutoff - elapsed) : 0;

        private bool Within(long until, long wallDeadline, CancellationToken cancellation, bool unconfirmed = false)
            => Remaining(until, wallDeadline, cancellation, unconfirmed) > 0;

        private static long Project(long elapsed, long unix, long deadline, long cap)
            => elapsed + Math.Max(0, Math.Min(deadline - unix, cap - elapsed));

        private static bool Bounded(byte[] bytes) => bytes != null && bytes.Length > 0 && bytes.Length <= MaxEnvelopeBytes;

        private static long StopDeadlineHint(byte[] envelope)
        {
            var json = new JavaScriptSerializer { MaxJsonLength = MaxEnvelopeBytes, RecursionLimit = 4 };
            try
            {
                var outer = json.Deserialize<Dictionary<string, object>>(Utf8.GetString(envelope));
                if (outer == null || !outer.TryGetValue("body", out var encoded) || !(encoded is string s)
                    || s.Length == 0 || s.Length > (MaxBodyBytes * 4 + 2) / 3) return 0;
                var base64 = s.Replace('-', '+').Replace('_', '/').PadRight((s.Length + 3) / 4 * 4, '=');
                var body = Convert.FromBase64String(base64);
                if (body.Length == 0 || body.Length > MaxBodyBytes) return 0;
                var fields = json.Deserialize<Dictionary<string, object>>(Utf8.GetString(body));
                if (fields == null || !fields.TryGetValue("deadlineMs", out var value)) return 0;
                if (value is long milliseconds) return milliseconds;
                return value is int small ? small : 0;
            }
            catch (ArgumentException) { return 0; }
            catch (InvalidOperationException) { return 0; }
            catch (FormatException) { return 0; }
        }

        private long Verify(byte kind, byte[] manifest, byte[] notice, long until, long unixDeadline,
            CancellationToken cancellation)
        {
            var unconfirmed = kind == UnconfirmedEnded;
            if (!Within(until, unixDeadline, cancellation, unconfirmed)) return 0;
            using (var process = new Process())
            {
                process.StartInfo = new ProcessStartInfo
                {
                    FileName = _verifierExe,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                process.StartInfo.EnvironmentVariables.Clear();
                try
                {
                    if (!process.Start()) return 0;
                    using (var watchdog = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
                    using (watchdog.Token.Register(() => Kill(process)))
                    {
                        var remaining = Remaining(until, unixDeadline, watchdog.Token, unconfirmed);
                        if (remaining == 0) return 0;
                        watchdog.CancelAfter(remaining);
                        using (var pipe = process.StandardInput.BaseStream)
                        {
                            pipe.WriteByte(kind);
                            WriteFrame(pipe, _scope.Wire);
                            WriteFrame(pipe, manifest);
                            WriteFrame(pipe, notice);
                        }
                        var response = new byte[10];
                        using (var pipe = process.StandardOutput.BaseStream)
                        {
                            var length = 0;
                            while (length < response.Length)
                            {
                                var count = pipe.Read(response, length, response.Length - length);
                                if (count == 0) break;
                                length += count;
                            }
                            if (length != 9 || response[0] != kind) return 0;
                        }

                        remaining = Remaining(until, unixDeadline, watchdog.Token, unconfirmed);
                        if (remaining == 0 || !process.WaitForExit(remaining) || process.ExitCode != 0
                            || !Within(until, unixDeadline, watchdog.Token, unconfirmed)) return 0;
                        var timestamp = BitConverter.ToInt64(response, 1);
                        return timestamp > 0 && timestamp <= StopProofScope.MaxUnixMs ? timestamp : 0;
                    }
                }
                catch (IOException) { return 0; }
                catch (Win32Exception) { return 0; }
                catch (InvalidOperationException) { return 0; }
                finally { Kill(process); }
            }
        }

        private static void WriteFrame(Stream pipe, byte[] bytes)
        {
            var header = BitConverter.GetBytes(bytes.Length);
            pipe.Write(header, 0, header.Length);
            pipe.Write(bytes, 0, bytes.Length);
        }

        private static void Kill(Process process)
        {
            try { if (!process.HasExited) process.Kill(); }
            catch (InvalidOperationException) { }
            catch (Win32Exception) { }
        }
    }
}
