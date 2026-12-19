using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent
{
    internal enum FronteraPeerPhase { New, Starting, Authenticating, Ready, Closing, Closed, Failed }
    internal enum FronteraPeerOp : byte { Challenge = 1, Ready = 2, Close = 3, Drained = 4 }
    internal enum FronteraPeerFailure { None, Start, Identity, Timeout, Protocol, Disconnected, Exit, Cancelled, Busy }

    internal sealed class FronteraPeerResult
    {
        internal FronteraPeerPhase Phase;
        internal FronteraPeerFailure Failure;
        internal long ElapsedMs;
        internal bool Authenticated, Drained, Exited;
    }

    // FPL1: a private local link to one media peer process. Records are 60 bytes in network byte order: "FPL1",
    // opcode, a zero byte, length, sequence, launch ID, then a random challenge. Frontera's
    // native/staff_peer_link.cpp has the other end, and both run the same records. The link proves which process
    // answered and that it answered now. It never grants viewing or control, and Drained is not a Stop confirmation.
    internal static class FronteraPeerRecord
    {
        internal const int Bytes = 60, LaunchBytes = 16, ChallengeBytes = 32;
        private const int LaunchAt = 12, ChallengeAt = 28;

        // Each message is sent once, so its sequence number is always its opcode.
        internal static byte[] Encode(FronteraPeerOp op, byte[] launch, byte[] challenge)
        {
            if (launch?.Length != LaunchBytes || challenge?.Length != ChallengeBytes) throw new ArgumentException("Invalid peer link identity.");
            var record = new byte[Bytes];
            record[0] = (byte)'F';
            record[1] = (byte)'P';
            record[2] = (byte)'L';
            record[3] = (byte)'1';
            record[4] = (byte)op;
            record[7] = Bytes;
            record[11] = (byte)op;
            Buffer.BlockCopy(launch, 0, record, LaunchAt, LaunchBytes);
            Buffer.BlockCopy(challenge, 0, record, ChallengeAt, ChallengeBytes);
            return record;
        }

        // Accepts only the expected message of this launch. A first challenge is any that is not all zero.
        internal static bool TryDecode(byte[] record, FronteraPeerOp expected, byte[] launch, byte[] knownChallenge, out byte[] challenge)
        {
            challenge = null;
            if (record == null || record.Length != Bytes) return false;
            var received = new byte[ChallengeBytes];
            Buffer.BlockCopy(record, ChallengeAt, received, 0, ChallengeBytes);
            if (IsZero(received) || (knownChallenge != null && !Same(received, knownChallenge)) || !Same(record, Encode(expected, launch, received)))
                return false;
            challenge = received;
            return true;
        }

        internal static byte[] Random(int bytes)
        {
            var value = new byte[bytes];
            using (var random = RandomNumberGenerator.Create())
                do random.GetBytes(value); while (IsZero(value));
            return value;
        }

        private static bool IsZero(byte[] value)
        {
            foreach (var item in value) if (item != 0) return false;
            return true;
        }

        private static bool Same(byte[] left, byte[] right)
        {
            if (left.Length != right.Length) return false;
            var difference = 0;
            for (var index = 0; index < left.Length; index++) difference |= left[index] ^ right[index];
            return difference == 0;
        }
    }

    // One for each peer service. Windows runs a service once at a time, so the next launch is refused until the last
    // start, its process and its cleanup are all over. If they never end, it stays refused.
    internal sealed class FronteraPeerGate
    {
        private int _busy;

        internal bool TryEnter() => Interlocked.CompareExchange(ref _busy, 1, 0) == 0;
        internal void Leave() => Volatile.Write(ref _busy, 0);
    }

    // What the owner needs from Windows. One port is one launch. The owner disposes it when everything has ended.
    internal interface IFronteraPeerPort : IDisposable
    {
        // Creates the pipe, starts the peer, holds its process and returns its connected stream, or null. Cancellation stops
        // it before the start. Once Windows accepted the start, it returns only after it holds the process or the service stopped.
        Task<Stream> StartAsync(CancellationToken cancellation);
        // Checks the running service, its process, account, session, image and pipe end.
        bool VerifyPeer();
        // The same process is still the one at the end of the pipe. It may already have exited.
        bool VerifySameProcess();
        // True when nothing of this launch is left, also when it never started.
        Task<bool> WaitForExitAsync(int milliseconds, CancellationToken cancellation);
        // Ends all pending work on the pipe, which must not be tied to a cancellation token. Safe to call at any time.
        void Disconnect();
        // Ends the process proven to be ours, and only that. Never stops a service, which may be running for someone else.
        void Terminate();
    }

    internal sealed class FronteraPeerOwner
    {
        internal const int StartupMs = 5000, SettleMs = 2500, TerminateMs = 2000;

        private readonly FronteraPeerGate _gate;
        private readonly byte[] _launch, _challenge = FronteraPeerRecord.Random(FronteraPeerRecord.ChallengeBytes);
        private int _started;

        internal FronteraPeerPhase Phase { get; private set; } = FronteraPeerPhase.New;

        internal FronteraPeerOwner(byte[] launch, FronteraPeerGate gate)
        {
            _gate = gate ?? throw new ArgumentNullException(nameof(gate));
            if (launch?.Length != FronteraPeerRecord.LaunchBytes) throw new ArgumentException("Invalid launch ID.", nameof(launch));
            _launch = (byte[])launch.Clone();
        }

        /// <param name="whileReady">What the owner does with the peer. Close follows when it returns.</param>
        internal async Task<FronteraPeerResult> RunAsync(IFronteraPeerPort port, Func<CancellationToken, Task> whileReady, CancellationToken cancellation)
        {
            if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("A launch runs once.");
            var clock = Stopwatch.StartNew();
            var result = new FronteraPeerResult();
            if (!_gate.TryEnter())
            {
                Phase = result.Phase = FronteraPeerPhase.Failed;
                result.Failure = FronteraPeerFailure.Busy;
                port.Dispose();
                return result;
            }
            Task<Stream> starting = null;
            try
            {
                Stream stream;
                using (var limit = new Limit(port, StartupMs, cancellation))
                {
                    try
                    {
                        Phase = FronteraPeerPhase.Starting;
                        limit.Check();
                        starting = Task.Run(() => port.StartAsync(limit.Token));
                        stream = await InTimeAsync(starting, limit).ConfigureAwait(false);
                        limit.Check();
                        if (stream == null) throw new Failed(FronteraPeerFailure.Start);

                        Phase = FronteraPeerPhase.Authenticating;
                        if (!port.VerifyPeer()) throw new Failed(FronteraPeerFailure.Identity);
                        await SendAsync(stream, FronteraPeerOp.Challenge).ConfigureAwait(false);
                        await ReceiveAsync(stream, FronteraPeerOp.Ready).ConfigureAwait(false);
                        limit.Check();
                        if (!port.VerifyPeer()) throw new Failed(FronteraPeerFailure.Identity);
                        limit.Check();
                    }
                    catch (Exception error) when (!(error is Failed)) { throw limit.Explain(error, Phase); }
                }

                result.Authenticated = true;
                Phase = FronteraPeerPhase.Ready;
                if (whileReady != null) await whileReady(cancellation).ConfigureAwait(false);
                cancellation.ThrowIfCancellationRequested();

                Phase = FronteraPeerPhase.Closing;
                using (var limit = new Limit(port, SettleMs, cancellation))
                {
                    try
                    {
                        await SendAsync(stream, FronteraPeerOp.Close).ConfigureAwait(false);
                        await ReceiveAsync(stream, FronteraPeerOp.Drained).ConfigureAwait(false);
                        // Drained is the last record. Only the end of the pipe may follow it.
                        if (await stream.ReadAsync(new byte[1], 0, 1).ConfigureAwait(false) != 0) throw new Failed(FronteraPeerFailure.Protocol);
                        limit.Check();
                        if (!port.VerifySameProcess()) throw new Failed(FronteraPeerFailure.Identity);
                        result.Drained = true;
                        result.Exited = await port.WaitForExitAsync(limit.Left, cancellation).ConfigureAwait(false);
                        cancellation.ThrowIfCancellationRequested();
                        if (!result.Exited) throw new Failed(FronteraPeerFailure.Exit);
                        limit.Check();
                    }
                    catch (Exception error) when (!(error is Failed)) { throw limit.Explain(error, Phase); }
                }
                Phase = FronteraPeerPhase.Closed;
                Quietly(port.Dispose);
                _gate.Leave();
            }
            catch (Exception error)
            {
                result.Failure = error is Failed failed ? failed.Reason
                    : cancellation.IsCancellationRequested ? FronteraPeerFailure.Cancelled : FronteraPeerFailure.Disconnected;
                Phase = FronteraPeerPhase.Failed;
                // The result never waits for a start or a cleanup that Windows holds up.
                var settled = Task.Run(() => SettleAsync(starting, port));
                result.Exited = await Task.WhenAny(settled, Task.Delay(TerminateMs)).ConfigureAwait(false) == settled;
            }
            result.Phase = Phase;
            result.ElapsedMs = clock.ElapsedMilliseconds;
            return result;
        }

        // Windows can hold a service start far longer than our limit.
        private static async Task<Stream> InTimeAsync(Task<Stream> starting, Limit limit)
        {
            var expired = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (limit.Token.Register(() => expired.TrySetResult(true)))
                if (await Task.WhenAny(starting, expired.Task).ConfigureAwait(false) == starting) return await starting.ConfigureAwait(false);
            throw new OperationCanceledException();
        }

        // Follows a failed launch to its very end, however long that takes. A start that finishes late is ended here and never
        // admitted. Only then may the next launch begin.
        private async Task SettleAsync(Task<Stream> starting, IFronteraPeerPort port)
        {
            Quietly(port.Disconnect);
            if (starting != null)
                try { await starting.ConfigureAwait(false); }
                catch (Exception) { /* It failed. What it left behind is ended below. */ }
            Quietly(port.Disconnect); // A late start can have made its pipe after the first one.
            while (true)
            {
                Quietly(port.Terminate);
                try { if (await port.WaitForExitAsync(TerminateMs, CancellationToken.None).ConfigureAwait(false)) break; }
                catch (Exception) { await Task.Delay(TerminateMs).ConfigureAwait(false); }
            }
            Quietly(port.Dispose);
            _gate.Leave();
        }

        private static void Quietly(Action action)
        {
            try { action(); }
            catch (Exception) { /* Cleanup goes on, and nothing may end the service from a pool or timer thread. */ }
        }

        // Never give a pipe operation a cancellation token. If the pipe closes first, .NET Framework's own cancel callback
        // throws on a timer thread and ends the whole service. Disconnect is what ends these.
        private Task SendAsync(Stream stream, FronteraPeerOp op)
            => stream.WriteAsync(FronteraPeerRecord.Encode(op, _launch, _challenge), 0, FronteraPeerRecord.Bytes);

        private async Task ReceiveAsync(Stream stream, FronteraPeerOp op)
        {
            var record = new byte[FronteraPeerRecord.Bytes];
            for (var done = 0; done < record.Length;)
            {
                var read = await stream.ReadAsync(record, done, record.Length - done).ConfigureAwait(false);
                if (read <= 0) throw new EndOfStreamException();
                done += read;
            }
            if (!FronteraPeerRecord.TryDecode(record, op, _launch, _challenge, out _)) throw new Failed(FronteraPeerFailure.Protocol);
        }

        private sealed class Failed : Exception
        {
            internal readonly FronteraPeerFailure Reason;
            internal Failed(FronteraPeerFailure reason) : base(reason.ToString()) { Reason = reason; }
        }

        // Ends pending work on time by disconnecting the pipe under it.
        private sealed class Limit : IDisposable
        {
            private readonly CancellationToken _outer;
            private readonly CancellationTokenSource _source;
            private readonly CancellationTokenRegistration _disconnect;
            private readonly Stopwatch _clock = Stopwatch.StartNew();
            private readonly int _milliseconds;

            internal Limit(IFronteraPeerPort port, int milliseconds, CancellationToken outer)
            {
                _outer = outer;
                _milliseconds = milliseconds;
                _source = CancellationTokenSource.CreateLinkedTokenSource(outer);
                _disconnect = _source.Token.Register(() => { _ = Task.Run(() => Quietly(port.Disconnect)); });
                _source.CancelAfter(milliseconds);
            }

            internal CancellationToken Token => _source.Token;
            internal int Left => (int)Math.Max(0, _milliseconds - _clock.ElapsedMilliseconds);

            // Timers can be late, so the clock decides too.
            internal void Check()
            {
                _source.Token.ThrowIfCancellationRequested();
                if (Left == 0) throw new Failed(FronteraPeerFailure.Timeout);
            }

            internal Failed Explain(Exception error, FronteraPeerPhase phase) => new Failed(_outer.IsCancellationRequested ? FronteraPeerFailure.Cancelled
                : _source.IsCancellationRequested ? FronteraPeerFailure.Timeout
                : phase == FronteraPeerPhase.Starting ? FronteraPeerFailure.Start
                : error is IOException || error is ObjectDisposedException || error is InvalidOperationException ? FronteraPeerFailure.Disconnected
                : FronteraPeerFailure.Start);

            public void Dispose()
            {
                _disconnect.Dispose();
                _source.Dispose();
            }
        }
    }
}
