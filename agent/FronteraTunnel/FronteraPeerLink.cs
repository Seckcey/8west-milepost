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
    internal enum FronteraPeerFailure { None, Start, Identity, Timeout, Protocol, Disconnected, Exit, Cancelled }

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

    // What the owner needs from Windows. One port is one launch and is never used again.
    internal interface IFronteraPeerPort
    {
        // Creates the pipe, starts the peer, holds its process and returns its connected stream, or null.
        Task<Stream> StartAsync(CancellationToken cancellation);
        // Checks the running service, its process, account, session, image and pipe end.
        bool VerifyPeer();
        // The same process is still the one at the end of the pipe. It may already have exited.
        bool VerifySameProcess();
        Task<bool> WaitForExitAsync(int milliseconds);
        // Ends all pending work on the pipe. Safe to call at any time.
        void Disconnect();
        // Ends the owned process. Safe to call after it has exited.
        void Terminate();
    }

    internal sealed class FronteraPeerOwner
    {
        internal const int StartupMs = 5000, SettleMs = 2500, TerminateMs = 2000;

        private readonly byte[] _launch, _challenge = FronteraPeerRecord.Random(FronteraPeerRecord.ChallengeBytes);
        private int _started;

        internal FronteraPeerPhase Phase { get; private set; } = FronteraPeerPhase.New;

        internal FronteraPeerOwner(byte[] launch)
        {
            if (launch?.Length != FronteraPeerRecord.LaunchBytes) throw new ArgumentException("Invalid launch ID.", nameof(launch));
            _launch = (byte[])launch.Clone();
        }

        /// <param name="whileReady">What the owner does with the peer. Close follows when it returns.</param>
        internal async Task<FronteraPeerResult> RunAsync(IFronteraPeerPort port, Func<CancellationToken, Task> whileReady, CancellationToken cancellation)
        {
            if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("A launch runs once.");
            var clock = Stopwatch.StartNew();
            var result = new FronteraPeerResult();
            try
            {
                Stream stream;
                using (var limit = new Limit(port, StartupMs, cancellation))
                {
                    try
                    {
                        Phase = FronteraPeerPhase.Starting;
                        stream = await port.StartAsync(limit.Token).ConfigureAwait(false);
                        limit.Token.ThrowIfCancellationRequested();
                        if (stream == null) throw new Failed(FronteraPeerFailure.Start);

                        Phase = FronteraPeerPhase.Authenticating;
                        if (!port.VerifyPeer()) throw new Failed(FronteraPeerFailure.Identity);
                        await SendAsync(stream, FronteraPeerOp.Challenge, limit.Token).ConfigureAwait(false);
                        await ReceiveAsync(stream, FronteraPeerOp.Ready, limit.Token).ConfigureAwait(false);
                        if (!port.VerifyPeer()) throw new Failed(FronteraPeerFailure.Identity);
                        limit.Token.ThrowIfCancellationRequested();
                    }
                    catch (Exception error) when (!(error is Failed)) { throw limit.Explain(error); }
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
                        var closing = Stopwatch.StartNew();
                        await SendAsync(stream, FronteraPeerOp.Close, limit.Token).ConfigureAwait(false);
                        await ReceiveAsync(stream, FronteraPeerOp.Drained, limit.Token).ConfigureAwait(false);
                        // Drained is the last record. Only the end of the pipe may follow it.
                        if (await stream.ReadAsync(new byte[1], 0, 1, limit.Token).ConfigureAwait(false) != 0) throw new Failed(FronteraPeerFailure.Protocol);
                        limit.Token.ThrowIfCancellationRequested();
                        if (!port.VerifySameProcess()) throw new Failed(FronteraPeerFailure.Identity);
                        result.Drained = true;
                        result.Exited = await port.WaitForExitAsync((int)Math.Max(0, SettleMs - closing.ElapsedMilliseconds)).ConfigureAwait(false);
                        if (!result.Exited) throw new Failed(FronteraPeerFailure.Exit);
                    }
                    catch (Exception error) when (!(error is Failed)) { throw limit.Explain(error); }
                }
                Phase = FronteraPeerPhase.Closed;
            }
            catch (Exception error)
            {
                result.Failure = error is Failed failed ? failed.Reason
                    : cancellation.IsCancellationRequested ? FronteraPeerFailure.Cancelled : FronteraPeerFailure.Disconnected;
                Phase = FronteraPeerPhase.Failed;
                port.Disconnect();
                port.Terminate();
                result.Exited = await port.WaitForExitAsync(TerminateMs).ConfigureAwait(false);
            }
            result.Phase = Phase;
            result.ElapsedMs = clock.ElapsedMilliseconds;
            return result;
        }

        private Task SendAsync(Stream stream, FronteraPeerOp op, CancellationToken cancellation)
            => stream.WriteAsync(FronteraPeerRecord.Encode(op, _launch, _challenge), 0, FronteraPeerRecord.Bytes, cancellation);

        private async Task ReceiveAsync(Stream stream, FronteraPeerOp op, CancellationToken cancellation)
        {
            var record = new byte[FronteraPeerRecord.Bytes];
            for (var done = 0; done < record.Length;)
            {
                var read = await stream.ReadAsync(record, done, record.Length - done, cancellation).ConfigureAwait(false);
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

        // .NET Framework cannot cancel a pending pipe read, so the limit also disconnects the pipe under it.
        private sealed class Limit : IDisposable
        {
            private readonly CancellationToken _outer;
            private readonly CancellationTokenSource _source;
            private readonly CancellationTokenRegistration _disconnect;

            internal Limit(IFronteraPeerPort port, int milliseconds, CancellationToken outer)
            {
                _outer = outer;
                _source = CancellationTokenSource.CreateLinkedTokenSource(outer);
                _disconnect = _source.Token.Register(port.Disconnect);
                _source.CancelAfter(milliseconds);
            }

            internal CancellationToken Token => _source.Token;

            internal Failed Explain(Exception error) => new Failed(_outer.IsCancellationRequested ? FronteraPeerFailure.Cancelled
                : _source.IsCancellationRequested ? FronteraPeerFailure.Timeout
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
