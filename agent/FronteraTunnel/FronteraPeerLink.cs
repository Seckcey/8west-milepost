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
        // it before the start. Once Windows may have started the service, WaitForExitAsync follows it to its end.
        Task<Stream> StartAsync(CancellationToken cancellation);
        // The process at the end of the pipe. Zero before it has connected.
        uint ProcessId { get; }
        // Checks the running service, its process, account, session, image and pipe end.
        bool VerifyPeer();
        // It has given up everything that it does not need. It has to before it says Ready, and it cannot take that back.
        bool VerifyConfined();
        // The same process is still the one at the end of the pipe. It may already have exited.
        bool VerifySameProcess();
        // True when nothing of this launch is left, also when it never started.
        Task<bool> WaitForExitAsync(int milliseconds, CancellationToken cancellation);
        // Ends all pending work on the pipe, which must not be tied to a cancellation token. Safe to call at any time.
        void Disconnect();
        // Ends the process proven to belong to this launch, and only that. Never stops a service, which may be running for another.
        void Terminate();
    }

    internal enum FronteraServiceStart { NotAsked, Refused, Accepted, Uncertain }
    internal enum FronteraServiceState { Unknown, Changing, Running, Stopped }

    // The Windows calls behind one launch. Each answers for itself and decides nothing.
    internal interface IFronteraPeerSystem : IDisposable
    {
        // Pins the reviewed image and creates this launch's own pipe.
        bool Prepare();
        Task<Stream> ConnectedAsync();
        // Refused only when Windows says so for certain. A timeout is uncertain: the process may be running anyway.
        FronteraServiceStart Start();
        // The process number counts only while the service is running.
        FronteraServiceState Query(out uint process);
        // Opens a process for looking only, proves that it is the peer service's image and account, and keeps watching it.
        bool Watch(uint process);
        // The process at the other end of this launch's pipe, or zero.
        uint PipeClient();
        // Takes control of the watched process.
        bool Own();
        // Makes the owned process end when this one does.
        bool Contain();
        // The owned process still runs as the peer service, in session 0.
        bool IsPeer();
        // Low integrity at most, and no privilege.
        bool IsConfined();
        // The watched process or any other of this image is still there, or Windows could not say.
        bool AnyLeft();
        void Disconnect();
        void Terminate();
    }

    // Starts the peer service for one launch and decides whose process it is. The service name, account and image are the same
    // for every launch. Only the pipe ties a process to this one, so nothing is contained or ended before that.
    internal sealed class FronteraPeerLaunch : IFronteraPeerPort
    {
        private readonly IFronteraPeerSystem _system;
        private volatile FronteraServiceStart _start;
        private volatile uint _process; // Set only for a process that connected to this launch's pipe.

        internal FronteraPeerLaunch(IFronteraPeerSystem system) { _system = system; }

        public async Task<Stream> StartAsync(CancellationToken cancellation)
        {
            if (!_system.Prepare()) return null;
            var connected = _system.ConnectedAsync();
            cancellation.ThrowIfCancellationRequested();
            _start = FronteraServiceStart.Uncertain; // Also when the call throws.
            _start = _system.Start();
            if (_start != FronteraServiceStart.Accepted) return null;

            // Cancellation does not end this wait, because a service that was started must still be followed.
            var clock = Stopwatch.StartNew();
            uint process;
            FronteraServiceState state;
            while ((state = _system.Query(out process)) != FronteraServiceState.Running || process == 0)
            {
                if (state == FronteraServiceState.Stopped) return null;
                await Task.Delay(clock.ElapsedMilliseconds < FronteraPeerOwner.StartupMs ? 5 : 250).ConfigureAwait(false);
            }
            if (!_system.Watch(process) || _system.Query(out var again) != FronteraServiceState.Running || again != process) return null;
            var stream = await connected.ConfigureAwait(false);
            if (_system.PipeClient() != process || !_system.Own()) return null;
            _process = process;
            return _system.Contain() ? stream : null;
        }

        public uint ProcessId => _process;
        public bool VerifyConfined() => VerifySameProcess() && _system.IsConfined();
        public bool VerifyPeer() => VerifySameProcess() && _system.Query(out var process) == FronteraServiceState.Running && process == _process && _system.IsPeer();

        // The watched handle stays open, so Windows cannot give this number to another process.
        public bool VerifySameProcess() => _process != 0 && _system.PipeClient() == _process;

        public async Task<bool> WaitForExitAsync(int milliseconds, CancellationToken cancellation)
        {
            var clock = Stopwatch.StartNew();
            while (true)
            {
                if (_start == FronteraServiceStart.NotAsked || _start == FronteraServiceStart.Refused) return true;
                // A service can be reported as stopped before its process has ended.
                if (_system.Query(out _) == FronteraServiceState.Stopped && !_system.AnyLeft()) return true;
                if (clock.ElapsedMilliseconds >= milliseconds || cancellation.IsCancellationRequested) return false;
                await Task.Delay(5).ConfigureAwait(false);
            }
        }

        public void Disconnect() => _system.Disconnect();
        public void Terminate() { if (_process != 0) _system.Terminate(); }
        public void Dispose() => _system.Dispose();
    }

    internal sealed class FronteraPeerOwner
    {
        internal const int StartupMs = 5000, SettleMs = 2500, TerminateMs = 2000;

        private readonly FronteraPeerGate _gate;
        private readonly byte[] _launch, _challenge = FronteraPeerRecord.Random(FronteraPeerRecord.ChallengeBytes);
        private int _started;

        private readonly TaskCompletionSource<bool> _gone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        internal FronteraPeerPhase Phase { get; private set; } = FronteraPeerPhase.New;
        // Nothing of this launch is left, its process included. A failed launch can take longer than its result.
        internal Task Gone => _gone.Task;

        internal FronteraPeerOwner(byte[] launch, FronteraPeerGate gate)
        {
            _gate = gate ?? throw new ArgumentNullException(nameof(gate));
            if (launch?.Length != FronteraPeerRecord.LaunchBytes) throw new ArgumentException("Invalid launch ID.", nameof(launch));
            _launch = (byte[])launch.Clone();
        }

        /// <param name="whileReady">What the owner does with the peer. Close follows when it returns.</param>
        internal Task<FronteraPeerResult> RunAsync(IFronteraPeerPort port, Func<CancellationToken, Task> whileReady, CancellationToken cancellation)
            => RunLentAsync(port, whileReady == null ? (Func<Stream, CancellationToken, Task>)null : (_, token) => whileReady(token), cancellation);

        /// <param name="whileReady">Gets the verified pipe for whole records of its own, see FronteraPeerChannel. When it returns,
        /// the next byte in each direction belongs to this link again. Cancellation disconnects the pipe under it.</param>
        internal async Task<FronteraPeerResult> RunLentAsync(IFronteraPeerPort port, Func<Stream, CancellationToken, Task> whileReady, CancellationToken cancellation)
        {
            if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("A launch runs once.");
            var clock = Stopwatch.StartNew();
            var result = new FronteraPeerResult();
            if (!_gate.TryEnter())
            {
                Phase = result.Phase = FronteraPeerPhase.Failed;
                result.Failure = FronteraPeerFailure.Busy;
                port.Dispose();
                _gone.TrySetResult(true);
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
                        if (!port.VerifyPeer() || !port.VerifyConfined()) throw new Failed(FronteraPeerFailure.Identity);
                        limit.Check();
                    }
                    catch (Exception error) when (!(error is Failed)) { throw limit.Explain(error, Phase); }
                }

                result.Authenticated = true;
                Phase = FronteraPeerPhase.Ready;
                if (whileReady != null)
                    using (cancellation.Register(() => { _ = Task.Run(() => Quietly(port.Disconnect)); }))
                        await whileReady(stream, cancellation).ConfigureAwait(false);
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
                _gone.TrySetResult(true);
            }
            catch (Exception error)
            {
                result.Failure = error is Failed failed ? failed.Reason
                    : cancellation.IsCancellationRequested ? FronteraPeerFailure.Cancelled
                    : error is InvalidDataException ? FronteraPeerFailure.Protocol : FronteraPeerFailure.Disconnected;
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
            _gone.TrySetResult(true);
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
