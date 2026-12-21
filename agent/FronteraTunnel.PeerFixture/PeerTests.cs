using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;

// Managed tests for the owner's end of the link. They use a real local pipe, a fake peer and no service.
internal static class PeerTests
{
    private static int _checks;

    internal static int Run(string vectors)
    {
        _checks = 0;
        Vectors(File.ReadAllLines(vectors));
        Link().GetAwaiter().GetResult();
        Launches().GetAwaiter().GetResult();
        return _checks;
    }

    private static void Vectors(string[] lines)
    {
        byte[] launch = null, challenge = null;
        int good = 0, bad = 0;
        foreach (var words in lines.Where(line => line.Length != 0 && line[0] != '#').Select(line => line.Split(' ')))
        {
            if (words[0] == "launch") { launch = Hex(words[1]); continue; }
            if (words[0] == "challenge") { challenge = Hex(words[1]); continue; }
            var op = (FronteraPeerOp)byte.Parse(words[2]);
            var bytes = Hex(words[5]);
            var read = FronteraPeerRecord.TryDecode(bytes, op, launch, words[3] == "known" ? challenge : null, out var received);
            Check(read == (words[4] == "ok"), words[1] + " should be " + words[4]);
            if (read) { Check(FronteraPeerRecord.Encode(op, launch, received).SequenceEqual(bytes), words[1] + " should encode to the same bytes"); good++; }
            else bad++;
        }
        Check(good >= 5 && bad >= 15, "the shared records were read");
        Check(!FronteraPeerRecord.TryDecode(null, FronteraPeerOp.Ready, launch, challenge, out _), "nothing is refused");
    }

    // The peer's end of one pipe. Each case scripts it.
    private sealed class Port : IFronteraPeerPort
    {
        private readonly string _name = "8West.Frontera.PeerTests." + Guid.NewGuid().ToString("N");
        private readonly Func<Peer, Task> _script;
        private readonly NamedPipeServerStream _server;
        private Task _peer = Task.CompletedTask;

        internal int Terminated;
        internal bool Starts = true, Exits = true, SameProcess = true;
        internal int StartDelayMs, TerminateDelayMs, Started, Disposed;
        internal Exception StartError;
        internal readonly FronteraPeerGate Gate = new FronteraPeerGate();
        internal Func<CancellationToken, Task<bool>> Exit;
        internal Func<int, bool> Verify = call => true;
        private int _verified;
        internal int Verified => _verified;
        internal readonly byte[] Launch = FronteraPeerRecord.Random(16);

        internal Port(Func<Peer, Task> script)
        {
            _script = script;
            _server = new NamedPipeServerStream(_name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        }

        public async Task<Stream> StartAsync(CancellationToken cancellation)
        {
            Interlocked.Increment(ref Started);
            if (StartDelayMs != 0) Thread.Sleep(StartDelayMs); // Blocks and ignores cancellation, as a service start can.
            if (StartError != null) throw StartError;
            if (!Starts) return null;
            if (_script != null) _peer = Task.Run(async () =>
            {
                using (var client = new NamedPipeClientStream(".", _name, PipeDirection.InOut, PipeOptions.Asynchronous))
                {
                    client.Connect(2000);
                    try { await _script(new Peer(client, Launch)).ConfigureAwait(false); }
                    catch (Exception error) when (error is IOException || error is ObjectDisposedException) { }
                }
            });
            await _server.WaitForConnectionAsync().ConfigureAwait(false);
            return _server;
        }

        public uint ProcessId => 1;
        public bool VerifyPeer() => Verify(Interlocked.Increment(ref _verified));
        internal bool Confined = true;
        public bool VerifyConfined() => Confined;
        public bool VerifySameProcess() => SameProcess;
        public async Task<bool> WaitForExitAsync(int milliseconds, CancellationToken cancellation)
        {
            var script = Interlocked.Exchange(ref Exit, null); // Plays once. After a failure the peer just exits.
            if (script != null) return await script(cancellation).ConfigureAwait(false);
            return Exits && await Task.WhenAny(_peer, Task.Delay(milliseconds)).ConfigureAwait(false) == _peer;
        }
        public void Disconnect() => _server.Dispose();
        public void Terminate()
        {
            if (Interlocked.Increment(ref Terminated) == 1 && TerminateDelayMs != 0) Thread.Sleep(TerminateDelayMs);
        }
        public void Dispose() { Disconnect(); Interlocked.Increment(ref Disposed); }
    }

    private sealed class Peer
    {
        internal readonly Stream Stream;
        internal byte[] Launch, Challenge;
        internal Peer(Stream stream, byte[] launch) { Stream = stream; Launch = (byte[])launch.Clone(); }

        internal async Task<bool> Receive(FronteraPeerOp op)
        {
            var record = new byte[60];
            for (var done = 0; done < 60;)
            {
                var read = await Stream.ReadAsync(record, done, 60 - done).ConfigureAwait(false);
                if (read == 0) return false;
                done += read;
            }
            if (!FronteraPeerRecord.TryDecode(record, op, Launch, Challenge, out var challenge)) return false;
            Challenge = challenge;
            return true;
        }

        internal Task Send(byte[] bytes) => Stream.WriteAsync(bytes, 0, bytes.Length);
        internal Task Send(FronteraPeerOp op) => Send(FronteraPeerRecord.Encode(op, Launch, Challenge));
        internal Task<int> End() => Stream.ReadAsync(new byte[1], 0, 1);
    }

    private static async Task<FronteraPeerResult> Play(Port port, Func<CancellationToken, Task> whileReady = null, CancellationToken cancellation = default)
    {
        var owner = new FronteraPeerOwner(port.Launch, port.Gate);
        var result = await owner.RunAsync(port, whileReady, cancellation).ConfigureAwait(false);
        port.Disconnect();
        Check(owner.Phase == result.Phase && (result.Phase == FronteraPeerPhase.Closed || result.Phase == FronteraPeerPhase.Failed), "a launch always ends");
        if (result.Exited)
        {
            Check(port.Terminated > 0 == (result.Phase == FronteraPeerPhase.Failed), "only a failed launch is ended by force");
            Check(port.Disposed == 1 && port.Gate.TryEnter(), "an ended launch leaves nothing and lets the next one in");
            port.Gate.Leave();
        }
        return result;
    }

    private static async Task Good(Peer peer)
    {
        Check(await peer.Receive(FronteraPeerOp.Challenge).ConfigureAwait(false), "the owner speaks first");
        await peer.Send(FronteraPeerOp.Ready).ConfigureAwait(false);
        Check(await peer.Receive(FronteraPeerOp.Close).ConfigureAwait(false), "Close uses the same challenge");
        await peer.Send(FronteraPeerOp.Drained).ConfigureAwait(false);
    }

    private static Func<Peer, Task> Ready(Func<Peer, Task> then) => async peer =>
    {
        await peer.Receive(FronteraPeerOp.Challenge).ConfigureAwait(false);
        await then(peer).ConfigureAwait(false);
    };

    private static Func<Peer, Task> Closing(Func<Peer, Task> then) => Ready(async peer =>
    {
        await peer.Send(FronteraPeerOp.Ready).ConfigureAwait(false);
        await peer.Receive(FronteraPeerOp.Close).ConfigureAwait(false);
        await then(peer).ConfigureAwait(false);
    });

    private static async Task Refused(string what, FronteraPeerFailure failure, bool authenticated, Port port,
        Func<CancellationToken, Task> whileReady = null, CancellationToken cancellation = default, bool drained = false)
    {
        var result = await Play(port, whileReady, cancellation).ConfigureAwait(false);
        Check(result.Phase == FronteraPeerPhase.Failed && result.Failure == failure && result.Authenticated == authenticated && result.Drained == drained,
            what + " (got " + result.Failure + ")");
    }

    private static async Task NextIsRefused(Port before)
    {
        var next = new Port(Good);
        var result = await new FronteraPeerOwner(next.Launch, before.Gate).RunAsync(next, null, default).ConfigureAwait(false);
        Check(result.Phase == FronteraPeerPhase.Failed && result.Failure == FronteraPeerFailure.Busy && next.Started == 0 && next.Terminated == 0 && next.Disposed == 1,
            "the next launch is refused before it starts anything");
    }

    private static async Task Freed(Port port)
    {
        for (var round = 0; round < 600; round++)
        {
            if (port.Gate.TryEnter()) { port.Gate.Leave(); Check(port.Disposed == 1, "the launch was cleaned up once"); return; }
            await Task.Delay(10).ConfigureAwait(false);
        }
        Check(false, "the launch settles in the end");
    }

    private static byte[] Changed(FronteraPeerOp op, Peer peer, Action<byte[]> change)
    {
        var record = FronteraPeerRecord.Encode(op, peer.Launch, peer.Challenge);
        change(record);
        return record;
    }

    private static async Task Link()
    {
        var port = new Port(Good);
        var ready = 0;
        var result = await Play(port, _ => { ready++; return Task.CompletedTask; }).ConfigureAwait(false);
        Check(result.Phase == FronteraPeerPhase.Closed && result.Failure == FronteraPeerFailure.None && result.Authenticated && result.Drained
            && result.Exited && ready == 1 && port.Verified == 2, "a complete link closes cleanly and checks its peer twice");

        result = await Play(new Port(Ready(async peer =>
        {
            foreach (var item in FronteraPeerRecord.Encode(FronteraPeerOp.Ready, peer.Launch, peer.Challenge)) await peer.Send(new[] { item }).ConfigureAwait(false);
            await peer.Receive(FronteraPeerOp.Close).ConfigureAwait(false);
            var drained = FronteraPeerRecord.Encode(FronteraPeerOp.Drained, peer.Launch, peer.Challenge);
            await peer.Send(drained.Take(17).ToArray()).ConfigureAwait(false);
            await Task.Delay(30).ConfigureAwait(false);
            await peer.Send(drained.Skip(17).ToArray()).ConfigureAwait(false);
        }))).ConfigureAwait(false);
        Check(result.Phase == FronteraPeerPhase.Closed, "records in pieces are read whole");

        // The pipe is lent for FPC1 between Ready and Close.
        var attempt = FronteraPeerRecord.Random(16);
        Func<Peer, Task> talks = Ready(async peer =>
        {
            await peer.Send(FronteraPeerOp.Ready).ConfigureAwait(false);
            async Task<byte[]> Hear(int size) { var bytes = new byte[size]; for (var at = 0; at < size;) at += await peer.Stream.ReadAsync(bytes, at, size - at).ConfigureAwait(false); return bytes; }
            var open = await Hear(68).ConfigureAwait(false);
            Check(FronteraControlRecord.TryDecode(open, peer.Launch, attempt, 1, out var opened) && opened.Op == FronteraControlOp.Open, "the attempt is opened");
            var keys = new FronteraControlMessage(FronteraControlOp.Keys) { ExchangeKey = FronteraPeerRecord.Random(32), SigningKey = FronteraPeerRecord.Random(32) };
            await peer.Send(FronteraControlRecord.Encode(keys, peer.Launch, attempt, 1)).ConfigureAwait(false);
            await Hear(44).ConfigureAwait(false);
            await peer.Send(FronteraControlRecord.Encode(new FronteraControlMessage(FronteraControlOp.Finished), peer.Launch, attempt, 2)).ConfigureAwait(false);
            Check(await peer.Receive(FronteraPeerOp.Close).ConfigureAwait(false), "then Close comes as before");
            await peer.Send(FronteraPeerOp.Drained).ConfigureAwait(false);
        });
        port = new Port(talks);
        var lending = port;
        result = await new FronteraPeerOwner(port.Launch, port.Gate).RunLentAsync(port, async (stream, _) =>
        {
            var channel = new FronteraPeerChannel(stream, lending.Launch, attempt);
            Check(await channel.SendAsync(new FronteraControlMessage(FronteraControlOp.Open) { Enrollment = 1, Connection = FronteraPeerRecord.Random(16) }).ConfigureAwait(false)
                && (await channel.ReceiveAsync().ConfigureAwait(false)).Op == FronteraControlOp.Keys && await channel.SendAsync(new FronteraControlMessage(FronteraControlOp.Finish)).ConfigureAwait(false)
                && (await channel.ReceiveAsync().ConfigureAwait(false)).Op == FronteraControlOp.Finished && await channel.ReceiveAsync().ConfigureAwait(false) == null, "FPC1 runs on the lent pipe");
        }, default).ConfigureAwait(false);
        Check(result.Phase == FronteraPeerPhase.Closed && result.Drained && result.Exited, "and the link closes cleanly afterwards");
        using (var source = new CancellationTokenSource(200))
        {
            port = new Port(Closing(peer => peer.End()));
            lending = port;
            var blocked = Stopwatch.StartNew();
            result = await new FronteraPeerOwner(port.Launch, port.Gate).RunLentAsync(port, (stream, _) => new FronteraPeerChannel(stream, lending.Launch, attempt).ReceiveAsync(), source.Token).ConfigureAwait(false);
            Check(result.Failure == FronteraPeerFailure.Cancelled && blocked.ElapsedMilliseconds < 2500, "cancellation ends a read that waits on the lent pipe");
        }
        port = new Port(Ready(async peer => { await peer.Send(FronteraPeerOp.Ready).ConfigureAwait(false); await peer.Send(new byte[60]).ConfigureAwait(false); await peer.End().ConfigureAwait(false); }));
        lending = port;
        result = await new FronteraPeerOwner(port.Launch, port.Gate).RunLentAsync(port, (stream, _) => new FronteraPeerChannel(stream, lending.Launch, attempt).ReceiveAsync(), default).ConfigureAwait(false);
        Check(result.Failure == FronteraPeerFailure.Protocol && result.Authenticated, "a wrong record on the lent pipe is a protocol failure");

        await Refused("a peer that cannot start", FronteraPeerFailure.Start, false, new Port(Good) { Starts = false });
        await Refused("a peer with the wrong identity", FronteraPeerFailure.Identity, false, new Port(Good) { Verify = _ => false });
        await Refused("a peer that changes before Ready counts", FronteraPeerFailure.Identity, false, new Port(Good) { Verify = call => call == 1 });
        await Refused("a peer that has kept what it does not need", FronteraPeerFailure.Identity, false, new Port(Good) { Confined = false });
        await Refused("a different process at the end", FronteraPeerFailure.Identity, true, new Port(Good) { SameProcess = false });
        await Refused("another challenge", FronteraPeerFailure.Protocol, false, new Port(Ready(peer => peer.Send(Changed(FronteraPeerOp.Ready, peer, r => r[40] ^= 1)))));
        await Refused("another launch", FronteraPeerFailure.Protocol, false, new Port(Ready(peer => peer.Send(Changed(FronteraPeerOp.Ready, peer, r => r[12] ^= 1)))));
        await Refused("a wrong sequence", FronteraPeerFailure.Protocol, false, new Port(Ready(peer => peer.Send(Changed(FronteraPeerOp.Ready, peer, r => r[11] = 9)))));
        await Refused("an echo instead of Ready", FronteraPeerFailure.Protocol, false, new Port(Ready(peer => peer.Send(FronteraPeerOp.Challenge))));
        await Refused("half a record", FronteraPeerFailure.Disconnected, false, new Port(Ready(peer => peer.Send(new byte[30]))));
        await Refused("an early exit", FronteraPeerFailure.Disconnected, false, new Port(_ => Task.CompletedTask));
        await Refused("a missing Drained", FronteraPeerFailure.Disconnected, true, new Port(Closing(_ => Task.CompletedTask)));
        await Refused("Ready again instead of Drained", FronteraPeerFailure.Protocol, true, new Port(Closing(peer => peer.Send(FronteraPeerOp.Ready))));
        await Refused("anything after Drained", FronteraPeerFailure.Protocol, true,
            new Port(Closing(async peer => { await peer.Send(FronteraPeerOp.Drained).ConfigureAwait(false); await peer.Send(new byte[] { 0 }).ConfigureAwait(false); await peer.End().ConfigureAwait(false); })));
        var stuck = new Port(Good) { Exits = false };
        await Refused("a peer that never exits", FronteraPeerFailure.Exit, true, stuck, drained: true);
        Check(!stuck.Gate.TryEnter(), "a peer that never exits keeps the next one out");
        stuck.Exits = true;
        await Freed(stuck).ConfigureAwait(false);
        await Refused("a service that is already running", FronteraPeerFailure.Start, false, new Port(Good) { StartError = new InvalidOperationException() });
        await Refused("a failure while Ready", FronteraPeerFailure.Disconnected, true, new Port(Closing(_ => Task.CompletedTask)), _ => throw new IOException());

        var clock = Stopwatch.StartNew();
        await Refused("a silent peer", FronteraPeerFailure.Timeout, false, new Port(Ready(peer => peer.End())));
        Check(clock.ElapsedMilliseconds >= FronteraPeerOwner.StartupMs - 50 && clock.ElapsedMilliseconds < FronteraPeerOwner.StartupMs + 2500, "is limited to five seconds");
        clock.Restart();
        await Refused("a peer that never drains", FronteraPeerFailure.Timeout, true, new Port(Closing(peer => peer.End())));
        Check(clock.ElapsedMilliseconds >= FronteraPeerOwner.SettleMs - 50 && clock.ElapsedMilliseconds < FronteraPeerOwner.SettleMs + 2500, "is limited to 2.5 seconds");
        var slow = new Port(Good) { StartDelayMs = FronteraPeerOwner.StartupMs + 1000 };
        clock.Restart();
        await Refused("a start that Windows holds up", FronteraPeerFailure.Timeout, false, slow);
        Check(clock.ElapsedMilliseconds < FronteraPeerOwner.StartupMs + FronteraPeerOwner.TerminateMs + 900, "fails on time");
        await NextIsRefused(slow).ConfigureAwait(false);
        await Freed(slow).ConfigureAwait(false);
        Check(slow.Terminated > 0 && slow.Verified == 0 && slow.Disposed == 1, "and a late start is ended without being admitted");
        result = await new FronteraPeerOwner(FronteraPeerRecord.Random(16), slow.Gate).RunAsync(new Port(null) { Starts = false }, null, default).ConfigureAwait(false);
        Check(result.Failure == FronteraPeerFailure.Start, "then the next launch may begin");

        using (var source = new CancellationTokenSource(200))
        {
            slow = new Port(Good) { StartDelayMs = FronteraPeerOwner.TerminateMs + 1500 };
            clock.Restart();
            await Refused("cancel while Windows holds up a start", FronteraPeerFailure.Cancelled, false, slow, cancellation: source.Token);
            Check(clock.ElapsedMilliseconds < FronteraPeerOwner.TerminateMs + 1100, "answers on time");
            await NextIsRefused(slow).ConfigureAwait(false);
            await Freed(slow).ConfigureAwait(false);
            Check(slow.Terminated > 0 && slow.Verified == 0, "and ends the late start");
        }
        slow = new Port(Good) { Verify = _ => false, TerminateDelayMs = FronteraPeerOwner.TerminateMs + 1500 };
        clock.Restart();
        await Refused("a cleanup that Windows holds up", FronteraPeerFailure.Identity, false, slow);
        Check(clock.ElapsedMilliseconds < FronteraPeerOwner.TerminateMs + 900, "does not hold up the answer");
        await NextIsRefused(slow).ConfigureAwait(false);
        await Freed(slow).ConfigureAwait(false);
        await Refused("a peer that never connects", FronteraPeerFailure.Timeout, false, new Port(null));

        // Cancel in every phase.
        using (var source = new CancellationTokenSource())
        {
            source.Cancel();
            await Refused("cancel before start", FronteraPeerFailure.Cancelled, false, new Port(Good), cancellation: source.Token);
        }
        using (var source = new CancellationTokenSource(150))
            await Refused("cancel while connecting", FronteraPeerFailure.Cancelled, false, new Port(null), cancellation: source.Token);
        using (var source = new CancellationTokenSource())
            await Refused("cancel while authenticating", FronteraPeerFailure.Cancelled, false, new Port(Ready(peer => { source.Cancel(); return peer.End(); })), cancellation: source.Token);
        using (var source = new CancellationTokenSource())
            await Refused("cancel while Ready", FronteraPeerFailure.Cancelled, true, new Port(Good), token => { source.Cancel(); return Task.CompletedTask; }, source.Token);
        using (var source = new CancellationTokenSource())
            await Refused("cancel while closing", FronteraPeerFailure.Cancelled, true, new Port(Closing(peer => { source.Cancel(); return peer.End(); })), cancellation: source.Token);

        using (var source = new CancellationTokenSource())
            await Refused("cancel while the peer exits", FronteraPeerFailure.Cancelled, true,
                new Port(Good) { Exit = _ => { source.Cancel(); return Task.FromResult(true); } }, cancellation: source.Token, drained: true);
        await Refused("an exit noticed too late", FronteraPeerFailure.Timeout, true,
            new Port(Good) { Exit = async _ => { await Task.Delay(FronteraPeerOwner.SettleMs + 300).ConfigureAwait(false); return true; } }, drained: true);

        var once = new FronteraPeerOwner(FronteraPeerRecord.Random(16), new FronteraPeerGate());
        var unused = new Port(Good) { Starts = false };
        await once.RunAsync(unused, null, default).ConfigureAwait(false);
        var again = false;
        try { await once.RunAsync(unused, null, default).ConfigureAwait(false); } catch (InvalidOperationException) { again = true; }
        Check(again, "a launch runs once");
        unused.Disconnect();
    }

    // Windows as each case needs it. A test changes it while the launch is running.
    private sealed class FakeSystem : IFronteraPeerSystem
    {
        internal Func<FronteraServiceStart> Starting = () => FronteraServiceStart.Accepted;
        internal volatile FronteraServiceState State = FronteraServiceState.Running;
        internal volatile uint Process = 7, Client = 7;
        internal volatile bool Left = true, Connects = true, Peer = true;
        internal int Owned, Contained, Terminated, Disposed;
        internal Action OnTerminate = () => { };
        private readonly TaskCompletionSource<Stream> _gone = new TaskCompletionSource<Stream>();

        public bool Prepare() => true;
        public Task<Stream> ConnectedAsync() => Connects ? Task.FromResult<Stream>(new MemoryStream()) : _gone.Task;
        public FronteraServiceStart Start() => Starting();
        public FronteraServiceState Query(out uint process) { process = Process; return State; }
        public bool Watch(uint process) => Peer;
        public uint PipeClient() => Client;
        public bool Own() { Owned++; return true; }
        public bool Contain() { Contained++; return true; }
        public bool IsConfined() => false;
        public bool IsPeer() => false; // Every launch here fails right after it owned its process.
        public bool AnyLeft() => Left;
        public void Disconnect() => _gone.TrySetException(new ObjectDisposedException("pipe"));
        public void Terminate() { Interlocked.Increment(ref Terminated); OnTerminate(); }
        public void Dispose() => Interlocked.Increment(ref Disposed);
    }

    // How a launch ends when Windows is unclear about whose process is running.
    private static async Task Launches()
    {
        async Task<(FronteraPeerResult, FronteraPeerGate)> Try(FakeSystem system, CancellationToken cancellation = default)
        {
            var gate = new FronteraPeerGate();
            return (await new FronteraPeerOwner(FronteraPeerRecord.Random(16), gate).RunAsync(new FronteraPeerLaunch(system), null, cancellation).ConfigureAwait(false), gate);
        }
        async Task Opens(FakeSystem system, FronteraPeerGate gate, bool ended, string what)
        {
            await Task.Delay(100).ConfigureAwait(false);
            if (!ended) { Check(!gate.TryEnter() && system.Disposed == 0, what); return; }
            for (var round = 0; round < 400 && Volatile.Read(ref system.Disposed) == 0; round++) await Task.Delay(10).ConfigureAwait(false);
            await Task.Delay(20).ConfigureAwait(false);
            Check(system.Disposed == 1 && gate.TryEnter(), what);
        }

        // Somebody else's peer is running. It stays as it is, and nothing waits for it.
        var fake = new FakeSystem { Starting = () => FronteraServiceStart.Refused };
        var (result, gate1) = await Try(fake).ConfigureAwait(false);
        Check(result.Failure == FronteraPeerFailure.Start && result.Exited && result.ElapsedMs < 1000 && fake.Owned + fake.Contained + fake.Terminated == 0, "a refused start touches nothing");
        await Opens(fake, gate1, true, "and is over at once").ConfigureAwait(false);

        // Windows gives up on the start, but the process it made lives on.
        foreach (var starting in new Func<FronteraServiceStart>[] { () => FronteraServiceStart.Uncertain, () => throw new InvalidOperationException() })
        {
            fake = new FakeSystem { Starting = starting, State = FronteraServiceState.Stopped };
            var (late, gate) = await Try(fake).ConfigureAwait(false);
            Check(late.Failure == FronteraPeerFailure.Start && !late.Exited && fake.Owned + fake.Contained + fake.Terminated == 0, "an uncertain start is never owned or ended");
            await Opens(fake, gate, false, "its process keeps the next launch out").ConfigureAwait(false);
            fake.Left = false;
            await Opens(fake, gate, true, "until it is gone").ConfigureAwait(false);
        }

        // Our start was accepted, but the service that runs now belongs to another launch.
        fake = new FakeSystem { Client = 8 };
        var (other, gate2) = await Try(fake).ConfigureAwait(false);
        Check(other.Failure == FronteraPeerFailure.Start && !other.Exited && fake.Owned + fake.Contained + fake.Terminated == 0, "a process that is not on our pipe is never owned or ended");
        fake.State = FronteraServiceState.Stopped;
        await Opens(fake, gate2, false, "a stopped service alone is not enough").ConfigureAwait(false);
        fake.State = FronteraServiceState.Running;
        fake.Process = 9;
        fake.Left = false;
        await Opens(fake, gate2, false, "nor is a replacement that is still running").ConfigureAwait(false);
        fake.State = FronteraServiceState.Stopped;
        await Opens(fake, gate2, true, "both must be over").ConfigureAwait(false);

        // The running service never connects.
        fake = new FakeSystem { Connects = false };
        using (var source = new CancellationTokenSource(100))
        {
            var (silent, gate) = await Try(fake, source.Token).ConfigureAwait(false);
            Check(silent.Failure == FronteraPeerFailure.Cancelled && !silent.Exited && fake.Owned + fake.Contained + fake.Terminated == 0, "a service that never connects is never owned or ended");
            fake.State = FronteraServiceState.Stopped;
            fake.Left = false;
            await Opens(fake, gate, true, "and is followed to its end").ConfigureAwait(false);
        }
        fake = new FakeSystem { Peer = false };
        var (wrong, gate3) = await Try(fake).ConfigureAwait(false);
        Check(wrong.Failure == FronteraPeerFailure.Start && fake.Owned + fake.Terminated == 0, "a process of the wrong kind is never owned or ended");
        fake.State = FronteraServiceState.Stopped;
        fake.Left = false;
        await Opens(fake, gate3, true, "and is followed too").ConfigureAwait(false);

        // Our own process: the service reports stopped before the process has ended.
        fake = new FakeSystem();
        fake.OnTerminate = () => fake.State = FronteraServiceState.Stopped;
        var (ours, gate4) = await Try(fake).ConfigureAwait(false);
        Check(ours.Failure == FronteraPeerFailure.Identity && !ours.Exited && fake.Owned == 1 && fake.Contained == 1 && fake.Terminated > 0, "our own process is contained and ended");
        await Opens(fake, gate4, false, "a stopped service with a living process is not over").ConfigureAwait(false);
        fake.Left = false;
        await Opens(fake, gate4, true, "until the process has gone").ConfigureAwait(false);
    }

    private static byte[] Hex(string text)
        => text == "-" ? new byte[0] : Enumerable.Range(0, text.Length / 2).Select(at => Convert.ToByte(text.Substring(at * 2, 2), 16)).ToArray();

    private static void Check(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera peer link: " + what);
        Interlocked.Increment(ref _checks);
    }
}
