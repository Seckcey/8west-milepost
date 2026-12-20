using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using EightWest.Agent;
using Message = EightWest.Agent.FronteraControlMessage;
using Op = EightWest.Agent.FronteraControlOp;
using Record = EightWest.Agent.FronteraControlRecord;

// FPC1: the shared cases, which record may follow which, and the Agent's end of a real local pipe.
internal static class FronteraPeerControlTests
{
    private const string SharedSha256 = "2aeea2952e7887e81eb4cda3a1ad17330575e81b5e3a6ee8b881b73f30543b6f";
    private static byte[] _launch, _attempt;
    private static int _checks;

    internal static int RunPlayed()
    {
        _checks = 0;
        Shared();
        return _checks;
    }

    internal static int Run()
    {
        _checks = 0;
        Shared();
        Conversation().GetAwaiter().GetResult();
        Faults().GetAwaiter().GetResult();
        Clock();
        return _checks;
    }

    private static string Hex(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    private static byte[] Unhex(string text) => text == "-" ? new byte[0] : Enumerable.Range(0, text.Length / 2).Select(at => Convert.ToByte(text.Substring(at * 2, 2), 16)).ToArray();

    // The fields by name, so that two fields that were swapped in both directions still show.
    private static string Describe(Message m)
    {
        int Bit(bool value) => value ? 1 : 0;
        var s = m.Seen;
        switch (m.Op)
        {
            case Op.Open: return $"enrollment={m.Enrollment},connection={Hex(m.Connection)}";
            case Op.Begin: return $"run={Hex(m.Run)},begin={Hex(m.BeginNonce)},session={m.Session},binding={m.Binding},authority={m.Authority},hard={m.HardExpiry},viewer={m.ViewerOrigin},socket={m.SocketTarget},control={m.ControlTicket},media={m.MediaTicket}";
            case Op.Permit:
                return $"version={m.Version},seen={m.SeenAt},until={m.Until},view={Bit(m.View)},control={Bit(m.Control)},console={Bit(s.Console)},session={s.Session},lock={(int)s.Lock},logon={s.Logon},prelogon={Bit(s.Prelogon)},"
                    + $"desktop={(int)s.Desktop},uac={Bit(s.Uac)},context={s.Context},helper={s.Helper},layout={s.Layout},width={s.Width},height={s.Height},coverage={(int)s.Coverage}";
            case Op.Revoke: return $"version={m.Version}";
            case Op.Helper: return $"helper={m.Helper},process={m.Process},section={m.Section},size={m.Size},channel={m.Channel},link={Hex(m.Link)}";
            case Op.HelperGone: return $"helper={m.Helper},planned={(m.Planned ? 1 : 0)}";
            case Op.Stop: return $"reason={m.Reason}";
            case Op.Keys: return $"exchange={Hex(m.ExchangeKey)},signing={Hex(m.SigningKey)}";
            case Op.Begun: return $"begin={Hex(m.BeginNonce)}";
            case Op.Evidence: return $"kind={m.Kind},envelope={m.Envelope}";
            case Op.Closing: return $"until={m.Until},trigger={m.Trigger},summary={Hex(Encoding.ASCII.GetBytes(m.Summary))}";
            case Op.Granted: return $"sequence={m.Sequence},until={m.Until},wall={m.Wall},envelope={m.Envelope},other={m.Other}";
            case Op.Screen: return $"version={m.Version},generation={m.Generation},mapping={m.Mapping}";
            case Op.Account:
            case Op.Release: return $"generation={m.Generation},complete={Bit(m.Complete)}";
            case Op.Settled: return $"generation={m.Generation},kinds={m.Kinds},complete={Bit(m.Complete)}";
            case Op.Ended: return $"expired={Bit(m.Expired)},signed={Bit(m.Signed)},confirmed={Bit(m.Confirmed)},wall={m.Wall},why={m.Why}";
            default: return "-";
        }
    }

    private static void Shared()
    {
        var text = File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixtures", "control-v1.txt"), Encoding.UTF8).Replace("\r\n", "\n");
        using (var sha = SHA256.Create()) Check(Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(text))) == SharedSha256, "the shared cases are the agreed copy");
        int good = 0, bad = 0, orders = 0;
        foreach (var words in text.Split('\n').Where(line => line.Length != 0 && line[0] != '#').Select(line => line.Split(' ')))
        {
            if (words[0] == "launch") { _launch = Unhex(words[1]); continue; }
            if (words[0] == "attempt") { _attempt = Unhex(words[1]); continue; }
            var name = words[1];
            if (words[0] == "order")
            {
                var ops = words[3].Split(',').Select(byte.Parse).ToArray();
                var order = new FronteraControlOrder();
                for (var at = 0; at < ops.Length; at++) Check(order.Next((Op)ops[at]) == (words[2] == "ok" || at + 1 < ops.Length), name + " at " + at);
                orders++;
                continue;
            }
            var bytes = Unhex(words[5]);
            var sequence = uint.Parse(words[3]);
            Check(Record.TryDecode(bytes, _launch, _attempt, sequence, out var read) == (words[4] == "ok"), name + " should be " + words[4]);
            if (read == null) { bad++; continue; }
            Check(Describe(read) == words[6] && (byte)read.Op == byte.Parse(words[2]), name + " has the agreed fields, not " + Describe(read));
            Check(Record.Encode(read, _launch, _attempt, sequence)?.SequenceEqual(bytes) == true, name + " is written the same way");
            good++;
        }
        Check(good >= 27 && bad >= 78 && orders >= 30, "the shared cases were read");
        Check(Record.Encode(new Message(Op.Closing) { Until = 5, Trigger = "a b" }, _launch, _attempt, 1) == null && Record.Encode(new Message(Op.Closing) { Until = 5, Trigger = "stop", Summary = "a\nb" }, _launch, _attempt, 1) == null
            && Record.Encode(new Message(Op.Closing) { Until = 5 }, _launch, _attempt, 1) == null, "a reason is one word, and its numbers are one line");
        Check(Record.Encode(new Message(Op.Revoke), _launch, _attempt, 1) == null && Record.Encode(new Message(Op.Open) { Enrollment = 1 }, _launch, _attempt, 1) == null
            && Record.Encode(new Message(Op.Finish), _launch, _attempt, 0) == null && Record.Encode(new Message(Op.Ended) { Why = "a b" }, _launch, _attempt, 1) == null, "what the peer would refuse is not written");
    }

    private static Message Make(Op op) => new Message(op)
    {
        Enrollment = 5, Connection = Fill(1, 16), Run = Fill(2, 16), BeginNonce = Fill(3, 16), Session = "t", Binding = "t", Authority = "t", ControlTicket = "t", MediaTicket = "m",
        ViewerOrigin = "https://viewer.example.com", SocketTarget = "wss://relay.example.net", HardExpiry = 1800000000000, Version = 1, Reason = 1, Link = Fill(6, 16), ExchangeKey = Fill(4, 32), SigningKey = Fill(5, 32),
        Kind = 1, Envelope = "a", Other = "b", Sequence = 1, Wall = 1, Generation = 1, Kinds = 1, SeenAt = 1, Until = 1, Why = "stopped", Trigger = "viewer_stop",
    };
    private static byte[] Fill(byte value, int size) => Enumerable.Repeat(value, size).ToArray();

    // One clock for the whole machine, and a conversion that never adds time.
    private static void Clock()
    {
        Check(FronteraSharedClock.Point(25, 10_000_000) == 2 && FronteraSharedClock.Point(10_000_000, 10_000_000) == 1_000_000 && FronteraSharedClock.Point(long.MaxValue, 10_000_000) == 922337203685477580
            && FronteraSharedClock.Point(3, 3_000_000) == 1, "ticks become whole microseconds without overflow");
        var before = FronteraSharedClock.Now;
        System.Threading.Thread.Sleep(20);
        var passed = FronteraSharedClock.Now - before;
        Check(passed >= 15_000 && passed < 2_000_000, "and it runs");
        const ulong shared = 50_000_000;
        Check(FronteraSharedClock.At(shared, 1000, 1000) == shared - 1000 && FronteraSharedClock.At(shared, 1000, 900) == shared - 101_000 && FronteraSharedClock.At(shared, 1000, 1250) == shared + 249_000, "a point is one millisecond early at most");
        Check(FronteraSharedClock.At(5, 1000, 0) == 1, "and never before the beginning");
    }

    // The peer's end, played by the test.
    private sealed class Peer : IDisposable
    {
        internal readonly NamedPipeServerStream Owner;
        internal readonly NamedPipeClientStream Pipe;
        internal readonly FronteraPeerChannel Agent;
        private uint _sent, _received;

        internal Peer()
        {
            var name = "8West.Frontera.ControlTests." + Guid.NewGuid().ToString("N");
            Owner = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096);
            Pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            var connected = Owner.WaitForConnectionAsync();
            Pipe.Connect(5000);
            connected.GetAwaiter().GetResult();
            Agent = new FronteraPeerChannel(Owner, _launch, _attempt);
        }

        internal Task Write(byte[] bytes) => Pipe.WriteAsync(bytes, 0, bytes.Length);
        internal Task Say(Message message) => Write(Record.Encode(message, _launch, _attempt, ++_sent));
        internal async Task<Message> Hear()
        {
            async Task Read(byte[] into, int from)
            {
                while (from < into.Length)
                {
                    var read = await Pipe.ReadAsync(into, from, into.Length - from).ConfigureAwait(false);
                    if (read == 0) throw new EndOfStreamException();
                    from += read;
                }
            }
            var start = new byte[8];
            await Read(start, 0).ConfigureAwait(false);
            var bytes = new byte[Record.Size(start)];
            start.CopyTo(bytes, 0);
            await Read(bytes, 8).ConfigureAwait(false);
            return Record.TryDecode(bytes, _launch, _attempt, ++_received, out var message) ? message : null;
        }
        internal async Task<Peer> Begun()
        {
            Check(await Agent.SendAsync(Make(Op.Open)).ConfigureAwait(false) && (await Hear().ConfigureAwait(false)).Op == Op.Open, "the Agent opens");
            Check(!await Agent.SendAsync(Make(Op.Begin)).ConfigureAwait(false), "the bootstrap waits for the keys");
            await Say(Make(Op.Keys)).ConfigureAwait(false);
            Check((await Agent.ReceiveAsync().ConfigureAwait(false)).Op == Op.Keys && await Agent.SendAsync(Make(Op.Begin)).ConfigureAwait(false) && (await Hear().ConfigureAwait(false)).Op == Op.Begin, "then it is delivered");
            await Say(Make(Op.Begun)).ConfigureAwait(false);
            Check((await Agent.ReceiveAsync().ConfigureAwait(false)).Op == Op.Begun && !await Agent.SendAsync(Make(Op.Begin)).ConfigureAwait(false), "once");
            return this;
        }
        public void Dispose() { Pipe.Dispose(); Owner.Dispose(); }
    }

    private static async Task Conversation()
    {
        using (var peer = await new Peer().Begun().ConfigureAwait(false))
        {
            Check(!await peer.Agent.SendAsync(Make(Op.Granted)).ConfigureAwait(false), "the Agent never speaks for the peer");
            const int count = 2000;
            // Several callers send at once. Each record leaves whole and gets its own number.
            var talking = Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
            { for (var at = 0; at < count / 4; at++) Check(await peer.Agent.SendAsync(Make(Op.Permit)).ConfigureAwait(false), "a permit leaves"); })));
            var hearing = Task.Run(async () => { for (var at = 0; at < count; at++) if ((await peer.Hear().ConfigureAwait(false))?.Op != Op.Permit) return false; return true; });
            var answering = Task.Run(async () => { for (var at = 1; at <= count; at++) { var grant = Make(Op.Granted); grant.Sequence = (ulong)at; grant.Envelope = new string('e', 900); await peer.Say(grant).ConfigureAwait(false); } });
            for (var at = 1; at <= count; at++) if ((await peer.Agent.ReceiveAsync().ConfigureAwait(false)).Sequence != (ulong)at) Check(false, "grants arrive in order");
            await Task.WhenAll(talking, answering).ConfigureAwait(false);
            Check(await hearing.ConfigureAwait(false), "two thousand records cross in each direction");

            Check(await peer.Agent.SendAsync(Make(Op.Finish)).ConfigureAwait(false) && !await peer.Agent.SendAsync(Make(Op.Revoke)).ConfigureAwait(false) && (await peer.Hear().ConfigureAwait(false)).Op == Op.Finish, "Finish is the Agent's last word");
            await peer.Say(Make(Op.Settled)).ConfigureAwait(false);
            await peer.Say(new Message(Op.Finished)).ConfigureAwait(false);
            var after = Encoding.ASCII.GetBytes("FPL1 comes next");
            await peer.Write(after).ConfigureAwait(false);
            Check((await peer.Agent.ReceiveAsync().ConfigureAwait(false)).Op == Op.Settled && (await peer.Agent.ReceiveAsync().ConfigureAwait(false)).Op == Op.Finished && await peer.Agent.ReceiveAsync().ConfigureAwait(false) == null, "and Finished the peer's");
            var rest = new byte[after.Length];
            Check(await peer.Owner.ReadAsync(rest, 0, rest.Length).ConfigureAwait(false) == rest.Length && rest.SequenceEqual(after), "what follows was not touched");
        }
    }

    private static async Task Faults()
    {
        var other = (byte[])_attempt.Clone();
        other[0] ^= 1;
        foreach (var fault in new (string, Func<Peer, Task>)[]
        {
            ("another attempt", peer => peer.Write(Record.Encode(Make(Op.Granted), _launch, other, 3))),
            ("a repeated record", peer => peer.Write(Record.Encode(Make(Op.Granted), _launch, _attempt, 2))),
            ("a skipped record", peer => peer.Write(Record.Encode(Make(Op.Granted), _launch, _attempt, 4))),
            ("a second set of keys", peer => peer.Say(Make(Op.Keys))),
            ("a record of the Agent's own kind", peer => peer.Say(Make(Op.Permit))),
            ("Finished before Finish", peer => peer.Say(new Message(Op.Finished))),
            ("noise", peer => peer.Write(Fill((byte)'x', 100))),
            ("a closed pipe", peer => { peer.Pipe.Dispose(); return Task.CompletedTask; }),
        })
            using (var peer = await new Peer().Begun().ConfigureAwait(false))
            {
                await fault.Item2(peer).ConfigureAwait(false);
                var refused = false;
                try { await peer.Agent.ReceiveAsync().ConfigureAwait(false); }
                catch (Exception) { refused = true; }
                var still = false;
                try { await peer.Agent.ReceiveAsync().ConfigureAwait(false); }
                catch (IOException) { still = true; }
                Check(refused && still && !await peer.Agent.SendAsync(Make(Op.Permit)).ConfigureAwait(false), fault.Item1 + " ends the link for good");
            }
        using (var peer = await new Peer().Begun().ConfigureAwait(false))
        {
            var refused = false;
            try { await peer.Agent.SendAsync(new Message(Op.Revoke)).ConfigureAwait(false); }
            catch (InvalidDataException) { refused = true; }
            Check(refused && !await peer.Agent.SendAsync(Make(Op.Permit)).ConfigureAwait(false), "a message that can never be sent is not lost in silence");
        }
        // Pending work ends when the owner disconnects the pipe, without a token.
        using (var peer = await new Peer().Begun().ConfigureAwait(false))
        {
            var waiting = peer.Agent.ReceiveAsync();
            await Task.Delay(30).ConfigureAwait(false);
            var clock = Stopwatch.StartNew();
            peer.Owner.Dispose();
            Check(await Task.WhenAny(waiting, Task.Delay(2000)).ConfigureAwait(false) == waiting && waiting.IsFaulted && clock.ElapsedMilliseconds < 1000, "a pending read ends with the pipe");
            _ = waiting.Exception;
        }
    }

    private static void Check(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera peer control: " + what);
        System.Threading.Interlocked.Increment(ref _checks);
    }
}
