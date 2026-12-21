using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using EightWest.FronteraLocal;
using Frame = EightWest.Agent.FronteraTunnelForeground;
using Protocol = EightWest.FronteraLocal.FronteraCompanionProtocol;

internal static class LocalChannelTests
{
    private static int _checks;
    private static readonly string CheckNonce = new string('a', 32), StopNonce = new string('b', 32);
    private static readonly string Attempt = new string('c', 32), Rendezvous = new string('d', 32);

    internal static int Run()
    {
        _checks = 0;
        RunAsync().GetAwaiter().GetResult();
        return _checks;
    }

    private static async Task RunAsync()
    {
        Check(Protocol.TryReadRequest(Protocol.Check(CheckNonce), out var nonce, out var attempt, out var rendezvous)
            && nonce == CheckNonce && attempt == null && rendezvous == null, "strict CHECK shape");
        Check(Protocol.TryReadRequest(Protocol.Present(CheckNonce, Attempt, Rendezvous), out nonce, out attempt, out rendezvous)
            && nonce == CheckNonce && attempt == Attempt && rendezvous == Rendezvous, "strict PRESENT shape");
        foreach (var line in new[] { Protocol.Present(Attempt, Attempt, Rendezvous), Protocol.Present(CheckNonce, Attempt, Attempt),
            Protocol.Check(CheckNonce.ToUpperInvariant()), Protocol.Check(new string('0', 32)), Protocol.Check(CheckNonce) + " ",
            "FRONTERA-AVAILABLE-1 CHECK " + CheckNonce, Protocol.Present(CheckNonce, Attempt, @"..\foo") })
            Check(!Protocol.TryReadRequest(line, out _, out _, out _), "mixed, malformed and ambiguous requests rejected");
        Check(Protocol.TryReadSpawned(Protocol.Spawned(CheckNonce, uint.MaxValue), CheckNonce, out var pid) && pid == uint.MaxValue,
            "numeric PID format is canonical positive uint32");
        foreach (var bad in new[] { "0", "01", "+1", "4294967296", "1\t", "0x10" })
            Check(!Protocol.TryReadSpawned(Protocol.Availability + " SPAWNED " + CheckNonce + " " + bad, CheckNonce, out _),
                "noncanonical PID rejected");

        await CompanionFramingAsync();
        await CompanionHandoffAsync();

        using (var bytes = new MemoryStream(Encoding.ASCII.GetBytes(Protocol.Visible(Attempt, Rendezvous) + "\n"
            + Encoding.ASCII.GetString(Wire(Frame.Kind.Stop, StopNonce)))))
        {
            var parser = new FronteraPipeReader(bytes);
            Check(await parser.ReadLineAsync(CancellationToken.None) == Protocol.Visible(Attempt, Rendezvous),
                "bootstrap framing preserves bytes left in the same read");
            Check(Frame.TryDecode(await parser.ReadAsync(Frame.MaximumFrame, CancellationToken.None), out var pending)
                && pending.Type == Frame.Kind.Stop && pending.Nonce == StopNonce, "coalesced STOP is separate from bootstrap");
        }
        foreach (var bad in new[] { "partial", "bad\r\n", new string('x', Protocol.MaxFrame) + "\n" })
        {
            using (var bytes = new MemoryStream(Encoding.ASCII.GetBytes(bad)))
            {
                try { await new FronteraPipeReader(bytes).ReadLineAsync(CancellationToken.None); }
                catch (InvalidDataException) { _checks++; continue; }
                throw new InvalidOperationException("Malformed pipe bytes must fail closed.");
            }
        }

        using (var marker = PanelImage())
        {
            Check(FronteraPanelMarker.Matches(marker) && !FronteraPanelMarker.MatchesStaffMedia(marker),
                "panel-only resources never qualify for staff media");
            marker.Position = 0x240;
            marker.WriteByte(0x80);
            Check(!FronteraPanelMarker.Matches(marker), "an alternate resource language is rejected");
        }
        using (var marker = PanelImage())
        {
            marker.Position = 0x24c;
            marker.WriteByte(99);
            Check(!FronteraPanelMarker.Matches(marker), "a suffixed or oversized marker is rejected");
        }
        using (var staff = PanelImage("FRONTERA-TUNNEL-2 STAFF-MEDIA 1"))
        {
            Check(FronteraPanelMarker.MatchesStaffMedia(staff) && !FronteraPanelMarker.Matches(staff),
                "staff media requires a distinct exact marker");
            staff.Position = 0x240;
            staff.WriteByte(1);
            Check(!FronteraPanelMarker.MatchesStaffMedia(staff), "staff marker requires neutral language");
        }
        using (var marker = PanelImage())
        {
            marker.Position = 0x260;
            marker.WriteByte((byte)'x');
            Check(!FronteraPanelMarker.Matches(marker), "same resource ID with different bytes does not qualify");
        }
        using (var helper = PanelImage("FRONTERA-CONSOLE-1 HELPER 1"))
        {
            Check(!FronteraPanelMarker.SupportsPanelPosition(helper), "the original helper marker alone never opts in to longer records");
            Check(FronteraPanelMarker.MatchesConsoleHelper(helper) && !FronteraPanelMarker.Matches(helper) && !FronteraPanelMarker.MatchesStaffMedia(helper),
                "the helper for the Windows screen has a marker of its own");
            helper.Position = 0x260;
            helper.WriteByte((byte)'x');
            Check(!FronteraPanelMarker.MatchesConsoleHelper(helper), "and only with exactly these bytes");
        }
        using (var position = PanelImage("FRONTERA-CONSOLE-1 POSITION 1", 42003))
        {
            Check(FronteraPanelMarker.SupportsPanelPosition(position) && !FronteraPanelMarker.MatchesConsoleHelper(position),
                "the position marker does not replace the required helper marker");
        }
        foreach (var other in new[] { "FRONTERA-TUNNEL-2 PANEL-ONLY 1", "FRONTERA-TUNNEL-2 STAFF-MEDIA 1" })
            using (var panel = PanelImage(other)) Check(!FronteraPanelMarker.MatchesConsoleHelper(panel), "the attended programs never pass for that helper");

        await ScopedStopAsync(acceptStop: true, authentic: true, pendingExchange: true);
        await ScopedStopAsync(acceptStop: true, authentic: true, pendingExchange: false);
        await ScopedStopAsync(acceptStop: false, authentic: true, pendingExchange: false);
        await ScopedStopAsync(acceptStop: true, authentic: false, pendingExchange: false);
        await LateAckAsync();
        await RejectPreparedAsync();
        await StopDuringExchangePredicateAsync();
        _checks += await FronteraMediaChannelTests.RunAsync();
    }

    private static async Task CompanionFramingAsync()
    {
        var present = Protocol.Present(CheckNonce, Attempt, Rendezvous);
        using (var pipe = new MemoryStream())
        {
            await Protocol.WriteLine(pipe, present, CancellationToken.None);
            Check(pipe.Length == Protocol.MaxFrame && pipe.ToArray()[pipe.Length - 1] == '\n', "the PRESENT cap includes its LF");
            using (var fragmented = new FragmentedStream(pipe.ToArray()))
                await AssertPresentAsync(new FronteraPipeReader(fragmented));
            pipe.Position = 0;
            await AssertPresentAsync(new FronteraPipeReader(pipe));
        }
        using (var pipe = new MemoryStream())
        {
            await Protocol.WriteLine(pipe, Protocol.Check(StopNonce), CancellationToken.None);
            await Protocol.WriteLine(pipe, present, CancellationToken.None);
            pipe.Position = 0;
            var reader = new FronteraPipeReader(pipe);
            Check(await reader.ReadLineAsync(CancellationToken.None) == Protocol.Check(StopNonce), "coalesced CHECK remains distinct");
            await AssertPresentAsync(reader);
        }
        using (var pipe = new MemoryStream())
        {
            await Protocol.WriteLine(pipe, present + "x", CancellationToken.None);
            Check(pipe.Length == Protocol.MaxFrame + 1, "overflow fixture exceeds the exact frame by one byte");
            pipe.Position = 0;
            try { await new FronteraPipeReader(pipe).ReadLineAsync(CancellationToken.None); }
            catch (InvalidDataException) { _checks++; return; }
            throw new InvalidOperationException("The one-byte-overflow PRESENT must close the channel.");
        }
    }

    private static async Task AssertPresentAsync(FronteraPipeReader reader)
    {
        var frame = await reader.ReadLineAsync(CancellationToken.None);
        Check(Protocol.TryReadRequest(frame, out var nonce, out var attempt, out var rendezvous) && nonce == CheckNonce
            && attempt == Attempt && rendezvous == Rendezvous, "complete writer, reader and parser PRESENT round trip");
    }

    private static async Task CompanionHandoffAsync()
    {
        var verifiedHelper = Completion<string>();
        var companionEnded = Completion<bool>();
        bool stationReady = true, helperPublished = false;
        var handoff = FronteraCompanionHandoff.CompleteAsync(companionEnded.Task, _ => verifiedHelper.Task,
            (candidate, connected) =>
            {
                Check(connected() && stationReady && !helperPublished, "Companion readiness remains held while publishing exact helper");
                helperPublished = true;
                return candidate;
            }, () => stationReady, CancellationToken.None);
        Check(!handoff.IsCompleted && stationReady && !helperPublished, "verified SPAWNED preserves only the Companion while helper is pending");
        verifiedHelper.SetResult("the expected helper");
        Check(await handoff == "the expected helper" && helperPublished && stationReady, "helper publication precedes Companion closure");
        stationReady = false;
        companionEnded.SetResult(true);
        Check(helperPublished, "normal Companion close leaves the verified helper available");

        using (var pipe = new PipeFixture())
        {
            await pipe.OpenAsync();
            var stillAuthenticating = Completion<string>();
            CancellationToken localAdmission = default;
            var withdrawn = FronteraCompanionHandoff.CompleteAsync<string, string>(pipe.ReadServerAsync(), token =>
            {
                localAdmission = token;
                token.Register(() => stillAuthenticating.TrySetResult(null));
                return stillAuthenticating.Task;
            }, (candidate, connected) => throw new InvalidOperationException("A lost Companion must prevent publication."),
                () => true, pipe.Token);
            Check(!withdrawn.IsCompleted && localAdmission.CanBeCanceled, "Companion pipe stays open while helper authentication runs");
            pipe.CloseClient();
            Check(await pipe.WaitAsync(withdrawn) == null && localAdmission.IsCancellationRequested,
                "premature Companion EOF cancels the matched admission");
        }

        using (var cutoff = new CancellationTokenSource())
        {
            var late = Completion<string>();
            var expiring = FronteraCompanionHandoff.CompleteAsync(Completion<bool>().Task, _ => late.Task,
                (candidate, connected) => candidate, () => true, cutoff.Token);
            cutoff.Cancel();
            late.SetResult("late candidate");
            Check(await expiring == null, "expired handoff does not publish a late helper receipt");
        }

        var untrusted = await FronteraCompanionHandoff.CompleteAsync(Completion<bool>().Task, _ => Task.FromResult<string>(null),
            (candidate, connected) => candidate, () => true, CancellationToken.None);
        Check(untrusted == null, "an unverified candidate never supplies helper readiness");

        var aging = Completion<string>();
        var stale = FronteraCompanionHandoff.CompleteAsync(Completion<bool>().Task, _ => aging.Task,
            (candidate, connected) => candidate, () => stationReady, CancellationToken.None);
        Check(await stale == null, "a stale station cannot bootstrap helper admission");
    }

    private static TaskCompletionSource<T> Completion<T>()
        => new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);

    private sealed class FragmentedStream : MemoryStream
    {
        internal FragmentedStream(byte[] bytes) : base(bytes) { }
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellation)
            => base.ReadAsync(buffer, offset, Math.Min(7, count), cancellation);
    }

    private static MemoryStream PanelImage(string value = "FRONTERA-TUNNEL-2 PANEL-ONLY 1", uint resource = 42002)
    {
        var image = new MemoryStream(new byte[1024]);
        using (var writer = new BinaryWriter(image, Encoding.ASCII, leaveOpen: true))
        {
            void Put(long position, uint value) { image.Position = position; writer.Write(value); }
            Put(0, 0x5a4d); Put(60, 0x40); Put(0x40, 0x00004550);
            Put(0x44, 0x00018664); Put(0x54, 0x00f0); // x64, one section, 240-byte optional header.
            Put(0x58, 0x20b); Put(0xc4, 16); Put(0xd8, 0x1000); Put(0xdc, 0x180);
            Put(0x150, 0x200); Put(0x154, 0x1000); Put(0x158, 0x200); Put(0x15c, 0x200);
            Put(0x20c, 0x00010000); Put(0x210, 10); Put(0x214, 0x80000018);
            Put(0x224, 0x00010000); Put(0x228, resource); Put(0x22c, 0x80000030);
            Put(0x23c, 0x00010000); Put(0x240, 0); Put(0x244, 0x48);
            var bytes = Encoding.ASCII.GetBytes(value);
            Put(0x248, 0x1060); Put(0x24c, (uint)bytes.Length);
            image.Position = 0x260;
            writer.Write(bytes);
        }
        return image;
    }

    private static async Task ScopedStopAsync(bool acceptStop, bool authentic, bool pendingExchange)
    {
        using (var test = new PipeFixture())
        {
            await test.OpenAsync();
            using (var channel = test.Channel(acceptStop, authentic))
            {
                var pending = pendingExchange ? channel.ExchangeAsync(Wire(Frame.Kind.Check, CheckNonce), test.Token) : null;
                if (pending != null)
                    Check(Frame.TryDecode(await test.ReadAsync(), out var read) && read.Type == Frame.Kind.Check,
                        "the terminal frame can overtake an unresolved CHECK");
                await test.SendAsync(Wire(Frame.Kind.Stop, StopNonce));
                if (authentic) Check(await test.WaitAsync(test.Stop.Task), "STOP callback delivered independently of polling");
                if (pending != null) Check(await test.WaitAsync(pending) == null, "STOP settles the pending normal exchange");
                if (!acceptStop && authentic) Check(await test.ReadAsync() == null, "pre-bind Stop closes without an acknowledgment");
                if (!authentic)
                {
                    Check(await test.ReadAsync() == null && !test.Stop.Task.IsCompleted,
                        "an untrusted terminal writer closes the link without invoking Stop");
                    return;
                }
                if (!acceptStop) return;
                var deadline = test.Now + 2000;
                var drain = channel.CloseAndSettleAsync(deadline, test.Token);
                Check(!drain.IsCompleted, "drain preserves the pipe while matching ACK is outstanding");
                await channel.AckAsync(Wire(Frame.Kind.StopAck, CheckNonce), deadline, test.Token);
                Check(!drain.IsCompleted, "a wrong-nonce ACK neither writes nor settles the Stop");
                var writing = channel.AckAsync(Wire(Frame.Kind.StopAck, StopNonce), deadline, test.Token);
                Check(Frame.TryDecode(await test.ReadAsync(), out var ack) && ack.Type == Frame.Kind.StopAck && ack.Nonce == StopNonce,
                    "scoped terminal ACK is written before close");
                await writing;
                test.CloseClient();
                Check(await test.WaitAsync(drain), "writer and reader settle after the committed ACK");
            }
        }
    }

    private static async Task LateAckAsync()
    {
        using (var test = new PipeFixture())
        {
            await test.OpenAsync();
            using (var channel = test.Channel(acceptStop: true, authentic: true))
            {
                await test.SendAsync(Wire(Frame.Kind.Stop, StopNonce));
                await test.WaitAsync(test.Stop.Task);
                await channel.AckAsync(Wire(Frame.Kind.StopAck, StopNonce), test.Now, test.Token);
                Check(await test.ReadAsync() == null, "an ACK at its deadline closes the pipe without writing");
            }
        }
    }

    private static async Task RejectPreparedAsync()
    {
        using (var test = new PipeFixture())
        {
            await test.OpenAsync();
            using (var channel = test.Channel(acceptStop: true, authentic: true))
            {
                var check = channel.ExchangeAsync(Wire(Frame.Kind.Check, CheckNonce), test.Token);
                await test.ReadAsync();
                var left = Convert.ToBase64String(Encoding.ASCII.GetBytes(new string('k', 32))).TrimEnd('=');
                var right = Convert.ToBase64String(Encoding.ASCII.GetBytes(new string('s', 32))).TrimEnd('=');
                Check(Frame.TryEncode(Frame.Kind.Prepared, CheckNonce, left + " " + right, out var reply), "valid prepared fixture frame");
                await test.SendAsync(reply);
                Check(await test.WaitAsync(check) == null && await test.ReadAsync() == null,
                    "panel-only transport rejects even valid PREPARED claims and revokes the pipe");
            }
        }
    }

    private static async Task StopDuringExchangePredicateAsync()
    {
        using (var test = new PipeFixture())
        {
            await test.OpenAsync();
            var enteredPredicate = Completion<bool>();
            var releasePredicate = Completion<bool>();
            var calls = 0;
            using (var channel = test.Channel(acceptStop: true,
                () =>
                {
                    if (Interlocked.Increment(ref calls) == 1)
                    {
                        enteredPredicate.TrySetResult(true);
                        releasePredicate.Task.GetAwaiter().GetResult();
                    }
                    return true;
                },
                () => true))
            {
                try
                {
                    var exchange = Task.Run(() => channel.ExchangeAsync(Wire(Frame.Kind.Check, CheckNonce), test.Token));
                    await test.WaitAsync(enteredPredicate.Task);
                    await test.SendAsync(Wire(Frame.Kind.Stop, StopNonce));
                    Check(await test.WaitAsync(test.Stop.Task),
                        "panel-only STOP dispatches while exchange predicate is blocked");
                    releasePredicate.TrySetResult(true);

                    Check(await test.WaitAsync(exchange) == null,
                        "panel-only exchange is suppressed when STOP latches during final predicate");
                    var deadline = test.Now + 2000;
                    var ack = channel.AckAsync(Wire(Frame.Kind.StopAck, StopNonce), deadline, test.Token);
                    var firstOutbound = await test.ReadAsync();
                    Check(Frame.TryDecode(firstOutbound, out var ackFrame)
                        && ackFrame.Type == Frame.Kind.StopAck && ackFrame.Nonce == StopNonce,
                        "stale CHECK is never sent; STOP_ACK is the first outbound frame");
                    await ack;
                    var drain = channel.CloseAndSettleAsync(deadline, test.Token);
                    test.CloseClient();
                    Check(await test.WaitAsync(drain),
                        "panel-only channel settles cleanly after suppressed exchange and STOP_ACK");
                }
                finally
                {
                    releasePredicate.TrySetResult(true);
                }
            }
        }
    }

    private static byte[] Wire(Frame.Kind kind, string nonce)
    {
        if (!Frame.TryEncode(kind, nonce, null, out var result)) throw new InvalidOperationException("Invalid test fixture.");
        return result;
    }

    private static void Check(bool passed, string message)
    {
        if (!passed) throw new InvalidOperationException(message);
        _checks++;
    }

    private sealed class PipeFixture : IDisposable
    {
        private readonly CancellationTokenSource _deadline = new CancellationTokenSource(5000);
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly NamedPipeServerStream _server;
        private readonly NamedPipeClientStream _client;
        private readonly FronteraPipeReader _clientReader;
        internal readonly TaskCompletionSource<bool> Stop = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        internal CancellationToken Token => _deadline.Token;
        internal long Now => _clock.ElapsedMilliseconds;

        internal PipeFixture()
        {
            var name = "8West.Frontera.Local.Tests." + Guid.NewGuid().ToString("N");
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

        internal FronteraForegroundChannel Channel(bool acceptStop, bool authentic)
            => Channel(acceptStop, () => authentic, () => authentic);

        internal FronteraForegroundChannel Channel(bool acceptStop, Func<bool> current, Func<bool> verify)
        {
            var link = new FronteraForegroundChannel(_server, new FronteraPipeReader(_server), current, verify,
                _ => { Stop.TrySetResult(true); return acceptStop; }, () => Now);
            link.Start();
            return link;
        }

        internal Task<byte[]> ReadAsync() => WaitAsync(_clientReader.ReadAsync(Frame.MaximumFrame, Token));
        internal Task<string> ReadServerAsync() => new FronteraPipeReader(_server).ReadLineAsync(Token);
        internal Task SendAsync(byte[] bytes) => _client.WriteAsync(bytes, 0, bytes.Length, Token);
        internal void CloseClient() => _client.Dispose();

        internal async Task<T> WaitAsync<T>(Task<T> expected)
        {
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(Token))
            {
                try
                {
                    if (await Task.WhenAny(expected, Task.Delay(Timeout.Infinite, timeout.Token)) != expected)
                        throw new TimeoutException("Framing or session fixture timed out.");
                    return await expected;
                }
                finally { timeout.Cancel(); }
            }
        }

        public void Dispose() { _client.Dispose(); _server.Dispose(); _deadline.Dispose(); }
    }
}
