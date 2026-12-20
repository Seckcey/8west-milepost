using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using EightWest.Agent;

internal static class FronteraConsoleContractTests
{
    // Frontera's web tests check the same hash, so the three versions cannot drift apart.
    private const string SharedSha256 = "52214cfa3182e8695a56aa2e11e7641f84c433d8ae163ad75b05de9318ff7625";
    private static int _checks;

    internal static int Run()
    {
        _checks = 0;
        var text = File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixtures", "console-v1.txt"), Encoding.UTF8).Replace("\r\n", "\n");
        using (var sha = SHA256.Create())
            Check(BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(text))).Replace("-", "").ToLowerInvariant() == SharedSha256,
                "the shared console cases are the agreed copy");
        var lines = text.Split('\n').Where(line => line.Length != 0 && line[0] != '#').ToArray();
        Messages(lines);
        Traces(lines);
        QuietScreen();
        EveryScopeFieldCounts();
        return _checks;
    }

    private static void Messages(IEnumerable<string> lines)
    {
        int accepted = 0, refused = 0, kept = 0;
        foreach (var line in lines.Where(line => line.StartsWith("message ", StringComparison.Ordinal)))
        {
            var words = line.Split(' ');
            var hex = words[4] == "-" ? "" : words[4];
            var bytes = Enumerable.Range(0, hex.Length / 2).Select(at => Convert.ToByte(hex.Substring(at * 2, 2), 16)).ToArray();
            var fromHost = words[2] == "host";
            // A valid picture or typed input is still refused by the Agent.
            var content = bytes.Length > 4 && (bytes[4] == 3 || bytes[4] == 5);
            var read = FronteraConsoleContract.TryDecode(bytes, fromHost, out var message);
            Check(read == (words[3] == "ok" && !content), words[1] + (content ? " never reaches the Agent" : " should be " + words[3]));
            if (content && words[3] == "ok") kept++;
            if (read)
            {
                Check(FronteraConsoleContract.Encode(message, fromHost).SequenceEqual(bytes), words[1] + " should encode to the same bytes");
                accepted++;
            }
            else refused++;
        }
        Check(accepted >= 9 && refused >= 60 && kept >= 13, "the shared message cases were read");
        Check(!FronteraConsoleContract.TryDecode(null, true, out _) && FronteraConsoleContract.Encode(null, true) == null, "nothing is refused");
    }

    private static void Traces(IEnumerable<string> lines)
    {
        FronteraConsoleState state = null;
        FronteraConsoleScope scope = null;
        var trace = "";
        var traces = 0;
        foreach (var line in lines.Where(line => !line.StartsWith("message ", StringComparison.Ordinal)))
        {
            if (line.StartsWith("trace ", StringComparison.Ordinal))
            {
                var start = line.Split(' ');
                trace = start[1];
                traces++;
                scope = ScopeUntil(long.Parse(start[3]));
                state = new FronteraConsoleState(scope, long.Parse(start[2]), long.Parse(start[4]), uint.Parse(start[5]), uint.Parse(start[6]));
                continue;
            }
            var split = line.IndexOf(" => ", StringComparison.Ordinal);
            var accepted = Apply(state, scope, line.Substring(0, split).Split(' '));
            var actual = string.Join(" ", accepted ? "ok" : "no", Name(state.Phase), state.Control ? "1" : "0", state.Stamp.Generation, state.Stamp.Mapping,
                Name(state.Reason), state.Confirmed ? "1" : "0");
            Check(actual == line.Substring(split + 4), trace + ": " + line + " but got " + actual);
        }
        Check(traces >= 101, "the shared traces were read");
    }

    private static FronteraConsoleScope ScopeUntil(long hard) => new FronteraConsoleScope("attempt-a", "connection-a", "binding-a", 7, hard);

    private static FronteraFrameRef Picture(uint generation, uint mapping, ulong sequence, byte nonce)
    {
        var id = new byte[24];
        for (var at = 7; at >= 0; at--, sequence >>= 8) id[at] = (byte)sequence;
        id[8] = nonce;
        return new FronteraFrameRef(new FronteraScreenStamp(generation, mapping), id);
    }

    private static bool Apply(FronteraConsoleState state, FronteraConsoleScope own, string[] words)
    {
        var now = long.Parse(words[0]);
        uint Number(int at) => uint.Parse(words[at]);
        bool Flag(int at) => words[at] == "1";
        FronteraFrameRef Frame(int at) => Picture(Number(at), Number(at + 1), ulong.Parse(words[at + 2]), byte.Parse(words[at + 3]));
        var name = words[1];
        var scope = own;
        if (name.StartsWith("other:", StringComparison.Ordinal)) // Genuine evidence, but for another attempt.
        {
            name = name.Substring(6);
            scope = new FronteraConsoleScope("attempt-b", own.Connection, own.Binding, own.Enrollment, own.HardExpiry);
        }
        switch (name)
        {
            case "observe":
                return state.Observe(now, scope, new FronteraConsoleObservation(Flag(2), Number(3), Named<FronteraConsoleLock>(words[4]), Number(5), Flag(6),
                    Named<FronteraConsoleDesktop>(words[7]), Flag(8), Number(9), Number(10), Number(11), Number(12), Number(13),
                    words[14] == "local" ? FronteraStopCoverage.LocalVerified : words[14] == "milepost" ? FronteraStopCoverage.MilepostOnly : FronteraStopCoverage.None));
            case "screen": return state.Screen(now);
            case "capture": return state.BeginCapture(now, new FronteraScreenStamp(Number(2), Number(3))) != 0;
            case "captured": return state.EndCapture(now, scope, Number(2), Flag(3));
            case "returned": return state.ReturnCapture(now, scope, Number(2));
            case "frame": return state.Frame(now, scope, Number(2), Frame(3));
            case "ack": return state.Ack(now, Frame(2));
            case "cleared": return state.Cleared(now, Frame(2));
            case "input": return state.BeginInput(now, Frame(2), Number(6), Number(7), Named<FronteraInputEffect>(words[8]), Number(9)) != 0;
            case "done": return state.CompleteInput(now, scope, Number(2), Named<FronteraInputDelivery>(words[3]));
            case "grant": return state.Grant(now, scope, long.Parse(words[2]));
            case "authority": return state.Authority(now, scope, Flag(2), Flag(3));
            case "settle": return state.Settle(now, scope, Number(2), Named<FronteraConsoleOwed>(words[3]), Flag(4));
            case "helper_exited": return state.HelperExited(now, scope, Number(2));
            case "stop": return state.Stop(now, scope, Named<FronteraConsoleEnd>(words[2]));
            case "receipt": return state.Receipt(now, scope, Flag(2));
            case "tick": state.Tick(now); return true;
            case "wants_capture": state.Tick(now); return state.NeedsCapture;
            default: throw new InvalidOperationException("Unknown event in the shared cases: " + name);
        }
    }

    private static FronteraConsoleObservation LockScreen()
        => new FronteraConsoleObservation(true, 1, FronteraConsoleLock.Locked, 1, false, FronteraConsoleDesktop.Default, false, 0, 1, 1, 1280, 800,
            FronteraStopCoverage.MilepostOnly);

    private static void QuietScreen()
    {
        const long threeMinutes = 180000;
        var scope = ScopeUntil(threeMinutes + 5000);
        var state = new FronteraConsoleState(scope, 0, 3000);
        Check(state.Authority(0, scope, true, true) && state.Observe(0, scope, LockScreen()) && state.Screen(0), "a quiet lock screen opens");
        ulong pictures = 0;
        var captures = 0;
        uint capture = 0;
        for (long now = 100; now <= threeMinutes; now += 100)
        {
            Check(state.Grant(now, scope, now + 3000), "the grant renews");
            if (state.NeedsCapture)
            {
                if (capture != 0) Check(state.ReturnCapture(now, scope, capture), "an unpublished capture is given back");
                captures++;
                capture = state.BeginCapture(now, state.Stamp);
                Check(capture != 0 && state.EndCapture(now, scope, capture, true), "a genuine capture counts");
            }
            if (state.NeedsFrame && capture != 0)
            {
                var frame = Picture(state.Stamp.Generation, state.Stamp.Mapping, ++pictures, 1);
                Check(state.Frame(now, scope, capture, frame) && state.Ack(now, frame), "a genuine picture keeps it current");
                capture = 0;
            }
            Check(state.Control, "control never lapses on a healthy quiet screen");
        }
        Check(state.Phase == FronteraConsolePhase.Controlling && state.Stamp.Generation == 1 && pictures >= 160 && pictures <= 181
            && captures >= 170 && captures <= 181, "three quiet minutes stay on one screen, with a picture every second: " + pictures + " of " + captures);

    }

    private static void EveryScopeFieldCounts()
    {
        var own = ScopeUntil(50000);
        foreach (var other in new[]
        {
            null,
            new FronteraConsoleScope("attempt-ax", own.Connection, own.Binding, 7, 50000),
            new FronteraConsoleScope(own.Attempt, "connection-ax", own.Binding, 7, 50000),
            new FronteraConsoleScope(own.Attempt, own.Connection, "binding-ax", 7, 50000),
            new FronteraConsoleScope(own.Attempt, own.Connection, own.Binding, 8, 50000),
            new FronteraConsoleScope(own.Attempt, own.Connection, own.Binding, 7, 50001),
        })
        {
            var state = new FronteraConsoleState(own, 0, 1000);
            Check(!state.Authority(0, other, true, true) && !state.Observe(0, other, LockScreen()) && !state.Grant(0, other, 2000)
                && !state.HelperExited(0, other, 1) && !state.Stop(0, other, FronteraConsoleEnd.Stop) && state.Phase == FronteraConsolePhase.Switching,
                "evidence that differs in one scope field is refused");
            Check(state.Stop(0, own, FronteraConsoleEnd.Stop) && !state.Receipt(1, other, true) && state.Receipt(1, own, true) && state.Confirmed,
                "only this attempt's receipt confirms it");
        }
    }

    private static T Named<T>(string word) where T : struct
        => (T)Enum.Parse(typeof(T), word.Replace("_", ""), ignoreCase: true);

    // SessionReplaced to session_replaced.
    private static string Name(Enum value)
        => string.Concat(value.ToString().Select((letter, at) => char.IsUpper(letter) ? (at == 0 ? "" : "_") + char.ToLowerInvariant(letter) : letter.ToString()));

    private static void Check(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera console contract: " + what);
        _checks++;
    }
}
