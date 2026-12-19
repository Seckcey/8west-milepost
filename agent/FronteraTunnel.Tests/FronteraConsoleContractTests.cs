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
    private const string SharedSha256 = "02ad3e0047535a0e258ad1e781d69c18a7197d9a06b9ab764fda095b8aa4c2ac";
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
        return _checks;
    }

    private static void Messages(IEnumerable<string> lines)
    {
        int accepted = 0, refused = 0, kept = 0;
        foreach (var line in lines.Where(line => line.StartsWith("message ", StringComparison.Ordinal)))
        {
            var words = line.Split(' ');
            var bytes = Enumerable.Range(0, words[4].Length / 2).Select(at => Convert.ToByte(words[4].Substring(at * 2, 2), 16)).ToArray();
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
        var trace = "";
        var traces = 0;
        foreach (var line in lines.Where(line => !line.StartsWith("message ", StringComparison.Ordinal)))
        {
            if (line.StartsWith("trace ", StringComparison.Ordinal))
            {
                var start = line.Split(' ');
                trace = start[1];
                traces++;
                state = new FronteraConsoleState(long.Parse(start[2]), long.Parse(start[3]), long.Parse(start[4]), uint.Parse(start[5]), uint.Parse(start[6]));
                continue;
            }
            var split = line.IndexOf(" => ", StringComparison.Ordinal);
            var accepted = Apply(state, line.Substring(0, split).Split(' '));
            var actual = string.Join(" ", accepted ? "ok" : "no", Name(state.Phase), state.Control ? "1" : "0", state.Generation, state.Mapping,
                Name(state.Reason), state.Confirmed ? "1" : "0");
            Check(actual == line.Substring(split + 4), trace + ": " + line + " but got " + actual);
        }
        Check(traces >= 48, "the shared traces were read");
    }

    private static bool Apply(FronteraConsoleState state, string[] words)
    {
        var now = long.Parse(words[0]);
        uint Number(int at) => uint.Parse(words[at]);
        switch (words[1])
        {
            case "observe":
                return state.Observe(now, new FronteraConsoleObservation(words[2] == "1", Number(3), Named<FronteraConsoleLock>(words[4]), Number(5),
                    words[6] == "1", Named<FronteraConsoleDesktop>(words[7]), words[8] == "1", Number(9), Number(10), Number(11), Number(12),
                    words[13] == "local" ? FronteraStopCoverage.LocalVerified : words[13] == "milepost" ? FronteraStopCoverage.MilepostOnly : FronteraStopCoverage.None));
            case "screen": return state.Screen(now);
            case "frame": return state.Frame(now, ulong.Parse(words[2]), words[3] == "1");
            case "ack": return state.Ack(now, Number(2), Number(3), ulong.Parse(words[4]));
            case "input": return state.Input(now, Number(2), Number(3), ulong.Parse(words[4]), Number(5), Number(6), Named<FronteraInputEffect>(words[7]), Number(8));
            case "grant": return state.Grant(now, long.Parse(words[2]));
            case "authority": return state.Authority(now, words[2] == "1");
            case "settle": return state.Settle(now, Number(2), words[3] == "1");
            case "helper_lost": return state.HelperLost(now, Number(2));
            case "stop": return state.Stop(now, Named<FronteraConsoleEnd>(words[2]));
            case "receipt": return state.Receipt(now, words[2] == "1");
            case "tick": state.Tick(now); return true;
            default: throw new InvalidOperationException("Unknown event in the shared cases: " + words[1]);
        }
    }

    private static void QuietScreen()
    {
        const long threeMinutes = 180000;
        var state = new FronteraConsoleState(0, threeMinutes + 5000, 3000);
        Check(state.Observe(0, new FronteraConsoleObservation(true, 1, FronteraConsoleLock.Locked, 1, false, FronteraConsoleDesktop.Default, false, 0,
            1, 1280, 800, FronteraStopCoverage.MilepostOnly)) && state.Screen(0), "a quiet lock screen opens");
        ulong pictures = 0;
        for (long now = 100; now <= threeMinutes; now += 100)
        {
            Check(state.Grant(now, now + 3000), "the grant renews");
            if (!state.NeedsFrame) continue;
            pictures++;
            Check(state.Frame(now, pictures, true) && state.Ack(now, 1, 1, pictures), "a genuine picture keeps it current");
        }
        Check(state.Phase == FronteraConsolePhase.Controlling && state.Generation == 1 && pictures >= 85 && pictures <= 91,
            "three quiet minutes stay on one screen with about one picture every two seconds");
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
