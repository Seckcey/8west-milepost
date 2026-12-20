using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using EightWest.Agent;
using Comparison = EightWest.Agent.FronteraPageComparison;
using Disposition = EightWest.Agent.FronteraObservationDisposition;
using Rig = FronteraConsoleObserverTests.Rig;

// What the helper says about the sign-in page, through the real observer into the real state machine. Frontera's native test
// makes the same answers from drawn pages.
internal static class FronteraConsoleCaptureTests
{
    private const string SharedSha256 = "925c4608fccd80e80574dcc11b6ae408b243bfc98c72ec0d0576480091e03785";
    private static int _checks;

    internal static int Run()
    {
        _checks = 0;
        var text = File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixtures", "page-v1.txt"), Encoding.UTF8).Replace("\r\n", "\n");
        using (var sha = SHA256.Create())
            Check(BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(text))).Replace("-", "").ToLowerInvariant() == SharedSha256, "the shared cases are the agreed copy");
        var scope = new FronteraConsoleScope("attempt", "connection", "binding", 1, 100000000);
        var cases = text.Split('\n').Where(line => line.Length != 0 && line[0] != '#').ToArray();
        for (var at = 0; at < cases.Length;)
        {
            var name = cases[at++].Split(' ')[1];
            var rig = new Rig();
            var state = new FronteraConsoleState(scope, rig.Now, 90000000);
            Check(state.Authority(rig.Now, scope, true, true), "authority");
            FronteraObservationResult Look(int after, uint revision, Comparison comparison)
            {
                for (; after > 100; after -= 100) // Everything else is looked at as ever while the next comparison takes its time.
                {
                    rig.Now += 100;
                    state.Observe(rig.Now, scope, rig.Observer.Observe(rig.Now, rig.Facts(), rig.Helper, rig.Surface(), rig.Page).Observation);
                }
                rig.Now += after;
                rig.Page = null;
                if (revision != 0 || comparison == Comparison.Indeterminate) rig.Report(revision, comparison, 0);
                var seen = rig.Observer.Observe(rig.Now, rig.Facts(), rig.Helper, rig.Surface(), rig.Page);
                state.Observe(rig.Now, scope, seen.Observation);
                return seen;
            }
            for (var round = 0; round < 4; round++) Look(100, 0, Comparison.Initial);
            Check(state.Screen(rig.Now), name + ": the page may be pictured before it can be compared");

            uint context = 1, revision = 0;
            var changed = false;
            for (; at < cases.Length && !cases[at].StartsWith("case ", StringComparison.Ordinal); at++)
            {
                if (cases[at] == "again") continue;
                var words = cases[at].Split(' ');
                revision = uint.Parse(words[7]);
                var comparison = words[6] == "unclear" ? Comparison.Indeterminate : (Comparison)Enum.Parse(typeof(Comparison), words[6], ignoreCase: true);
                var generation = state.Stamp.Generation;
                var seen = Look(Math.Max(100, int.Parse(words[1])), revision, comparison);
                var keeps = comparison == Comparison.Same && !changed || comparison == Comparison.Initial && !changed;
                Check(seen.Disposition == (keeps ? Disposition.Current : Disposition.Suspend), $"{name}: {words[6]} at revision {revision} gives {seen.Disposition} {seen.Reason}");
                if (keeps) { Check(seen.Observation.Context == context && state.Stamp.Generation == generation, name + ": the same page keeps its number, its picture and its keys"); continue; }
                if (!changed) Check(state.Stamp.Generation > generation && !state.Control, name + ": anything else ends the picture at once");
                changed = true;
                if (comparison == Comparison.Indeterminate) continue;
                // A new page counts after it has held still.
                for (var round = 0; round < 3 && seen.Disposition != Disposition.Current; round++) seen = Look(100, revision, Comparison.Same);
                Check(seen.Disposition == Disposition.Current && seen.Observation.Context > context, name + ": the new page gets a number of its own");
                context = seen.Observation.Context;
                changed = false;
                Check(state.Screen(rig.Now), name + ": and may be pictured");
            }
            if (!changed) continue;
            Check(!state.Screen(rig.Now), name + ": an unclear page is never pictured");
        }
        Check(_checks > 120, "the shared cases were read");
        return _checks;
    }

    private static void Check(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera console capture: " + what);
        _checks++;
    }
}
