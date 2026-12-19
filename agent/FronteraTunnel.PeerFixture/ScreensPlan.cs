using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Microsoft.Win32.SafeHandles;

namespace EightWest.Agent
{
    internal static class Log { internal static void Warn(string message) { } } // The Agent has its own. Nothing here needs one.
}

// TEST FIXTURE. Gets real helpers into the real console session with the Agent's own code, and has another process ask them for
// pictures. Only numbers about pictures are written down.
internal static class ScreensPlan
{
    private static readonly string Folder = Path.GetDirectoryName(Path.GetFullPath(typeof(ScreensPlan).Assembly.Location));

    private static bool SettledOnce;

    internal static FronteraHelperWindows Launcher(string pin = null)
    {
        pin = pin ?? File.ReadAllText(Path.Combine(Folder, "helper-pin.txt")).Trim();
        return new FronteraHelperWindows(Path.Combine(Folder, "helper_fixture.exe"), @"\\.\pipe\8West.Frontera.HelperFixture.", image =>
        {
            using (var sha = SHA256.Create()) return string.Equals(BitConverter.ToString(sha.ComputeHash(image)).Replace("-", ""), pin, StringComparison.OrdinalIgnoreCase);
        });
    }

    private sealed class Viewer : IDisposable
    {
        private readonly Process _process = Process.Start(new ProcessStartInfo(Path.Combine(Folder, "viewer_fixture.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true });
        internal uint Id => (uint)_process.Id;
        internal string Say(string line) { _process.StandardInput.WriteLine(line); _process.StandardInput.Flush(); return _process.StandardOutput.ReadLine() ?? "ended"; }
        public void Dispose() { try { _process.StandardInput.Close(); if (!_process.WaitForExit(3000)) _process.Kill(); } catch (InvalidOperationException) { } _process.Dispose(); }
    }

    // One attempt as the Agent makes it, without the network.
    internal sealed class Attempt : IDisposable
    {
        private static readonly Stopwatch Clock = Stopwatch.StartNew();
        private readonly Viewer _viewer = new Viewer();
        private uint _generation, _context, _number;
        private FronteraScreenKind _kind;
        private long _since;
        private volatile bool _doubt, _over;
        private readonly object _gate = new object();
        private readonly Thread _allowing;
        private FronteraConsoleObservation _seen;
        private string _waits;
        private bool _showing; // The number of a lock screen is zero, so that says nothing.
        internal int Plain; // Of one color. Windows itself is black for a moment when it changes desktops.
        internal FronteraInputAuthority Input; // Nobody types unless a plan says so.
        private readonly AutoResetEvent _news = new AutoResetEvent(false); // The attempt is told about each new look as well.
        internal readonly List<long> Ages = new List<long>(); // How old the facts were when leave was renewed.
        internal readonly List<long> Left = new List<long>(); // What was left of the leave before, at that moment.
        private long _until;
        internal readonly List<long> Good = new List<long>(); // How long a picture is still good when the peer gets it.
        internal readonly FronteraConsoleScreens Screens;
        private readonly FronteraDisplayWatch _display;
        internal readonly List<string> Log = new List<string>();
        internal readonly List<double> Times = new List<double>();
        internal FronteraScreenHelper Helper;
        internal int Pictures, None, Bad, Helpers, Gone, AfterDoubt;
        internal int Planned, LocalStops, Desktops, Uncovered, Curtains; // Uncovered: pictures of an open desktop without a proven Stop panel. There must be none.
        internal readonly List<long> Opened = new List<long>(); // From the first sign of another screen to its first picture, for an open desktop.
        private long _hiddenAt;
        internal int OnContext;
        internal string Look = ""; // A number for the last picture as a whole. It says when two of them are the same, and nothing else.
        internal uint Context => _context;
        internal FronteraScreenKind Kind => _kind;
        internal static long Now => 1000 + Clock.ElapsedMilliseconds;

        internal Attempt()
        {
            _display = new FronteraDisplayWatch(() => Screens?.Invalidate());
            Screens = new FronteraConsoleScreens(() => Now, FronteraTunnelWindows.ReadPhysicalSnapshot, Launcher(), () => _display.State, Write);
            _since = Now;
            Screens.Start(_viewer.Id, () => _news.Set(), () => { _doubt = true; Screens.Revoke(); _news.Set(); }, () => { Interlocked.Increment(ref LocalStops); Write("local stop"); Screens.End(); });
            _allowing = new Thread(Allow) { IsBackground = true };
            _allowing.Start();
        }

        internal string Say(string line) => _viewer.Say(line);
        internal void Write(string line) { lock (_gate) Log.Add((Now - _since) + " " + line); }
        internal string[] Lines { get { lock (_gate) return Log.ToArray(); } }
        private void StopAllowing() { _over = true; _allowing.Join(); }

        // What the attempt does about every 100 ms, whatever the peer is waiting for.
        private void Allow()
        {
            while (!_over)
            {
                lock (_gate)
                {
                    var look = Screens.Look();
                    if (look?.Disposition != FronteraObservationDisposition.Current || Now - look.At >= 250)
                    {
                        Screens.Revoke();
                        Screens.Compare(Now + 3000);
                        var waits = look == null ? "nothing known" : $"{look.Disposition} {look.Reason} lock={look.Seen.Lock} desktop={look.Seen.Desktop} helper={look.Seen.Helper}";
                        if (waits != _waits) { _waits = waits; if (!_showing) Write("waits " + waits); }
                        if (_showing) { Write("hidden after " + OnContext + " pictures, " + look?.Disposition + " " + look?.Seen.Kind + " " + look?.Reason + " age=" + (look == null ? -1 : Now - look.At)); _showing = false; _hiddenAt = Now; }
                    }
                    else
                    {
                        var seen = look.Seen;
                        _waits = null;
                        if (!_showing || !seen.Equals(_seen))
                        {
                            _generation++;
                            _showing = true;
                            _context = seen.Context;
                            _kind = seen.Kind;
                            OnContext = 0;
                            _until = 0;
                            Write($"shows {seen.Kind} context={seen.Context} prelogon={seen.Prelogon} {seen.Width}x{seen.Height} stop={seen.Coverage}");
                        }
                        _seen = seen;
                        Ages.Add(Now - look.At);
                        if (_until != 0 && look.At + 250 > _until) Left.Add(_until - Now);
                        _until = look.At + 250;
                        Screens.Permit(new FronteraScreenStamp(_generation, _generation), look, Now + 3000, Input);
                    }
                }
                _news.WaitOne(100);
            }
        }

        // One turn of what the peer does. True when there was a picture.
        internal bool Step()
        {
            var gone = Screens.TakeGoneHelper();
            if (gone.Number != 0) { Gone++; if (gone.Planned) Planned++; Write("gone " + gone.Number + (gone.Planned ? " planned " : " ") + Say("gone")); Helper = null; }
            var helper = Screens.TakeHelper();
            if (helper != null)
            {
                Helper = helper;
                Helpers++;
                Write("helper " + helper.Number + " " + Say($"helper {helper.Number} {helper.Process} {helper.Section} {helper.Size} {helper.Channel} {BitConverter.ToString(helper.Link).Replace("-", "").ToLowerInvariant()}"));
            }
            FronteraConsoleObservation seen;
            uint generation;
            lock (_gate)
            {
                if (!_showing || Helper == null || _seen.Helper != Helper.Number) return false;
                seen = _seen;
                generation = _generation;
                _doubt = false;
            }
            var answer = Say($"ask {generation} {generation} {++_number} {seen.Context} {seen.Layout} {seen.Width} {seen.Height} {(int)seen.Desktop} {(seen.Kind == FronteraScreenKind.SignIn ? 1 : 0)}");
            lock (_gate)
            {
                if (!answer.StartsWith("picture ", StringComparison.Ordinal))
                {
                    if (None++ < 5 || !answer.StartsWith("none", StringComparison.Ordinal)) Write("answer " + answer + " for context " + seen.Context + ", now " + _context);
                    return false;
                }
                var parts = answer.Split(' ').Skip(1).Select(it => it.Split('=')).ToDictionary(it => it[0], it => it[1]);
                Pictures++;
                Look = parts["hash"];
                Times.Add(double.Parse(parts["ms"], CultureInfo.InvariantCulture));
                if (parts["size"] != seen.Width + "x" + seen.Height) { Bad++; Write("bad " + answer); }
                if (int.Parse(parts["colors"]) < 10 && Plain++ == 0) Write("plain " + answer);
                Good.Add((long)double.Parse(parts["left"], CultureInfo.InvariantCulture));
                if (_doubt) AfterDoubt++;
                if (seen.Kind == FronteraScreenKind.Ordinary && seen.Coverage != FronteraStopCoverage.LocalVerified) Uncovered++;
                if (generation == _generation && OnContext++ == 0)
                {
                    Write("first " + answer);
                    if (seen.Kind == FronteraScreenKind.Ordinary) { Desktops++; if (_hiddenAt != 0) Opened.Add(Now - _hiddenAt); }
                    else Curtains++;
                }
                return true;
            }
        }

        internal string Margins()
        {
            lock (_gate)
            {
                string Of(List<long> list) { var all = list.OrderBy(it => it).ToArray(); return all.Length == 0 ? "none" : $"n={all.Length} least={all[0]} p5={all[all.Length / 20]} median={all[all.Length / 2]} p95={all[all.Length * 95 / 100]} most={all.Last()}"; }
                return "age when renewed: " + Of(Ages) + "; left of the leave before: " + Of(Left) + "; a picture is still good for: " + Of(Good);
            }
        }

        internal bool Until(Func<bool> reached, int milliseconds)
        {
            var until = Now + milliseconds;
            while (!reached())
            {
                if (Now > until) return false;
                Step();
                Thread.Sleep(20);
            }
            return true;
        }

        internal FronteraTunnelRunDrain Settle() { StopAllowing(); return Screens.SettleAsync(Now + 3500).GetAwaiter().GetResult(); }
        public void Dispose() { StopAllowing(); Screens.Dispose(); _display.Dispose(); _viewer.Dispose(); }
    }

    // On whatever secure screen is there when it starts.
    internal static void Static(Action<string, bool, string> note, CancellationToken stopped)
    {
        using (var attempt = new Attempt())
        {
            var began = Attempt.Now;
            var shown = attempt.Until(() => attempt.Pictures > 0, 10000);
            foreach (var line in attempt.Lines) note("log", true, line);
            note("first-picture", shown, "ms=" + (Attempt.Now - began) + " kind=" + attempt.Kind + " look=" + attempt.Screens.Look()?.Disposition + "/" + attempt.Screens.Look()?.Seen.Kind);
            if (!shown) return;
            using (var process = Process.GetProcessById((int)attempt.Helper.Process))
            {
                note("helper-in-console-session", process.SessionId == (int)FronteraTunnelWindows.ReadPhysicalSnapshot().ConsoleBefore, "session=" + process.SessionId);
                note("helper-privileges", Privileges(process, out var left) && left <= 1, "left=" + left);
                note("helper-starts-nothing", InJob(process), "");
            }
            var memory = attempt.Say("write");
            note("peer-memory-read-only", memory == "readonly", memory);
            attempt.Times.Clear();
            attempt.None = 0;
            var context = attempt.Context;
            var had = attempt.Pictures;
            attempt.Until(() => attempt.Pictures >= had + 200 || stopped.IsCancellationRequested, 60000);
            var times = attempt.Times.OrderBy(it => it).ToArray();
            note("margins", true, attempt.Margins());
            note("two-hundred-pictures", attempt.Pictures >= had + 200 && attempt.Bad == 0, times.Length == 0 ? "none" : $"none={attempt.None} bad={attempt.Bad} context={context}->{attempt.Context} medianMs={times[times.Length / 2]:0.0} p95Ms={times[times.Length * 95 / 100]:0.0} slowestMs={times.Last():0.0}");

            var last = attempt.Helper.Number;
            using (var process = Process.GetProcessById((int)attempt.Helper.Process)) process.Kill();
            var killed = Attempt.Now;
            had = attempt.Pictures;
            var replaced = attempt.Until(() => attempt.Helper != null && attempt.Helper.Number != last && attempt.Pictures > had + 1, 10000);
            note("killed-helper-is-replaced", replaced && attempt.Helper.Number == last + 1, "ms=" + (Attempt.Now - killed));
            note("killed-helper-is-never-called-clean", !attempt.Settle().Confirmed, "");
        }
        using (var attempt = new Attempt())
        {
            var shown = attempt.Until(() => attempt.Pictures > 5, 10000);
            var clock = Stopwatch.StartNew();
            var drain = attempt.Settle();
            foreach (var line in attempt.Lines) note("log", true, line);
            SettledOnce = shown && drain.Confirmed;
            note("settles-clean", SettledOnce, $"ms={clock.ElapsedMilliseconds} work={drain.WorkSettled} inputs={drain.HeldInputsReleased} buffers={drain.BuffersReturned}");
        }
        if (!SettledOnce) return; // Nothing below could pass.
        note("no-helper-left", Process.GetProcessesByName("helper_fixture").Length == 0, "");
        var refused = Launcher(new string('0', 64)).StartAsync(new FronteraHelperLaunch(1, FronteraTunnelWindows.ReadPhysicalSnapshot().ConsoleBefore, null, FronteraPeerRecord.Random(16), 0)).GetAwaiter().GetResult();
        note("wrong-image-refused", refused == null, "");

        Cycle();
        Cycle();
        var before = Handles();
        var clean = 0;
        for (var round = 0; round < 20 && clean == round && !stopped.IsCancellationRequested; round++) if (Cycle()) clean++;
        var after = Handles();
        note("twenty-attempts", clean == 20, "clean=" + clean);
        note("handles-after-twenty", after <= before + 10, $"before={before} after={after}");
        note("no-helper-left-at-the-end", Process.GetProcessesByName("helper_fixture").Length == 0, "");
    }

    // Harmless keys on the lock and sign-in screens of this isolated machine. Nothing is ever submitted: what goes into the box for
    // the password is one letter, and it is deleted again at once. That Windows took a key does not yet say that the box got it, so
    // the pictures have to show it as well: the page looks different with the letter, and exactly as before without it. Only
    // whether two pictures are the same is ever compared. Whether Windows takes a real password is not for a fixture to say.
    internal static void Typing(Action<string, bool, string> note, CancellationToken stopped)
    {
        string Key(string name, int code) => "{\"type\":\"key\",\"key\":\"" + name + "\",\"vk\":" + code + ",\"down\":true}";
        byte[] Bytes(string hex) => Enumerable.Range(0, hex.Length / 2).Select(at => Convert.ToByte(hex.Substring(at * 2, 2), 16)).ToArray();
        Attempt Begin()
        {
            var made = new Attempt();
            var who = made.Say("who").Split(' ');
            made.Input = new FronteraInputAuthority(true, Bytes(who[0]), Bytes(who[1]));
            return made;
        }
        // A picture of what is there now, and the technician's word that it was painted.
        bool Painted(Attempt it, FronteraScreenKind kind) => it.Until(() => it.Step() && it.Kind == kind && it.Say("paint") == "painted", 10000);
        // Every look that the page has by itself, with a caret that comes and goes. Nothing when it never holds still.
        HashSet<string> Still(Attempt it)
        {
            var looks = new HashSet<string>();
            long since = Attempt.Now, until = since + 10000;
            while (Attempt.Now - since < 1500 && Attempt.Now < until) if (it.Step() && looks.Add(it.Look)) since = Attempt.Now;
            return Attempt.Now < until && looks.Count != 0 ? looks : null;
        }
        // The page gets one of these looks, or another one, within two seconds.
        bool Turns(Attempt it, HashSet<string> looks, bool known) => it.Until(() => it.Step() && looks.Contains(it.Look) == known, 2000);
        // The page keeps these looks for two seconds. Only pictures that were taken from now on say so, and at least ten of them.
        bool Keeps(Attempt it, HashSet<string> looks, out int fresh)
        {
            fresh = 0;
            for (var began = Attempt.Now; Attempt.Now - began < 2000 || fresh < 10; Thread.Sleep(20))
            {
                if (Attempt.Now - began > 10000) return false;
                if (!it.Step()) continue;
                if (!looks.Contains(it.Look)) return false;
                fresh++;
            }
            return true;
        }

        using (var attempt = Begin())
        {
            attempt.Until(() => attempt.Pictures > 0, 10000);
            if (attempt.Kind == FronteraScreenKind.Locked)
            {
                var opened = Painted(attempt, FronteraScreenKind.Locked) ? attempt.Say("type " + Key("Enter", 13)) : "not painted";
                note("a-key-opens-the-curtain", opened.StartsWith("delivered", StringComparison.Ordinal) && attempt.Until(() => attempt.Kind == FronteraScreenKind.SignIn, 10000), opened);
            }
            var outcomes = new Dictionary<string, int>();
            var times = new List<double>();
            var context = 0u;
            int pages = 0, came = 0, went = 0;
            HashSet<string> empty = null; // How the page looks with nothing in the box.
            void Count(string what) => outcomes[what] = outcomes.TryGetValue(what, out var before) ? before + 1 : 1;
            bool Type(string key)
            {
                if (!Painted(attempt, FronteraScreenKind.SignIn)) { Count("not painted"); return false; }
                var answer = attempt.Say("type " + key).Split(' ');
                Count(answer[0]);
                if (answer.Length > 1) times.Add(double.Parse(answer[1].Substring(3), CultureInfo.InvariantCulture));
                return answer[0] == "delivered";
            }
            for (var round = 0; round < 50 && !stopped.IsCancellationRequested; round++)
            {
                if (!Painted(attempt, FronteraScreenKind.SignIn)) { Count("not painted"); continue; }
                if (attempt.Context != context || empty == null) { context = attempt.Context; pages++; empty = Still(attempt); }
                if (empty == null) { Count("never still"); continue; }
                if (Type(Key("a", 65)) && Turns(attempt, empty, false)) came++;
                if (Type(Key("Backspace", 8)) && Turns(attempt, empty, true)) went++; else empty = null; // Whatever is in the box now, it is not what was known.
            }
            times.Sort();
            note("a-hundred-keys-on-the-sign-in-page", outcomes.TryGetValue("delivered", out var delivered) && delivered == 100, string.Join(" ", outcomes.Select(it => it.Key + "=" + it.Value)) + " pages=" + pages
                + (times.Count == 0 ? "" : $" medianMs={times[times.Count / 2]:0.0} slowestMs={times.Last():0.0}"));
            note("the-box-shows-every-letter-and-loses-it-again", came == 50 && went == 50, $"came={came} went={went} looks={empty?.Count ?? 0}");
            var forged = Painted(attempt, FronteraScreenKind.SignIn) ? attempt.Say("forge " + Key("a", 65)) : "not painted";
            var fresh = 0;
            var unchanged = empty != null && Keeps(attempt, empty, out fresh);
            note("somebody-else's-key-is-refused", forged.StartsWith("refused", StringComparison.Ordinal) && unchanged, forged + " unchanged=" + unchanged + " pictures=" + fresh);
            note("the-screen-settles", attempt.Say("leave") == "settled", "");
            foreach (var line in attempt.Lines) note("log", true, line);
            var drain = attempt.Settle();
            note("typing-settles-clean", drain.Confirmed, $"work={drain.WorkSettled} inputs={drain.HeldInputsReleased} buffers={drain.BuffersReturned}");
            attempt.Screens.Dispose();
            note("nothing-is-held", attempt.Screens.Gone.Wait(10000) && attempt.Screens.Gone.Result, "");
        }
        using (var attempt = Begin()) // A helper that could type and is gone without a word.
        {
            var shown = attempt.Until(() => attempt.Pictures > 2, 10000) && attempt.Say("paint") == "painted";
            using (var process = Process.GetProcessById((int)attempt.Helper.Process)) process.Kill();
            var drain = attempt.Settle();
            attempt.Screens.Dispose();
            note("a-killed-helper-stays-in-doubt", shown && !drain.HeldInputsReleased && attempt.Screens.Gone.Wait(10000) && !attempt.Screens.Gone.Result, "");
        }
        note("no-helper-left", Process.GetProcessesByName("helper_fixture").Length == 0, "");
    }

    private static bool Cycle()
    {
        using (var attempt = new Attempt()) return attempt.Until(() => attempt.Pictures > 2, 10000) && attempt.Settle().Confirmed;
    }

    // Goes on while somebody outside changes the screen. Ends with a file called stop.
    internal static void Watch(string file, Action<string, bool, string> note, CancellationToken stopped)
    {
        var stop = Path.Combine(Path.GetDirectoryName(file), "stop.txt");
        File.Delete(stop);
        using (var attempt = new Attempt())
        {
            var limit = Attempt.Now + 240000;
            var written = 0;
            while (!File.Exists(stop) && Attempt.Now < limit && !stopped.IsCancellationRequested)
            {
                attempt.Step();
                var lines = attempt.Lines;
                if (lines.Length != written)
                    try { File.WriteAllLines(file + ".live", lines.Concat(new[] { "last kind=" + attempt.Kind + " context=" + attempt.Context })); }
                    catch (IOException) { lines = new string[0]; } // Somebody is reading it. The next turn writes it.
                written = lines.Length;
                Thread.Sleep(40);
            }
            foreach (var line in attempt.Lines) note("log", true, line);
            var drain = attempt.Settle();
            note("margins", true, attempt.Margins());
            note("watch", attempt.Bad == 0 && attempt.Pictures > 0, $"pictures={attempt.Pictures} none={attempt.None} bad={attempt.Bad} plain={attempt.Plain} helpers={attempt.Helpers} gone={attempt.Gone} overtaken={attempt.AfterDoubt}");
            note("watch-settles-clean", drain.Confirmed, $"work={drain.WorkSettled} inputs={drain.HeldInputsReleased} buffers={drain.BuffersReturned}");
        }
        note("no-helper-left", Process.GetProcessesByName("helper_fixture").Length == 0, "");
    }

    // Goes on while somebody outside signs in, locks and unlocks. Ends with a file called stop. Every helper has to be the right one
    // for what Windows shows, and there is never more than one of them.
    internal static void Handoff(string file, Action<string, bool, string> note, CancellationToken stopped)
    {
        var stop = Path.Combine(Path.GetDirectoryName(file), "stop.txt");
        File.Delete(stop);
        int most = 0, wrong = 0, checkedHelpers = 0;
        using (var attempt = new Attempt())
        {
            var limit = Attempt.Now + 1_500_000;
            var written = 0;
            uint last = 0;
            while (!File.Exists(stop) && Attempt.Now < limit && !stopped.IsCancellationRequested)
            {
                var shown = attempt.Step();
                var running = Process.GetProcessesByName("helper_fixture");
                most = Math.Max(most, running.Length);
                foreach (var process in running) process.Dispose();
                if (shown && attempt.Helper != null && attempt.Helper.Number != last)
                {
                    last = attempt.Helper.Number;
                    checkedHelpers++;
                    var who = Who(attempt.Helper.Process);
                    var wanted = attempt.Kind == FronteraScreenKind.Ordinary ? "person" : "system";
                    if (who != wanted) wrong++;
                    attempt.Write("helper " + last + " for " + attempt.Kind + " is " + who);
                }
                var lines = attempt.Lines;
                if (lines.Length != written)
                    try { File.WriteAllLines(file + ".live", lines.Concat(new[] { "last kind=" + attempt.Kind + " desktops=" + attempt.Desktops + " curtains=" + attempt.Curtains })); }
                    catch (IOException) { lines = new string[0]; } // Somebody is reading it. The next turn writes it.
                written = lines.Length;
                Thread.Sleep(20);
            }
            foreach (var line in attempt.Lines) note("log", true, line);
            var stops = attempt.LocalStops;
            var drain = attempt.Settle();
            note("margins", true, attempt.Margins());
            note("handoff", attempt.Bad == 0 && attempt.Desktops > 0 && attempt.Curtains > 0, $"desktops={attempt.Desktops} curtains={attempt.Curtains} pictures={attempt.Pictures} bad={attempt.Bad} helpers={attempt.Helpers} localstops={stops}");
            note("every-helper-is-the-right-one", wrong == 0 && checkedHelpers > 1, $"checked={checkedHelpers} wrong={wrong}");
            note("one-helper-at-a-time", most == 1, "most=" + most);
            note("no-desktop-without-stop", attempt.Uncovered == 0, "uncovered=" + attempt.Uncovered);
            note("every-end-was-planned", attempt.Gone == attempt.Planned, $"gone={attempt.Gone} planned={attempt.Planned}");
            var opened = attempt.Opened.OrderBy(it => it).ToArray();
            note("time-to-the-desktop", true, opened.Length == 0 ? "none" : $"median={opened[opened.Length / 2]} most={opened.Last()}");
            note("handoff-settles-clean", drain.Confirmed, $"work={drain.WorkSettled} inputs={drain.HeldInputsReleased} buffers={drain.BuffersReturned}");
        }
        note("no-helper-left", Process.GetProcessesByName("helper_fixture").Length == 0, "");
        note("approvals-are-separate", FronteraTunnelWindows.ApprovalsAreSeparate(), "");
    }

    // Whose program this is, without any name: Windows' own, or the one of the person who has the open console, with no extra rights.
    private static string Who(uint id)
    {
        try
        {
            var person = FronteraTunnelWindows.ReadPhysicalSnapshot().Logon;
            using (var process = Process.GetProcessById((int)id))
            {
                if (!OpenProcessToken(process.Handle, 8, out var token)) return "unknown";
                using (token)
                using (var identity = new System.Security.Principal.WindowsIdentity(token.DangerousGetHandle()))
                    return identity.IsSystem ? "system" : person != null && FronteraTunnelWindows.IsOrdinaryLogon(identity.Token, person) ? "person" : "somebody";
            }
        }
        catch (Exception error) when (error is ArgumentException || error is InvalidOperationException || error is System.ComponentModel.Win32Exception) { return "gone"; }
    }

    internal static void Hold(string file, CancellationToken stopped)
    {
        using (var attempt = new Attempt())
        {
            if (!attempt.Until(() => attempt.Pictures > 2, 10000)) return;
            File.WriteAllText(file, "holding owner=" + Process.GetCurrentProcess().Id + " peer=" + attempt.Helper.Process);
            attempt.Until(() => stopped.IsCancellationRequested, 50000);
        }
    }

    private static int Handles()
    {
        for (var round = 0; round < 3; round++) { GC.Collect(); GC.WaitForPendingFinalizers(); }
        using (var process = Process.GetCurrentProcess()) return process.HandleCount;
    }

    private static bool InJob(Process process) => IsProcessInJob(process.Handle, IntPtr.Zero, out var inside) && inside;

    private static bool Privileges(Process process, out int count)
    {
        count = -1;
        if (!OpenProcessToken(process.Handle, 8, out var token)) return false;
        using (token)
        {
            var storage = Marshal.AllocHGlobal(4096);
            try
            {
                if (!GetTokenInformation(token, 3, storage, 4096, out _)) return false;
                count = Marshal.ReadInt32(storage);
                return true;
            }
            finally { Marshal.FreeHGlobal(storage); }
        }
    }

    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(SafeFileHandle token, int field, IntPtr value, int size, out int needed);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool inside);
}
