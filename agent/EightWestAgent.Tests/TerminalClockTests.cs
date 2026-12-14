using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Web.Script.Serialization;

namespace EightWest.Agent.Tests
{
    internal static class TerminalClockTests
    {
        private const long Start = 1800000000;
        private const long Year = 365 * 86400;
        private const string Boot = "00112233445566778899aabbccddeeff";
        private const string OtherBoot = "ffeeddccbbaa99887766554433221100";

        private sealed class Machine : ITerminalClockFile
        {
            internal long True = Start, Wall = Start, Tick = 1000;
            internal string Identity = Boot, Saved;
            internal int Writes;
            internal bool WriteFailure;
            internal readonly List<string> Warnings = new List<string>();
            internal TerminalGrantReplayGuard Guard;
            internal TerminalClockState Snapshot => new JavaScriptSerializer().Deserialize<TerminalClockState>(Saved);

            public string Read() => Saved;
            public void Write(string value, bool replace)
            {
                if (WriteFailure || replace != (Saved != null)) throw new IOException();
                Saved = value;
                Writes++;
            }

            internal void Restart(Func<string> identity = null, ITerminalClockFile file = null)
            {
                Guard = new TerminalGrantReplayGuard(() => Tick, warn: Warnings.Add);
                Guard.Start(file ?? this, () => Wall, identity ?? (() => Identity));
            }

            internal void Wait(int seconds, bool counts = true)
            {
                True += seconds;
                Wall += seconds;
                if (counts) Tick += seconds;
            }

            internal bool Spend(string nonce, long expiry)
            {
                Guard.Prune();
                const string token = "synthetic";
                nonce = nonce.PadLeft(22, '0');
                var grant = TerminalManager.SignGrant(TerminalManager.DeriveTokenHash(token), 42, 7, 3, nonce, expiry);
                return TerminalManager.ValidateGrant(grant, token, DateTimeOffset.FromUnixTimeSeconds(Wall).UtcDateTime)
                    && !Guard.WouldRefuse(nonce, expiry) && Guard.TryUse(nonce, expiry, Wall);
            }
        }

        internal static void Run(Action<bool, string> check)
        {
            Console.WriteLine("== Terminal clock ==");
            StartupTests(check);
            FileTests(check);
            StepTests(check);
            RecoveryTests(check);
            SequenceTests(check, countSleep: true);
            SequenceTests(check, countSleep: false);
            if (TerminalManager.IsSupported) ManagerTests(check);
            long elapsed = 0;
            var guard = new TerminalGrantReplayGuard(() => elapsed);
            check(guard.TryUse("first", Start + 120, Start), "an in-memory clock starts at the verified time");
            elapsed = 60;
            check(guard.WouldRefuse("on-boundary", Start + 60)
                && !guard.TryUse("on-boundary", Start + 60, Start - 10)
                && guard.TryUse("after-boundary", Start + 61, Start - 10),
                "expiry must exceed the estimate even during the nonce retention margin");

            for (int back = 1; back <= 10; back++)
            {
                var small = new TerminalGrantReplayGuard(() => 0);
                check(small.TryUse("start", Start + 120, Start)
                    && small.TryUse("fresh", Start + 120, Start - back),
                    "a fresh grant opens after a backward step of " + back + " seconds");
            }

            elapsed = 0;
            var step = new TerminalGrantReplayGuard(() => elapsed);
            step.TryUse("start", Start + 120, Start);
            elapsed = 180;
            var corrected = Start + elapsed;
            check(step.TryUse("ahead", corrected + Year + 120, corrected + Year),
                "the open span permits a grant inside the current wall window");
            check(!step.TryUse("withheld", Start + 120, corrected)
                && !step.TryUse("fresh", corrected + 120, corrected)
                && !step.TryUse("floor", corrected + 150, corrected),
                "a forward gap protects the full 150 seconds through a clock correction");
            elapsed += 31;
            check(step.TryUse("fresh", corrected + 151, corrected + 31)
                && !step.TryUse("withheld", Start + 120, corrected + 31),
                "a fresh expiry beyond the forward floor spends without a restart");
            check(step.WouldRefuse("from", corrected + Year)
                && step.WouldRefuse("to", corrected + Year + 150)
                && !step.WouldRefuse("outside", corrected + Year + 151),
                "the corrected span includes both endpoints and one grant window");
        }

        private static Machine Running()
        {
            var m = new Machine();
            m.Restart();
            m.Wait(180);
            m.Guard.Tick();
            return m;
        }

        private static void StepTests(Action<bool, string> check)
        {
            foreach (int ahead in new[] { (int)Year, 20 })
            foreach (int duration in new[] { 20, 180 })
            foreach (int lifetime in new[] { 120, 105 })
            {
                var m = Running();
                var jump = m.True;
                m.Wall += ahead;
                m.Guard.Prune();
                check(m.Snapshot.open.from == m.Wall && m.Snapshot.closed.Count == 0,
                    "opening a span checkpoints the wall time immediately");
                var whileAhead = true;
                for (int i = 0; i < duration; i++)
                {
                    whileAhead &= m.Spend("ahead" + i, m.True + lifetime) == (ahead == 20 && i + lifetime > 150);
                    m.Wait(1);
                }
                var correction = m.True;
                m.Wall = correction;
                m.Guard.Prune();
                var closed = m.Snapshot.closed.Single();
                var window = ahead == Year ? 150 - duration - lifetime : 170 - lifetime;
                var exact = true;
                for (int i = 0; i <= Math.Max(0, window + 1); i++)
                {
                    exact &= m.Spend("corrected" + i, m.True + lifetime) == (i > window);
                    m.Wait(1);
                }
                check(whileAhead && exact && closed.from == jump + ahead && closed.to == correction + ahead
                    && !m.Spend("held", jump + 120),
                    "forward and corrected windows for offset " + ahead + ", duration " + duration + ", lifetime " + lifetime);
            }

            foreach (var lifetime in new[] { 120, 105 })
            {
                var m = Running();
                m.Wall += 20;
                m.Guard.Prune();
                var exact = true;
                for (var i = 0; i < 600; i++)
                {
                    if (i <= 46) exact &= m.Spend("soon" + i, m.True + lifetime) == (i + lifetime > 150);
                    if (i % 30 == 0) m.Guard.Tick();
                    m.Wait(1);
                }
                var before = m.Snapshot;
                m.Guard.Tick();
                check(exact && before.est == m.True - 30 && before.open != null
                    && m.Snapshot.est == m.Wall && m.Snapshot.open == null,
                    "stable time twenty seconds ahead is adopted at ten minutes for lifetime " + lifetime);
            }

            var drift = Running();
            drift.Wall += 5;
            check(drift.Spend("within", drift.True + 120), "a five-second adjustment stays within tolerance");
            drift.Wait(300);
            drift.Wall += 5;
            drift.Guard.Tick();
            drift.Wait(300);
            drift.Guard.Tick();
            check(drift.Snapshot.est == drift.True, "agreement covers the cumulative difference over the interval");
            drift.Wait(300);
            drift.Guard.Tick();
            check(drift.Snapshot.est == drift.Wall, "the full stable interval permits adoption");
        }

        private static void RecoveryTests(Action<bool, string> check)
        {
            var paused = Running();
            var issued = paused.True;
            paused.Wait(300, counts: false);
            paused.Guard.Prune();
            paused.Wall = issued + 60;
            check(!paused.Spend("held", issued + 120) && paused.Snapshot.est == issued
                && paused.Snapshot.closed.Single().from == issued + 300,
                "the forward floor covers a pre-sleep grant when the elapsed source pauses");

            foreach (var resume in new[] { "restart", "power", "sleep", "pause" })
            {
                var m = Running();
                m.Wait(86400, counts: false);
                m.Identity = OtherBoot;
                m.Tick = 10;
                m.Restart();
                var start = m.True;
                for (var i = 0; i < 5; i++) { m.Wait(30); m.Guard.Tick(); }
                m.Wait(30);
                if (resume != "power") m.Guard.Tick();
                m.Wait(120, counts: resume == "sleep");
                m.Wall = start + 160;
                if (resume == "power" || resume == "restart")
                {
                    m.Identity = Boot;
                    m.Tick = 5;
                    m.Restart();
                }
                check(!m.Spend("held", start + 240) && m.Snapshot.closed.Any(s => s.from == start
                    && s.to >= start + 150), "a day offline and a later clock correction cover a held grant after " + resume);
            }

            var hour = Running();
            var expired = hour.True + 120;
            var refused = true;
            for (var i = 0; i < 12; i++)
            {
                if (i % 2 == 0) expired = hour.True + 120;
                for (var j = 0; j < 10; j++) { hour.Wait(30); hour.Guard.Tick(); }
                hour.Wall = i % 2 == 0 ? expired - 60 : hour.True;
                refused &= !hour.Spend("held", expired);
                hour.Guard.Tick();
                hour.Restart();
                refused &= !hour.Spend("held", expired);
            }
            check(refused, "five-minute steps for an hour preserve expiry on both sides of each restart");

            var walk = Running();
            expired = walk.True + 120;
            walk.Wait(3570);
            walk.Guard.Tick();
            walk.Wall -= 3600;
            refused = true;
            for (int i = 0; i <= 150; i++)
            {
                refused &= !walk.Spend("walk", expired);
                walk.Wait(1);
            }
            check(refused, "walking through a grant window after a one-hour back-step preserves expiry");

            var spans = Running();
            var offsets = new[] { 7000, 1000, 5000, 10000, 1400 };
            foreach (var offset in offsets)
            {
                spans.Wall += offset;
                spans.Guard.Prune();
                spans.Wall = spans.True;
                spans.Guard.Prune();
            }
            check(spans.Snapshot.closed.Count == 4 && spans.Snapshot.closed.Any(s => s.from == spans.True + 1000
                && s.to == spans.True + 1400) && offsets.All(offset => Enumerable.Range(0, 151)
                    .All(i => spans.Guard.WouldRefuse("probe", spans.True + offset + i)))
                && !spans.Guard.WouldRefuse("probe", spans.True + 2000),
                "five spans merge the nearest pair while preserving every covered expiry");
            spans.Wait(10150);
            spans.Guard.Tick();
            check(spans.Snapshot.closed.Count == 0, "adoption retires spans through their padded endpoints");

            var ahead = Running();
            ahead.Wall += Year;
            ahead.Restart();
            check(ahead.Snapshot.est == ahead.True && ahead.Snapshot.open.from == ahead.Wall
                && ahead.Guard.WouldRefuse("boundary", ahead.True + 150)
                && !ahead.Guard.WouldRefuse("past", ahead.True + 151),
                "rebuilding nonce memory with a clock a year ahead uses the stored estimate");
            ahead.Wait(600);
            ahead.Guard.Tick();
            ahead.Wall = ahead.True;
            check(ahead.Snapshot.est == ahead.True + Year && !ahead.Spend("new", ahead.True + 120),
                "a sustained offset is retained after adoption and correction");
            var initial = new Machine { Wall = Start + Year };
            initial.Restart();
            initial.Wait(180);
            initial.Wall = initial.True;
            check(!initial.Spend("new", initial.True + 120), "a first estimate made ahead stays ahead after correction");

            var slow = new Machine { Wall = Start - 120 };
            slow.Restart();
            slow.Wait(180);
            check(slow.True > Start + 120 && slow.Spend("held", Start + 120),
                "a consistently slow initial clock and estimate share the same local grant window");
        }

        private static void SequenceTests(Action<bool, string> check, bool countSleep)
        {
            var random = new Random(731);
            var offsets = new long[] { -3600, -150, -30, -15, 0, 15, 35, 90, Year };
            var expiredCases = 0;
            var freshCases = 0;
            var expiredAccepted = 0;
            var freshRefused = 0;
            for (var trial = 0; trial < 128; trial++)
            {
                var m = Running();
                var started = Start;
                var lastForward = Start;
                var duringStop = trial % 2 == 0;
                if (duringStop) m.Wait(random.Next(31, 301));
                var expiry = m.True + 120;
                if (duringStop)
                {
                    m.Wait(random.Next(1, 121));
                    m.Restart();
                    started = m.True;
                }

                var sleepAt = random.Next(1, 5);
                var restartAt = random.Next(5, 9);
                for (var step = 0; step < 21; step++)
                {
                    if (step == sleepAt)
                    {
                        m.Wait(random.Next(30, 91), countSleep);
                        if (!countSleep) lastForward = m.True;
                        m.Guard.Prune();
                    }
                    m.Wait(step > 10 ? 30 : random.Next(10, 31));
                    if (step == restartAt)
                    {
                        if (trial % 3 != 0) m.Guard.Tick();
                        if (trial % 3 == 1) { m.Identity = OtherBoot; m.Tick = 1; }
                        m.Restart();
                        started = m.True;
                    }
                    var previous = m.Wall;
                    if (step < 9) m.Wall = m.True + offsets[random.Next(offsets.Length)];
                    if (step == 9) m.Wall = expiry - random.Next(1, 151);
                    if (step == 10) m.Wall = m.True + 15 * random.Next(-1, 2);
                    if (Math.Abs(m.Wall - previous) <= 5) m.Wall = previous;
                    if (m.Wall > previous + 5) lastForward = m.True;
                    m.Guard.Tick();
                    if (m.True > expiry && m.Wall < expiry && expiry <= m.Wall + 150)
                    {
                        expiredCases++;
                        if (m.Spend("held", expiry)) expiredAccepted++;
                    }
                    if (Math.Abs(m.Wall - m.True) <= 15 && m.True - started >= 150
                        && m.True - lastForward >= 150 && !m.Snapshot.closed.Any(s =>
                            m.True + 105 >= s.from && m.True + 105 <= s.to + 150))
                    {
                        freshCases++;
                        if (!m.Spend("short" + step, m.True + 105) || !m.Spend("fresh" + step, m.True + 120))
                            freshRefused++;
                    }
                }
            }
            var source = countSleep ? "including sleep" : "pausing over sleep";
            check(expiredCases >= 128 && expiredAccepted == 0,
                "held grants after true expiry with ticks " + source + ": " + expiredAccepted + " accepted of " + expiredCases);
            check(freshCases >= 128 && freshRefused == 0,
                "fresh grants within clock tolerance with ticks " + source + ": " + freshRefused + " refused of " + freshCases);
        }

        private static void ManagerTests(Action<bool, string> check)
        {
            var m = Running();
            var spawner = new TerminalGrantV2Tests.FakeSpawner();
            var manager = new TerminalManager(() => "synthetic", new TerminalGrantV2Tests.NullSink(), spawner,
                () => DateTimeOffset.FromUnixTimeSeconds(m.Wall).UtcDateTime, replayGuard: m.Guard);
            try
            {
                m.Wall += Year;
                manager.Open("invalid", 80, 24, "");
                check(m.Snapshot.open.from == m.Wall, "even an invalid open samples the clock");
                m.Wait(31);
                m.Wall = m.True;
                m.WriteFailure = true;
                var grant = TerminalManager.SignGrant(TerminalManager.DeriveTokenHash("synthetic"),
                    42, 7, 3, new string('a', 22), m.True + 120);
                var result = manager.Open("blocked", 80, 24, grant);
                check(result.Reason == TerminalManager.ReasonGrantInvalid && spawner.Calls == 0 && m.Warnings.Count == 1,
                    "a failed clock save refuses the terminal before spawning");
            }
            finally { manager.Shutdown(); }
            var guard = new TerminalGrantReplayGuard(() => m.Tick, warn: message => throw new IOException());
            m.Saved = null;
            guard.Start(m, () => m.Wall, () => Boot);
            m.Wait(180);
            guard.Tick();
            check(!guard.TryUse("refuse", m.True + 120, m.Wall),
                "startup and timer failures remain contained when logging is unavailable");
        }

        private static void StartupTests(Action<bool, string> check)
        {
            var m = new Machine();
            m.Restart();
            check(m.Writes == 1 && m.Snapshot.est == Start && m.Snapshot.boot == Boot
                && m.Snapshot.tick == m.Tick && !m.Spend("first", Start + 150),
                "a missing clock records its estimate, boot and tick before the startup window");
            m.Guard.Tick();
            m.Guard.Start(m, () => m.Wall, () => OtherBoot);
            check(m.Writes == 1 && m.Snapshot.boot == Boot, "unchanged ticks and a second client leave the clock alone");
            m.Wait(30);
            m.Guard.Tick();
            check(m.Writes == 2 && m.Snapshot.est == m.True && m.Snapshot.tick == m.Tick
                && !m.Spend("first", m.True + 120), "the timer saves elapsed seconds and the floor is inclusive");
            m.Wait(1);
            var exp = m.True + 120;
            check(m.Spend("first", exp), "a fresh grant past the startup floor is accepted");
            m.Guard.Tick();
            m.Wall -= 20;
            m.Restart();
            check(!m.Spend("first", exp) && !m.Saved.Contains("first"),
                "a spent grant remains refused across a restart with an earlier wall time");

            foreach (var mode in new[] { "same", "different", "lower", "unavailable", "missing", "empty" })
            {
                m = new Machine();
                if (mode == "missing") m.Identity = null;
                if (mode == "empty") m.Identity = "";
                m.Restart();
                var saved = m.Snapshot;
                m.Wait(300);
                if (mode == "different") m.Identity = OtherBoot;
                if (mode == "lower") m.Tick = saved.tick - 1;
                m.Restart(() => mode == "unavailable" ? throw new IOException() : m.Identity);
                m.Wall = Start + 190;
                var same = mode == "same";
                check(m.Snapshot.est == (same ? m.True : Start)
                    && m.Snapshot.tick == m.Tick && m.Warnings.Count == 0
                    && m.Spend("during-stop", Start + 240) == !same,
                    "a grant issued during a five-minute stop follows boot continuity: " + mode);
            }
        }

        private static void FileTests(Action<bool, string> check)
        {
            var m = new Machine();
            m.Restart();
            var valid = m.Saved;
            foreach (var text in new[] { "", "{", "{}", "null", valid.Replace("1800000000", "-1"),
                valid.Replace("1800000000", "1.5"), valid.Replace(Boot, "x"),
                valid.Replace("[]", "[null]"), valid.Replace("[]", "[{\"from\":2,\"to\":1}]"),
                valid.Replace("[]", "[" + string.Join(",", Enumerable.Repeat("{\"from\":1,\"to\":2}", 5)) + "]") })
            {
                m = new Machine { Saved = text };
                m.Restart();
                m.Wait(180);
                m.Guard.Tick();
                check(!m.Spend("refuse", m.True + 120) && m.Warnings.Count == 1 && m.Saved == text,
                    "invalid clock data is preserved and disables grants with one warning");
            }
            m.Saved = valid;
            check(!m.Spend("refuse", m.True + 120), "a storage refusal remains until deletion");
            m.Saved = null;
            m.Guard.Tick();
            m.Wait(31);
            check(m.Spend("reset", m.True + 120), "a deleted clock starts a new window");
            m.WriteFailure = true;
            m.Wait(30);
            m.Guard.Tick();
            check(!m.Guard.TryUse("failed-save", m.True + 120, m.Wall) && m.Warnings.Count == 2,
                "a failed periodic save contains the error and refuses subsequent grants");

            var security = AgentState.TerminalStateFileSecurity();
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
            Func<FileAttributes, bool> safe = attrs => TerminalClockFile.Accepts(attrs,
                new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0));
            check(safe(FileAttributes.Normal) && !safe(FileAttributes.ReparsePoint),
                "the machine clock must be a regular file");
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));
            check(!safe(FileAttributes.Normal), "a clock with a non-machine owner is refused");

            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "mp-clock-" + Guid.NewGuid().ToString("N")));
            var path = Path.Combine(root.FullName, "terminal-clock.json");
            var links = new List<string>();
            try
            {
                var file = new TerminalClockFile(root.FullName, testDirectory: true);
                check(file.Read() == null, "an absent clock is distinct from a storage error");
                m = new Machine();
                m.Restart(file: file);
                m.Wait(30);
                m.Guard.Tick();
                m.Restart(file: file);
                m.Wait(31);
                check(m.Spend("disk", m.True + 120) && File.GetAccessControl(path).AreAccessRulesProtected
                    && Directory.GetFiles(root.FullName).Length == 1,
                    "a protected clock round-trips through create, replacement and reload");
                File.WriteAllText(path + ".tmp.partial", "{");
                m.Wall += Year;
                m.Restart(file: file);
                check(m.Guard.WouldRefuse("boundary", m.True + 150) && !m.Guard.WouldRefuse("later", m.True + 151),
                    "a partial staging file leaves the committed estimate authoritative");
                m.Wait(31);
                m.Wall = m.True;
                var acl = File.GetAccessControl(path);
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                    FileSystemRights.Read, AccessControlType.Allow));
                File.SetAccessControl(path, acl);
                check(!m.Spend("wide", m.True + 120) && m.Warnings.Count == 1,
                    "an expanded clock ACL is refused on a running guard");
                File.Delete(path);
                m.Guard.Tick();
                File.WriteAllText(path, "invalid");
                m.Restart(file: file);
                check(!m.Spend("garbage", m.True + 120) && File.ReadAllText(path) == "invalid" && m.Warnings.Count == 2,
                    "unreadable clock data survives a restart unchanged");
                File.Delete(path);
                var target = root.CreateSubdirectory("target");
                LanDeployLowTests.Junction(path, target.FullName, links);
                m.Restart(file: file);
                check(!m.Spend("link", m.True + 120) && m.Warnings.Count == 3 && target.GetFileSystemInfos().Length == 0,
                    "a clock junction is refused without writing to its target");
                m.Restart(file: new TerminalClockFile(path, testDirectory: true));
                check(!m.Spend("parent", m.True + 120) && m.Warnings.Count == 4 && target.GetFileSystemInfos().Length == 0,
                    "a redirected clock directory is refused before creating a file");
            }
            finally
            {
                foreach (var link in links) Directory.Delete(link, false);
                root.Delete(true);
            }
        }
    }
}
