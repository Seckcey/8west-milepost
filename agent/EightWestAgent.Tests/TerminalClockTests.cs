using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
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
            internal int Reads, Writes, Attempts;
            internal bool ReadFailure, WriteFailure;
            internal readonly List<string> Warnings = new List<string>();
            internal TerminalGrantReplayGuard Guard;
            internal TerminalClockState Snapshot => new JavaScriptSerializer().Deserialize<TerminalClockState>(Saved);

            public string Read()
            {
                Reads++;
                if (ReadFailure) throw new IOException();
                return Saved;
            }
            public bool IsMissing() => Saved == null;
            public void Write(string value, bool replace)
            {
                Attempts++;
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
            ClockSourceTests(check);
            FileTests(check);
            SaveRetryTests(check);
            EstimateWarningTests(check);
            StepTests(check);
            ForwardJumpTests(check);
            OfflineClockExcursions(check);
            HistoryLimitTests(check);
            RecoveryTests(check);
            TimeServiceStepTests(check);
            RebootWithEarlierHardwareClock(check);
            ServiceResumeTests(check);
            ForwardJumpSequences(check, keepHistory: false);
            ForwardJumpSequences(check, keepHistory: true);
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

        private static void ForwardJumpTests(Action<bool, string> check)
        {
            foreach (var during in new[] { "tick", "stop", "resume" })
            {
                var m = Running();
                m.Wall += 20;
                m.Guard.Tick();
                m.Wait(10);
                var projected = m.Wall;
                var held = m.True + 120;
                m.Wall = m.True + Year;
                if (during == "stop") m.Restart();
                else if (during == "resume") m.Guard.Resume();
                else m.Guard.Tick();
                m.Wait(20);
                m.Wall = m.True;
                m.Guard.Prune();
                check(m.Snapshot.closed.Any(s => s.to == projected)
                    && m.Snapshot.closed.Any(s => s.from == projected - 20 + Year && s.to == m.True + Year),
                    "a year step records two projected intervals across " + during);
                m.Wait(during == "tick" ? 30 : 46);
                check(!m.Spend("boundary", m.True + 120), "the last covered expiry is inclusive across " + during);
                m.Wait(1);
                check(!m.Spend("held", held) && m.Spend("fresh", m.True + 120),
                    "a fresh grant opens after the local window across " + during);
            }

            foreach (var jump in new[] { 150, 151 })
            {
                var m = Running();
                m.Wall += 20;
                m.Guard.Tick();
                m.Wait(30);
                m.Wall += jump;
                m.Guard.Tick();
                check(m.Snapshot.closed.Count == (jump == 150 ? 0 : 1) && m.Snapshot.open.to == m.Wall,
                    "the projected window includes exactly 150 seconds, jump=" + jump);
            }

            var chain = Running();
            var first = chain.True + 20;
            foreach (var days in new[] { 0, 1, 10, 50, 365 })
            {
                chain.Wall = first + days * 86400;
                chain.Guard.Tick();
                chain.Wall = chain.True;
                chain.Guard.Tick();
            }
            check(chain.Guard.WouldRefuse("earlier", first + 150)
                && !chain.Guard.WouldRefuse("between", first + 151),
                "the local interval ends at the projected reading plus one grant window");
            chain.Restart();
            chain.Wait(67);
            check(chain.Spend("between", chain.True + 120)
                && !chain.Guard.WouldRefuse("before", first + 86400 - 1)
                && chain.Guard.WouldRefuse("later", first + 86400),
                "separate days retain both windows and the time between them after restart");

            var stale = AfterOfflineBoot(3600);
            var expiry = stale.True + 120;
            stale.Wait(30);
            stale.Wall += Year;
            stale.Guard.Tick();
            stale.Wait(110);
            stale.Wall = expiry - 20;
            check(!stale.Spend("held", expiry), "the first interval covers a withheld grant with a stale estimate");
            stale.Wall = stale.True;
            stale.Wait(31);
            check(stale.Spend("fresh", stale.True + 120), "a corrected clock accepts the next local window");
        }

        private static void OfflineClockExcursions(Action<bool, string> check)
        {
            const int offline = 12 * 3600;
            var m = AfterOfflineBoot(offline);
            var expiry = m.True + 120;
            m.Wait(151);
            m.Guard.Tick();
            var baseline = m.True - offline;
            var covered = true;
            for (int i = 1; i <= 132; i++)
            {
                m.Wall = baseline + i * 300;
                m.Guard.Tick();
                covered &= m.Guard.WouldRefuse("held", expiry);
            }
            m.Wall = baseline;
            m.Guard.Tick();
            for (int i = 0; i <= 151; i++)
            {
                covered &= m.Guard.WouldRefuse("held", expiry);
                m.Wait(1);
            }
            m.Guard.Tick();
            var restarted = new Machine { True = m.True, Wall = m.Wall, Tick = m.Tick, Identity = m.Identity, Saved = m.Saved };
            restarted.Restart();
            m.Wall = restarted.Wall = expiry - 60;
            check(covered, "a 12-hour offline period retains expiry through 132 excursions");
            check(!m.Spend("held", expiry), "the 12-hour record refuses the withheld grant after correction");
            check(!restarted.Spend("held", expiry) && restarted.Warnings.Count == 0,
                "the 12-hour record retains the withheld grant across restart");
        }

        private static void HistoryLimitTests(Action<bool, string> check)
        {
            for (int count = 1; count <= 16; count++)
            {
                var m = Running();
                var first = m.True + 86400;
                for (int i = 0; i < count; i++)
                {
                    m.Wall = first + i * 86400;
                    m.Guard.Tick();
                }
                m.Wall = m.True;
                m.Guard.Tick();
                m.Wait(30);
                check(!m.Spend("boundary", m.True + 120), "the forward window covers the boundary after " + count + " jumps");
                m.Wait(1);
                check(m.Spend("local", m.True + 120), "a corrected clock accepts a fresh grant after " + count + " jumps");
                m.Restart();
                check(m.Warnings.Count == 0 && m.Saved.Length <= 4096 && m.Snapshot.closed.Count == count
                    && Enumerable.Range(0, count).All(i =>
                        m.Guard.WouldRefuse("covered", first + i * 86400 + 150)
                        && !m.Guard.WouldRefuse("between", first + i * 86400 + 151)),
                    "the clock preserves " + count + " separate intervals after restart");
            }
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
            var offsets = new[] { 7000, 1000, 5000, 10000, 1400 }
                .Concat(Enumerable.Range(11, 12).Select(i => i * 1000)).ToArray();
            foreach (var offset in offsets)
            {
                spans.Wall += offset;
                spans.Guard.Prune();
                spans.Wall = spans.True;
                spans.Guard.Prune();
            }
            check(spans.Snapshot.closed.Count == 16 && spans.Snapshot.closed.Any(s => s.from == spans.True + 1000
                && s.to == spans.True + 1400) && offsets.All(offset => Enumerable.Range(0, 151)
                    .All(i => spans.Guard.WouldRefuse("probe", spans.True + offset + i)))
                && spans.Guard.WouldRefuse("probe", spans.True + 1200)
                && !spans.Guard.WouldRefuse("probe", spans.True + 2000),
                "seventeen spans merge the nearest pair while preserving every covered expiry");
            spans.Wait(offsets.Max() + 150);
            spans.Guard.Tick();
            check(spans.Snapshot.closed.Count == 0, "adoption retires spans through their padded endpoints");

            var ahead = Running();
            ahead.Wall += Year;
            ahead.Restart();
            check(ahead.Snapshot.est == ahead.True && ahead.Snapshot.open.from == ahead.Wall
                && ahead.Guard.WouldRefuse("boundary", ahead.True + 186)
                && !ahead.Guard.WouldRefuse("past", ahead.True + 187),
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
            check(initial.Warnings.Count == 1 && initial.Warnings[0].Contains("8 West IT support"),
                "an initial estimate ahead of the corrected clock explains how to reset the record");

            var slow = new Machine { Wall = Start - 120 };
            slow.Restart();
            slow.Wait(180);
            check(slow.True > Start + 120 && slow.Spend("held", Start + 120),
                "a consistently slow initial clock and estimate share the same local grant window");
        }

        private static Machine AfterOfflineBoot(int seconds)
        {
            var m = Running();
            m.Wait(seconds, counts: false);
            m.Tick = 10;
            m.Identity = OtherBoot;
            m.Restart();
            return m;
        }

        private static void TimeServiceStepTests(Action<bool, string> check)
        {
            foreach (var stale in new[] { false, true })
            {
                var m = stale ? AfterOfflineBoot(3600) : Running();
                var expiry = m.True + 120;
                for (int i = 0; i < 5; i++) { m.Wait(30); m.Guard.Tick(); }
                m.Wall -= 74;
                check(!m.Spend("held", expiry), "a 74-second time service step preserves expiry with "
                    + (stale ? "a stale estimate" : "a current estimate"));
            }
        }

        private static void RebootWithEarlierHardwareClock(Action<bool, string> check)
        {
            var m = new Machine { Wall = Start - 2 };
            m.Restart();
            m.Wait(180);
            m.Guard.Tick();
            m.Wall = m.True;
            m.Wait(30);
            var expiry = m.True + 120;
            m.Wait(180, counts: false);
            m.Wall = expiry - 74;
            m.Identity = OtherBoot;
            m.Tick = 1;
            m.Restart();
            check(!m.Spend("held", expiry), "a new boot with a 30-second-old save and earlier hardware time covers the last grant");

            m = Running();
            m.WriteFailure = true;
            m.Wait(35);
            expiry = m.True + 150;
            check(m.Spend("last", expiry), "a grant can be spent at the end of the save retry margin");
            m.WriteFailure = false;
            m.Wait(180, counts: false);
            m.Wall = expiry - 74;
            m.Identity = OtherBoot;
            m.Tick = 1;
            m.Restart();
            check(!m.Spend("last", expiry), "a 35-second-old save covers the last spend after a new boot");
        }

        private static void ServiceResumeTests(Action<bool, string> check)
        {
            var service = typeof(TerminalManager).Assembly.GetType("EightWest.Agent.AgentService", true);
            var onPower = service.GetMethod("OnPowerEvent", BindingFlags.Instance | BindingFlags.NonPublic);
            var status = onPower.GetParameters()[0].ParameterType;
            foreach (var reason in new[] { "ResumeAutomatic", "ResumeSuspend", "ResumeCritical" })
            {
                var m = Running();
                using (var instance = (IDisposable)Activator.CreateInstance(service, BindingFlags.Instance | BindingFlags.NonPublic,
                    null, new object[] { m.Guard }, null))
                {
                    bool Notify(string name) => (bool)onPower.Invoke(instance, new[] { Enum.Parse(status, name) });
                    check((bool)service.GetProperty("CanHandlePowerEvent").GetValue(instance)
                        && Notify("PowerStatusChange") && m.Spend("before", m.True + 120),
                        "an ordinary power update preserves the terminal clock");
                    var expiry = m.True + 120;
                    Notify("Suspend");
                    m.Wait(300, counts: false);
                    m.Wall -= 300;
                    check(Notify(reason) && !m.Spend("held", expiry) && m.Reads == 1,
                        "the service applies the startup window on " + reason);
                    m.Wait(67);
                    if (reason == "ResumeAutomatic") Notify("ResumeSuspend");
                    check(m.Spend("after", m.Wall + 120), "one wake applies one window for " + reason);
                }
            }
        }

        private static void InterleavedSequences(Action<bool, string> check, bool countSleep)
        {
            int gradual = 0, stopped = 0, rebooted = 0, resumed = 0;
            for (int seed = 0; seed < 24; seed++)
            {
                var random = new Random(731 + seed);
                var m = AfterOfflineBoot(random.Next(1800, 7201));
                m.Wait(60);
                m.Guard.Tick();
                var expiry = m.True + 120;
                var interval = seed % 2 == 0 ? 30 : random.Next(5, 16);
                for (var second = 1; second <= 121; second++)
                {
                    m.Wait(1);
                    if (second % interval == 0)
                    {
                        m.Wall -= interval == 30 ? 5 : random.Next(2, 6);
                        m.Guard.Prune();
                    }
                    if (second % 30 == 0) m.Guard.Tick();
                }
                if (m.Spend("gradual", expiry)) gradual++;
                m.Restart();
                if (m.Spend("after-step", expiry)) gradual++;

                m = AfterOfflineBoot(random.Next(1800, 7201));
                m.Wait(random.Next(1, 61));
                m.Guard.Tick();
                m.Wait(random.Next(80, 121));
                expiry = m.True + 120;
                m.Wait(random.Next(150, 211));
                m.Restart();
                m.Wall = expiry - random.Next(1, 151);
                if (m.Spend("stopped", expiry)) stopped++;
                m.Restart();
                if (m.Spend("again", expiry)) stopped++;

                var lag = random.Next(1, 16);
                m = new Machine { Wall = Start - lag };
                m.Restart();
                m.Wait(180);
                m.Guard.Tick();
                m.Wall = m.True;
                m.Wait(30);
                expiry = m.True + 120;
                m.Wait(random.Next(150, 361), countSleep);
                m.Identity = OtherBoot;
                m.Tick = 1;
                m.Wall = expiry - random.Next(1, 151);
                m.Restart();
                if (m.Spend("rebooted", expiry)) rebooted++;

                m = seed % 2 == 0 ? Running() : AfterOfflineBoot(3600);
                expiry = m.True + 120;
                var beforeSleep = m.Wall;
                m.Wait(random.Next(150, 361), countSleep);
                m.Wall = beforeSleep;
                m.Guard.Resume();
                if (m.Spend("resumed", expiry)) resumed++;
            }
            check(gradual == 0, "24 seeds of small adjustments between opens and ticks, accepted=" + gradual);
            check(stopped == 0, "24 seeds of same-boot stops and restarts around a correction, accepted=" + stopped);
            check(rebooted == 0, "24 seeds of power loss with earlier hardware time, accepted=" + rebooted);
            check(resumed == 0, "24 seeds of resume with earlier hardware time, accepted=" + resumed);
        }

        private static void ForwardJumpSequences(Action<bool, string> check, bool keepHistory)
        {
            int corrections = 0, heldAccepted = 0, merged = 0, unexpected = 0, uncovered = 0;
            for (var seed = 731; seed < 755; seed++)
            {
                var random = new Random(seed);
                Machine m = null;
                ExpectedWindows windows = null;
                for (var trial = 0; trial < 3; trial++)
                {
                    if (!keepHistory || trial == 0)
                    {
                        m = Running();
                        windows = new ExpectedWindows();
                    }
                    var held = m.True + 120;
                    var near = random.Next(6, 31);
                    m.Wall += near;
                    m.Guard.Prune();
                    windows.Observe(m);
                    m.Wait(random.Next(1, 15));
                    var through = m.Wall + 150;
                    var days = random.Next(1, 4);
                    var count = random.Next(5, 10);
                    var intervals = new List<(long First, long Last)>();
                    for (var jump = 0; jump < count; jump++)
                    {
                        m.Wall = m.True + (jump == count - 1 ? Year : days * 86400L);
                        days += random.Next(4, 32);
                        var start = m.Wall;
                        var restart = jump == count - 1 && trial != 0;
                        if (restart && trial == 1) m.Restart();
                        else if (restart) m.Guard.Resume();
                        else if (jump % 2 == 0) m.Guard.Tick();
                        else m.Guard.Prune();
                        windows.Observe(m, restart);
                        through = Math.Max(through, m.True + (restart ? 186 : 150));
                        m.Wait(random.Next(1, 6));
                        intervals.Add((start, m.Wall + 150));
                    }
                    m.Wall = m.True;
                    m.Guard.Prune();
                    windows.Observe(m);
                    corrections++;
                    if (m.Spend("held" + trial, held)) heldAccepted++;
                    var lifetime = seed % 2 == 0 ? 105 : 120;
                    m.Wait((int)(through + 1 - lifetime - m.True));
                    var covered = windows.Covers(m.True + lifetime);
                    if (covered) merged++;
                    if (m.Spend("fresh" + trial, m.True + lifetime) == covered) unexpected++;
                    if (intervals.Any(i => !m.Guard.WouldRefuse("first", i.First)
                        || !m.Guard.WouldRefuse("last", i.Last))) uncovered++;
                    m.Wait(180);
                    m.Guard.Tick();
                }
            }
            check(corrections == 72 && heldAccepted == 0 && uncovered == 0,
                "24 seeds of consecutive day and year jumps, accepted=" + heldAccepted + ", uncovered=" + uncovered);
            check((keepHistory ? merged > 0 && merged < corrections : merged == 0) && unexpected == 0,
                "fresh grants after " + corrections + " corrections, covered by merges=" + merged + ", unexpected=" + unexpected);
        }

        // Model wall offsets against simulated true time, independent of the saved clock.
        private sealed class ExpectedWindows
        {
            private readonly List<(long Start, long End)> _closed = new List<(long, long)>();
            private long? _start;
            private long _peakOffset;
            internal int Paused;

            internal void Observe(Machine m, bool restart = false)
            {
                var reference = m.True - Paused;
                var offset = m.Wall - reference;
                if (_start.HasValue && (restart || offset < _peakOffset - 5 || offset > _peakOffset + 150))
                {
                    _closed.Add((_start.Value, reference + _peakOffset + 150));
                    _start = null;
                    if (_closed.Count > 16) _closed.RemoveAll(w => w.End <= reference);
                    if (_closed.Count > 16)
                    {
                        var ordered = _closed.OrderBy(w => w.Start).ToArray();
                        var pair = ordered.Zip(ordered.Skip(1), (a, b) => (Left: a, Right: b))
                            .OrderBy(p => p.Right.Start - p.Left.End).First();
                        _closed.Remove(pair.Left);
                        _closed.Remove(pair.Right);
                        _closed.Add((pair.Left.Start, Math.Max(pair.Left.End, pair.Right.End)));
                    }
                }
                if (_start.HasValue) _peakOffset = Math.Max(_peakOffset, offset);
                else if (offset > 5) { _start = m.Wall; _peakOffset = offset; }
            }

            internal bool Covers(long expiry) => _closed.Any(w => w.Start <= expiry && expiry <= w.End);
        }

        private static void SequenceTests(Action<bool, string> check, bool countSleep)
        {
            InterleavedSequences(check, countSleep);
            var offsets = new long[] { -3600, -150, -30, -15, 0, 15, 35, 90, Year };
            var expiredCases = 0;
            var freshCases = 0;
            var expiredAccepted = 0;
            var freshRefused = 0;
            for (int seed = 731; seed < 755; seed++)
            {
                var random = new Random(seed);
                for (var trial = 0; trial < (seed == 731 ? 128 : 8); trial++)
                    RunTrial(random, trial, seed != 731);
            }

            void RunTrial(Random random, int trial, bool mixed)
            {
                var m = Running();
                var windows = new ExpectedWindows();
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
                        var slept = random.Next(30, 91);
                        m.Wait(slept, countSleep);
                        if (!countSleep) { lastForward = m.True; windows.Paused += slept; }
                        if (mixed) { m.Guard.Resume(); started = m.True; }
                        else m.Guard.Prune();
                        windows.Observe(m, restart: mixed);
                    }
                    m.Wait(step > 10 ? 30 : random.Next(10, 31));
                    if (step == restartAt)
                    {
                        if (trial % 3 != 0) m.Guard.Tick();
                        if (trial % 3 == 1) { m.Identity = OtherBoot; m.Tick = 1; }
                        m.Restart();
                        windows.Observe(m, restart: true);
                        started = m.True;
                    }
                    var previous = m.Wall;
                    if (step < 9) m.Wall = mixed && step % 3 != 0 ? previous + random.Next(-5, 6)
                        : m.True + offsets[random.Next(offsets.Length)];
                    if (step == 9) m.Wall = expiry - random.Next(1, 151);
                    if (step == 10) m.Wall = m.True + 15 * random.Next(-1, 2);
                    if (m.Wall > previous + 5) lastForward = m.True;
                    windows.Observe(m);
                    if (mixed && step % 3 != 0 && step != restartAt - 1) m.Guard.Prune();
                    else m.Guard.Tick();
                    if (m.True > expiry && m.Wall < expiry && expiry <= m.Wall + 150)
                    {
                        expiredCases++;
                        if (m.Spend("held", expiry)) expiredAccepted++;
                    }
                    if (Math.Abs(m.Wall - m.True) <= 15 && m.True - started >= 150
                        && m.True - lastForward >= 150 && !windows.Covers(m.True + 105))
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
                m.Wait(36);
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
            m.Wait(36);
            check(!m.Spend("first", m.True + 120), "the startup window includes the save interval, retry margin and rounding");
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

        private static void ClockSourceTests(Action<bool, string> check)
        {
            var m = new Machine();
            var samples = "";
            object gate = null;
            long Sample(string source, long value)
            {
                samples += System.Threading.Monitor.IsEntered(gate) ? source : "?";
                return value;
            }
            var guard = new TerminalGrantReplayGuard(() => Sample("T", m.Tick), warn: m.Warnings.Add);
            gate = typeof(TerminalGrantReplayGuard).GetField("_gate", BindingFlags.Instance | BindingFlags.NonPublic)
                .GetValue(guard);
            guard.Start(m, () => Sample("W", m.Wall), () => Boot);
            guard.Tick();
            guard.Resume();
            m.Wait(180);
            guard.Prune();
            guard.WouldRefuse("sample", m.True + 120);
            check(guard.TryUse("sample", m.True + 120, m.Wall + Year) && m.Snapshot.open == null
                && samples == "TWTWTWTWTWTW", "all six clock samples pair tick and wall under the guard lock");

            var unavailable = new Machine();
            var failed = new TerminalGrantReplayGuard(() => throw new EntryPointNotFoundException(), warn: unavailable.Warnings.Add);
            failed.Start(unavailable, () => unavailable.Wall, () => Boot);
            unavailable.Wait(300);
            failed.Tick();
            check(unavailable.Writes == 0 && unavailable.Warnings.Count == 1
                && failed.WouldRefuse("sample", unavailable.True + 120)
                && !failed.TryUse("sample", unavailable.True + 120, unavailable.Wall),
                "an unavailable elapsed source at startup refuses grants without writing a clock");

            var active = new Machine();
            var online = true;
            var elapsed = new TerminalGrantReplayGuard(() => online ? active.Tick : throw new IOException(),
                warn: active.Warnings.Add);
            elapsed.Start(active, () => active.Wall, () => Boot);
            active.Wait(180);
            elapsed.Tick();
            online = false;
            check(!elapsed.TryUse("pending", active.True + 120, active.Wall) && active.Warnings.Count == 1,
                "a failed elapsed reading refuses the current request");
            online = true;
            active.Wait(1);
            check(elapsed.TryUse("pending", active.True + 120, active.Wall) && active.Snapshot.tick == active.Tick,
                "the next reading uses the same elapsed source");
            var held = active.Wall + 120;
            active.Wait(300, counts: false);
            active.Wall -= 300;
            online = false;
            elapsed.Resume();
            online = true;
            check(!elapsed.TryUse("resume", held, active.Wall), "the first paired reading after resume applies the start window");
        }

        private static void EstimateWarningTests(Action<bool, string> check)
        {
            var m = Running();
            m.Wall += 180;
            m.Guard.Tick();
            m.Wait(600);
            m.Guard.Tick();
            check(m.Warnings.Count == 0, "stable adopted time needs no warning");
            m.Wall = m.True;
            m.Guard.Tick();
            check(m.Warnings.Count == 1 && m.Warnings[0].Contains("estimate")
                && m.Warnings[0].Contains("Set the clock right, then ask 8 West IT support to reset the terminal clock record.")
                && !m.Spend("early", m.True + 120), "a corrected clock behind the adopted estimate warns once");
            m.Wait(3599);
            check(!m.Spend("before", m.True + 120) && m.Warnings.Count == 1,
                "repeated estimate refusals are quiet within an hour");
            m.Wait(1);
            m.Guard.Tick();
            check(m.Warnings.Count == 1 && !m.Spend("later", m.True + 120) && m.Warnings.Count == 2,
                "a continuing estimate refusal can warn once after an hour");
            m.Restart();
            check(m.Warnings.Count == 3, "a retained adopted estimate explains the refusal after restart");
        }

        private static void SaveRetryTests(Action<bool, string> check)
        {
            var opening = new Machine { ReadFailure = true };
            opening.Restart();
            opening.ReadFailure = false;
            opening.Guard.Tick();
            opening.Wait(67);
            check(opening.Spend("retry", opening.True + 120) && opening.Reads == 2,
                "a transient startup read can finish on the next tick");
            var m = Running();
            m.ReadFailure = true;
            var writes = m.Writes;
            m.Wait(2);
            check(m.Spend("one", m.True + 120) && m.Spend("two", m.True + 120)
                && m.Writes == writes + 2 && m.Snapshot.tick == m.Tick && m.Reads == 1,
                "each spend checkpoints the clock without reloading it");
            m.WriteFailure = true;
            m.Wait(1);
            check(m.Spend("three", m.True + 120) && !m.Spend("three", m.True + 120),
                "a recent save permits a spend and retains its nonce during a write retry");
            var attempts = m.Attempts;
            m.Guard.Prune();
            check(m.Attempts > attempts, "an open retries a pending save");
            attempts = m.Attempts;
            m.Wait(29);
            m.Guard.Tick();
            check(m.Attempts > attempts && m.Spend("four", m.True + 120),
                "the periodic tick retries within the save margin");
            m.Wait(5);
            check(m.Spend("five", m.True + 120), "the last second of the save margin remains usable");
            m.Wait(1);
            check(!m.Spend("six", m.True + 120) && m.Warnings.Count == 1,
                "a save older than the margin refuses new grants and warns once");
            m.WriteFailure = false;
            check(m.Spend("six", m.True + 120) && m.Reads == 1 && m.Snapshot.tick == m.Tick,
                "a successful open retry restores grants from memory");
            m.WriteFailure = true;
            m.Wait(36);
            m.Guard.Tick();
            check(m.Guard.WouldRefuse("seven", m.True + 120), "a delayed periodic save pauses grants");
            m.WriteFailure = false;
            m.Guard.Tick();
            check(m.Spend("seven", m.True + 120) && m.Reads == 1, "a successful tick restores grants");
        }

        private static void FileTests(Action<bool, string> check)
        {
            var m = new Machine();
            m.Restart();
            var valid = m.Saved;
            var earlier = new Machine { Saved = "{\"closed\":[],\"boot\":null,\"open\":null,\"tick\":1,\"est\":1800000000}" };
            earlier.Restart();
            check(earlier.Warnings.Count == 0 && earlier.Snapshot.est == Start,
                "a clock in a different field order without optional metadata is readable");
            var extended = new Machine { Saved = " { \"extra\":42, " + valid.Substring(1) + " " };
            extended.Restart();
            extended.Wait(67);
            check(extended.Spend("future", extended.True + 120) && extended.Warnings.Count == 0,
                "clock fields tolerate whitespace and additional metadata");
            foreach (var text in new[] { "", "{", "{}", "null", valid.Replace("1800000000", "-1"),
                valid.Replace("1800000000", "1.5"), valid.Replace(Boot, "x"),
                valid.Replace("1800000000", "\"1800000000\""), valid.Replace("\"tick\"", "\"other\""),
                valid.Replace("\"boot\"", "\"unknown\""), valid.Replace("\"open\"", "\"other\""),
                valid.Replace("[]", "[null]"), valid.Replace("[]", "[{\"from\":2,\"to\":1}]"),
                valid.Replace("[]", "[" + string.Join(",", Enumerable.Repeat("{\"from\":1,\"to\":2}", 17)) + "]") })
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
            m.Wait(67);
            check(m.Spend("reset", m.True + 120), "a deleted clock starts a new window");
            m.WriteFailure = true;
            m.Wait(36);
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
            const string directory = "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
            check(TerminalClockFile.AcceptsDirectory(new RawSecurityDescriptor(directory))
                && !TerminalClockFile.AcceptsDirectory(new RawSecurityDescriptor(directory + "(A;;FW;;;BU)"))
                && !TerminalClockFile.AcceptsDirectory(new RawSecurityDescriptor(directory.Replace("O:SY", "O:BU")))
                && !TerminalClockFile.AcceptsDirectory(new RawSecurityDescriptor(directory.Replace("D:P", "D:"))),
                "clock directories require the protected machine owner and access rules");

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
                m.Wait(67);
                check(m.Spend("disk", m.True + 120) && File.GetAccessControl(path).AreAccessRulesProtected
                    && Directory.GetFiles(root.FullName).Length == 1,
                    "a protected clock round-trips through create, replacement and reload");
                using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    m.Wait(30);
                    m.Guard.Tick();
                    check(m.Spend("recent", m.True + 120), "a held file permits grants during the save margin");
                    m.Wait(6);
                    check(!m.Spend("delayed", m.True + 120), "a held file pauses grants after the save margin");
                }
                check(m.Spend("delayed", m.True + 120) && m.Warnings.Count == 1 && Directory.GetFiles(root.FullName).Length == 1,
                    "releasing the clock allows a replacement on the next open");
                m.Warnings.Clear();
                File.WriteAllText(path + ".tmp.partial", "{");
                m.Wall += Year;
                m.Restart(file: file);
                check(m.Guard.WouldRefuse("boundary", m.True + 186) && !m.Guard.WouldRefuse("later", m.True + 187),
                    "a partial staging file leaves the committed estimate authoritative");
                m.Wait(31);
                m.Wall = m.True;
                var acl = File.GetAccessControl(path);
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                    FileSystemRights.Read, AccessControlType.Allow));
                File.SetAccessControl(path, acl);
                m.Restart(file: file);
                check(!m.Spend("wide", m.True + 120) && m.Warnings.Count == 1,
                    "an expanded clock ACL is refused on startup");
                acl.RemoveAccessRuleAll(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                    FileSystemRights.Read, AccessControlType.Allow));
                File.SetAccessControl(path, acl);
                m.Wait(180);
                check(!m.Spend("recheck", m.True + 120) && m.Warnings.Single().Contains("administrator"),
                    "a startup permission refusal persists until removal and explains recovery once");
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
