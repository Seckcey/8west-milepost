using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using EightWest.Desktop;
using EightWest.FronteraLocal;

// "Pause new Frontera sessions": what is kept, what a failed or slow disk does, and which press of the button wins.
internal static class FronteraPauseTests
{
    private static int _checks;

    private sealed class Disk : IFronteraPauseStore
    {
        internal byte[] Content;
        internal bool Broken, Unreadable;
        internal int Writes;
        internal ManualResetEventSlim Reached, Go;

        public byte[] Read() => Unreadable ? throw new IOException() : Content;
        public void Write(byte[] content)
        {
            var go = Go;
            if (go != null) { Go = null; Reached.Set(); go.Wait(); }
            Writes++;
            if (Broken) throw new IOException();
            Content = content;
        }
        internal FronteraPauseState Kept => FronteraPauseSetting.TryDecode(Content, out var paused, out var revision) ? new FronteraPauseState(paused, revision, true) : null;
    }

    internal static int Run()
    {
        _checks = 0;
        Choices();
        Slow();
        Contents();
        OnDisk();
        Messages();
        Companion();
        Words();
        Stopping();
        return _checks;
    }

    // The service stops while the pause station waits for somebody. Stopping is what closes the pipe, and that comes last.
    private static void Stopping()
    {
        using (var shutdown = new CancellationTokenSource())
        {
            var connected = new TaskCompletionSource<bool>();
            shutdown.Token.Register(() => connected.TrySetException(new ObjectDisposedException("pipe")));
            var waiting = FronteraPauseStation.WaitAsync(connected.Task, () => true, new FronteraWake(), shutdown.Token);
            var stopped = Task.Factory.StartNew(shutdown.Cancel, TaskCreationOptions.LongRunning);
            Check(stopped.Wait(5000) && waiting.Wait(5000) && waiting.Result && connected.Task.IsFaulted, "stopping returns and closes the pipe");
        }
        var wake = new FronteraWake();
        var gone = FronteraPauseStation.WaitAsync(new TaskCompletionSource<bool>().Task, () => false, wake, CancellationToken.None);
        wake.Signal();
        Check(gone.Wait(5000) && !gone.Result, "a pipe for somebody who has left is given up");
        Check(FronteraPauseStation.WaitAsync(Task.CompletedTask, () => false, new FronteraWake(), CancellationToken.None).Result, "somebody who connected is served");
    }

    private static bool Is(FronteraPauseState state, bool paused, long revision, bool saved = true)
        => state != null && state.Paused == paused && state.Revision == revision && state.Saved == saved;

    private static void Choices()
    {
        var disk = new Disk();
        var told = 0;
        FronteraPauseSetting setting = null;
        var heard = false;
        setting = new FronteraPauseSetting(disk, () => { told++; heard = setting.Paused; });
        Check(Is(setting.Read(), false, 0) && disk.Writes == 0, "a new computer is available, and nothing is written for that");
        Check(Is(setting.Pause(), true, 1) && told == 1 && heard && Is(disk.Kept, true, 1), "a pause counts, is told and is kept");
        Check(new FronteraPauseSetting(disk, null).Paused, "also after a restart");
        Check(Is(setting.Pause(), true, 2), "pausing again is a newer pause");
        Check(Is(setting.Resume(1), true, 2) && told == 2, "a resume for an older pause changes nothing");
        Check(Is(setting.Resume(2), false, 3) && told == 3 && !heard && Is(disk.Kept, false, 3), "a resume for this one does");
        Check(Is(setting.Resume(3), false, 3) && told == 3, "there is nothing to resume twice");
        Check(Is(new FronteraPauseSetting(disk, null).Read(), false, 3), "and that is kept too");

        disk.Broken = true;
        Check(Is(setting.Pause(), true, 4, saved: false) && setting.Paused, "a pause counts although the disk refuses it, and says so");
        Check(Is(setting.Resume(4), true, 4, saved: false), "a resume that cannot be kept does not count");
        disk.Broken = false;
        Check(Is(setting.Resume(4), false, 5) && Is(disk.Kept, false, 5), "until it can");
        Check(Is(setting.Pause(), true, 6), "and the next pause is kept");

        Check(new FronteraPauseSetting(new Disk(), () => throw new InvalidOperationException()).Pause().Paused, "whoever is told cannot break it");
        foreach (var lost in new[] { new Disk { Unreadable = true }, new Disk { Content = new byte[0] }, new Disk { Content = Encoding.ASCII.GetBytes("FRONTERA-PAUSE-1 0") } })
        {
            var unsure = new FronteraPauseSetting(lost, null);
            Check(Is(unsure.Read(), true, 0, saved: false), "an answer that cannot be read is a pause");
            lost.Unreadable = false;
            Check(Is(unsure.Resume(0), false, 1) && Is(lost.Kept, false, 1), "that somebody can end");
        }
    }

    // The disk takes its time. A pause never waits for it, and the newest press wins.
    private static void Slow()
    {
        for (var round = 0; round < 40; round++)
        {
            var disk = new Disk();
            var setting = new FronteraPauseSetting(disk, null);
            setting.Pause();
            var reached = disk.Reached = new ManualResetEventSlim();
            var go = disk.Go = new ManualResetEventSlim();
            var resuming = Task.Run(() => setting.Resume(1));
            Check(reached.Wait(5000), "a resume is being written");
            Check(setting.Paused, "and does not count yet");
            var pausing = Task.Run(() => setting.Pause());
            Check(SpinWait.SpinUntil(() => setting.Read().Revision == 2, 5000) && setting.Paused, "a new pause counts while the disk is busy");
            go.Set();
            Check(Task.WaitAll(new Task[] { resuming, pausing }, 5000), "both answers come");
            var now = setting.Read();
            Check(now.Paused && now.Saved && resuming.Result.Paused && Is(disk.Kept, true, now.Revision) && now.Revision > 2, "the pause wins, in memory and on the disk");
            Check(new FronteraPauseSetting(disk, null).Paused, "and after a restart");
        }
        var first = new Disk { Reached = new ManualResetEventSlim() };
        var go2 = first.Go = new ManualResetEventSlim();
        var told = new ManualResetEventSlim();
        var slow = new FronteraPauseSetting(first, told.Set);
        var waiting = Task.Run(() => slow.Pause());
        Check(told.Wait(5000) && first.Reached.Wait(5000) && slow.Paused && !slow.Read().Saved && !waiting.IsCompleted, "everybody is told before the disk is asked");
        go2.Set();
        Check(Is(waiting.Result, true, 1), "and the answer says when it is kept");
    }

    private static void Contents()
    {
        foreach (var good in new[] { (false, 0L), (true, 1L), (false, long.MaxValue) })
            Check(FronteraPauseSetting.TryDecode(FronteraPauseSetting.Encode(good.Item1, good.Item2), out var paused, out var revision) && paused == good.Item1 && revision == good.Item2, "what is written is read");
        foreach (var bad in new[] { "", "\n", "FRONTERA-PAUSE-1 0 1", "FRONTERA-PAUSE-1 0 1\n\n", "FRONTERA-PAUSE-1 2 1\n", "FRONTERA-PAUSE-1 0 -1\n", "FRONTERA-PAUSE-1 0 01\n", "FRONTERA-PAUSE-2 0 1\n",
            "FRONTERA-PAUSE-1  0 1\n", "FRONTERA-PAUSE-1 0 9223372036854775808\n", "FRONTERA-PAUSE-1 0 1 \n", "FRONTERA-PAUSE-1 0 1\r\n", new string('x', 500) })
            Check(!FronteraPauseSetting.TryDecode(Encoding.ASCII.GetBytes(bad), out _, out _), "nothing else is");
        Check(!FronteraPauseSetting.TryDecode(null, out _, out _), "nor nothing");
        var last = new FronteraPauseSetting(new Disk { Content = FronteraPauseSetting.Encode(true, long.MaxValue) }, null);
        Check(last.Resume(long.MaxValue).Paused && last.Pause().Paused, "the last number stays paused");
    }

    private static void OnDisk()
    {
        var directory = Path.Combine(Path.GetTempPath(), "frontera-pause-" + Guid.NewGuid().ToString("N"));
        try
        {
            var setting = new FronteraPauseSetting(new FronteraPauseFile(directory), null);
            Check(Is(setting.Read(), false, 0) && !Directory.Exists(directory), "a missing folder is a new computer");
            Check(Is(setting.Pause(), true, 1), "the file is made");
            File.WriteAllText(Path.Combine(directory, "frontera-pause.tmp.left"), "half");
            Check(new FronteraPauseSetting(new FronteraPauseFile(directory), null).Paused, "and read, whatever was left over");
            for (var revision = 1; revision < 60; revision += 2) Check(Is(setting.Resume(revision), false, revision + 1) && setting.Pause().Saved, "it is replaced many times");
            Check(Directory.GetFiles(directory).Length == 2, "without leaving anything");
            using (new FileStream(Path.Combine(directory, "frontera-pause"), FileMode.Open, FileAccess.Read, FileShare.Read))
                Check(setting.Resume(setting.Read().Revision).Paused && setting.Paused, "a file that somebody holds cannot be replaced, so the pause stays");
            Check(!setting.Resume(setting.Read().Revision).Paused, "and ends afterwards");
            File.WriteAllBytes(Path.Combine(directory, "frontera-pause"), new byte[5000]);
            Check(new FronteraPauseSetting(new FronteraPauseFile(directory), null).Paused, "a damaged file is a pause");
        }
        finally { if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true); }
    }

    private static void Messages()
    {
        var nonce = FronteraCompanionProtocol.NewNonce();
        Check(FronteraPauseProtocol.TryReadRequest(FronteraPauseProtocol.Status(nonce), out var ask) && ask.Kind == FronteraPauseRequestKind.Status && ask.Nonce == nonce, "a question");
        Check(FronteraPauseProtocol.TryReadRequest(FronteraPauseProtocol.Pause(nonce), out ask) && ask.Kind == FronteraPauseRequestKind.Pause, "a pause");
        Check(FronteraPauseProtocol.TryReadRequest(FronteraPauseProtocol.Resume(nonce, long.MaxValue), out ask) && ask.Kind == FronteraPauseRequestKind.Resume && ask.Seen == long.MaxValue, "a resume for one pause");
        foreach (var bad in new[] { null, "", "FRONTERA-PAUSE-CONTROL-1 STATUS", "FRONTERA-PAUSE-CONTROL-1 STATUS " + new string('0', 32), FronteraPauseProtocol.Status(nonce) + " ", FronteraPauseProtocol.Pause(nonce) + " 1",
            "FRONTERA-PAUSE-CONTROL-1 RESUME " + nonce, "FRONTERA-PAUSE-CONTROL-1 RESUME " + nonce + " 01", "FRONTERA-PAUSE-CONTROL-1 RESUME " + nonce + " -1", "FRONTERA-PAUSE-CONTROL-2 STATUS " + nonce, "FRONTERA-PAUSE-CONTROL-1 status " + nonce })
            Check(!FronteraPauseProtocol.TryReadRequest(bad, out _), "nothing else is a request");
        foreach (var paused in new[] { true, false }) foreach (var saved in new[] { true, false })
        {
            var line = FronteraPauseProtocol.State(nonce, paused, 12, saved);
            Check(FronteraPauseProtocol.TryReadState(line, nonce, out var isPaused, out var revision, out var isSaved) && isPaused == paused && revision == 12 && isSaved == saved && line.Length < FronteraCompanionProtocol.MaxFrame, "an answer");
            Check(!FronteraPauseProtocol.TryReadState(line, FronteraCompanionProtocol.NewNonce(), out _, out _, out _) && !FronteraPauseProtocol.TryReadState(line + " ", nonce, out _, out _, out _), "only to its own question");
        }
        Check(FronteraPauseProtocol.State(nonce, true, long.MaxValue, false).Length < FronteraCompanionProtocol.MaxFrame, "the longest answer fits");
    }

    // Companion's button against the Agent's real setting and answers.
    // The words in the menu, for both kinds of sessions and for a PC without any.
    private static void Words()
    {
        const string open = "Frontera: Support session open. To end it, press Stop on its panel.";
        foreach (var pause in new[] { null, "Frontera: Paused", "Frontera: Pausing" })
            foreach (var ready in new[] { false, true })
                foreach (var answered in new[] { false, true })
                {
                    Check(FronteraTrayWords.Status(true, pause, ready, answered) == open, "an open session comes before everything else, also while new ones are paused");
                    Check(FronteraTrayWords.Status(false, pause, ready, answered) == (pause ?? (ready ? "Frontera: Ready" : answered ? "Frontera: New sessions allowed" : "Frontera: Not ready")), "otherwise only what is known");
                }
        Check(FronteraTrayWords.Pause == "Pause new Frontera sessions" && FronteraTrayWords.Resume == "Allow Frontera sessions again", "the item says what it does");
        Check(!open.Contains("corner") && !open.Contains("bottom") && !open.Contains("right"), "no place is named, because the panel can be somewhere else");
    }

    private static void Companion()
    {
        var disk = new Disk();
        var setting = new FronteraPauseSetting(disk, null);
        var reachable = true;
        var withdrawn = 0;
        Func<string, Task<string>> between = Task.FromResult;
        FronteraPauseChoice NewChoice() => new FronteraPauseChoice(async (line, token) =>
            reachable && FronteraPauseProtocol.TryReadRequest(line, out var request) ? await between(FronteraPauseStation.Answer(setting, request)).ConfigureAwait(false) : null, () => withdrawn++);
        bool Sync(FronteraPauseChoice which) => which.SyncAsync(CancellationToken.None).GetAwaiter().GetResult();

        var choice = NewChoice();
        Check(!choice.Paused && choice.Status == null && Sync(choice) && !choice.Paused, "a new computer is available");
        choice.Choose(true);
        Check(choice.Paused && withdrawn == 1 && choice.Waiting && !setting.Paused, "a pause works here before the Agent knows");
        Check(Sync(choice) && setting.Paused && !choice.Waiting && choice.Status == "Frontera: Paused", "and then there");
        var restarted = NewChoice();
        Check(Sync(restarted) && restarted.Paused && withdrawn == 2, "a new Companion learns about it");
        restarted.Choose(false);
        Check(restarted.Paused && restarted.Status == "Frontera: Resuming", "a resume waits for the Agent");
        Check(Sync(restarted) && !restarted.Paused && !setting.Paused, "which agrees");

        Check(Sync(choice) && !choice.Paused, "the other one hears it");
        choice.Choose(true);
        Sync(choice);
        Check(Sync(restarted) && restarted.Paused, "both know one pause");
        choice.Choose(false);
        Sync(choice);
        choice.Choose(true);
        Sync(choice);
        restarted.Choose(false);
        Check(Sync(restarted) && restarted.Paused && !restarted.Waiting && setting.Paused, "a resume for the pause before does not end the newer one");
        restarted.Choose(false);
        Check(Sync(restarted) && !restarted.Paused, "pressing again does");

        reachable = false;
        restarted.Choose(true);
        Check(!Sync(restarted) && restarted.Paused && restarted.Waiting && !setting.Paused && restarted.Status == "Frontera: Pausing", "without the Agent it is paused only here and says no more than that");
        reachable = true;
        Check(Sync(restarted) && setting.Paused && !restarted.Waiting, "until the Agent has it");
        disk.Broken = true;
        restarted.Choose(false);
        Check(Sync(restarted) && restarted.Paused && !restarted.Waiting && restarted.Status == "Frontera: Paused until restart", "a resume that cannot be saved is refused and says so");
        disk.Broken = false;

        // Pressed again while the answer to the last press is on its way.
        restarted.Choose(false);
        between = answer => { between = Task.FromResult; restarted.Choose(true); return Task.FromResult(answer); };
        Check(Sync(restarted) && restarted.Paused && restarted.Waiting && !setting.Paused, "an answer to an older press never ends a newer pause");
        Check(Sync(restarted) && setting.Paused && !restarted.Waiting, "which arrives next");
        foreach (var wrong in new[] { "", "FRONTERA-PAUSE-CONTROL-1 STATE " + FronteraCompanionProtocol.NewNonce() + " 0 99 1" })
        {
            between = _ => { between = Task.FromResult; return Task.FromResult(wrong); };
            Check(!Sync(restarted) && restarted.Paused, "a wrong answer changes nothing");
        }
    }

    private static void Check(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera pause: " + what);
        _checks++;
    }
}
