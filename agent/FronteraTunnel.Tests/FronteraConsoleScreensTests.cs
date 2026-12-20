using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Comparison = EightWest.Agent.FronteraPageComparison;
using Desktop = EightWest.Agent.FronteraConsoleDesktop;
using Disposition = EightWest.Agent.FronteraObservationDisposition;
using Kind = EightWest.Agent.FronteraScreenKind;
using Message = EightWest.Agent.FronteraHelperMessage;
using Op = EightWest.Agent.FronteraHelperOp;
using Record = EightWest.Agent.FronteraHelperRecord;

// The helper's messages with the shared cases, and the part that gets helpers, believes what is proven and gives leave. The
// Windows session and the helper processes are played, over real pipes and with the real limits. Every case has its own world
// and they all run at the same time.
internal static class FronteraConsoleScreensTests
{
    private const string SharedSha256 = "11c4a8de6379050fdbc996c39b49f6d511c5a8f746f0f98a8c63158c35b36bd0";
    private static int _checks;

    internal static int RunPlayed()
    {
        _checks = 0;
        Shared();
        NothingIsDown();
        return _checks;
    }

    internal static int Run()
    {
        ThreadPool.SetMinThreads(128, 128);
        RunPlayed();
        var cases = new (string Name, Func<Task> Run)[]
        {
            ("sign-in page", SignInPage), ("lock screen", LockScreen), ("first sign-in", FirstSignIn), ("approval prompt", ApprovalPrompt), ("somebody else", SomebodyElse), ("silent helper", SilentHelper),
            ("crash", Crash), ("never ready", NeverReady), ("refused start", RefusedStart), ("kept something", KeptSomething), ("no account", NoAccount), ("future", Future), ("settle at once", SettleAtOnce), ("hangs at the end", HangsAtTheEnd),
            ("sleeping display", SleepingDisplay), ("display that stays off", DisplayStaysOff), ("bent accounts", BentAccounts), ("hanging session", HangingSession), ("old look", OldLook), ("peer refused", PeerRefused), ("slow log", SlowLog), ("unlocked", Unlocked), ("overtaken wake", OvertakenWake), ("dies waking", DiesWaking), ("half awake", HalfAwake), ("ten unlocks", TenUnlocks), ("the panel comes and goes", PanelComesAndGoes), ("the panel ends", PanelEnds), ("a lock meets a Stop", LockMeetsStop), ("desktop helper lost", DesktopHelperLost), ("late desktop helper", LateDesktopHelper), ("somebody else's desktop", SomebodyElsesDesktop), ("wrong part", WrongPart), ("an account at the lock", AccountAtTheLock), ("no authority", NoAuthority), ("nothing left", NothingLeft),
            ("typing", Typing), ("typing in doubt", TypingInDoubt), ("typing and a crash", TypingAndACrash), ("never typed", NeverTyped), ("typing and a late account", TypingAndALateAccount),
            ("approvals move", ApprovalsMove), ("a short break", ShortBreak), ("hangs at the lock", HangsAtTheLock),
            ("typing and ten unlocks", TypingAndTenUnlocks), ("gone with the page", GoneWithThePage), ("gone with the first sign-in", GoneWithTheFirstSignIn), ("gone while asked", GoneWhileAsked), ("gone with nothing owed", GoneWithNothingOwed),
            ("gone and nothing follows", GoneAndNothingFollows), ("gone and a Stop", GoneAndAStop), ("a question that hangs", QuestionThatHangs), ("a covered Stop", CoveredStop), ("keys in the look", KeysInTheLook),
            ("a slow page", SlowPage), ("an unclear sign-in", UnclearSignIn), ("what Windows said", WhatWindowsSaid),
        };
        var failures = new List<string>();
        Task.WhenAll(cases.Select(it => Task.Run(async () =>
        {
            try { await it.Run().ConfigureAwait(false); }
            catch (Exception error) { lock (failures) failures.Add("\"" + it.Name + "\": " + error.Message); }
        }))).GetAwaiter().GetResult();
        if (failures.Count != 0) throw new InvalidOperationException("Frontera console screens, " + failures.Count + " of " + cases.Length + " cases failed.\n" + string.Join("\n", failures));
        return _checks;
    }

    private static void Check(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera console screens: " + what);
        Interlocked.Increment(ref _checks);
    }

    // ---- the shared cases

    private static string Hex(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    private static byte[] Unhex(string text) => text == "-" ? new byte[0] : Enumerable.Range(0, text.Length / 2).Select(at => Convert.ToByte(text.Substring(at * 2, 2), 16)).ToArray();

    private static string Describe(Message m)
    {
        int Bit(bool value) => value ? 1 : 0;
        switch (m.Op)
        {
            case Op.Open: return $"helper={m.Helper},peer={Hex(m.PeerLink)},section={m.Section},bytes={m.SectionBytes},channel={m.Channel},cancel={m.Cancel},role={(int)m.Role},session={m.Session},inputcancel={m.InputCancel}";
            case Op.Permit: return $"revision={m.Revision},look={m.Look},at={m.At},generation={m.Generation},mapping={m.Mapping},context={m.Context},layout={m.Layout},page={m.PageRevision}"
                + $",kind={(int)m.Kind},prelogon={Bit(m.Prelogon)},control={Bit(m.Control)},digest={Hex(m.ManifestDigest ?? new byte[32])},viewer={Hex(m.ViewerSign ?? new byte[32])}";
            case Op.PanelEnd: return $"helper={m.Helper},look={m.Look},at={m.At},reason={(int)m.PanelReason}";
            case Op.Wake: return $"revision={m.Revision},look={m.Look},at={m.At},session={m.Session},prelogon={Bit(m.Prelogon)}";
            case Op.Keep: return $"revision={m.Revision},on={Bit(m.On)},at={m.At}";
            case Op.Display: return $"revision={m.Revision},woken={(int)m.Woken},on={Bit(m.On)}";
            case Op.Revoke: return $"revision={m.Revision}";
            case Op.Look:
                var d = m.Display;
                return $"look={m.Look},at={m.At},session={m.Session},desktop={(int)m.Desktop},uiaccess={Bit(m.UiAccess)}," + (d == null ? "display=none"
                    : $"adapter={d.Adapter},source={d.Source},target={d.Target},monitor={Hex(Encoding.BigEndianUnicode.GetBytes(d.Monitor))},left={d.Left},top={d.Top},width={d.Width},height={d.Height},rotation={d.Rotation},dpi={d.Dpi}")
                    + $",panel={(int)m.Panel},panelsequence={m.PanelSequence},panelat={m.PanelAt},keys={(int)m.Keys}";
            case Op.Page: return $"sequence={m.Sequence},look={m.Look},at={m.At},page={m.PageRevision},comparison={(int)m.Comparison}";
            case Op.Account:
                return $"revision={m.Revision},generation={m.Generation},mapping={m.Mapping},capture={m.Capture},publication={m.Publication},work={Bit(m.WorkSettled)},inputs={Bit(m.InputsReleased)},private={Bit(m.PrivateWiped)},shared={Bit(m.SharedReturned)}"
                    + $",last={m.LastDispatch},started={m.Started},finished={m.Ended},held={m.Held},doubted={Bit(m.DeliveryDoubted)}";
            default: return "-";
        }
    }

    private static void Shared()
    {
        var text = File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixtures", "helper-v1.txt"), Encoding.UTF8).Replace("\r\n", "\n");
        using (var sha = SHA256.Create()) Check(Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(text))) == SharedSha256, "the shared cases are the agreed copy");
        byte[] link = null;
        int good = 0, bad = 0, orders = 0;
        foreach (var words in text.Split('\n').Where(line => line.Length != 0 && line[0] != '#').Select(line => line.Split(' ')))
        {
            if (words[0] == "link") { link = Unhex(words[1]); continue; }
            if (words[0] == "order")
            {
                var ops = words[3].Split(',').Select(byte.Parse).ToArray();
                var order = new FronteraHelperOrder();
                for (var at = 0; at < ops.Length; at++) Check(order.Next((Op)ops[at]) == (words[2] == "ok" || at + 1 < ops.Length), words[1] + " at " + at);
                orders++;
                continue;
            }
            if (words[1] != "C") continue; // Between a helper and the media peer. The Agent never sees those.
            var bytes = Unhex(words[6]);
            var sequence = uint.Parse(words[4]);
            Check(Record.TryDecode(bytes, link, sequence, out var read) == (words[5] == "ok"), words[2] + " should be " + words[5]);
            if (read == null) { bad++; continue; }
            Check(Describe(read) == words[7] && (byte)read.Op == byte.Parse(words[3]), words[2] + " has the agreed fields, not " + Describe(read));
            Check(Record.Encode(read, link, sequence)?.SequenceEqual(bytes) == true, words[2] + " is written the same way");
            good++;
        }
        Check(good == 57 && bad == 126 && orders == 23, "the shared cases were read");
    }

    // ---- the played Windows

    private sealed class Played : IFronteraHelperProcess
    {
        private readonly World _world;
        private readonly byte[] _link;
        private readonly string _name = "8West.Frontera.ScreensTests." + Guid.NewGuid().ToString("N");
        private readonly NamedPipeServerStream _server;
        private readonly NamedPipeClientStream _client;
        private readonly SemaphoreSlim _writing = new SemaphoreSlim(1, 1);
        private readonly TaskCompletionSource<bool> _killed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Task _life;
        private uint _sent, _received;
        private ulong _looks, _pages;
        private uint _pageRevision;
        private int _first; // The front that the first picture of the page was of. Zero without one.
        private readonly object _gate = new object();
        private Message _permit;
        private uint _captures, _answered, _dispatches;
        internal volatile bool Typed; // It has had leave to type.
        private uint _stampGeneration, _stampMapping;
        private bool _shown;
        private ulong _keepUntil;
        internal int Wakes;
        private bool _keeping;
        internal bool Keeping { get { lock (_gate) return _keeping && FronteraSharedClock.Now < _keepUntil; } }
        internal string Pages = "";
        internal long Longest;
        internal readonly uint Session;
        internal readonly FronteraLogonIdentity Logon; // Whose open desktop it is for.
        internal bool Ordinary => Logon != null;
        private ulong _proofs, _provenAt;
        internal readonly List<Message> Heard = new List<Message>();
        internal int Terminated, Disposed;
        internal bool Mute, Stuck;

        internal Played(World world, uint session, byte[] link, FronteraLogonIdentity logon)
        {
            Logon = logon;
            _world = world;
            _link = link;
            Session = session;
            _server = new NamedPipeServerStream(_name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096);
            _client = new NamedPipeClientStream(".", _name, PipeDirection.InOut, PipeOptions.Asynchronous);
            var connected = _server.WaitForConnectionAsync();
            _client.Connect(5000);
            connected.GetAwaiter().GetResult();
            _life = Task.Run(LiveAsync);
        }

        public uint ProcessId => 900 + Session;
        public bool SupportsPanelPosition => !_world.LegacyPanel;
        public Stream Pipe => _server;
        internal int Cancelled;
        public void CancelWake() => Interlocked.Increment(ref Cancelled);
        private int _mayType; // The event that ends input. Not signaled while this is one.
        internal bool MayType => Volatile.Read(ref _mayType) != 0;
        internal int InputAllowed;
        public void CancelInput() => Interlocked.Exchange(ref _mayType, 0);
        public void AllowInput() { Interlocked.Exchange(ref _mayType, 1); Interlocked.Increment(ref InputAllowed); }
        public bool Share(out ulong section, out ulong channel, out ulong cancel, out ulong inputCancel, out uint bytes) { section = 0x10; channel = 0x14; cancel = 0x18; inputCancel = 0x1C; bytes = 4096 + 1280 * 800 * 4; return true; }
        internal int Given, Withheld;
        public bool Give(uint peer, out ulong section, out ulong channel)
        {
            Check(peer == 4242 && Withheld == 0 && Interlocked.Increment(ref Given) == 1, "the memory is shared with the verified peer only, and once");
            section = 0x20;
            channel = 0x24;
            return !_world.RefusesPeer;
        }
        public void Withhold() => Interlocked.Increment(ref Withheld);
        public async Task<bool> WaitForExitAsync(int milliseconds) => await Task.WhenAny(_life, Task.Delay(milliseconds)).ConfigureAwait(false) == _life;
        public void Terminate() { Interlocked.Increment(ref Terminated); Kill(); }
        internal void Kill() { _killed.TrySetResult(true); _client.Dispose(); }
        public void Dispose() { _server.Dispose(); Interlocked.Increment(ref Disposed); }
        internal bool AllowedAgain { get { lock (Heard) { var last = Heard.LastOrDefault(it => it.Op == Op.Permit || it.Op == Op.Revoke); return last?.Op == Op.Permit && last.Control && Heard.Any(it => it.Op == Op.Revoke); } } } // After a withdrawal that it has answered.
        internal Message[] All(Op op) { lock (Heard) return Heard.Where(it => it.Op == op).ToArray(); }
        // Somebody may see this context right now.
        internal bool Shows(uint context) { lock (_gate) return _permit != null && _permit.Mapping != 0 && _permit.Context == context && FronteraSharedClock.Now < _permit.At; }
        internal bool MayLook { get { lock (_gate) return !_killed.Task.IsCompleted && _permit != null && FronteraSharedClock.Now < _permit.At; } } // A program that is gone looks at nothing.

        private async Task SayAsync(Message message)
        {
            await _writing.WaitAsync().ConfigureAwait(false);
            try
            {
                var bytes = Record.Encode(message, _link, ++_sent);
                Check(bytes != null, "the played helper writes valid records");
                await _client.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
            }
            finally { _writing.Release(); }
        }

        private async Task LiveAsync()
        {
            try
            {
                var looking = Task.CompletedTask;
                while (true)
                {
                    async Task<byte[]> Read(int size)
                    {
                        var into = new byte[size];
                        for (var done = 0; done < size;)
                        {
                            var read = await _client.ReadAsync(into, done, size - done).ConfigureAwait(false);
                            if (read == 0) throw new EndOfStreamException();
                            done += read;
                        }
                        return into;
                    }
                    var start = await Read(8).ConfigureAwait(false);
                    var bytes = start.Concat(await Read(Record.Size(start) - 8).ConfigureAwait(false)).ToArray();
                    Check(Record.TryDecode(bytes, _link, ++_received, out var message), "the Agent writes valid records");
                    lock (Heard) Heard.Add(message);
                    switch (message.Op)
                    {
                        case Op.Open:
                            Check(message.Section == 0x10 && message.Channel == 0x14 && message.Cancel == 0x18 && message.InputCancel == 0x1C, "it gets its own handles");
                            Check(message.Session == Session && message.Role == (Ordinary ? FronteraHelperRole.Ordinary : FronteraHelperRole.Protected), "and hears what it is for");
                            if (_world.NeverReady) break;
                            await SayAsync(new Message(Op.Ready)).ConfigureAwait(false);
                            looking = Task.Run(LookAsync);
                            break;
                        case Op.Permit:
                            lock (_gate)
                            {
                                Check(message.At > FronteraSharedClock.Now - 400_000 && message.At <= FronteraSharedClock.Now + 260_000, "leave is for a moment only");
                                Check(message.Look <= _looks && message.Look + 4 > _looks, "and rests on a look that this helper has just taken");
                                Check(!_world.LongOff, "nothing is looked at while the display is off");
                                Check(Ordinary == (message.Kind == Kind.Ordinary), "and it is a screen that this helper is for");
                                Check(!Ordinary || _provenAt != 0 && message.At <= _provenAt + 250_000, "an open desktop ends with the last proof of its Stop panel");
                                if (message.Mapping != 0)
                                {
                                    if (_world.Desktop == Desktop.Winlogon && message.PageRevision != _pageRevision) message.Mapping = 0; // Another page by now, or none named. The real one shows nothing then.
                                    Check((message.Control == _world.Input.Control || _world.SomethingOpen) && (!message.Control || message.ViewerSign.SequenceEqual(_world.Input.ViewerSign) && message.ManifestDigest.SequenceEqual(_world.Input.ManifestDigest)),
                                        "it may type only when the attempt says so, and only for this technician");
                                    if (message.Control && message.Mapping != 0) Typed = true;
                                    if (message.Mapping != 0) { _stampGeneration = message.Generation; _stampMapping = message.Mapping; _shown = true; }
                                }
                                _permit = message;
                            }
                            break;
                        case Op.Revoke:
                            Check(!MayType, "the event that ends input comes before any word");
                            lock (_gate) { _permit = null; _first = 0; }
                            if (_world.NoAccount) break;
                            await Task.Delay(_world.AccountAfter).ConfigureAwait(false);
                            if (_shown) { _answered++; _captures++; }
                            _shown = false;
                            var account = new Message(Op.Account) { Revision = message.Revision, Generation = _stampGeneration, Mapping = _stampMapping, Capture = _captures, Publication = _answered, WorkSettled = true, InputsReleased = true, PrivateWiped = true, SharedReturned = !_world.Keeps };
                            if (Typed) { _dispatches += 2; account.LastDispatch = account.Started = account.Ended = _dispatches; }
                            _world.Bend?.Invoke(account);
                            await SayAsync(account).ConfigureAwait(false);
                            break;
                        case Op.Wake:
                            Check(_world.Display == FronteraDisplayState.Off && FronteraSharedClock.Now < message.At + 100_000 && message.Look <= _looks, "only a display that is off is woken");
                            Check(message.Session == Session && message.Prelogon == !_world.User, "for exactly the session and the kind of screen that were proven");
                            Wakes++;
                            if (_world.DiesWaking) { Kill(); return; }
                            if (_world.SlowWake != null) { _ = Task.Run(async () => { await _world.SlowWake.Task.ConfigureAwait(false); await SayAsync(new Message(Op.Display) { Revision = message.Revision, Woken = FronteraWakeResult.Late }).ConfigureAwait(false); }); break; }
                            if (_world.Wakes == FronteraWakeResult.Sent) _world.Display = FronteraDisplayState.On;
                            await SayAsync(new Message(Op.Display) { Revision = message.Revision, Woken = _world.Wakes }).ConfigureAwait(false);
                            break;
                        case Op.Keep:
                            lock (_gate) { _keeping = message.On; _keepUntil = message.At; }
                            Check(!message.On || message.At > FronteraSharedClock.Now && message.At < FronteraSharedClock.Now + 4_000_000, "the display is kept on for as long as the attempt has authority");
                            await SayAsync(new Message(Op.Display) { Revision = message.Revision, On = message.On }).ConfigureAwait(false);
                            break;
                        case Op.Finish:
                            if (_world.FinishGate != null) await _world.FinishGate.Task.ConfigureAwait(false);
                            if (_world.NeverFinishes) { await _killed.Task.ConfigureAwait(false); return; }
                            await SayAsync(new Message(Op.Finished)).ConfigureAwait(false);
                            return;
                    }
                }
            }
            catch (Exception error) when (error is IOException || error is ObjectDisposedException || error is InvalidOperationException && _killed.Task.IsCompleted) { /* Somebody ended it. */ }
            catch (Exception error) { _world.Fail(error); }
            finally { _client.Dispose(); }
        }

        private async Task LookAsync()
        {
            try
            {
                var pace = Stopwatch.StartNew();
                while (!_killed.Task.IsCompleted)
                {
                    Longest = Math.Max(Longest, pace.ElapsedMilliseconds); // This PC can be too busy to play a helper in time.
                    pace.Restart();
                    if (!Mute)
                    {
                        var at = FronteraSharedClock.Now;
                        Message page = null;
                        var look = new Message(Op.Look) { Look = ++_looks, At = at + (_world.Future ? 5_000_000UL : 0), Session = Session, Desktop = _world.Desktop, Display = World.Layout, Keys = _looks % (ulong)_world.ReadsKeysEvery == 0 ? _world.Keys : FronteraKeysDown.NotRead };
                        if (Ordinary)
                        {
                            if (_world.Desktop != Desktop.Default) look.Desktop = Desktop.Other; // Windows keeps every other one from it.
                            look.Panel = look.Desktop == Desktop.Default ? _world.Panel : FronteraPanelState.Starting;
                            if (look.Panel == FronteraPanelState.Visible && !_world.PanelHangs) { lock (_gate) { _proofs++; _provenAt = at; } }
                            if (_proofs == 0) look.Panel = FronteraPanelState.Starting;
                            look.PanelSequence = _proofs;
                            look.PanelAt = _provenAt;
                        }
                        _world.BendLook?.Invoke(this, look);
                        lock (_gate)
                            if (MayLookNow() && _world.Desktop == Desktop.Winlogon && _looks % (ulong)_world.PageEvery == 0)
                            {
                                var front = _world.Front;
                                var comparison = _first == 0 ? Comparison.Initial : _first == front ? Comparison.Same : Comparison.Changed;
                                if (comparison != Comparison.Same) _pageRevision++;
                                _first = front;
                                _captures++;
                                page = new Message(Op.Page) { Sequence = ++_pages, Look = _looks, At = at - (ulong)_world.PageAge * 1000, PageRevision = _pageRevision, Comparison = comparison };
                            }
                        await SayAsync(look).ConfigureAwait(false);
                        if (page != null) { Pages += "?ISC"[(int)page.Comparison]; await SayAsync(page).ConfigureAwait(false); }
                    }
                    await Task.Delay(80).ConfigureAwait(false);
                }
            }
            catch (Exception) { /* The link is over. */ }
        }
        internal Task EndPanel(FronteraPanelEnd why) => SayAsync(new Message(Op.PanelEnd) { Helper = _world.Screens.Look()?.Seen.Helper is uint number && number != 0 ? number : (uint)_world.Helpers.Count, Look = _looks, At = FronteraSharedClock.Now, PanelReason = why });
        private bool MayLookNow() => _permit != null && FronteraSharedClock.Now < _permit.At;
    }

    private sealed class World : IFronteraHelperLauncher, IDisposable
    {
        internal static readonly FronteraLayoutIdentity Layout = new FronteraLayoutIdentity(1, 0, 1, "monitor", 0, 0, 1280, 800, 1, 96);
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly CancellationTokenSource _over = new CancellationTokenSource(30_000);
        private Exception _fault;
        internal readonly FronteraConsoleScreens Screens;
        private readonly List<Played> _helpers = new List<Played>();
        internal List<Played> Helpers { get { lock (_helpers) return _helpers.ToList(); } }
        internal volatile bool Locked = true, User = true, NeverReady, RefusesStart, NoAccount, Keeps, NeverFinishes, Future, RefusesPeer, Hangs, DiesWaking;
        internal TaskCompletionSource<bool> SlowWake; // The wake takes until then.
        internal volatile int Authority = 3000; // What the attempt has left, in milliseconds.
        private volatile FronteraDisplayState _display = FronteraDisplayState.On;
        private long _turned;
        internal FronteraDisplayState Display { get => _display; set { Interlocked.Exchange(ref _turned, _clock.ElapsedMilliseconds); _display = value; } }
        internal bool LongOff => _display == FronteraDisplayState.Off && _clock.ElapsedMilliseconds - Interlocked.Read(ref _turned) > 400;
        internal volatile FronteraWakeResult Wakes = FronteraWakeResult.Sent;
        internal Action<Message> Bend; // Changes an account.
        internal Action<Played, Message> BendLook;
        internal bool LegacyPanel;
        private int _panel = (int)FronteraPanelState.Visible;
        internal FronteraPanelState Panel { get => (FronteraPanelState)Volatile.Read(ref _panel); set => Volatile.Write(ref _panel, (int)value); }
        internal volatile FronteraKeysDown Keys = FronteraKeysDown.None; // What the keyboard of this session looks like.
        internal volatile int ReadsKeysEvery = 1; // It asks for the keys with every so many looks.
        internal volatile int PageEvery = 1, PageAge; // The page is compared with every so many looks, and that takes so many milliseconds.
        internal volatile bool NoToken, ListsDiffer, NoConsole, Twin, OtherNumber, OtherLogon; // What Windows can say while somebody signs in.
        internal volatile bool PanelHangs;
        internal volatile bool Mixed, MixedBreaks; // Windows asks for approvals on the open desktop itself, or nobody can tell.
        internal TaskCompletionSource<bool> FinishGate; // A helper says its last word only then.
        internal int LocalStops;
        internal volatile bool SlowToEnd; // Whoever hears of a local Stop has not done anything yet.
        internal TaskCompletionSource<bool> SlowStart; // A helper is ready only then.
        internal readonly List<bool> Planned = new List<bool>(); // Of each helper that has gone.
        internal FronteraInputAuthority Input; // What the attempt says about typing.
        internal volatile bool SomethingOpen; // A helper has gone without a word, so the next one may not type at first.
        internal volatile int AccountAfter = 15; // Milliseconds after the withdrawal.
        internal ManualResetEventSlim Log; // The log waits for this one.
        internal readonly List<string> Notes = new List<string>();
        internal int Looked;
        internal volatile int Front = 1, Person = 1;
        internal int Session = 2, Protocol, Starts, Doubts, Ends;
        private int _desktop = (int)Desktop.Winlogon;
        internal Desktop Desktop { get => (Desktop)Volatile.Read(ref _desktop); set => Volatile.Write(ref _desktop, (int)value); }
        internal readonly List<FronteraScreenHelper> Given = new List<FronteraScreenHelper>();
        internal readonly List<uint> Gone = new List<uint>();
        private readonly List<uint> _contexts = new List<uint>();
        internal uint[] Contexts { get { lock (_contexts) return _contexts.ToArray(); } }
        internal volatile bool Driving = true;

        internal World() { Screens = new FronteraConsoleScreens(() => Now, Evidence, this, () => Display, note => { Log?.Wait(20_000); lock (Notes) Notes.Add(note); }, () => MixedBreaks ? throw new InvalidOperationException() : !Mixed); }
        internal long Now => 1000 + _clock.ElapsedMilliseconds;
        internal void Fail(Exception error) { if (_fault == null) _fault = error; }
        internal Played Helper { get { lock (_helpers) return _helpers.LastOrDefault(); } }

        private FronteraSessionEvidence Evidence()
        {
            Interlocked.Increment(ref Looked);
            while (Hangs && !_over.IsCancellationRequested) Thread.Sleep(5);
            var session = (uint)Volatile.Read(ref Session);
            var list = new[] { new FronteraSessionEntry(session, User ? FronteraSessionEntry.Active : FronteraSessionEntry.Connected, User) };
            if (Twin) list = list.Concat(new[] { new FronteraSessionEntry(session + 5, FronteraSessionEntry.Active, true) }).ToArray();
            var known = User && !NoToken;
            return new FronteraSessionEvidence
            {
                ConsoleBefore = session, ConsoleAfter = NoConsole ? uint.MaxValue : session, InfoSession = session, Protocol = Protocol, State = list[0].State, LockFlag = !User ? -1 : Locked ? 0 : 1, InfoHasUser = User, Before = list,
                After = ListsDiffer ? list.Concat(new[] { new FronteraSessionEntry(session + 6, 4, false) }).ToArray() : list,
                Token = known ? FronteraTokenStatus.Present : FronteraTokenStatus.None, Logon = known ? new FronteraLogonIdentity(session, "S-1-5-21-" + Person, "logon" + Person + (OtherLogon ? "x" : ""), 100 + Person + (OtherNumber ? 50 : 0)) : null,
            };
        }

        public async Task<IFronteraHelperProcess> StartAsync(FronteraHelperLaunch launch)
        {
            Interlocked.Increment(ref Starts);
            Check(launch.Number == Starts && launch.Session == (launch.Logon?.Session ?? launch.Session) && (launch.Logon == null || launch.Logon.IsComplete), "every helper has a number of its own, and an ordinary one a person");
            if (RefusesStart) return null;
            if (SlowStart != null) await SlowStart.Task.ConfigureAwait(false);
            lock (_helpers)
            {
                Check(Helpers.All(it => it.Disposed == 1), "one helper at a time, and the last one has ended for certain");
                var helper = new Played(this, launch.Session, launch.Link, launch.Logon);
                _helpers.Add(helper);
                return helper;
            }
        }

        // What the attempt does all the time: it takes helpers, and gives leave for what is proven.
        internal World Start()
        {
            Screens.Start(4242, () => { }, () => { Interlocked.Increment(ref Doubts); Screens.Revoke(); }, () => { Interlocked.Increment(ref LocalStops); if (!SlowToEnd) Screens.End(); });
            _ = Task.Run(async () =>
            {
                uint generation = 0, context = 0;
                FronteraConsoleObservation last = default;
                while (!_over.IsCancellationRequested)
                {
                    if (Driving)
                        try
                        {
                            var gone = Screens.TakeGoneHelper();
                            if (gone.Number != 0) lock (Gone) { Gone.Add(gone.Number); Planned.Add(gone.Planned); }
                            var helper = Screens.TakeHelper();
                            if (helper != null) lock (Given) { Check(Given.Count == 0 || Gone.Contains(Given.Last().Number), "the peer hears about the end of the last helper first"); Given.Add(helper); }
                            var look = Screens.Look();
                            if (look?.Disposition == Disposition.End) Interlocked.Increment(ref Ends);
                            if (look?.Disposition == Disposition.Current && Now - look.At < 250)
                            {
                                if (generation == 0 || context != look.Seen.Context) { context = look.Seen.Context; lock (_contexts) _contexts.Add(context); }
                                if (generation == 0 || !look.Seen.Equals(last)) { generation++; last = look.Seen; }
                                Screens.Permit(new FronteraScreenStamp(generation, generation), look, Now + Authority, look.KeysOpen ? default : Input);
                            }
                            else { last = default; Screens.Revoke(); Screens.Compare(Now + Authority); } // After a gap it is another screen, also when it looks the same.
                        }
                        catch (Exception error) { Fail(error); }
                    await Task.Delay(40).ConfigureAwait(false);
                }
            });
            return this;
        }
        internal async Task Until(Func<bool> reached, string what, int milliseconds = 8000)
        {
            var limit = Stopwatch.StartNew();
            while (!reached())
            {
                if (_fault != null) throw new InvalidOperationException("A played part failed: " + _fault.Message, _fault);
                if (limit.ElapsedMilliseconds > milliseconds)
                    throw new TimeoutException("never happened: " + what + ". " + Screens.Look()?.Disposition + " " + Screens.Look()?.Seen.Kind + " " + Screens.Look()?.Reason + ", display " + Display + ", pages " + Helper?.Pages + ", starts " + Starts + ", heard " + string.Join(" ", Helper?.Heard.ToArray().Select(it => it.Op.ToString()).Distinct() ?? new string[0]));
                await Task.Delay(5).ConfigureAwait(false);
            }
            Interlocked.Increment(ref _checks);
        }
        internal Task Showing(Kind kind) => Until(() => Screens.Look() is FronteraScreenLook look && look.Disposition == Disposition.Current && look.Seen.Kind == kind && Helper?.Shows(look.Seen.Context) == true, "a helper shows " + kind);
        internal async Task Settled(bool clean, string what)
        {
            Driving = false;
            var drain = await Screens.SettleAsync(Now + 2500).ConfigureAwait(false);
            Check(drain.Confirmed == clean, what + (clean ? " gives everything back" : " is never called clean") + $" (work {drain.WorkSettled}, inputs {drain.HeldInputsReleased}, buffers {drain.BuffersReturned}; the last one was ended {Helper?.Terminated} times by force and heard {string.Join(" ", Helper?.Heard.ToArray().Select(it => it.Op.ToString()).Reverse().Take(6) ?? new string[0])})");
            Screens.Dispose();
            await Until(() => Helpers.All(it => it.Disposed == 1), "every helper ends").ConfigureAwait(false);
            Check(!Helpers.Any(it => it.MayLook), "and none of them may look");
        }
        public void Dispose() { _over.Cancel(); Screens.Dispose(); lock (_helpers) foreach (var helper in _helpers) helper.Kill(); }
    }

    // ---- the cases

    private static async Task SignInPage()
    {
        using (var world = new World().Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            Check(world.Given.Count == 1 && world.Given[0].Section == 0x20 && world.Given[0].Channel == 0x24 && world.Given[0].Link.Length == 16, "the peer gets its own two handles");
            var first = world.Screens.Look().Seen.Context;
            await Task.Delay(1200).ConfigureAwait(false);
            Check(world.Screens.Look().Seen.Context == first && world.Helper.Shows(first) && world.Starts == 1, "a quiet page stays the same one: " + first + ", " + world.Screens.Look().Seen.Context + " " + world.Screens.Look().Disposition + " " + world.Screens.Look().Reason + ", shows " + world.Helper.Shows(first) + ", pages " + world.Helper.Pages + ", longest wait " + world.Helper.Longest + " ms");
            for (var page = 2; page < 7; page++)
            {
                var before = world.Screens.Look()?.Seen.Context ?? 0;
                var last = world.Contexts.Max();
                world.Front = page;
                await world.Until(() => world.Contexts.Max() > last, "another page gets another number").ConfigureAwait(false);
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                Check(!world.Helper.Shows(last), "and the old number shows nothing");
            }
            var all = world.Contexts;
            Check(all.SequenceEqual(all.OrderBy(it => it)) && all.Distinct().Count() == all.Length, "no number ever returns");
            await world.Settled(true, "a helper at the sign-in page").ConfigureAwait(false);
            Check(world.Helper.Terminated == 0 && world.Helper.All(Op.Finish).Length == 1, "and it ends by itself");
        }
    }

    private static async Task LockScreen()
    {
        using (var world = new World { Desktop = Desktop.Default }.Start())
        {
            await world.Showing(Kind.Locked).ConfigureAwait(false);
            world.Desktop = Desktop.Winlogon;
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            world.Desktop = Desktop.Default;
            await world.Showing(Kind.Locked).ConfigureAwait(false);
            // Signed in again. Without a verified Stop panel on the desktop nobody may see it.
            var first = world.Helper;
            world.Panel = FronteraPanelState.Starting;
            world.Locked = false;
            await world.Until(() => world.Screens.Look()?.Seen.Kind == Kind.Ordinary, "the desktop is recognized").ConfigureAwait(false);
            Check(!first.Ordinary && first.Disposed == 1 && !first.MayLook && world.Helper.Ordinary && world.Helpers.Count == 2, "by a helper of the person who has signed in, after the other one has ended");
            await Task.Delay(400).ConfigureAwait(false);
            Check(world.Helper.All(Op.Permit).Length == 0 && world.Screens.Look().Seen.Coverage == FronteraStopCoverage.None && world.Screens.Look().Disposition == Disposition.Suspend, "and not shown, because Stop would not be visible there");
            world.Panel = FronteraPanelState.Visible;
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            Check(world.Screens.Look().Seen.Coverage == FronteraStopCoverage.LocalVerified && world.LocalStops == 0, "until it is");
            await world.Settled(true, "both helpers").ConfigureAwait(false);
        }
    }

    private static async Task FirstSignIn()
    {
        foreach (var moves in new[] { false, true }) // Windows may give the person a session of their own.
        using (var world = new World { User = false, Session = 1 }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            Check(world.Screens.Look().Seen.Prelogon && world.Helper.Session == 1, "before anybody has signed in");
            var first = world.Helper;
            world.Desktop = Desktop.Default;
            world.Locked = false;
            if (moves) Volatile.Write(ref world.Session, 3);
            world.User = true;
            await world.Until(() => world.Helpers.Count == 2 && world.Given.Count == 2, "the first sign-in gets a helper of its own").ConfigureAwait(false);
            Check(!first.MayLook && first.Disposed == 1 && first.Terminated == 0 && world.Gone.SequenceEqual(new uint[] { 1 }) && world.Given[1].Number == 2, "after the one before has ended");
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            Check(world.Helper.Ordinary && world.Helper.Session == (moves ? 3u : 1u) && world.Screens.Look().Seen.Helper == 2 && world.Screens.Look().Seen.Logon == 1 && world.Planned.SequenceEqual(new[] { true }), "which follows that one person");
            world.Locked = true;
            await world.Showing(Kind.Locked).ConfigureAwait(false);
            Check(!world.Helper.Ordinary && world.Screens.Look().Seen.Helper == 3 && world.Screens.Look().Seen.Logon == 1, "and so does the next one, at the lock screen");
            await world.Settled(true, "all three").ConfigureAwait(false);
        }
    }

    // UAC is on the same secure desktop as the sign-in page. Nothing of it may even be compared.
    private static async Task ApprovalPrompt()
    {
        using (var world = new World { Locked = false }.Start())
        {
            await world.Until(() => world.Screens.Look()?.Seen.Helper == 1, "the helper looks").ConfigureAwait(false);
            await Task.Delay(700).ConfigureAwait(false);
            Check(world.Helper.All(Op.Permit).Length == 0 && world.Screens.Look().Disposition == Disposition.Suspend && world.Screens.Look().Reason == FronteraObservationReason.LocalApproval, "an approval prompt is neither shown nor compared");
            world.Locked = true;
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            world.Locked = false;
            await world.Until(() => !world.Helper.MayLook, "and nothing is left of earlier leave").ConfigureAwait(false);
            world.Desktop = Desktop.Default;
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            var helper = world.Helper;
            for (var round = 0; round < 3; round++)
            {
                world.Desktop = Desktop.Winlogon; // Somebody starts a program that needs an administrator.
                await world.Until(() => !helper.MayLook && world.Screens.Look()?.Reason == FronteraObservationReason.LocalApproval, "a prompt hides the desktop").ConfigureAwait(false);
                var leave = helper.All(Op.Permit).Length;
                await Task.Delay(300).ConfigureAwait(false);
                Check(helper.All(Op.Permit).Length == leave && world.Ends == 0 && world.LocalStops == 0, "for as long as it is there, and it ends nothing");
                var generation = helper.All(Op.Permit).Last().Generation;
                world.Desktop = Desktop.Default;
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                Check(ReferenceEquals(helper, world.Helper) && helper.All(Op.Permit).Last().Generation > generation, "and the desktop comes back as a new screen of the same helper");
            }
            await world.Settled(true, "an attempt with approvals").ConfigureAwait(false);
        }
    }

    private static async Task SomebodyElse()
    {
        foreach (var remote in new[] { false, true })
            using (var world = new World().Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                var doubts = world.Doubts;
                if (remote) Volatile.Write(ref world.Protocol, 2); else world.Person = 2;
                await world.Until(() => world.Ends > 0, remote ? "a remote session ends the attempt" : "another person ends the attempt").ConfigureAwait(false);
                Check(world.Doubts > doubts, "and takes the leave back at once");
                await world.Until(() => !world.Helper.MayLook, "so nobody may look").ConfigureAwait(false);
                await world.Settled(true, "the helper").ConfigureAwait(false);
                Check(world.Starts == 1, "and no other one is started");
            }
    }

    private static async Task SilentHelper()
    {
        using (var world = new World().Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            for (var round = 0; round < 3; round++)
            {
                world.Helper.Mute = true;
                await world.Until(() => world.Screens.Look()?.Disposition != Disposition.Current && !world.Helper.MayLook, "silence is doubt", 600).ConfigureAwait(false);
                world.Helper.Mute = false;
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
            }
        }
    }

    private static async Task Crash()
    {
        using (var world = new World().Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            var context = world.Screens.Look().Seen.Context;
            world.Helper.Kill();
            await world.Until(() => world.Given.Count == 2, "a helper that crashed is replaced").ConfigureAwait(false);
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            Check(world.Gone.SequenceEqual(new uint[] { 1 }) && world.Screens.Look().Seen.Context > context, "by one with a new number and a new page");
            await world.Settled(false, "an attempt with a helper that crashed").ConfigureAwait(false);
        }
    }

    private static async Task NeverReady()
    {
        using (var world = new World { NeverReady = true }.Start())
        {
            await world.Until(() => world.Helpers.Count == 1, "a helper starts").ConfigureAwait(false);
            var clock = Stopwatch.StartNew();
            await world.Until(() => world.Helpers[0].Disposed == 1, "one that is never ready is ended").ConfigureAwait(false);
            Check(clock.ElapsedMilliseconds > 4500 && clock.ElapsedMilliseconds < 7000 && world.Given.Count == 0 && world.Helpers[0].Terminated > 0, "after five seconds, and nobody ever hears of it");
            world.NeverReady = false;
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Settled(true, "the next one, because the first never had anything,").ConfigureAwait(false);
        }
    }

    private static async Task RefusedStart()
    {
        using (var world = new World { RefusesStart = true }.Start())
        {
            await world.Until(() => world.Starts >= 3, "a start that Windows refuses is tried again").ConfigureAwait(false);
            Check(world.Now > 3000 && world.Starts <= 4, "once in a second");
            world.RefusesStart = false;
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
        }
    }

    private static readonly FronteraInputAuthority MayType = new FronteraInputAuthority(true, Enumerable.Repeat((byte)5, 32).ToArray(), Enumerable.Repeat((byte)6, 32).ToArray());

    // A helper that may type accounts for every withdrawal, and gets leave again only after that.
    private static async Task Typing()
    {
        using (var world = new World { Input = MayType }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "a helper that may type").ConfigureAwait(false);
            var began = FronteraSharedClock.Now;
            for (var turn = 2; turn < 5; turn++)
            {
                var before = world.Helper.InputAllowed;
                world.Front = turn;
                await world.Until(() => world.Helper.InputAllowed > before && world.Helper.MayType, "and again on the next page").ConfigureAwait(false);
            }
            world.Screens.Revoke();
            Check(!world.Helper.MayType || !world.Driving, "a withdrawal counts before it returns");
            await world.Settled(true, "an attempt in which somebody typed").ConfigureAwait(false);
            Check(await world.Screens.Gone.ConfigureAwait(false), "and nothing is held");
            Check(world.Screens.KeysAccountedAt > began && world.Screens.KeysAccountedAt < FronteraSharedClock.Now, "and everybody can see when the helper has said so");
        }
    }

    // Every way in which an account can fail to prove that nothing is held.
    private static Task TypingInDoubt() => Task.WhenAll(new (string Name, Action<Message> Bend)[]
    {
        ("keys that were not released", it => it.InputsReleased = false), ("a held key next to released ones", it => it.Held = 1), ("a doubted event", it => it.DeliveryDoubted = true),
        ("an event without an end", it => it.Ended--), ("more ends than events", it => it.Ended++), ("more events than it heard of", it => it.LastDispatch--), ("numbers that went back", it => it.LastDispatch = it.Started = it.Ended = 0),
    }.Select(async bent =>
    {
        using (var world = new World { Input = MayType }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            if (bent.Name.StartsWith("numbers")) { world.Front = 2; await world.Until(() => world.Helper.All(Op.Revoke).Length == 1, "a withdrawal before").ConfigureAwait(false); await world.Showing(Kind.SignIn).ConfigureAwait(false); } // New leave comes only after its account.
            world.Bend = bent.Bend;
            world.Front = 3;
            await EndsInDoubt(world, bent.Name).ConfigureAwait(false);
        }
    }));

    // From the moment at which a key may have stayed down, nobody looks or types any more, and no other helper begins, whatever the
    // rest of the attempt does meanwhile. It is never called clean.
    private static async Task EndsInDoubt(World world, string what)
    {
        world.SlowToEnd = true;
        await world.Until(() => world.LocalStops == 1, what + " ends the attempt", 4000).ConfigureAwait(false);
        var helper = world.Helper;
        var leave = helper.All(Op.Permit).Length;
        world.Bend = null; // All the rest is in order, and that makes nothing good.
        world.AccountAfter = 15;
        await Task.Delay(700).ConfigureAwait(false); // Another one would begin at once.
        Check(world.Starts == 1 && world.LocalStops == 1 && !helper.MayType && helper.All(Op.Permit).Length == leave && world.Screens.Look()?.Disposition != Disposition.Current, what + ": once, and nothing begins again");
        await world.Settled(false, what).ConfigureAwait(false);
        Check(!await world.Screens.Gone.ConfigureAwait(false), what + " stays in doubt after every helper has ended");
    }

    // Windows keeps a key down for a program that is gone. Its end proves nothing about that.
    private static async Task TypingAndACrash()
    {
        using (var world = new World { Input = MayType }.Start())
        {
            await world.Until(() => world.Helper?.Typed == true, "a helper that may type").ConfigureAwait(false);
            world.Helper.Kill();
            await EndsInDoubt(world, "a helper that went without an account").ConfigureAwait(false);
        }
        using (var world = new World { Input = MayType }.Start()) // It had accounted for everything, and then it was allowed to type again.
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "a helper that may type").ConfigureAwait(false);
            world.Front = 2;
            await world.Until(() => world.Helper.AllowedAgain, "and again after a clean account").ConfigureAwait(false);
            world.Helper.Kill();
            await EndsInDoubt(world, "a crash after a clean account").ConfigureAwait(false);
        }
        using (var world = new World { Input = MayType }.Start())
        {
            await world.Until(() => world.Helper?.Typed == true, "a helper that may type").ConfigureAwait(false);
            world.NoAccount = true;
            await world.Settled(false, "a helper that never accounted").ConfigureAwait(false);
            Check(!await world.Screens.Gone.ConfigureAwait(false), "leaves the same doubt");
        }
    }

    // Everything in it is right, only the time is not. A helper that needed so long cannot have let go in time.
    private static async Task TypingAndALateAccount()
    {
        Check(FronteraConsoleAttempt.SettleMs == 2500, "what follows is about this limit");
        using (var world = new World { Input = MayType }.Start())
        {
            await world.Until(() => world.Helper?.Typed == true, "a helper that may type").ConfigureAwait(false);
            world.AccountAfter = 2550;
            world.Front = 2;
            await EndsInDoubt(world, "an account that came fifty milliseconds too late").ConfigureAwait(false);
        }
        using (var world = new World { Input = MayType }.Start()) // The Stop itself allows less, because the peer had stopped before.
        {
            await world.Until(() => world.Helper?.Typed == true, "a helper that may type").ConfigureAwait(false);
            world.AccountAfter = 1200;
            world.Driving = false;
            world.Screens.End();
            Check(!(await world.Screens.SettleAsync(world.Now + 800).ConfigureAwait(false)).HeldInputsReleased, "nothing is known when the time is over");
            await world.Until(() => world.Helper.Disposed == 1, "the helper ends in order").ConfigureAwait(false);
            Check(world.Helper.Terminated == 0, "with its own last word");
            world.Screens.Dispose();
            Check(!await world.Screens.Gone.ConfigureAwait(false), "and a word that missed the Stop does not make it good");
        }
    }

    // Without leave to type there is nothing that a crash could leave behind, and an account with numbers is a contradiction.
    private static async Task NeverTyped()
    {
        using (var world = new World().Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            Check(world.Helper.InputAllowed == 0, "nobody allowed it to type");
            world.Helper.Kill();
            await world.Until(() => world.Helpers.Count == 2, "another helper").ConfigureAwait(false);
            await world.Settled(false, "a crash").ConfigureAwait(false);
            Check(await world.Screens.Gone.ConfigureAwait(false) && world.Screens.KeysAccountedAt == 0, "leaves no key down when nobody could type");
        }
        using (var world = new World { Bend = it => it.Started = it.Ended = it.LastDispatch = 1 }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Settled(false, "typing that nobody allowed").ConfigureAwait(false);
            Check(!await world.Screens.Gone.ConfigureAwait(false), "and nobody knows what it did");
        }
    }

    private static async Task KeptSomething()
    {
        using (var world = new World().Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            world.Keeps = true;
            world.Desktop = Desktop.Default;
            await world.Until(() => world.Helpers.Count == 2, "a helper that kept something is not used again").ConfigureAwait(false);
            world.Keeps = false;
            await world.Showing(Kind.Locked).ConfigureAwait(false);
            await world.Settled(false, "an attempt in which something was kept").ConfigureAwait(false);
        }
    }

    private static async Task NoAccount()
    {
        using (var world = new World().Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            world.NoAccount = true;
            world.Desktop = Desktop.Default;
            var helper = world.Helper;
            await world.Until(() => helper.All(Op.Revoke).Length == 1, "leave is taken back").ConfigureAwait(false);
            var clock = Stopwatch.StartNew();
            await world.Until(() => helper.Disposed == 1, "a helper that does not say what came back is ended").ConfigureAwait(false);
            Check(clock.ElapsedMilliseconds > 2200 && !helper.All(Op.Permit).Skip(helper.All(Op.Permit).Length).Any() && !helper.MayLook, "and got no new leave meanwhile");
            world.NoAccount = false;
            await world.Showing(Kind.Locked).ConfigureAwait(false);
            await world.Settled(false, "an attempt without that account").ConfigureAwait(false);
        }
    }

    private static async Task Future()
    {
        using (var world = new World { Future = true }.Start())
        {
            await world.Until(() => world.Helpers.Count >= 2, "a helper that looked in the future is ended").ConfigureAwait(false);
            Check(world.Screens.Look()?.Disposition != Disposition.Current && world.Helpers.All(it => it.All(Op.Permit).Length == 0), "and nothing it said is believed");
        }
    }

    private static async Task SettleAtOnce()
    {
        using (var world = new World()) await world.Settled(true, "an attempt that never had a helper").ConfigureAwait(false);
        using (var world = new World { Driving = false }.Start()) // Nobody gives it any leave, however busy this PC is.
        {
            await world.Until(() => world.Helpers.Count == 1, "a helper has just been started").ConfigureAwait(false);
            await world.Settled(true, "one that had no leave yet").ConfigureAwait(false);
            Check(world.Helper.All(Op.Permit).Length == 0, "and never got any");
        }
    }

    private static async Task SleepingDisplay()
    {
        foreach (var start in new[] { Desktop.Winlogon, Desktop.Default })
            using (var world = new World { Desktop = start, Display = FronteraDisplayState.Off }.Start())
            {
                await world.Until(() => world.Helper?.Wakes == 1, "a display that is off is woken").ConfigureAwait(false);
                Check(world.Helper.All(Op.Permit).Length == 0, "before anything is looked at");
                await world.Showing(start == Desktop.Default ? Kind.Locked : Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Keeping, "then it is kept on").ConfigureAwait(false);
                world.Front++;
                await Task.Delay(400).ConfigureAwait(false);
                await world.Showing(start == Desktop.Default ? Kind.Locked : Kind.SignIn).ConfigureAwait(false);
                Check(world.Helper.All(Op.Keep).All(it => it.On) && world.Helper.Keeping, "also while the page changes");

                world.Display = FronteraDisplayState.Off; // Somebody there, or a policy.
                await world.Until(() => !world.Helper.MayLook && !world.Helper.Keeping, "nothing is shown of a display that is off, and it is let go").ConfigureAwait(false);
                await Task.Delay(700).ConfigureAwait(false);
                Check(world.Helpers.Sum(it => it.Wakes) == 1 && !world.Helper.MayLook && world.Ends == 0, "it is never woken a second time, and the attempt goes on");
                world.Helper.Kill();
                await world.Until(() => world.Helpers.Count == 2 && world.Given.Count == 2, "another helper").ConfigureAwait(false);
                await Task.Delay(500).ConfigureAwait(false);
                Check(world.Helper.Wakes == 0, "does not get another chance either");
                world.Display = FronteraDisplayState.On; // Somebody touched the mouse.
                await world.Showing(start == Desktop.Default ? Kind.Locked : Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Keeping, "and it is kept on again").ConfigureAwait(false);
                world.Locked = false;
                await world.Until(() => !world.Helper.Keeping, "an open desktop is nobody's reason to keep it on").ConfigureAwait(false);
                world.Desktop = Desktop.Default;
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                await Task.Delay(300).ConfigureAwait(false);
                Check(world.Helper.Ordinary && world.Helper.All(Op.Keep).Length == 0 && world.Helper.Wakes == 0, "also while it is shown");
            }
        using (var world = new World { Display = FronteraDisplayState.Off, Locked = false, Desktop = Desktop.Default }.Start())
        {
            await world.Until(() => world.Helper != null && world.Screens.Look()?.Seen.Helper == 1, "somebody's open desktop").ConfigureAwait(false);
            await Task.Delay(600).ConfigureAwait(false);
            Check(world.Helper.Wakes == 0 && !world.Helper.Keeping, "is never woken");
        }
        using (var world = new World { Display = FronteraDisplayState.Unknown }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            Check(world.Helper.Wakes == 0 && !world.Helper.Keeping, "what nobody knows is left alone");
            await world.Settled(true, "which").ConfigureAwait(false);
        }
    }

    private static async Task DisplayStaysOff()
    {
        using (var world = new World { Display = FronteraDisplayState.Off, Wakes = FronteraWakeResult.ScreenSaver }.Start())
        {
            await world.Until(() => world.Helper?.Wakes == 1, "a wake is tried").ConfigureAwait(false);
            await world.Until(() => { lock (world.Notes) return world.Notes.Any(it => it.Contains("did not wake")); }, "and given up after two seconds").ConfigureAwait(false);
            await Task.Delay(400).ConfigureAwait(false);
            Check(world.Helper.Wakes == 1 && world.Helper.All(Op.Permit).Length == 0 && world.Ends == 0, "once, without a look at anything, and without ending the attempt");
            lock (world.Notes) Check(world.Notes.Any(it => it.Contains("ScreenSaver")), "the log says why");
            await world.Settled(true, "an attempt that never saw anything").ConfigureAwait(false);
        }
    }

    // An account that names something missing, or that does not follow. A later good one takes nothing of that back.
    private static async Task BentAccounts()
    {
        foreach (var (what, bend) in new (string, Action<Message>)[]
        {
            ("kept a key", it => it.InputsReleased = false), ("work goes on", it => it.WorkSettled = false), ("kept a copy", it => it.PrivateWiped = false), ("another generation", it => it.Generation += 1),
            ("another mapping", it => it.Mapping += 1), ("more given out than taken", it => it.Publication = it.Capture + 1), ("fewer looks than it has told", it => { it.Capture = 1; it.Publication = 1; }), ("a mixed name", it => { it.Generation = 1; it.Mapping = 2; }), ("no name for what it gave out", it => it.Generation = it.Mapping = 0), ("a withdrawal that nobody asked for", it => it.Revision += 1),
        })
            using (var world = new World().Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                var first = world.Helper;
                var bent = 0;
                world.Bend = account => { if (Interlocked.Exchange(ref bent, 1) == 0) bend(account); };
                world.Desktop = Desktop.Default;
                if (what == "kept a key") { await EndsInDoubt(world, what).ConfigureAwait(false); continue; } // Although nobody has allowed it to type.
                await world.Until(() => first.Disposed == 1 && world.Helpers.Count == 2, what + ": that helper is not used again").ConfigureAwait(false);
                await world.Showing(Kind.Locked).ConfigureAwait(false);
                await world.Settled(false, "an attempt with such an account (" + what + ")").ConfigureAwait(false);
            }
        foreach (var stale in new[] { false, true })
        using (var world = new World().Start()) // The totals alone would allow these.
        {
            uint taken = 0, generation = 0, mapping = 0;
            var bent = 0;
            world.Bend = account => { taken = account.Capture; generation = account.Generation; mapping = account.Mapping; };
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            world.Desktop = Desktop.Default;
            await world.Showing(Kind.Locked).ConfigureAwait(false);
            var first = world.Helper;
            world.Bend = account =>
            {
                if (Interlocked.Exchange(ref bent, 1) != 0) return;
                if (stale) { account.Generation = generation; account.Mapping = mapping; } // Something new, under the name of the screen before.
                else account.Capture = taken;
            };
            world.Desktop = Desktop.Winlogon;
            await world.Until(() => first.Disposed == 1 && world.Helpers.Count == 2, stale ? "something new under an old name" : "more given out than was taken since the last account").ConfigureAwait(false);
            Check(first.All(Op.Revoke).Length >= 2, "although the account before was right");
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Settled(false, "which").ConfigureAwait(false);
        }
    }

    // Windows does not answer about the session any more. The helper still looks, and that is not enough for anything.
    private static async Task HangingSession()
    {
        foreach (var shown in new[] { true, false })
            using (var world = new World().Start())
            {
                if (!shown) world.Driving = false;
                if (shown) await world.Showing(Kind.SignIn).ConfigureAwait(false);
                else
                {
                    await world.Until(() => { world.Screens.TakeHelper(); world.Screens.Compare(world.Now + 3000); return world.Helper?.MayLook == true; }, "a page is compared").ConfigureAwait(false);
                    world.Driving = false;
                }
                world.Hangs = true;
                var clock = Stopwatch.StartNew();
                await world.Until(() => { if (!shown) world.Screens.Compare(world.Now + 3000); return clock.ElapsedMilliseconds > 300; }, "a moment passes").ConfigureAwait(false); // As long as the last facts count.
                for (var moment = 0; moment < 60; moment++) { if (!shown) world.Screens.Compare(world.Now + 3000); Check(!world.Helper.MayLook, "and is not renewed, not even for comparing"); await Task.Delay(5).ConfigureAwait(false); }
                world.Hangs = false;
                world.Driving = true;
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
            }
    }

    // Windows reports a change, and then everything looks the same again. Leave can rest only on looks from after it.
    private static async Task OldLook()
    {
        using (var world = new World().Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            for (var round = 0; round < 12; round++)
            {
                world.Driving = false;
                await world.Until(() => world.Screens.Look()?.Disposition == Disposition.Current, "a good look").ConfigureAwait(false);
                var old = world.Screens.Look();
                world.Screens.Invalidate();
                var context = old.Seen.Context;
                Check(world.Screens.Look() == null, "is worth nothing after a change");
                for (var moment = 0; moment < 8; moment++) { world.Screens.Permit(new FronteraScreenStamp(900, 900), old, world.Now + 3000, default); await Task.Delay(5).ConfigureAwait(false); }
                Check(world.Helpers.All(it => it.All(Op.Permit).All(said => said.Generation != 900)), "nobody gets leave with it");
                world.Driving = true;
                await world.Until(() => world.Screens.Look()?.Disposition == Disposition.Current && world.Screens.Look().Seen.Context > context, "the same page gets a new number").ConfigureAwait(false);
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
            }
        }
    }

    // The log may wait for somebody who waits for this.
    private static async Task SlowLog()
    {
        using (var world = new World { Display = FronteraDisplayState.Off, Log = new ManualResetEventSlim() }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            Check(world.Notes.Count == 0, "a log that hangs holds up nothing");
            world.Log.Set();
            await world.Until(() => { lock (world.Notes) return world.Notes.Count >= 4; }, "and still gets every line").ConfigureAwait(false);
            lock (world.Notes) Check(world.Notes[0] == "The display is off." && world.Notes[1].Contains("wakes it"), "in order");
        }
    }

    // Windows says that the PC is unlocked, and the helper has nothing new to say because the desktop has the same name.
    private static async Task Unlocked()
    {
        var took = new List<long>();
        using (var world = new World { Desktop = Desktop.Default }.Start())
            for (var round = 0; round < 9; round++)
            {
                await world.Showing(Kind.Locked).ConfigureAwait(false);
                var helper = world.Helper;
                world.Panel = FronteraPanelState.Starting; // Only the hiding is looked at here.
                helper.Mute = true;
                world.Locked = false;
                var clock = Stopwatch.StartNew();
                await world.Until(() => !helper.MayLook, "an unlocked PC is hidden").ConfigureAwait(false);
                took.Add(clock.ElapsedMilliseconds);
                for (var moment = 0; moment < 30; moment++) { Check(!helper.MayLook && world.Screens.Look()?.Disposition != Disposition.Current, "and stays hidden"); await Task.Delay(5).ConfigureAwait(false); }
                helper.Mute = false;
                world.Locked = true;
            }
        took.Sort();
        Check(took[4] < 150, "as soon as Windows says so, and not only when the last look is too old: " + string.Join(" ", took));
    }

    // The wake has been sent, and then everything changes before the helper gets to it.
    private static async Task OvertakenWake()
    {
        foreach (var (what, change) in new (string, Action<World>)[] { ("an unlock", it => it.Locked = false), ("the display", it => it.Display = FronteraDisplayState.On), ("a notice from Windows", it => it.Screens.Invalidate()), ("a Stop", it => it.Screens.End()) })
            using (var world = new World { Desktop = Desktop.Default, Display = FronteraDisplayState.Off, SlowWake = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously) }.Start())
            {
                await world.Until(() => world.Helper?.Wakes == 1, "a wake is on its way").ConfigureAwait(false);
                Check(world.Helper.All(Op.Revoke).Length == 0 && world.Helper.Cancelled == 0, "and nothing has changed");
                change(world);
                if (what == "a Stop" || what == "a notice from Windows") Check(world.Helper.Cancelled > 0, what + " counts before it returns, whatever is still on its way");
                await world.Until(() => world.Helper.Cancelled > 0 && world.Helper.All(Op.Revoke).Length == 1, what + " takes it back").ConfigureAwait(false);
                world.SlowWake.TrySetResult(true);
            }
        // After the end nothing begins again, whoever still asks for it. What came back is asked for later.
        using (var world = new World().Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Keeping, "the display is kept on").ConfigureAwait(false);
            world.Screens.End();
            await world.Until(() => !world.Helper.MayLook && !world.Helper.Keeping, "the end takes everything back").ConfigureAwait(false);
            var heard = world.Helper.Heard.Count;
            await Task.Delay(500).ConfigureAwait(false);
            Check(world.Helper.Heard.Count == heard && world.Starts == 1, "and although the screen is still there, nothing more is said or started");
            await world.Settled(true, "an attempt that settles late").ConfigureAwait(false);
        }
        for (var round = 0; round < 6; round++) // The end and the settlement in one breath, with the display kept on and with other words after the withdrawal.
            using (var world = new World().Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Keeping, "the display is kept on").ConfigureAwait(false);
                world.Screens.End();
                await world.Settled(true, "an attempt that settles at once").ConfigureAwait(false);
            }
    }

    // A helper that dies with the wake in its hands has shown nothing. What became of the display is still unknown.
    private static async Task DiesWaking()
    {
        using (var world = new World { Display = FronteraDisplayState.Off, DiesWaking = true }.Start())
        {
            await world.Until(() => world.Helpers.Count == 2, "another one takes its place").ConfigureAwait(false);
            Check(world.Helpers.All(it => it.All(Op.Permit).Length == 0) && world.Helpers.Sum(it => it.Wakes) == 1, "nothing was ever looked at, and nobody tries again");
            await world.Settled(false, "an attempt whose wake has no answer").ConfigureAwait(false);
            Check(await world.Screens.Gone.ConfigureAwait(false), "but nothing of it is left");
        }
    }

    // After it was off, only a display that is certainly on counts.
    private static async Task HalfAwake()
    {
        using (var world = new World { Display = FronteraDisplayState.Off, Wakes = FronteraWakeResult.Refused }.Start())
        {
            await world.Until(() => world.Helper?.Wakes == 1, "a wake is tried").ConfigureAwait(false);
            foreach (var state in new[] { FronteraDisplayState.Dimmed, FronteraDisplayState.Unknown })
            {
                world.Display = state;
                await Task.Delay(600).ConfigureAwait(false);
                Check(world.Helper.All(Op.Permit).Length == 0 && !world.Helper.Keeping, "nothing is shown of a display that is " + state);
            }
            world.Display = FronteraDisplayState.On;
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            world.Display = FronteraDisplayState.Dimmed; // About to go off, but not off.
            await world.Until(() => world.Screens.Look()?.Disposition == Disposition.Current, "a dimmed one that was on is still shown").ConfigureAwait(false);
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
        }
        using (var world = new World { User = false, Session = 1, Desktop = Desktop.Default, Display = FronteraDisplayState.Off }.Start())
        {
            await world.Until(() => world.Helper?.All(Op.Open).Length == 1, "nobody has signed in, and the desktop is not the one for that").ConfigureAwait(false);
            await Task.Delay(700).ConfigureAwait(false);
            Check(world.Helper.Wakes == 0, "what nobody understands is not woken");
        }
    }

    // The attempt's own authority ends. Nothing outlives it, not even the display.
    private static async Task NoAuthority()
    {
        using (var world = new World { Authority = 900 }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Keeping, "the display is kept on").ConfigureAwait(false);
            await Task.Delay(1500).ConfigureAwait(false);
            Check(world.Helper.Keeping && world.Helper.All(Op.Keep).Length >= 2 && world.Helper.All(Op.Keep).Length < 8, "as long as somebody renews it, and not with every look");
            world.Driving = false;
            var clock = Stopwatch.StartNew();
            await world.Until(() => !world.Helper.Keeping && !world.Helper.MayLook, "without authority it ends by itself").ConfigureAwait(false);
            Check(clock.ElapsedMilliseconds < 1100, "in time, not after " + clock.ElapsedMilliseconds);
            world.Driving = true;
            await world.Until(() => world.Helper.Keeping, "with new authority it begins again").ConfigureAwait(false);
            await world.Settled(true, "which").ConfigureAwait(false);
        }
    }

    // Whether a Stop was clean, and whether anything is left, are two questions.
    private static async Task NothingLeft()
    {
        using (var world = new World().Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            world.Helper.Kill();
            await world.Until(() => world.Given.Count == 2, "a helper that crashed is replaced").ConfigureAwait(false);
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            Check(!world.Screens.Gone.IsCompleted, "something is still running");
            await world.Settled(false, "an attempt with a helper that crashed").ConfigureAwait(false);
            Check(await world.Screens.Gone.ConfigureAwait(false), "never clean, and nothing is left");
        }
        using (var world = new World { Bend = it => it.InputsReleased = false }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Settled(false, "a helper that says it holds a key").ConfigureAwait(false);
            Check(!await world.Screens.Gone.ConfigureAwait(false), "nobody can say that nothing is left");
        }
        var never = new World();
        never.Dispose();
        Check(await never.Screens.Gone.ConfigureAwait(false), "one that never began has left nothing");
    }

    // ---- the open desktop

    private static async Task TenUnlocks()
    {
        using (var world = new World { Desktop = Desktop.Default, BendLook = (helper, look) =>
        {
            if (helper.Ordinary && look.Panel == FronteraPanelState.Visible) look.PanelPosition = 2250001;
        } }.Start())
        {
            for (var round = 0; round < 10; round++)
            {
                world.Locked = true;
                await world.Showing(Kind.Locked).ConfigureAwait(false);
                Check(!world.Helper.Ordinary, "the lock screen has its own helper");
                Check(world.Helper.All(Op.Open).Single().PanelPosition == 0, "a protected helper never gets a tab position");
                world.Desktop = Desktop.Winlogon;
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                world.Locked = false;
                world.Desktop = Desktop.Default;
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                Check(world.Helper.Ordinary && world.Screens.Look().Seen.Logon == 1 && world.Helpers.Count(it => it.MayLook) == 1, "the open desktop too, and only one of them may look");
                Check(world.Helper.All(Op.Open).Single().PanelPosition == (round == 0 ? 1000001u : 2250001u), "the first request uses one third, then this sign-in and attempt remember the chosen height");
            }
            Check(world.Helpers.Count == 20 && world.Gone.SequenceEqual(Enumerable.Range(1, 19).Select(it => (uint)it)) && world.Planned.All(it => it), "twenty helpers one after the other, and every end was planned");
            Check(world.Helpers.Take(19).All(it => it.Terminated == 0 && it.Disposed == 1) && world.LocalStops == 0 && world.Ends == 0, "none of them by force");
            await world.Settled(true, "ten unlocks").ConfigureAwait(false);
        }
        using (var old = new World { Desktop = Desktop.Default, Locked = false, LegacyPanel = true }.Start())
        {
            await old.Showing(Kind.Ordinary).ConfigureAwait(false);
            Check(old.Helper.All(Op.Open).Single().PanelPosition == 0, "a legacy helper gets the original Open without the position word");
            await old.Settled(true, "legacy Open").ConfigureAwait(false);
        }
    }

    // ---- nothing is down

    // Two looks in a row have to say so, at least 100 ms apart, of the same desktop, session and display. The rule alone, with a
    // made-up clock.
    private static void NothingIsDown()
    {
        const FronteraKeysDown none = FronteraKeysDown.None, some = FronteraKeysDown.Some, unknown = FronteraKeysDown.Unknown, unread = FronteraKeysDown.NotRead;
        var other = new FronteraLayoutIdentity(1, 0, 2, "monitor", 0, 0, 1280, 800, 1, 96);
        long sequence = 0;
        FronteraSurfaceFacts Look(long at, Desktop desktop = Desktop.Winlogon, uint session = 2, FronteraLayoutIdentity layout = null, bool display = true)
            => new FronteraSurfaceFacts(++sequence, at, session, 5, desktop, display ? layout ?? World.Layout : null, false);
        FronteraKeysWatch After(params (long At, FronteraKeysDown Keys)[] looks)
        {
            var watch = new FronteraKeysWatch();
            foreach (var look in looks) watch.Hear(Look(look.At), look.Keys);
            return watch;
        }
        Check(!new FronteraKeysWatch().Clear(0) && !After((1000, none)).Clear(1000), "one look is not enough");
        Check(!After((1000, none), (1099, none)).Clear(1099) && After((1000, none), (1100, none)).Clear(1100), "two looks have to be 100 ms apart");
        Check(After((1000, none), (1080, none), (1160, none)).Clear(1160), "and everything in between says the same");
        Check(!After((1000, none), (1080, some), (1160, none)).Clear(1160) && !After((1000, none), (1100, none), (1200, some)).Clear(1200), "a key that is down begins it again");
        Check(!After((1000, some), (1100, some)).Clear(1100) && !After((1000, unknown), (1100, unknown), (1200, unknown)).Clear(1200), "and what Windows would not say is never a yes");
        Check(!After((1000, none), (1080, unknown), (1160, none)).Clear(1160) && After((1000, none), (1080, unknown), (1160, none), (1260, none)).Clear(1260), "also in the middle");
        Check(!After((1000, none), (1300, none)).Clear(1300), "anything could have happened in a gap");
        Check(After((1000, none), (1200, none)).Clear(1450) && !After((1000, none), (1200, none)).Clear(1451), "an old answer is none");
        foreach (var (what, change) in new (string, FronteraSurfaceFacts)[] { ("desktop", Look(1100, Desktop.Default)), ("session", Look(1100, session: 3)), ("display", Look(1100, layout: other)) })
        {
            var moved = new FronteraKeysWatch();
            moved.Hear(Look(1000), none);
            moved.Hear(change, none);
            Check(!moved.Clear(1100), "another " + what + " begins it again");
        }
        foreach (var nowhere in new Func<long, FronteraSurfaceFacts>[] { at => Look(at, Desktop.Other), at => Look(at, display: false), at => Look(at, session: 0) })
        {
            var watch = new FronteraKeysWatch();
            watch.Hear(nowhere(1000), none);
            watch.Hear(nowhere(1100), none);
            Check(!watch.Clear(1100), "nobody can say that of a desktop that nobody can name");
        }
        // The helper looks more often than it asks for the keys.
        Check(!After((1000, unread), (1100, unread), (1200, unread)).Clear(1200) && !After((1000, unread), (1100, none)).Clear(1100) && !After((1000, none), (1100, unread), (1200, unread)).Clear(1200), "a look without a scan is no answer");
        Check(After((1000, none), (1050, unread), (1100, none)).Clear(1100) && After((1000, none), (1150, unread), (1300, none)).Clear(1300) && After((1000, unread), (1050, none), (1150, none)).Clear(1150), "and it takes none back");
        Check(!After((1000, none), (1060, unread), (1090, none)).Clear(1150), "the two scans are still 100 ms apart");
        foreach (var between in new[] { some, unknown })
            Check(!After((1000, none), (1050, unread), (1100, between), (1150, unread), (1200, none)).Clear(1200), "what was down in between begins it again: " + between);
        Check(After((1000, none), (1100, none), (1200, unread), (1300, unread)).Clear(1350) && !After((1000, none), (1100, none), (1200, unread), (1300, unread)).Clear(1351), "nor does it make an old answer younger");
        Check(!After((1000, none), (1300, unread), (1400, none)).Clear(1400) && !After((1000, none), (1100, unread), (1351, none)).Clear(1351), "nor does it fill a gap in which nobody looked");
        foreach (var (what, change) in new (string, FronteraSurfaceFacts)[] { ("desktop", Look(1100, Desktop.Default)), ("session", Look(1100, session: 3)), ("display", Look(1100, layout: other)), ("desktop without a name", Look(1100, Desktop.Other)) })
        {
            var moved = new FronteraKeysWatch();
            moved.Hear(Look(1000), none);
            moved.Hear(change, unread);
            moved.Hear(Look(1200), none);
            Check(!moved.Clear(1200), "another " + what + " in between begins it again, also without a scan");
        }
        var told = After((1000, none), (1100, none));
        told.Forget();
        Check(!told.Clear(1100), "a change that Windows reports begins it again");
        told.Hear(Look(1150), none);
        Check(!told.Clear(1150), "from the first look after it");
        told.Hear(Look(1250), none);
        Check(told.Clear(1250), "on");
    }

    // The same from a helper's looks.
    private static async Task KeysInTheLook()
    {
        using (var world = new World { Keys = FronteraKeysDown.Some }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            foreach (var down in new[] { FronteraKeysDown.Some, FronteraKeysDown.Unknown, FronteraKeysDown.NotRead })
            {
                world.Keys = down;
                await world.Until(() => world.Screens.Look()?.KeysClear == false, "something is down, or nobody can say").ConfigureAwait(false);
                for (var moment = 0; moment < 80; moment++) { Check(world.Screens.Look()?.KeysClear != true, "for as long as that is so: " + down); await Task.Delay(5).ConfigureAwait(false); }
                world.Keys = FronteraKeysDown.None;
                await world.Until(() => world.Screens.Look()?.KeysClear == true, "then nothing is").ConfigureAwait(false);
            }
            Check(!world.Screens.Look().KeysOpen && world.Screens.Look().Logon == 101, "and no helper has left anything open");
            Check(world.Screens.Look().Sessions?.Any(it => it.Session == world.Screens.Look().Seen.Session) == true, "with all the sessions that Windows has");
            world.ReadsKeysEvery = 2;
            await Task.Delay(400).ConfigureAwait(false);
            await world.Until(() => world.Screens.Look()?.KeysClear == true, "also when only every second look asks for the keys").ConfigureAwait(false);
            world.Desktop = Desktop.Default;
            await world.Until(() => world.Screens.Look()?.Seen.Kind == Kind.Locked, "another desktop").ConfigureAwait(false);
            await world.Until(() => world.Screens.Look()?.KeysClear == true, "is looked at anew").ConfigureAwait(false);
        }
    }

    // A slow PC with a large display needs 250 ms and more for one comparison of the page. Nobody's typing is interrupted by that. A page
    // that has changed still ends its screen with the first look that says so, and one that is not compared any more is hidden.
    private static async Task SlowPage()
    {
        using (var world = new World { Input = MayType, PageEvery = 3, PageAge = 260 }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
            var helper = world.Helper;
            var context = world.Screens.Look().Seen.Context;
            var revokes = helper.All(Op.Revoke).Length;
            var clock = Stopwatch.StartNew();
            while (clock.ElapsedMilliseconds < 3000) { Check(helper.MayType && helper.All(Op.Revoke).Length == revokes, "typing is never interrupted: " + world.Screens.Look()?.Reason + ", pages " + helper.Pages + ", longest wait " + helper.Longest + " ms"); await Task.Delay(10).ConfigureAwait(false); }
            Check(world.Screens.Look()?.Seen.Context == context && helper.Pages.Length >= 6, "it is one page all the time: " + helper.Pages);
            world.Front = 2;
            await world.Until(() => helper.Pages.Contains("C"), "another page").ConfigureAwait(false);
            await world.Until(() => !helper.Shows(context) && !helper.MayType, "ends that at once", 150).ConfigureAwait(false);
            await world.Until(() => world.Screens.Look()?.Disposition == Disposition.Current && world.Screens.Look().Seen.Context > context && helper.MayType, "and gets its own number").ConfigureAwait(false);
            world.PageEvery = int.MaxValue;
            clock.Restart();
            await world.Until(() => !helper.MayType, "a page that nobody compares any more is hidden", 2500).ConfigureAwait(false);
            Check(clock.ElapsedMilliseconds > 400 && clock.ElapsedMilliseconds < 1800 && world.Ends == 0 && world.LocalStops == 0, "after about a second, and it ends nothing: " + clock.ElapsedMilliseconds);
            world.PageEvery = 3;
            await world.Until(() => helper.MayType, "and it comes back").ConfigureAwait(false);
            await world.Settled(true, "a session on a slow PC").ConfigureAwait(false);
        }
    }

    // While somebody signs in, Windows gives no token, lists that do not agree, or no console. Everything is taken away meanwhile, and the
    // session goes on with the same helper, or with the next one when the desktop has come in between.
    private static Task UnclearSignIn() => Task.WhenAll(new (string What, Action<World, bool> Set)[]
    {
        ("no token", (it, on) => it.NoToken = on), ("lists that do not agree", (it, on) => it.ListsDiffer = on), ("no console", (it, on) => it.NoConsole = on),
    }.Select(async unclear =>
    {
        using (var world = new World { Input = MayType }.Start())
        {
            async Task Typing(Kind kind)
            {
                await world.Showing(kind).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, unclear.What + ": somebody types").ConfigureAwait(false);
            }
            async Task Nothing(int milliseconds)
            {
                await world.Until(() => !world.Helper.MayLook && !world.Helper.MayType, unclear.What + " takes everything away", 600).ConfigureAwait(false);
                var leave = world.Helpers.Sum(it => it.All(Op.Permit).Length);
                for (var clock = Stopwatch.StartNew(); clock.ElapsedMilliseconds < milliseconds; await Task.Delay(10).ConfigureAwait(false))
                    Check(world.Helpers.Sum(it => it.All(Op.Permit).Length) == leave && world.Ends == 0 && world.LocalStops == 0, unclear.What + " allows nothing and ends nothing");
            }
            foreach (var long_ in new[] { 0, 250, 1500 })
            {
                await Typing(Kind.SignIn).ConfigureAwait(false);
                var context = world.Screens.Look().Seen.Context;
                unclear.Set(world, true);
                await Nothing(long_).ConfigureAwait(false);
                unclear.Set(world, false);
                await Typing(Kind.SignIn).ConfigureAwait(false);
                Check(world.Screens.Look().Seen.Context > context && world.Screens.Look().Seen.Logon == 1 && world.Helpers.Count == 1, "then it goes on as the same person, on a page of its own");
            }
            unclear.Set(world, true);
            await Nothing(50).ConfigureAwait(false);
            Unlock(world);
            await Nothing(300).ConfigureAwait(false);
            unclear.Set(world, false);
            await Typing(Kind.Ordinary).ConfigureAwait(false);
            Check(world.Helpers.Count == 2 && world.Planned.SequenceEqual(new[] { true }) && world.Screens.Look().Seen.Logon == 1, "and on the desktop of the same person");
            await world.Settled(true, "a sign-in that was unclear for a moment").ConfigureAwait(false);
        }
    }));

    // For the next time that this happens on somebody's PC. What Windows said at the end, as comparisons only, and nothing later.
    private static async Task WhatWindowsSaid()
    {
        Check(new World().Screens.Windows == "observation=none token=unavailable active_sessions=unavailable authentication_changed=false logon_changed=false", "nobody has looked yet");
        await Task.WhenAll(new (string What, Action<World> Change, string Said)[]
        {
            ("another number", it => it.OtherNumber = true, "observation=identity_changed token=present active_sessions=1 authentication_changed=true logon_changed=false"),
            ("another logon", it => it.OtherLogon = true, "observation=identity_changed token=present active_sessions=1 authentication_changed=false logon_changed=true"),
            ("another person", it => it.Person = 2, "observation=identity_changed token=present active_sessions=1 authentication_changed=true logon_changed=true"),
            ("two active sessions", it => it.Twin = true, "observation=competing token=present active_sessions=2 authentication_changed=false logon_changed=false"),
            ("a sign-out", it => it.User = false, "observation=signed_out token=none active_sessions=0 authentication_changed=false logon_changed=false"),
            ("a Stop while there is no token", async it => { it.NoToken = true; await Task.Delay(500).ConfigureAwait(false); it.Screens.End(); Interlocked.Increment(ref it.Ends); }, "observation=unverified token=none active_sessions=1 authentication_changed=false logon_changed=false"),
        }.Select(async end =>
        {
            using (var world = new World().Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                Check(world.Screens.Windows == "observation=none token=present active_sessions=1 authentication_changed=false logon_changed=false", "before it nothing is odd: " + world.Screens.Windows);
                end.Change(world);
                await world.Until(() => world.Ends > 0, end.What + " ends it").ConfigureAwait(false);
                Check(world.Screens.Windows == end.Said, end.What + " should say " + end.Said + ", not " + world.Screens.Windows);
                world.NoToken = world.OtherNumber = world.OtherLogon = world.Twin = true;
                world.Person = 3;
                await Task.Delay(300).ConfigureAwait(false);
                Check(world.Screens.Windows == end.Said, "and nothing that comes later changes it");
            }
        })).ConfigureAwait(false);
        using (var world = new World().Start()) // It had another number for a moment only, and something else ended it.
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            var looked = world.Looked;
            world.OtherNumber = true;
            await world.Until(() => world.Looked > looked + 1 || world.Ends > 0, "one look").ConfigureAwait(false);
            world.OtherNumber = false;
            await Task.Delay(400).ConfigureAwait(false);
            world.Screens.End();
            Check(world.Screens.Windows.EndsWith("authentication_changed=true logon_changed=false", StringComparison.Ordinal), "that is told as well: " + world.Screens.Windows);
        }
    }

    // ---- the sign-in page turns into the desktop

    // Windows goes from the sign-in page to the desktop.
    private static void Unlock(World world)
    {
        world.Locked = false;
        world.Desktop = Desktop.Default;
        world.User = true;
    }

    // Somebody types a PIN, and Windows takes the page away with the last digit. A whole tap leaves nothing down, wherever it ended up.
    private static async Task TypingAndTenUnlocks()
    {
        using (var world = new World { Desktop = Desktop.Winlogon, Input = MayType }.Start())
        {
            for (var round = 0; round < 10; round++)
            {
                world.Locked = true;
                world.Desktop = Desktop.Winlogon;
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
                Unlock(world);
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "and goes on on the desktop").ConfigureAwait(false);
                Check(world.Screens.Look()?.KeysOpen != true, "with nothing open");
            }
            Check(world.LocalStops == 0 && world.Ends == 0 && world.Planned.Count == 19 && world.Planned.All(it => it) && world.Helpers.Take(19).All(it => it.Terminated == 0), "every change was planned");
            await world.Settled(true, "ten unlocks with typing").ConfigureAwait(false);
            Check(await world.Screens.Gone.ConfigureAwait(false), "and nothing is held");
        }
    }

    // The helper of the sign-in page is gone, and only a moment later Windows says that the PC is unlocked. The session goes on. Nobody
    // has said what became of the keys, so nobody types before the next helper has seen that nothing is down.
    private static async Task GoneWithThePage()
    {
        foreach (var later in new[] { 0, 34, 300 })
            using (var world = new World { Input = MayType, SomethingOpen = true, Keys = FronteraKeysDown.Some }.Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
                var first = world.Helper;
                first.Kill();
                if (later != 0) await Task.Delay(later).ConfigureAwait(false);
                Unlock(world);
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                Check(world.LocalStops == 0 && world.Ends == 0 && world.Helpers.Count == 2 && world.Helper.Ordinary, "gone " + later + " ms before: the next helper takes over");
                Check(world.Planned.SequenceEqual(new[] { false }), "the peer hears that the last one has accounted for nothing");
                await Task.Delay(400).ConfigureAwait(false);
                Check(world.Screens.Look()?.KeysOpen == true && !world.Helper.Typed && world.Helper.InputAllowed == 0, "somebody can look, and nobody can type while a key is down");
                world.Driving = false;
                await Task.Delay(120).ConfigureAwait(false); // Nobody else gives leave any more.
                await world.Until(() => world.Screens.Look()?.Disposition == Disposition.Current, "a good look").ConfigureAwait(false);
                world.Screens.Permit(new FronteraScreenStamp(900, 900), world.Screens.Look(), world.Now + 3000, MayType);
                await Task.Delay(40).ConfigureAwait(false);
                Check(world.Helper.InputAllowed == 0 && world.Helper.All(Op.Permit).All(it => !it.Control), "not even when the attempt asks for it");
                world.Driving = true;
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                if (later == 300)
                {
                    await world.Settled(false, "an end in between").ConfigureAwait(false);
                    Check(!await world.Screens.Gone.ConfigureAwait(false), "leaves that question open");
                    continue;
                }
                world.Keys = FronteraKeysDown.None;
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "until nothing is down").ConfigureAwait(false);
                Check(world.Screens.Look()?.KeysOpen != true, "which closes the question");
                await world.Settled(false, "a helper that has never accounted for its pictures").ConfigureAwait(false);
                Check(await world.Screens.Gone.ConfigureAwait(false), "but no key is held");
            }
    }

    private static async Task GoneWithTheFirstSignIn()
    {
        using (var world = new World { User = false, Session = 1, Input = MayType, SomethingOpen = true }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types before anybody has signed in").ConfigureAwait(false);
            world.Helper.Kill();
            await Task.Delay(34).ConfigureAwait(false);
            Unlock(world);
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "and goes on on the desktop").ConfigureAwait(false);
            Check(world.LocalStops == 0 && world.Ends == 0 && world.Helpers.Count == 2, "in the same session");
        }
    }

    // The Agent has seen the change and has asked for the account, and the helper goes without giving it.
    private static async Task GoneWhileAsked()
    {
        foreach (var notice in new[] { false, true })
            using (var world = new World { Input = MayType, SomethingOpen = true }.Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
                var first = world.Helper;
                world.NoAccount = world.NeverFinishes = true;
                if (notice) world.Screens.Invalidate(); // Windows has reported something, and nobody knows yet what.
                else Unlock(world);
                await world.Until(() => first.All(notice ? Op.Revoke : Op.Finish).Length != 0, "the helper is asked").ConfigureAwait(false);
                first.Kill();
                world.NoAccount = world.NeverFinishes = false;
                if (notice) Unlock(world);
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "the session goes on").ConfigureAwait(false);
                Check(world.LocalStops == 0 && world.Ends == 0 && world.Helpers.Count == 2, "with the next helper");
            }
    }

    // It has accounted for everything, and it goes before it gets anything new to do. Nothing is owed, so nothing is missing.
    private static async Task GoneWithNothingOwed()
    {
        foreach (var unlocks in new[] { true, false })
            using (var world = new World { Input = MayType }.Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
                var first = world.Helper;
                world.Driving = false;
                world.Screens.Invalidate();
                await world.Until(() => world.Screens.KeysAccountedAt != 0, "everything is accounted for").ConfigureAwait(false);
                first.Kill();
                if (unlocks) Unlock(world);
                world.Driving = true;
                await world.Showing(unlocks ? Kind.Ordinary : Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "the next one goes on at once").ConfigureAwait(false);
                Check(world.LocalStops == 0 && world.Planned.SequenceEqual(new[] { true }) && world.Helpers.Count == 2, "and the end before it was no loss");
                await world.Settled(true, "that session").ConfigureAwait(false);
                Check(await world.Screens.Gone.ConfigureAwait(false), "with nothing held");
            }
    }

    // The page stays, so this was no change of Windows. The helper is lost, as before. Nothing else begins while that is decided.
    private static async Task GoneAndNothingFollows()
    {
        using (var world = new World { Input = MayType }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
            var clock = Stopwatch.StartNew();
            world.Helper.Kill();
            await world.Until(() => world.LocalStops == 1, "the session ends", 2500).ConfigureAwait(false);
            Check(clock.ElapsedMilliseconds >= 900 && world.Starts == 1 && world.Screens.Why == "input_unsettled", "after Windows had a moment to say why: " + clock.ElapsedMilliseconds + " ms, " + world.Screens.Why);
            Unlock(world); // Too late.
            await Task.Delay(600).ConfigureAwait(false);
            Check(world.Starts == 1 && world.LocalStops == 1, "and nothing begins again");
            await world.Settled(false, "a helper that was lost").ConfigureAwait(false);
            Check(!await world.Screens.Gone.ConfigureAwait(false), "and nobody can say what it held");
        }
    }

    // Somebody stops while it is not decided yet. That is a Stop like any other, and the question stays open.
    private static async Task GoneAndAStop()
    {
        using (var world = new World { Input = MayType }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
            world.Helper.Kill();
            await world.Until(() => world.Gone.Count == 1, "the peer hears that it is gone").ConfigureAwait(false);
            world.Screens.End();
            Unlock(world);
            await Task.Delay(1300).ConfigureAwait(false);
            Check(world.Starts == 1 && world.LocalStops == 0, "nothing begins after a Stop, and nobody ends it a second time");
            await world.Settled(false, "which").ConfigureAwait(false);
            Check(!await world.Screens.Gone.ConfigureAwait(false), "and nobody can say what that helper held");
        }
    }

    // Windows does not answer a question of the helper any more. It has let go of every key and given everything back, and says only that
    // its work goes on. Another one takes its place. That question ends with its process, so the end of the session is still a clean one.
    // Anything else next to it is not.
    private static async Task QuestionThatHangs()
    {
        foreach (var (what, also) in new (string, Action<Message>)[]
        {
            ("a picture that did not come back", it => it.SharedReturned = false), ("a copy that was kept", it => it.PrivateWiped = false), ("a name that does not fit", it => it.Generation += 1),
        })
            using (var world = new World { Input = MayType }.Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
                world.Bend = account => { account.WorkSettled = false; also(account); };
                world.Front = 2;
                await world.Until(() => world.Helpers[0].Disposed == 1, "it is replaced").ConfigureAwait(false);
                world.Bend = null;
                await world.Settled(false, "a question that hangs, and " + what).ConfigureAwait(false);
            }
        await Task.WhenAll(new (string What, Action<Message> Also)[]
        {
            ("a call to Windows that has not come back", it => { it.Ended--; it.DeliveryDoubted = true; }), ("a key that is held", it => it.Held = 1), ("keys that were not let go", it => it.InputsReleased = false),
            ("a doubt", it => it.DeliveryDoubted = true), ("counts that do not fit", it => it.Ended--),
        }.Select(async key =>
        {
            using (var world = new World { Input = MayType }.Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
                world.Bend = account => { account.WorkSettled = false; key.Also(account); };
                world.Front = 2;
                await EndsInDoubt(world, "a question that hangs, and " + key.What).ConfigureAwait(false);
            }
        })).ConfigureAwait(false);
        using (var world = new World { Input = MayType, NeverFinishes = true, Bend = it => it.WorkSettled = false }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
            await world.Settled(false, "a helper that has to be ended by force").ConfigureAwait(false);
        }
        using (var world = new World { Input = MayType, Bend = it => it.WorkSettled = false }.Start()) // The Stop itself finds it like that.
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
            await world.Settled(true, "a Stop while a question hangs").ConfigureAwait(false);
        }
        using (var world = new World { Desktop = Desktop.Default, Locked = false, Input = MayType }.Start()) // On the desktop nobody asks such a question.
        {
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
            world.Bend = account => account.WorkSettled = false;
            world.Screens.Invalidate();
            await world.Until(() => world.LocalStops == 1, "so there it ends the session").ConfigureAwait(false);
            await world.Settled(false, "which is no clean end").ConfigureAwait(false);
        }
        foreach (var unlocks in new[] { true, false })
            using (var world = new World { Input = MayType }.Start())
            {
                await world.Showing(Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "somebody types").ConfigureAwait(false);
                var first = world.Helper;
                world.Bend = account => { if (first.Disposed == 0) account.WorkSettled = false; }; // As often as it is asked.
                if (unlocks) Unlock(world); else world.Front = 2;
                await world.Until(() => world.Helpers.Count == 2 && first.Disposed == 1, "it is replaced").ConfigureAwait(false);
                await world.Showing(unlocks ? Kind.Ordinary : Kind.SignIn).ConfigureAwait(false);
                await world.Until(() => world.Helper.Typed && world.Helper.MayType, "and the session goes on, with typing").ConfigureAwait(false);
                Check(world.LocalStops == 0 && world.Screens.Look()?.KeysOpen != true && world.Planned.SequenceEqual(new[] { true }), "because no key was ever in doubt");
                await world.Settled(true, "a session in which a question hung").ConfigureAwait(false);
                Check(await world.Screens.Gone.ConfigureAwait(false), "and nothing is held");
            }
    }

    // Something covers the tab with the Stop button. Nobody sees or types anything meanwhile, and the session waits, for longer than
    // anything else may take. Only when the helper gives up on it the session ends.
    private static async Task CoveredStop()
    {
        using (var world = new World { Desktop = Desktop.Default, Locked = false, Input = MayType }.Start())
        {
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            var helper = world.Helper;
            foreach (var flickers in new[] { false, true })
            {
                await world.Until(() => helper.Typed && helper.MayType, "somebody types").ConfigureAwait(false);
                var generation = helper.All(Op.Permit).Last().Generation;
                world.Panel = FronteraPanelState.Starting;
                await world.Until(() => !helper.MayLook && !helper.MayType, "a covered tab takes both away", 600).ConfigureAwait(false);
                var clock = Stopwatch.StartNew();
                var leave = helper.All(Op.Permit).Length;
                while (clock.ElapsedMilliseconds < 3500)
                {
                    if (flickers) // Proven for one look, and covered again.
                    {
                        world.Panel = FronteraPanelState.Visible;
                        await Task.Delay(60).ConfigureAwait(false);
                        world.Panel = FronteraPanelState.Starting;
                    }
                    Check(world.LocalStops == 0 && world.Ends == 0 && world.Helpers.Count == 1, "it ends nothing");
                    if (!flickers) Check(!helper.MayLook && helper.All(Op.Permit).Length == leave, "and nobody sees anything");
                    await Task.Delay(120).ConfigureAwait(false);
                }
                world.Panel = FronteraPanelState.Visible;
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                await world.Until(() => helper.AllowedAgain && helper.MayType, "and then it goes on, with typing").ConfigureAwait(false);
                Check(helper.All(Op.Permit).Last().Generation > generation && world.Screens.Look()?.KeysOpen != true && ReferenceEquals(helper, world.Helper), "on a new screen of the same helper");
            }
            world.Panel = FronteraPanelState.Lost;
            await helper.EndPanel(FronteraPanelEnd.Covered).ConfigureAwait(false);
            await world.Until(() => (world.LocalStops == 1 || world.Ends > 0) && !helper.MayLook, "a tab that stays covered ends it").ConfigureAwait(false);
            await world.Until(() => world.Screens.Why == "panel_covered_timeout", "and says why").ConfigureAwait(false);
            await world.Settled(true, "which is a clean end").ConfigureAwait(false);
        }
    }

    private static async Task PanelComesAndGoes()
    {
        using (var world = new World { Desktop = Desktop.Default, Locked = false }.Start())
        {
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            var helper = world.Helper;
            for (var round = 0; round < 3; round++)
            {
                world.Panel = FronteraPanelState.Starting;
                await world.Until(() => !helper.MayLook, "without its proof the desktop is hidden", 600).ConfigureAwait(false);
                await Task.Delay(300).ConfigureAwait(false);
                Check(!helper.MayLook && world.LocalStops == 0 && world.Ends == 0, "and it ends nothing");
                world.Panel = FronteraPanelState.Visible;
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            }
            world.PanelHangs = true; // It is still said to be visible, with the same proof again and again.
            await world.Until(() => !helper.MayLook && world.Screens.Look()?.Disposition != Disposition.Current, "a proof that gets old hides it as well", 700).ConfigureAwait(false);
            world.PanelHangs = false;
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            Check(world.Helpers.Count == 1, "all of it with one helper");
            await world.Settled(true, "that helper").ConfigureAwait(false);
        }
    }

    private static async Task PanelEnds()
    {
        foreach (var why in new[] { FronteraPanelEnd.Stop, FronteraPanelEnd.Closed, FronteraPanelEnd.Covered, FronteraPanelEnd.Broken, FronteraPanelEnd.Hung, FronteraPanelEnd.Destroyed })
            using (var world = new World { Desktop = Desktop.Default, Locked = false }.Start())
            {
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                var clock = Stopwatch.StartNew();
                await world.Helper.EndPanel(why).ConfigureAwait(false);
                await world.Until(() => world.LocalStops == 1 && !world.Helper.MayLook, why + " ends the attempt", 400).ConfigureAwait(false);
                await Task.Delay(500).ConfigureAwait(false);
                Check(world.LocalStops == 1 && world.Helpers.Count == 1 && world.Screens.Look()?.Disposition != Disposition.Current, "once, and nothing begins again");
                await world.Settled(true, "a helper whose panel has ended").ConfigureAwait(false);
            }
        using (var world = new World { Desktop = Desktop.Default, Locked = false }.Start()) // Only the looks say it.
        {
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            world.Panel = FronteraPanelState.Lost;
            await world.Until(() => world.Ends > 0 && !world.Helper.MayLook, "a panel that is lost ends it also without a word of its own").ConfigureAwait(false);
        }
    }

    // Somebody presses Stop while the PC is being locked. And the panel goes away with the desktop, which is nobody's Stop.
    private static async Task LockMeetsStop()
    {
        foreach (var why in new[] { FronteraPanelEnd.Stop, FronteraPanelEnd.Closed, FronteraPanelEnd.Covered })
            using (var world = new World { Desktop = Desktop.Default, Locked = false, FinishGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously) }.Start())
            {
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                var helper = world.Helper;
                world.Locked = true;
                await world.Until(() => helper.All(Op.Revoke).Length != 0 && helper.All(Op.Finish).Length != 0, "a lock takes the desktop back").ConfigureAwait(false);
                Check(!helper.MayLook, "at once");
                await helper.EndPanel(why).ConfigureAwait(false);
                if (why != FronteraPanelEnd.Covered) await world.Until(() => world.LocalStops == 1, why + " is heard all the same", 1000).ConfigureAwait(false);
                world.FinishGate.SetResult(true);
                if (why != FronteraPanelEnd.Covered)
                {
                    await world.Until(() => helper.Disposed == 1, "the helper ends").ConfigureAwait(false);
                    await Task.Delay(400).ConfigureAwait(false);
                    Check(world.Helpers.Count == 1 && world.LocalStops == 1, "and no other one follows");
                    await world.Settled(true, "a Stop during the lock").ConfigureAwait(false);
                    continue;
                }
                await world.Until(() => world.Helpers.Count == 2, "the lock screen gets its helper").ConfigureAwait(false);
                await world.Showing(Kind.Locked).ConfigureAwait(false);
                Check(world.LocalStops == 0 && world.Planned.SequenceEqual(new[] { true }), "a panel that goes with its desktop is no Stop");
            }
    }

    // The panel hung while the PC was being locked. Such a helper ends without its last word, because somebody may have pressed Stop.
    private static async Task HangsAtTheLock()
    {
        using (var world = new World { Desktop = Desktop.Default, Locked = false, FinishGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously) }.Start())
        {
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            var helper = world.Helper;
            world.Locked = true;
            await world.Until(() => helper.All(Op.Finish).Length != 0, "the desktop's helper is asked to end").ConfigureAwait(false);
            await helper.EndPanel(FronteraPanelEnd.Hung).ConfigureAwait(false);
            await Task.Delay(200).ConfigureAwait(false);
            helper.Kill();
            world.FinishGate.SetResult(true); // Its link is gone, so nobody hears a last word.
            await world.Until(() => world.LocalStops == 1 && world.Gone.Count == 1, "that ends the attempt", 2000).ConfigureAwait(false);
            await Task.Delay(1200).ConfigureAwait(false);
            Check(world.Starts == 1 && world.Planned.SequenceEqual(new[] { false }), "and no other helper follows");
            await world.Settled(false, "an attempt whose panel hung at the lock").ConfigureAwait(false);
        }
    }

    private static async Task DesktopHelperLost()
    {
        using (var world = new World { Desktop = Desktop.Default, Locked = false }.Start())
        {
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            world.Helper.Kill();
            await world.Until(() => world.LocalStops == 1 && world.Gone.Count == 1, "a helper that is lost on the open desktop ends the attempt").ConfigureAwait(false);
            await Task.Delay(400).ConfigureAwait(false);
            Check(world.Helpers.Count == 1 && world.LocalStops == 1 && world.Planned.SequenceEqual(new[] { false }), "its Stop panel went with it, so nobody takes its place");
            await world.Settled(false, "an attempt that lost it").ConfigureAwait(false);
        }
    }

    // It was decided on for a desktop of before something happened, and it starts only now. Also when everything looks the same again.
    private static async Task LateDesktopHelper()
    {
        foreach (var what in new[] { "a notice from Windows", "a lock", "an end" })
            using (var world = new World { Desktop = Desktop.Default, Locked = false, SlowStart = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously) }.Start())
            {
                await world.Until(() => world.Starts == 1, "a helper is being started").ConfigureAwait(false);
                if (what == "a notice from Windows") world.Screens.Invalidate();
                if (what == "a lock") { world.Locked = true; await Task.Delay(400).ConfigureAwait(false); }
                if (what == "an end") world.Screens.End();
                var slow = world.SlowStart;
                world.SlowStart = null;
                slow.SetResult(true);
                await world.Until(() => world.Helpers.Count >= 1 && world.Helpers[0].Disposed == 1, "after " + what + " it is worth nothing").ConfigureAwait(false);
                Check(world.Helpers[0].Heard.Count == 0 && world.LocalStops == 0 && !world.Given.Any(it => it.Number == 1), "nobody has ever talked to it, and the peer has not heard of it");
                if (what == "an end") { await Task.Delay(400).ConfigureAwait(false); Check(world.Starts == 1, "and no other one is started"); continue; }
                await world.Showing(what == "a lock" ? Kind.Locked : Kind.Ordinary).ConfigureAwait(false);
                Check(world.Helpers.Count == 2 && world.Helper.Ordinary == (what != "a lock"), "the right one is started instead");
                await world.Settled(true, "it").ConfigureAwait(false);
            }
    }

    private static async Task SomebodyElsesDesktop()
    {
        foreach (var (what, change) in new (string, Action<World>)[] { ("another person", it => it.Person = 2), ("a sign-out", it => it.User = false), ("a remote session", it => Volatile.Write(ref it.Protocol, 2)), ("another session", it => Volatile.Write(ref it.Session, 4)) })
            using (var world = new World { Desktop = Desktop.Default, Locked = false }.Start())
            {
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                Check(world.Helper.Logon.Session == 2 && world.Helper.Logon.LogonSid == "logon1", "the helper belongs to the person who is there");
                change(world);
                await world.Until(() => world.Ends > 0 && !world.Helper.MayLook, what + " ends the attempt").ConfigureAwait(false);
                await Task.Delay(400).ConfigureAwait(false);
                Check(world.Helpers.Count == 1, "and nobody gets another helper");
            }
    }

    // A helper that does not say what it was started as, or that changes its story about the panel.
    private static async Task WrongPart()
    {
        foreach (var (what, desktop, bend) in new (string, bool, Action<Played, Message>)[]
        {
            ("a lock screen helper with a panel", false, (it, look) => { look.Panel = FronteraPanelState.Visible; look.PanelSequence = 1; look.PanelAt = look.At; }),
            ("a desktop helper without one", true, (it, look) => { look.Panel = FronteraPanelState.None; look.PanelSequence = look.PanelAt = 0; }),
            ("a proof with another time", true, (it, look) => { look.PanelSequence = 7; }),
            ("a proof that counts down", true, (it, look) => { if (look.PanelSequence > 3) look.PanelSequence = 1; }),
            ("a proof of later", true, (it, look) => look.PanelAt = look.At + 3_000_000),
        })
            using (var world = new World { Desktop = Desktop.Default, Locked = !desktop, BendLook = bend }.Start())
            {
                await world.Until(() => world.Helpers.Count >= 1 && world.Helpers[0].Disposed == 1, what + " is ended").ConfigureAwait(false);
                if (desktop) await world.Until(() => world.LocalStops == 1, "and on the open desktop the attempt with it").ConfigureAwait(false);
            }
    }

    // The desktop's helper goes because the PC is locked. Another one follows only when it has accounted for everything. Otherwise the
    // attempt is over, and nothing that comes later makes its result a clean one.
    private static async Task AccountAtTheLock()
    {
        foreach (var what in new[] { "everything", "kept something", "no account", "never finishes", "kept a key" })
            using (var world = new World { Desktop = Desktop.Default, Locked = false, Keeps = what == "kept something", NoAccount = what == "no account", NeverFinishes = what == "never finishes" }.Start())
            {
                var clean = what == "everything";
                if (what == "kept a key") world.Bend = account => account.InputsReleased = false;
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                world.Locked = true;
                await world.Until(() => world.Gone.Count == 1, "the desktop's helper goes").ConfigureAwait(false);
                Check(world.Planned.SequenceEqual(new[] { clean }), what + (clean ? ": its end is planned" : ": that end is not planned"));
                world.Keeps = world.NoAccount = world.NeverFinishes = false;
                world.Bend = null;
                if (clean) await world.Showing(Kind.Locked).ConfigureAwait(false);
                else
                {
                    await world.Until(() => world.LocalStops == 1, what + " ends the attempt", 1000).ConfigureAwait(false);
                    await Task.Delay(1500).ConfigureAwait(false);
                    Check(world.Starts == 1 && world.LocalStops == 1 && world.Screens.Look()?.Disposition != Disposition.Current, what + ": and nobody takes its place");
                }
                await world.Settled(clean, what).ConfigureAwait(false);
                Check(await world.Screens.Gone.ConfigureAwait(false) == (what != "kept a key"), what + ": and whether a key may be held is kept as well");
            }
    }

    // Somebody changes where Windows asks for approvals, while a session is running. Windows needs no restart for that.
    private static async Task ApprovalsMove()
    {
        using (var world = new World { Desktop = Desktop.Default, Locked = false }.Start())
        {
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            var helper = world.Helper;
            foreach (var breaks in new[] { false, true })
            {
                var generation = helper.All(Op.Permit).Last().Generation;
                if (breaks) world.MixedBreaks = true; else world.Mixed = true;
                await world.Until(() => !helper.MayLook && world.Screens.Look()?.Reason == FronteraObservationReason.LocalApproval, "an open desktop that an approval could be on is hidden", 1000).ConfigureAwait(false);
                var leave = helper.All(Op.Permit).Length;
                await Task.Delay(500).ConfigureAwait(false);
                Check(helper.All(Op.Permit).Length == leave && !helper.MayLook && world.Ends == 0 && world.LocalStops == 0 && world.Screens.Look().Disposition == Disposition.Suspend, "for as long as that is so, also when nobody can tell");
                world.Mixed = world.MixedBreaks = false;
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                Check(helper.All(Op.Permit).Last().Generation > generation, "and then it is a new screen");
            }
            await world.Settled(true, "that session").ConfigureAwait(false);
        }
        using (var world = new World { Desktop = Desktop.Default, Locked = false }.Start()) // Decided on just before the change, and said just after it.
            for (var round = 0; round < 5; round++)
            {
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
                world.Driving = false;
                await Task.Delay(120).ConfigureAwait(false); // Nobody else gives leave any more.
                bool Give(out int more)
                {
                    var look = world.Screens.Look();
                    var before = world.Helper.All(Op.Permit).Length;
                    if (look?.Disposition == Disposition.Current) world.Screens.Permit(new FronteraScreenStamp(900 + (uint)round, 900 + (uint)round), look, world.Now + 3000, default);
                    Thread.Sleep(40);
                    more = world.Helper.All(Op.Permit).Length - before;
                    return look?.Disposition == Disposition.Current;
                }
                await world.Until(() => Give(out var more) && more == 1, "leave goes out at once").ConfigureAwait(false);
                await world.Until(() => world.Screens.Look()?.Disposition == Disposition.Current, "and the next look is there").ConfigureAwait(false);
                world.Mixed = true;
                Give(out var late);
                Check(late == 0, "but not when approvals have moved since that look");
                world.Mixed = false;
                world.Driving = true;
            }
        using (var world = new World { Desktop = Desktop.Default, Locked = false, Mixed = true }.Start())
        {
            await Task.Delay(900).ConfigureAwait(false);
            Check(world.Starts == 0 && world.Ends == 0, "nor does a helper for such a desktop start");
            world.Locked = true;
            await world.Showing(Kind.Locked).ConfigureAwait(false);
            Check(!world.Helper.Ordinary, "the lock screen has nothing to do with that");
        }
    }

    // The helper names the panel as not proven in a single look, because it was away between two of them.
    private static async Task ShortBreak()
    {
        using (var world = new World { Desktop = Desktop.Default, Locked = false }.Start())
        {
            await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            for (var round = 0; round < 3; round++)
            {
                var helper = world.Helper;
                var before = helper.All(Op.Permit).Last();
                var doubts = world.Doubts;
                var once = 0;
                long away = 0;
                world.BendLook = (it, look) => { if (Interlocked.Exchange(ref once, 1) == 0) { look.Panel = FronteraPanelState.Starting; Interlocked.Exchange(ref away, (long)look.Look); } };
                await world.Until(() => Interlocked.Read(ref away) != 0 && world.Doubts > doubts, "one such look is enough").ConfigureAwait(false);
                await world.Until(() => helper.All(Op.Permit).Last().Generation > before.Generation, "then there is a new screen").ConfigureAwait(false);
                var next = helper.All(Op.Permit).First(it => it.Generation > before.Generation);
                Check((long)next.Look >= Interlocked.Read(ref away) + 2 && world.LocalStops == 0 && world.Helpers.Count == 1, "after two new proofs, with the same helper");
                await world.Showing(Kind.Ordinary).ConfigureAwait(false);
            }
            await world.Settled(true, "that helper").ConfigureAwait(false);
        }
    }

    private static async Task PeerRefused()
    {
        using (var world = new World { RefusesPeer = true }.Start())
        {
            await world.Until(() => world.Helpers.Count >= 1 && world.Helpers[0].Disposed == 1, "a helper whose peer cannot get the memory is ended").ConfigureAwait(false);
            Check(world.Given.Count == 0 && world.Gone.Count == 0 && world.Helpers[0].Withheld > 0, "and nobody hears of it");
            world.RefusesPeer = false;
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
        }
    }

    private static async Task HangsAtTheEnd()
    {
        using (var world = new World { NeverFinishes = true }.Start())
        {
            await world.Showing(Kind.SignIn).ConfigureAwait(false);
            await world.Settled(false, "a helper that never finishes").ConfigureAwait(false);
            Check(world.Helper.Terminated > 0, "it is ended by force");
        }
    }
}
