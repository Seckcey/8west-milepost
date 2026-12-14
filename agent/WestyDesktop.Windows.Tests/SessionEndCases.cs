using EightWest.Desktop;
using EightWest.Endpoint;
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class SessionEndCases
{
    [DllImport("user32.dll")]
    private static extern IntPtr SendMessageTimeout(IntPtr window, int message, IntPtr wParam,
        IntPtr lParam, uint flags, uint timeout, out IntPtr result);

    private static void Check(bool value, string name)
    { if (!value) throw new Exception(name); }

    private static void Send(IntPtr handle, int message, int value = 0, int flags = 0)
    {
        Check(handle != IntPtr.Zero && handle != new IntPtr(0xffff), "fixture handle");
        var clock = Stopwatch.StartNew();
        Check(SendMessageTimeout(handle, message, new IntPtr(value), new IntPtr(flags), 2, 3000, out var result)
            != IntPtr.Zero, "window answered");
        if (message == 0x11) Check(result == new IntPtr(1) && clock.ElapsedMilliseconds < 500, "prompt query agreement");
    }

    internal static void Run()
    {
        PlainClose(false);
        PlainClose(true);
        int stops = 0, ends = 0;
        using (var chat = new CompanionWindow())
        using (var bar = new ControlBar(() => stops++))
        using (var watcher = new SessionEndWatcher(chat, () => false, () => ends++))
        {
            Send(watcher.Handle, 0x11);
            Check(!chat.IsHandleCreated, "query before chat initialization");
            var hidden = chat.Handle;
            Send(hidden, 0x11);
            Check(!chat.Visible && chat.Handle == hidden, "hidden chat stays hidden");
            chat.Show();
            Application.DoEvents();
            foreach (var handle in new[] { watcher.Handle, chat.Handle, bar.Handle })
            {
                Send(handle, 0x11, 0, 1);
                Send(handle, 0x16, 0, 1);
            }
            Check(ends == 0 && stops == 0 && chat.Visible && !bar.Visible, "cancelled session preserves windows");
            using (var dialog = new Form { Opacity = 0, ShowInTaskbar = false })
            {
                bool pending = false;
                dialog.Shown += (s, e) =>
                {
                    Send(dialog.Handle, 0x11);
                    Send(dialog.Handle, 0x16);
                    pending = dialog.Visible && dialog.DialogResult == DialogResult.None;
                    dialog.DialogResult = DialogResult.OK;
                };
                var accepted = watcher.Review(() => dialog.ShowDialog(chat) == DialogResult.OK);
                Check(pending && accepted, "a query leaves modal review pending");
            }
            chat.Close();
            Check(!chat.Visible && chat.Handle == hidden && !chat.IsDisposed, "close still hides chat");
            bar.Close();
            Check(stops == 1 && !bar.IsDisposed, "user close still stops control");
            Send(watcher.Handle, 0x16, 1, 1);
            Check(ends == 1, "close-app ends the session");
        }
        Console.WriteLine("PASS session windows");
        RunChild("send");
        RunChild("slow");
        RunChild("starting");
        RunChild("watchdog");
        try { RunChild("missing"); }
        catch (Exception error) when (error.Message.Contains("exit 1: browser: lock absent (12)"))
        {
            Console.WriteLine("PASS session child failure detail");
            return;
        }
        throw new Exception("missing lock was not reported");
    }

    private static void PlainClose(bool cancelled)
    {
        int stops = 0, ends = 0;
        using (var chat = new CompanionWindow())
        using (var bar = new ControlBar(() => stops++))
        using (var watcher = new SessionEndWatcher(chat, () => false, () => ends++))
        {
            chat.Show();
            bar.Show();
            var chatHandle = chat.Handle;
            var barHandle = bar.Handle;
            if (cancelled)
            {
                foreach (var handle in new[] { chatHandle, barHandle, watcher.Handle })
                {
                    Send(handle, 0x11);
                    Send(handle, 0x16);
                }
                Check(chat.Visible && bar.Visible && stops == 0 && ends == 0, "cancel leaves both windows visible");
            }
            Send(chatHandle, 0x10);
            Send(barHandle, 0x10);
            Check(!chat.IsDisposed && !chat.Visible && chat.Handle == chatHandle && ends == 0, "plain close hides chat");
            Check(!bar.IsDisposed && !bar.Visible && bar.Handle == barHandle && stops == 1, "plain close stops control");
            chat.Show();
            bar.Show();
            Check(chat.Visible && bar.Visible, "both windows reopen");
        }
    }

    private static ProcessStartInfo StartInfo(string argument) => new ProcessStartInfo(
        Assembly.GetExecutingAssembly().Location, argument) { UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory,
            RedirectStandardInput = true, RedirectStandardOutput = true };

    internal static int Browser(string lease)
    {
        Console.ReadLine();
        Thread.Sleep(250);
        return ProbeLock(lease);
    }

    private static int ProbeLock(string lease)
    {
        if (!Path.IsPathRooted(lease) || Path.GetFileName(lease) != "profile.lock"
            || !File.Exists(Path.Combine(Path.GetDirectoryName(lease), "profile", "Cookies"))) return 11;
        try
        {
            using (File.Open(lease, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) return 13;
        }
        catch (FileNotFoundException) { return 12; }
        catch (IOException error) when ((error.HResult & 0xffff) == 32) { return 0; } // Sharing violation
        catch (Exception error) { return error.HResult; }
    }

    private static void CheckLock(string stage, int result)
    {
        switch (result)
        {
            case 0: return;
            case 11: throw new Exception(stage + ": incorrect profile path (11)");
            case 12: throw new Exception(stage + ": lock absent (12)");
            case 13: throw new Exception(stage + ": lock file present but unlocked (13)");
            default: throw new Exception(stage + ": lock check failed 0x" + result.ToString("X8"));
        }
    }

    internal static int Child(string mode)
    {
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
        if (mode == "watchdog")
        {
            using (var view = new Control())
            {
                Console.WriteLine("ready");
                Console.ReadLine();
                view.Disposed += (s, e) => { Console.WriteLine("stalled"); Thread.Sleep(Timeout.Infinite); };
                SessionEnd.Exit(() => { }, view, () => null, () => { }, null, null, false, Task.CompletedTask,
                    token => Task.CompletedTask);
                return 2;
            }
        }
        var root = Path.Combine(Path.GetTempPath(), "session-" + Guid.NewGuid().ToString("N"));
        var folder = Path.Combine(root, "8WestIT", "Westy", "WebView");
        var lease = Path.Combine(folder, "profile.lock");
        var cookies = Path.Combine(folder, "profile", "Cookies");
        var slow = mode == "slow";
        var starting = mode == "starting";
        var exitCode = 0;
        using (var profile = new ChatProfile(root, 1))
        using (var job = new EndpointProcessJob())
        using (var command = EndpointRuntimeProcess.Start(StartInfo("--session-wait"), job))
        using (var client = CuaMcpClient.ForTest(EndpointRuntimeProcess.StartRoot(StartInfo("--fake-cua")), "fixture"))
        using (var driver = Process.GetProcessById(client.ProcessId))
        using (var browser = Process.Start(StartInfo(slow || starting ? "--session-wait" : "--session-browser \"" + lease + "\"")))
        using (var context = new ApplicationContext())
        {
            void OnWindow(Action action)
            {
                try { action(); }
                catch (Exception error)
                {
                    exitCode = 1;
                    Console.WriteLine(error.Message);
                    context.ExitThread();
                }
            }

            Check(profile.OpenAsync(path => Task.CompletedTask).GetAwaiter().GetResult(), "fixture profile");
            File.WriteAllText(cookies, "saved");
            var stamp = File.GetLastWriteTimeUtc(cookies);
            client.Initialize(CancellationToken.None).GetAwaiter().GetResult();
            using var view = new Control();
            var ending = false;
            var lockAtDisposal = -1;
            view.Disposed += (s, e) =>
            {
                lockAtDisposal = ProbeLock(lease);
                if (mode == "missing") profile.Dispose();
                if (!slow && !starting) browser.StandardInput.Close();
            };
            using (var chat = new CompanionWindow())
            using (var timeout = new System.Windows.Forms.Timer { Interval = 12000 })
            using (var watcher = new SessionEndWatcher(chat, () => ending, () => OnWindow(() =>
            {
                if (ending) return;
                ending = true;
                var clock = Stopwatch.StartNew();
                SessionEnd.Exit(() => { }, view, () => starting ? (int?)null : browser.Id, job.Dispose,
                    profile, client, true, Task.CompletedTask,
                    token => slow ? Task.Delay(Timeout.Infinite, token) : Task.CompletedTask);
                Check(view.IsDisposed, "view disposed");
                CheckLock("view disposal", lockAtDisposal);
                Check(driver.WaitForExit(500) && command.HasExited, "owned work exited");
                Check(clock.ElapsedMilliseconds < 3000, "session exit budget");
                if (slow || starting)
                {
                    Check(!browser.HasExited && clock.ElapsedMilliseconds >= 1450, "browser outlives the wait");
                    browser.StandardInput.Close();
                }
                else
                {
                    Check(browser.HasExited, "browser: still running after wait");
                    CheckLock("browser", browser.ExitCode);
                }
                Check(!File.Exists(lease), "profile released after the wait");
                Check(File.ReadAllText(cookies) == "saved" && File.GetLastWriteTimeUtc(cookies) == stamp
                    && !File.Exists(Path.Combine(folder, "reset-pending")), "profile data preserved");
                Console.WriteLine("ended");
                context.ExitThread();
            })))
            {
                timeout.Tick += (s, e) => context.ExitThread();
                timeout.Start();
                var handle = chat.Handle;
                chat.BeginInvoke(new Action(() => OnWindow(() =>
                {
                    Console.WriteLine("ready");
                    Console.ReadLine();
                    if (slow)
                    {
                        client.Call(new CuaCommand { method = "tools/call",
                            permissions = new CuaPermissions { desktop = true, browser = true, launch = true },
                            params_json = "{\"name\":\"pause_input\",\"arguments\":{}}" }, CancellationToken.None).GetAwaiter().GetResult();
                    }
                    if (mode != "restart-manager")
                    {
                        var target = slow ? handle : watcher.Handle;
                        Send(target, 0x11);
                        Send(target, 0x16, 1);
                    }
                })));
                Application.Run(context);
            }
        }
        Directory.Delete(root, true);
        return exitCode;
    }

    internal static void RunChild(string mode)
    {
        using (var child = Process.Start(StartInfo("--session-child " + mode)))
        {
            try
            {
                var ready = child.StandardOutput.ReadLineAsync();
                Check(ready.Wait(5000) && ready.Result == "ready", mode + " child startup failed");
                var clock = Stopwatch.StartNew();
                child.StandardInput.Close();
                var close = mode == "restart-manager" ? Task.Run(() => CloseFixture(child)) : Task.CompletedTask;
                var exited = child.WaitForExit(5000);
                if (close.IsFaulted) close.GetAwaiter().GetResult();
                Check(exited, mode + " child exceeded 5 seconds");
                var line = child.StandardOutput.ReadLine();
                if (mode == "watchdog")
                    Check(line == "stalled" && child.ExitCode == -1 && clock.ElapsedMilliseconds >= 3900,
                        "watchdog exit " + child.ExitCode + " after " + clock.ElapsedMilliseconds + "ms: " + line);
                else Check(child.ExitCode == 0 && line == "ended", mode + " child exit " + child.ExitCode + ": " + line);
                close.GetAwaiter().GetResult();
                Console.WriteLine("PASS session exit " + mode);
            }
            finally
            {
                if (!child.HasExited) { child.Kill(); child.WaitForExit(2000); }
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UniqueProcess { public int Pid; public System.Runtime.InteropServices.ComTypes.FILETIME Start; }
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint session, int flags, StringBuilder key);
    [DllImport("rstrtmgr.dll")]
    private static extern int RmRegisterResources(uint session, uint files, IntPtr paths, uint count,
        UniqueProcess[] processes, uint services, IntPtr names);
    [DllImport("rstrtmgr.dll")]
    private static extern int RmShutdown(uint session, uint flags, IntPtr callback);
    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint session);

    private static void CloseFixture(Process child)
    {
        var start = child.StartTime.ToFileTimeUtc();
        var fixture = new UniqueProcess { Pid = child.Id };
        fixture.Start.dwLowDateTime = (int)start;
        fixture.Start.dwHighDateTime = (int)(start >> 32);
        var started = RmStartSession(out var session, 0, new StringBuilder(33));
        Check(started == 0, "start fixture session " + started);
        try
        {
            Check(RmRegisterResources(session, 0, IntPtr.Zero, 1, new[] { fixture }, 0, IntPtr.Zero) == 0,
                "register only the test process");
            var result = RmShutdown(session, 0, IntPtr.Zero);
            Check(result == 0, "close fixture " + result);
        }
        finally { RmEndSession(session); }
    }
}
