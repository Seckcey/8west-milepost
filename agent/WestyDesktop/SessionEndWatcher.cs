using System;
using System.Threading;
using System.Threading.Tasks;
#if NETFRAMEWORK
using System.Diagnostics;
using System.Windows.Forms;
#endif

namespace EightWest.Desktop
{
    internal enum SessionMessage { Other, Query, Cancelled, End }

#if NETFRAMEWORK
    internal sealed class SessionEndWatcher : NativeWindow, IDisposable
    {
        private readonly Action end;
        private readonly Form chat;
        private readonly SessionWindow chatWindow;

        internal SessionEndWatcher(Form chat, Func<bool> exiting, Action end)
        {
            this.end = end;
            this.chat = chat;
            // A background launch can have no chat handle yet.
            CreateHandle(new CreateParams());
            chatWindow = new SessionWindow(end);
            chat.HandleCreated += AttachChat;
            if (chat.IsHandleCreated) AttachChat(chat, EventArgs.Empty);
            chat.FormClosing += (s, e) =>
            {
                if (!SessionEnd.HideOnClose((int)e.CloseReason, exiting(), chatWindow.Handle != IntPtr.Zero)) return;
                e.Cancel = true;
                chat.Hide();
            };
        }

        private void AttachChat(object sender, EventArgs e) => chatWindow.AssignHandle(chat.Handle);

        // WinForms gives a modal form a Cancel result even on a query. Attach
        // only to this review, once ShowDialog has entered its message loop.
        internal bool Review(Func<bool> show)
        {
            var guard = new SessionWindow(null);
            var reviewing = true;
            var handle = chat.Handle;
            chat.BeginInvoke(new Action(() =>
            {
                if (!reviewing) return;
                foreach (Form form in Application.OpenForms)
                    if (form.Modal && form.Owner == chat) { guard.AssignHandle(form.Handle); break; }
            }));
            try { return show(); }
            finally
            {
                reviewing = false;
                if (guard.Handle != IntPtr.Zero) guard.ReleaseHandle();
            }
        }

        private sealed class SessionWindow : NativeWindow
        {
            private readonly Action end;
            internal SessionWindow(Action end) { this.end = end; }

            protected override void WndProc(ref Message message)
            {
                if (!HandleSessionMessage(ref message, end)) base.WndProc(ref message);
            }
        }

        protected override void WndProc(ref Message message)
        {
            if (!HandleSessionMessage(ref message, end)) base.WndProc(ref message);
        }

        // WinForms can retain WindowsShutDown for a later WM_CLOSE after cancellation.
        internal static bool HandleSessionMessage(ref Message message, Action end)
        {
            switch (SessionEnd.Classify(message.Msg, message.WParam))
            {
                case SessionMessage.Query: message.Result = new IntPtr(1); return true;
                case SessionMessage.Cancelled: return true;
                case SessionMessage.End: end?.Invoke(); return true;
                default: return false;
            }
        }

        public void Dispose()
        {
            chat.HandleCreated -= AttachChat;
            if (chatWindow.Handle != IntPtr.Zero) chatWindow.ReleaseHandle();
            DestroyHandle();
        }
    }
#endif

    internal static class SessionEnd
    {
        internal static int WatchdogDelay(long elapsed) => (int)Math.Max(0, 4000 - elapsed);
        internal static int Remaining(long elapsed) => (int)Math.Max(0, Math.Min(1500, 3000 - elapsed));

#if NETFRAMEWORK
        internal static void Try(Action cleanup)
        {
            try { cleanup(); } catch { /* Continue releasing independent resources. */ }
        }

        internal static void Exit(Action prepare, IDisposable view, Func<int?> browserId, Action stop,
            ChatProfile profile, CuaMcpClient driver, bool ready, Task cleanup, Func<CancellationToken, Task> notify)
        {
            var clock = Stopwatch.StartNew();
            // The three-second budget limits waits. Only the watchdog bounds synchronous
            // UI work, including view, connection, terminal and tray disposal.
            Try(() => new Thread(() =>
            {
                Thread.Sleep(WatchdogDelay(clock.ElapsedMilliseconds));
                // The desktop driver, unlike terminal work, has no kill-on-close job.
                Try(() => driver?.KillRoot());
                Try(() => Process.GetCurrentProcess().Kill());
            }) { IsBackground = true }.Start());
            Try(prepare);
            Process browser = null;
            Try(() =>
            {
                if (browserId() is int id)
                {
                    browser = Process.GetProcessById(id);
                    var handle = browser.Handle;
                }
            });
            Try(() => view?.Dispose());
            Try(stop);
            var budget = Remaining(clock.ElapsedMilliseconds);
            try
            {
                using (var deadline = new CancellationTokenSource(budget))
                {
                    var token = deadline.Token;
                    var farewell = Task.Run(() => notify(token), token);
                    var end = driver == null ? cleanup : Task.Run(() => driver.EndForExit(ready, token));
                    // A starting view may not have published its browser PID yet.
                    var flush = browser != null ? Task.Run(() => browser.WaitForExit(budget))
                        : view != null ? Task.Delay(budget) : Task.CompletedTask;
                    Try(() => Task.WaitAll(new[] { farewell, end, flush }, Remaining(clock.ElapsedMilliseconds)));
                    Try(deadline.Cancel);
                }
            }
            finally
            {
                Try(() => driver?.Abort());
                Try(() => profile?.Dispose());
                Try(() => browser?.Dispose());
            }
        }
#endif

        internal static bool HideOnClose(int reason, bool exiting, bool sessionMessagesHandled = false)
            => !exiting && (sessionMessagesHandled || reason == 3); // CloseReason.UserClosing

        internal static SessionMessage Classify(int message, IntPtr wParam)
        {
            if (message == 0x11) return SessionMessage.Query;
            if (message != 0x16) return SessionMessage.Other;
            return wParam == IntPtr.Zero ? SessionMessage.Cancelled : SessionMessage.End;
        }

        internal static Task Farewell(Func<string, object, CancellationToken, Task> send, DesktopGrant grant,
            string action, string fingerprint, CancellationToken deadline)
        {
            async Task Notify(string operation, object data)
            {
                try { await send(operation, data, deadline).ConfigureAwait(false); }
                catch { /* The lease expires independently. */ }
            }
            return Task.WhenAll(
                grant == null ? Task.CompletedTask : Notify("stop", new { grant.task_id, grant.epoch, reason = "companion_closed" }),
                action == null ? Task.CompletedTask : Notify("shell_stop", new { action_id = action, fingerprint }));
        }
    }
}
