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

        internal SessionEndWatcher(Form chat, Func<bool> exiting, Action end)
        {
            this.end = end;
            this.chat = chat;
            // A background launch can have no chat handle yet.
            CreateHandle(new CreateParams());
            chat.FormClosing += (s, e) =>
            {
                if (!SessionEnd.HideOnClose((int)e.CloseReason, exiting())) return;
                e.Cancel = true;
                chat.Hide();
            };
            // The chat can receive the final message first, before it disposes its controls.
            chat.FormClosed += (s, e) => { if (e.CloseReason == CloseReason.WindowsShutDown) end(); };
        }

        // WinForms gives a modal form a Cancel result even on a query. Attach
        // only to this review, once ShowDialog has entered its message loop.
        internal bool Review(Func<bool> show)
        {
            var guard = new ReviewWindow();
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

        private sealed class ReviewWindow : NativeWindow
        {
            protected override void WndProc(ref Message message)
            {
                if (message.Msg == 0x11) { message.Result = new IntPtr(1); return; }
                if (message.Msg != 0x16) base.WndProc(ref message);
            }
        }

        protected override void WndProc(ref Message message)
        {
            switch (SessionEnd.Classify(message.Msg, message.WParam))
            {
                case SessionMessage.Query: message.Result = new IntPtr(1); return;
                case SessionMessage.Cancelled: return;
                case SessionMessage.End: end(); return;
                default: base.WndProc(ref message); return;
            }
        }

        public void Dispose() => DestroyHandle();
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

        internal static void Drain(Stopwatch clock, Process browser, ChatProfile profile, CuaMcpClient driver,
            bool ready, Task cleanup, Func<CancellationToken, Task> notify)
        {
            var budget = Remaining(clock.ElapsedMilliseconds);
            try
            {
                using (var deadline = new CancellationTokenSource(budget))
                {
                    var token = deadline.Token;
                    var farewell = Task.Run(() => notify(token), token);
                    var end = driver == null ? cleanup : Task.Run(() => driver.EndForExit(ready, token));
                    var flush = browser == null ? Task.CompletedTask : Task.Run(() => browser.WaitForExit(budget));
                    Try(() => Task.WaitAll(new[] { farewell, end, flush }, Remaining(clock.ElapsedMilliseconds)));
                    Try(deadline.Cancel);
                }
            }
            finally
            {
                Try(() => driver?.Abort());
                Try(profile.Dispose);
            }
        }
#endif

        internal static bool HideOnClose(int reason, bool exiting) => !exiting && reason == 3; // CloseReason.UserClosing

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
