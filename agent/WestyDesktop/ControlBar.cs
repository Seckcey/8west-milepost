using System;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace EightWest.Desktop
{
    internal sealed class ControlBar : Form
    {
        private readonly Action stop;
        private readonly Label notice = new Label { TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(12, 4, 8, 4), Cursor = Cursors.SizeAll,
            AccessibleDescription = "Drag to move the control bar to another screen edge." };
        private sealed class TakeControlButton : Button
        {
            // WinForms normally selects/focuses a button on mouse-down even on
            // a no-activate form. Keep Invoke/PerformClick while skipping focus.
            protected override void WndProc(ref Message message)
            {
                if (message.Msg != 0x0201 && message.Msg != 0x0203) { base.WndProc(ref message); return; }
                SetStyle(ControlStyles.Selectable, false);
                try { base.WndProc(ref message); }
                finally { SetStyle(ControlStyles.Selectable, true); }
            }
        }
        private readonly Button button = new TakeControlButton { Width = 174, TabStop = false,
            FlatStyle = FlatStyle.Flat };
        private readonly ControlGlow glow;
        private bool placed, dragging, correcting, arranging;
        private Point dragOrigin, windowOrigin;
        internal bool CaptureExclusionRequested { get; private set; }

        public bool Controlling { set {
            notice.Text = value ? "Westy is working on your request. Stop at any time." : "Westy is running computer work. Take control to stop.";
            button.Text = "Take control · Ctrl+Alt+F12";
        } }
        protected override bool ShowWithoutActivation => true;
        protected override CreateParams CreateParams { get { var p = base.CreateParams; p.ExStyle |= 0x08000000 | 0x80; return p; } }

        public ControlBar(Action stop)
        {
            SuspendLayout();
            this.stop = stop; Text = "Westy computer control";
            AutoScaleDimensions = new SizeF(96, 96); AutoScaleMode = AutoScaleMode.Dpi;
            Font = new Font("Segoe UI", 9); ClientSize = new Size(400, 52);
            FormBorderStyle = FormBorderStyle.None; StartPosition = FormStartPosition.Manual;
            TopMost = true; ShowInTaskbar = false;
            BackColor = Color.FromArgb(18, 29, 43); ForeColor = Color.FromArgb(235, 240, 245);
            button.BackColor = Color.FromArgb(140, 218, 195); button.ForeColor = Color.FromArgb(14, 35, 34);
            button.FlatAppearance.BorderSize = 0;
            button.Click += (s, e) => stop(); Controls.Add(button); Controls.Add(notice);
            notice.MouseDown += (s, e) => {
                if (e.Button != MouseButtons.Left) return;
                dragging = true; dragOrigin = Cursor.Position; windowOrigin = Location; notice.Capture = true;
            };
            notice.MouseMove += (s, e) => {
                if (dragging) Location = new Point(windowOrigin.X + Cursor.Position.X - dragOrigin.X,
                    windowOrigin.Y + Cursor.Position.Y - dragOrigin.Y);
            };
            notice.MouseUp += (s, e) => { if (e.Button == MouseButtons.Left) EndDrag(); };
            notice.MouseCaptureChanged += (s, e) => { if (!notice.Capture) EndDrag(); };
            Controlling = false; ResumeLayout(true);
            var ignored = Handle;
            // Every monitor glows while the bar is shown; the bar stays above the glow.
            glow = new ControlGlow(() => {
                if (IsHandleCreated && !IsDisposed && Visible) SetWindowPos(Handle, new IntPtr(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010 | 0x0200);
            });
            FormClosing += (s, e) => {
                e.Cancel = true; stop(); Hide();
            };
        }

        // A wholly visible edge position, including negative/offset monitors and
        // taskbars on any side. Dragging can cross monitors; only release docks.
        internal static Rectangle EdgeBounds(Rectangle bounds, Rectangle area, int margin, bool first)
        {
            var width = Math.Min(bounds.Width, area.Width); var height = Math.Min(bounds.Height, area.Height);
            var gapX = Math.Min(Math.Max(0, margin), Math.Max(0, (area.Width - width) / 2));
            var gapY = Math.Min(Math.Max(0, margin), Math.Max(0, (area.Height - height) / 2));
            var left = area.Left + gapX; var top = area.Top + gapY;
            var right = area.Right - gapX - width; var bottom = area.Bottom - gapY - height;
            var x = Math.Max(left, Math.Min(bounds.X, right)); var y = Math.Max(top, Math.Min(bounds.Y, bottom));
            if (first) return new Rectangle(right, bottom, width, height);
            var distance = Math.Min(Math.Min(x - left, right - x), Math.Min(y - top, bottom - y));
            if (bottom - y == distance) y = bottom;
            else if (right - x == distance) x = right;
            else if (x - left == distance) x = left;
            else y = top;
            return new Rectangle(x, y, width, height);
        }

        private void Place()
        {
            if (correcting || dragging || IsDisposed || !IsHandleCreated) return;
            correcting = true;
            try {
                var screen = placed ? Screen.FromRectangle(Bounds) : Screen.FromHandle(NativeMethods.GetForegroundWindow());
                var dpi = Math.Max(96, (int)NativeMethods.GetDpiForWindow(Handle));
                // Recompute the preferred size after DPI/display changes; an
                // earlier small monitor must not permanently shrink the button.
                var desired = new Rectangle(Location, new Size(400 * dpi / 96, 52 * dpi / 96));
                var fitted = EdgeBounds(desired, screen.WorkingArea, 8 * dpi / 96, !placed);
                button.Width = Math.Min(174 * dpi / 96, fitted.Width);
                Bounds = fitted; placed = true;
            } finally { correcting = false; }
        }
        private void EndDrag()
        {
            if (!dragging) return;
            dragging = false; notice.Capture = false; Place();
        }

        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e);
            if (arranging || button == null || notice == null) return;
            arranging = true;
            try {
                button.Bounds = new Rectangle(Math.Max(0, ClientSize.Width - button.Width), 0,
                    Math.Min(button.Width, ClientSize.Width), ClientSize.Height);
                notice.Bounds = new Rectangle(0, 0, button.Left, ClientSize.Height);
            } finally { arranging = false; }
        }
        protected override void OnVisibleChanged(EventArgs e)
        {
            if (Visible) Place(); else EndDrag();
            base.OnVisibleChanged(e);
            if (Visible) glow?.Show(); else glow?.Hide();
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) glow?.Dispose();
            base.Dispose(disposing);
        }
        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeMethods.RegisterHotKey(Handle, 1, 0x0001 | 0x0002 | 0x4000, 0x7B);
            // Keep this always-visible control out of supported OS captures.
            // Failure does not hide the control or prevent Take control/Ctrl+Alt+F12.
            CaptureExclusionRequested = SetWindowDisplayAffinity(Handle, 0x11);
        }
        protected override void OnHandleDestroyed(EventArgs e)
        {
            CaptureExclusionRequested = false;
            NativeMethods.UnregisterHotKey(Handle, 1); base.OnHandleDestroyed(e);
        }
        protected override void WndProc(ref Message message)
        {
            if (SessionEndWatcher.HandleSessionMessage(ref message, null)) return;
            if (message.Msg == 0x0021) { message.Result = new IntPtr(3); return; } // MA_NOACTIVATE, still deliver the click.
            if (message.Msg == 0x0312 && message.WParam == new IntPtr(1)) stop();
            base.WndProc(ref message);
            if ((message.Msg == 0x02E0 || message.Msg == 0x007E || message.Msg == 0x001A)
                && Visible && IsHandleCreated && !IsDisposed) BeginInvoke(new Action(Place));
        }
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetWindowDisplayAffinity(IntPtr window, uint affinity);
        [DllImport("user32.dll")]
        private static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int width, int height, uint flags);
    }
}
