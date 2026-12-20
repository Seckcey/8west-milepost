using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Text;
using System.Windows.Forms;

internal static class Program
{
    private const BindingFlags Hidden = BindingFlags.Instance | BindingFlags.NonPublic;
    private const BindingFlags Static = BindingFlags.Static | BindingFlags.NonPublic;
    private static Assembly production;
    private static int assertions;
    private static void Check(bool value, string name)
    { assertions++; if (!value) throw new Exception(name); }
    private static object Call(object value, string name, params object[] args)
        => value.GetType().GetMethod(name, Hidden | BindingFlags.Public).Invoke(value, args);
    private static void Pump() { for (var i = 0; i < 4; i++) Application.DoEvents(); }
    private static Form Create(string name, params object[] args)
        => (Form)Activator.CreateInstance(production.GetType("EightWest.Desktop." + name, true), Hidden | BindingFlags.Public, null, args, null);

    [STAThread]
    private static int Main(string[] args)
    {
        try { return RunTests(args); }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }

    private static int RunTests(string[] args)
    {
        // No SwitchDesktop, input injection, hooks, broker, installed companion,
        // network, or user's windows. All HWND tests live on a private desktop.
        if (args.Length > 0 && args[0] == "--isolated")
        {
            var name = new StringBuilder(256);
            if (!GetUserObjectInformation(GetThreadDesktop(GetCurrentThreadId()), 2, name, 512, out _)
                || !name.ToString().StartsWith("WestyUiFixture-", StringComparison.Ordinal))
                throw new Exception("UI fixture refuses the user's desktop");
            return Run(args.Skip(1).ToArray());
        }
        var desktopName = "WestyUiFixture-" + Guid.NewGuid().ToString("N");
        var desktop = CreateDesktop(desktopName, IntPtr.Zero, IntPtr.Zero, 0, 0x10000000, IntPtr.Zero);
        if (desktop == IntPtr.Zero) throw new Exception("CreateDesktop failed: " + Marshal.GetLastWin32Error());
        try
        {
            var arguments = new[] { Assembly.GetExecutingAssembly().Location, "--isolated" }.Concat(args).ToArray();
            if (arguments.Any(a => a.Contains("\""))) throw new Exception("Unexpected quote in fixture argument");
            var command = new StringBuilder(string.Join(" ", arguments.Select(a => "\"" + a + "\"")));
            var start = new StartupInfo { Size = Marshal.SizeOf(typeof(StartupInfo)), Desktop = desktopName,
                Flags = 0x100, Input = GetStdHandle(-10), Output = GetStdHandle(-11), Error = GetStdHandle(-12) };
            if (!CreateProcess(null, command, IntPtr.Zero, IntPtr.Zero, true, 0x08000000, IntPtr.Zero, null, ref start, out var child))
                throw new Exception("CreateProcess failed: " + Marshal.GetLastWin32Error());
            try
            {
                if (WaitForSingleObject(child.Process, 30000) != 0) { TerminateProcess(child.Process, 124); return 124; }
                GetExitCodeProcess(child.Process, out var result); return unchecked((int)result);
            }
            finally { CloseHandle(child.Thread); CloseHandle(child.Process); }
        }
        finally { CloseDesktop(desktop); }
    }

    // The child process starts directly on its isolated desktop, before the CLR
    // or WinForms can create any hidden HWNDs.
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static int Run(string[] args)
    {
            production = Assembly.LoadFrom(Path.GetFullPath(args[0]));
            if (args.Length > 1 && args[1] == "--baseline")
            {
                var small = new Rectangle(0, 40, 300, 400);
                var old = Reach(new Rectangle(20, -30, 600, 700), 46, new Size(540, 720), new[] { small }, small);
                Check(!CaptionFits(old, 46, new[] { small }), "baseline reproduces an unreachable Close on a work area below minimum size");
                using (var bar = Create("ControlBar", (Action)(() => { })))
                    Check(bar.StartPosition == FormStartPosition.WindowsDefaultLocation && bar.Width >= 500,
                        "baseline reproduces a large bar with no deliberate edge placement");
                Console.WriteLine("REPRODUCED " + assertions + " baseline UI defects; laptop clipping cause remains unproven.");
                return 0;
            }
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length == 3 && args[1] == "--existing")
            {
                var existing = Assembly.LoadFrom(Path.GetFullPath(args[2])).GetType("Program", true);
                existing.GetMethod("ReachableCases", Static).Invoke(null, null);
                existing.GetMethod("PlacementCases", Static).Invoke(null, null);
                Console.WriteLine("PASS existing caption/restore focused methods on the isolated desktop.");
                return 0;
            }
            if (args.Length == 2 && args[1] == "--frontera-panel")
            {
                FronteraPanel();
                Console.WriteLine("PASS " + assertions + " Frontera panel assertions on an isolated desktop.");
                return 0;
            }
            Geometry(); Glow(); Chat(); ChatSize(); Bar(); GlowLifecycle(); FronteraPanel(); GlowStops(); GlowRenderCost();
            Console.WriteLine("PASS " + assertions + " focused UI assertions on an isolated desktop; no physical-input acceptance claim.");
            return 0;
    }

    // The menu names the panel of a Frontera session only while that window is there to be seen.
    private static void FronteraPanel()
    {
        var look = production.GetType("EightWest.Desktop.FronteraAvailabilityWindows").GetMethod("ConsolePanelVisible", Static);
        bool Visible() => (bool)look.Invoke(null, null);
        var type = new WindowClass { Size = Marshal.SizeOf(typeof(WindowClass)), Procedure = Marshal.GetFunctionPointerForDelegate(plain), Name = "Frontera.ConsolePanel" };
        Check(RegisterClassEx(ref type) != 0, "a window class with the panel's name");
        Check(!Visible(), "no panel, no session");
        var first = CreateWindowEx(0, type.Name, "", unchecked((int)0x80000000), 0, 0, 10, 10, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        var second = CreateWindowEx(0, type.Name, "", unchecked((int)0x80000000), 0, 0, 10, 10, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        Check(first != IntPtr.Zero && second != IntPtr.Zero && !Visible(), "one that is not shown yet, or not any more, does not count");
        ShowWindow(first, 4);
        Check(Visible(), "one that is shown does, also behind another one");
        ShowWindow(first, 0);
        Check(!Visible(), "until it is gone");
        DestroyWindow(first); DestroyWindow(second);
    }

    private delegate IntPtr Procedure(IntPtr window, uint message, IntPtr wide, IntPtr wider);
    private static readonly Procedure plain = DefWindowProc;
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WindowClass { internal int Size; internal uint Style; internal IntPtr Procedure; internal int Extra, WindowExtra; internal IntPtr Instance, Icon, Cursor, Background; internal string Menu, Name; internal IntPtr SmallIcon; }
    [DllImport("user32.dll", EntryPoint = "RegisterClassExW", CharSet = CharSet.Unicode, SetLastError = true)] private static extern ushort RegisterClassEx(ref WindowClass type);
    [DllImport("user32.dll", EntryPoint = "CreateWindowExW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateWindowEx(int extended, string type, string title, int style, int x, int y, int width, int height, IntPtr parent, IntPtr menu, IntPtr instance, IntPtr data);
    [DllImport("user32.dll", EntryPoint = "DefWindowProcW")] private static extern IntPtr DefWindowProc(IntPtr window, uint message, IntPtr wide, IntPtr wider);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr window, int how);
    [DllImport("user32.dll")] private static extern bool DestroyWindow(IntPtr window);

    private static Rectangle Reach(Rectangle bounds, int caption, Size minimum, Rectangle[] areas, Rectangle nearest, int frame = 0)
        => (Rectangle)production.GetType("EightWest.Desktop.CompanionWindow").GetMethod("Reachable", Static)
            .Invoke(null, new object[] { bounds, caption, minimum, areas, nearest, frame });
    private static bool CaptionFits(Rectangle bounds, int caption, Rectangle[] areas, int frame = 0)
        => areas.Any(a => a.Contains(new Rectangle(bounds.Left + frame, bounds.Top, caption, caption)))
            && areas.Any(a => a.Contains(new Rectangle(bounds.Right - frame - caption, bounds.Top, caption, caption)));
    private static Rectangle Edge(Rectangle bounds, Rectangle area, int margin, bool first)
        => (Rectangle)production.GetType("EightWest.Desktop.ControlBar").GetMethod("EdgeBounds", Static)
            .Invoke(null, new object[] { bounds, area, margin, first });
    private static void Geometry()
    {
        var areas = new[] { new Rectangle(0, 40, 1920, 1040), new Rectangle(-1600, -900, 1600, 860),
            new Rectangle(1920, 300, 1280, 680), new Rectangle(60, 0, 1860, 1080), new Rectangle(0, 0, 300, 400) };
        foreach (var dpi in new[] { 96, 120, 144, 192, 240, 288 })
        foreach (var area in areas)
        {
            var caption = 31 * dpi / 96;
            var unreachable = new Rectangle(area.Left - 50, area.Top - 200, 436 * dpi / 96, 679 * dpi / 96);
            var actual = Reach(unreachable, caption, new Size(360 * dpi / 96, 480 * dpi / 96), new[] { area }, area);
            Check(area.Contains(actual) && CaptionFits(actual, caption, new[] { area }), "caption and Close fit at DPI " + dpi + " in " + area);
            var bar = Edge(new Rectangle(unreachable.Location, new Size(400 * dpi / 96, 52 * dpi / 96)), area, 8 * dpi / 96, true);
            Check(area.Contains(bar) && bar.Bottom <= area.Bottom && bar.Right <= area.Right, "initial edge bar fits work area at DPI " + dpi);
            var dragged = Edge(new Rectangle(area.Left + 20, area.Top + area.Height / 2, bar.Width, bar.Height), area, 8 * dpi / 96, false);
            Check(area.Contains(dragged) && dragged.Left <= area.Left + 8 * dpi / 96, "drag release docks at the nearest edge");
        }
        var primary = new Rectangle(0, 0, 1920, 1040); var right = new Rectangle(1920, 0, 1920, 1040);
        var spanning = new Rectangle(1700, 100, 436, 679);
        Check(Reach(spanning, 31, new Size(360, 480), new[] { primary, right }, primary) == spanning,
            "reachable placement spanning monitors is preserved");
        var snapped = new Rectangle(-7, 0, 974, 1047);
        Check(Reach(snapped, 31, new Size(360, 480), new[] { primary }, primary, 8) == snapped,
            "invisible frame of a snapped window is not mistaken for clipping");
    }
    private static object GlowCall(string name, params object[] args)
        => production.GetType("EightWest.Desktop.ControlGlow").GetMethod(name, Static).Invoke(null, args);
    private static void Glow()
    {
        var glowType = production.GetType("EightWest.Desktop.ControlGlow");
        foreach (var layout in new[] { ("NativePoint", 8), ("NativeSize", 8), ("Blend", 4), ("BitmapInfo", 44) })
            Check(Marshal.SizeOf(glowType.GetNestedType(layout.Item1, BindingFlags.NonPublic)) == layout.Item2,
                "native layout size " + layout.Item1);
        var blendType = glowType.GetNestedType("Blend", BindingFlags.NonPublic);
        Check(Marshal.OffsetOf(blendType, "Alpha").ToInt32() == 2 && Marshal.OffsetOf(blendType, "Format").ToInt32() == 3,
            "BLENDFUNCTION byte offsets match Win32");
        var bitmapType = glowType.GetNestedType("BitmapInfo", BindingFlags.NonPublic);
        Check(Marshal.OffsetOf(bitmapType, "Planes").ToInt32() == 12 && Marshal.OffsetOf(bitmapType, "Compression").ToInt32() == 16
            && Marshal.OffsetOf(bitmapType, "Colors").ToInt32() == 40, "BITMAPINFO header is 40 bytes followed by RGBQUAD");
        foreach (var monitor in new[] { new Rectangle(0, 0, 1920, 1080), new Rectangle(-1600, -900, 1600, 900),
            new Rectangle(1920, 300, 1280, 720), new Rectangle(0, 0, 3840, 2160), new Rectangle(5, 5, 30, 20) })
        foreach (var thickness in new[] { 22, 33, 44 })
        {
            var strips = (Rectangle[])GlowCall("Strips", monitor, thickness);
            var t = Math.Max(1, Math.Min(thickness, Math.Min(monitor.Width, monitor.Height) / 2));
            var area = strips.Sum(s => (long)Math.Max(0, s.Width) * Math.Max(0, s.Height));
            Check(strips.All(s => s.Width <= 0 || s.Height <= 0 || monitor.Contains(s)), "glow strips stay on their monitor " + monitor);
            Check(area == (long)monitor.Width * monitor.Height - (long)(monitor.Width - 2 * t) * (monitor.Height - 2 * t),
                "glow strips cover exactly the monitor border " + monitor + " at " + thickness);
            for (var i = 0; i < strips.Length; i++) for (var j = i + 1; j < strips.Length; j++)
                Check(!strips[i].IntersectsWith(strips[j]), "glow strips never overlap " + monitor);
        }
        var alpha = Enumerable.Range(0, 22).Select(d => (int)GlowCall("Alpha", d, 22, 3)).ToArray();
        Check(alpha[0] == 235 && (int)GlowCall("Alpha", 22, 22, 3) == 0 && (int)GlowCall("Alpha", -1, 22, 3) == 0,
            "glow is strongest at the screen edge and gone at its inner edge");
        Check(alpha.Skip(3).Zip(alpha.Skip(4), (a, b) => a >= b).All(x => x), "glow fades steadily inward");
        var screen = new Rectangle(-100, 50, 400, 300);
        var strip = (Rectangle[])GlowCall("Strips", screen, 22); var top = strip[0]; var left = strip[2];
        var topPixels = (int[])GlowCall("Pixels", top, screen, alpha); var leftPixels = (int[])GlowCall("Pixels", left, screen, alpha);
        int A(int pixel) => (pixel >> 24) & 0xff;
        Check(A(topPixels[0]) == 235 && A(topPixels[200]) == 235, "top edge row is the crisp line");
        Check(A(topPixels[21 * top.Width + 5]) == alpha[5] && A(leftPixels[5]) == alpha[5],
            "corner rows of the top strip continue the left edge without a seam");
        Check(A(topPixels[21 * top.Width + 200]) == alpha[21] && A(leftPixels[21]) == alpha[21], "glow fades to its inner edge");
        Check(topPixels.All(p => ((p >> 16) & 0xff) <= A(p) && ((p >> 8) & 0xff) <= A(p) && (p & 0xff) <= A(p)), "glow pixels are premultiplied");
        var levels = Enumerable.Range(0, 96).Select(i => (int)(byte)GlowCall("Level", i)).ToArray();
        Check(levels[0] == 255 && levels[48] == 255 && levels.Min() == 158 && levels[24] == 158, "glow pulses between full and 62% every 2.4 seconds");
    }
    private static IntPtr[] GlowHandles(Form bar)
    {
        var glow = bar.GetType().GetField("glow", Hidden).GetValue(bar);
        return ((System.Collections.Generic.IEnumerable<IntPtr>)glow.GetType().GetProperty("Handles", Hidden).GetValue(glow)).ToArray();
    }
    private static void GlowWindows(Form bar, IntPtr foreground)
    {
        const int need = 0x00080000 | 0x20 | 0x80 | 0x08000000 | 0x08; // layered, click-through, tool, no-activate, topmost
        var handles = GlowHandles(bar);
        var expected = Screen.AllScreens.Sum(s => ((Rectangle[])GlowCall("Strips", s.Bounds, 22)).Count(r => r.Width > 0 && r.Height > 0));
        Check(handles.Length == expected && handles.Length >= 4, "every monitor edge glows while the bar is shown: " + handles.Length + " of " + expected);
        foreach (var handle in handles)
        {
            Check(IsWindowVisible(handle) && (GetWindowLong(handle, -20) & need) == need, "glow edge is visible, layered, click-through, tool, no-activate and topmost");
            Check(GetWindowTextLength(handle) == 0, "glow edge has no title (the pinned driver filters empty titles)");
            Check(SendMessage(handle, 0x0084, IntPtr.Zero, IntPtr.Zero) == new IntPtr(-1), "glow edge passes every hit test through");
        }
        Check(GetForegroundWindow() == foreground, "showing the glow preserves foreground");
        var order = new System.Collections.Generic.List<IntPtr>();
        for (var window = GetTopWindow(IntPtr.Zero); window != IntPtr.Zero; window = GetWindow(window, 2)) order.Add(window);
        Check(order.IndexOf(bar.Handle) >= 0 && handles.All(h => order.IndexOf(h) > order.IndexOf(bar.Handle)), "the control bar stays above the glow");
    }
    private static object GlowOwner(Form bar) => bar.GetType().GetField("glow", Hidden).GetValue(bar);
    private static object[] GlowEdges(object glow)
        => ((System.Collections.IEnumerable)glow.GetType().GetField("edges", Hidden).GetValue(glow)).Cast<object>().ToArray();
    private static T Field<T>(object value, string name) => (T)value.GetType().GetField(name, Hidden).GetValue(value);
    private static T Property<T>(object value, string name) => (T)value.GetType().GetProperty(name, Hidden).GetValue(value);
    private static uint GuiResources(uint kind)
    { GdiFlush(); using (var process = Process.GetCurrentProcess()) return GetGuiResources(process.Handle, kind); }
    private static void GlowLifecycle()
    {
        using (var bar = Create("ControlBar", (Action)(() => { })))
        {
            bar.Show(); Pump(); var glow = GlowOwner(bar); var edges = GlowEdges(glow);
            Check(AreDpiAwarenessContextsEqual(GetWindowDpiAwarenessContext(bar.Handle), new IntPtr(-4)),
                "actual net48 bar HWND uses PerMonitorV2");
            var bitmapHandles = edges.Select(e => Field<IntPtr>(e, "bitmap")).ToArray();
            var dcHandles = edges.Select(e => Field<IntPtr>(e, "memory")).ToArray();
            foreach (var edge in edges)
            {
                var window = ((NativeWindow)edge).Handle;
                var monitor = Screen.FromHandle(window).Bounds;
                var bounds = Field<Rectangle>(edge, "bounds");
                var dpi = GetDpiForWindow(window);
                Check(AreDpiAwarenessContextsEqual(GetWindowDpiAwarenessContext(window), new IntPtr(-4))
                    && dpi >= 96 && ((Rectangle[])GlowCall("Strips", monitor, 22 * dpi / 96)).Contains(bounds),
                    "real edge HWND DPI gives an exact physical monitor strip");
                Check(GetWindowRect(window, out var rect) && rect.Left == bounds.Left && rect.Top == bounds.Top
                    && rect.Right == bounds.Right && rect.Bottom == bounds.Bottom, "native window rectangle matches strip pixels");
                Check(GetObject(Field<IntPtr>(edge, "bitmap"), Marshal.SizeOf(typeof(NativeBitmap)), out var dib) != 0
                    && dib.Bits != IntPtr.Zero && dib.WidthBytes == bounds.Width * 4 && dib.Planes == 1 && dib.BitCount == 32,
                    "retained DIB has 32-bit pixels and DWORD-aligned stride");
                var alpha = Enumerable.Range(0, 22 * dpi / 96).Select(d => (int)GlowCall("Alpha", d, 22 * dpi / 96, 3 * dpi / 96)).ToArray();
                var expected = (int[])GlowCall("Pixels", bounds, monitor, alpha);
                Check(new[] { 0, expected.Length / 2, expected.Length - 1 }.All(i => Marshal.ReadInt32(dib.Bits, i * 4) == expected[i]),
                    "actual DIB memory matches premultiplied top-down BGRA samples");
                Check(SendMessage(window, 0x0021, IntPtr.Zero, IntPtr.Zero) == new IntPtr(3), "edge refuses activation");
            }
            var foreground = GetForegroundWindow(); var focus = GetFocus();
            var beforeGdi = GuiResources(0); var beforeUser = GuiResources(1);
            Check(beforeGdi > 0 && beforeUser > 0, "process GDI and USER resource counts are observable");
            var elapsed = Stopwatch.StartNew();
            for (var i = 0; i < 48; i++) foreach (var edge in edges)
            {
                var level = (byte)GlowCall("Level", i);
                Check((bool)Call(edge, "Fade", level) && Property<int>(edge, "LastError") == 0
                    && Property<byte>(edge, "LastAppliedLevel") == level, "native pulse update succeeded at level " + level);
            }
            elapsed.Stop();
            Check(edges.Select(e => Field<IntPtr>(e, "bitmap")).SequenceEqual(bitmapHandles)
                && edges.Select(e => Field<IntPtr>(e, "memory")).SequenceEqual(dcHandles)
                && GuiResources(0) == beforeGdi && GuiResources(1) == beforeUser, "pulse reuses GDI objects without resource growth");
            Check(GetForegroundWindow() == foreground && GetFocus() == focus, "native pulses preserve foreground and focus");
            Console.WriteLine("Native pulse: " + edges.Length * 48 + " successful UpdateLayeredWindow calls, error=0, "
                + elapsed.ElapsedMilliseconds + "ms; GDI=" + beforeGdi + " USER=" + beforeUser + " unchanged; no composed-pixel claim.");
            // Observe delivery of the real WinForms timer, not only a pure Level calculation.
            var ticks = Field<int>(glow, "ticks"); var deadline = Stopwatch.StartNew();
            while (Field<int>(glow, "ticks") == ticks && deadline.ElapsedMilliseconds < 1500) { Pump(); System.Threading.Thread.Sleep(10); }
            Check(Field<int>(glow, "ticks") > ticks, "actual UI timer delivers pulse ticks");
            Check(!Field<bool>(glow, "animate") || GlowEdges(glow).All(e => Property<byte>(e, "LastAppliedLevel") == (byte)GlowCall("Level", Field<int>(glow, "ticks"))),
                "timer's level was accepted by the native update");
            // SystemEvents can arrive off the UI thread. Only its flag is changed there.
            var old = GlowHandles(bar);
            System.Threading.Tasks.Task.Run(() => Call(glow, "DisplayChanged", null, EventArgs.Empty)).GetAwaiter().GetResult();
            Check(GlowHandles(bar).SequenceEqual(old), "display notification defers HWND rebuild to UI thread");
            Call(glow, "Tick");
            Check(old.All(h => !IsWindow(h)) && GlowHandles(bar).Length == old.Length, "display rebuild destroys previous edges");
            foreach (var message in new uint[] { 0x02E0, 0x007E, 0x001A })
            {
                old = GlowHandles(bar); SendMessage(old[0], message, IntPtr.Zero, IntPtr.Zero); Call(glow, "Tick");
                Check(old.All(h => !IsWindow(h)) && GlowHandles(bar).Length == old.Length, "native notification rebuilds glow: " + message);
            }
            var failedEdge = GlowEdges(glow)[0];
            ((NativeWindow)failedEdge).DestroyHandle();
            Check(!(bool)Call(failedEdge, "Fade", (byte)158) && Property<int>(failedEdge, "LastError") != 0,
                "real invalid-HWND native update failure is observed");
            Console.WriteLine("Native failure: destroyed HWND UpdateLayeredWindow error=" + Property<int>(failedEdge, "LastError"));
            glow.GetType().GetField("animate", Hidden).SetValue(glow, true);
            Call(glow, "Tick");
            Check(GlowHandles(bar).Length == 0 && Field<IntPtr>(failedEdge, "bitmap") == IntPtr.Zero
                && Field<IntPtr>(failedEdge, "memory") == IntPtr.Zero && bar.Visible, "failed update clears owned resources and leaves Take control available");
            bar.Hide(); bar.Show(); Pump(); bar.Hide(); Pump();
            beforeGdi = GuiResources(0); beforeUser = GuiResources(1);
            var gdiSamples = new System.Collections.Generic.List<uint> { beforeGdi };
            var userSamples = new System.Collections.Generic.List<uint> { beforeUser };
            for (var i = 0; i < 12; i++)
            {
                Call(glow, "Show"); old = GlowHandles(bar); Call(glow, "DisplayChanged", null, EventArgs.Empty); Call(glow, "Tick");
                Check(old.All(h => !IsWindow(h)), "rebuild releases old HWNDs in lifecycle cycle " + i);
                var ownedEdges = GlowEdges(glow);
                old = GlowHandles(bar);
                Call(glow, "Hide");
                var endGdi = GuiResources(0); var endUser = GuiResources(1);
                Check(GlowHandles(bar).Length == 0 && !Field<Timer>(glow, "timer").Enabled
                    && old.All(h => !IsWindow(h)) && ownedEdges.All(e => Property<bool>(e, "CleanupSucceeded")
                        && Field<IntPtr>(e, "bitmap") == IntPtr.Zero && Field<IntPtr>(e, "memory") == IntPtr.Zero),
                    "hide releases every owned GDI/USER resource and timer in cycle " + i
                    + ": GDI " + beforeGdi + " -> " + endGdi + ", USER " + beforeUser + " -> " + endUser
                    + ", remaining=" + GlowHandles(bar).Length + ", timer=" + Field<Timer>(glow, "timer").Enabled
                    + ", oldHWNDs=" + old.Count(IsWindow)
                    + ", cleanup=" + string.Join(",", ownedEdges.Select(e => Property<bool>(e, "CleanupSucceeded"))));
                // Process totals include WinForms helper windows/caches on other
                // threads. Record them, but assert the actual owned cleanup above.
                gdiSamples.Add(endGdi); userSamples.Add(endUser);
            }
            Console.WriteLine("Lifecycle: 12 show/rebuild/hide cycles; every owned HWND destroyed and GDI restore/delete returned success."
                + " Process GDI samples=" + string.Join(",", gdiSamples) + "; USER samples=" + string.Join(",", userSamples) + ".");
            bar.Show(); Pump(); old = GlowHandles(bar); bar.Dispose(); Call(glow, "Dispose");
            Call(glow, "DisplayChanged", null, EventArgs.Empty); Call(glow, "Tick"); Call(glow, "Show");
            Check(old.All(h => !IsWindow(h)) && GlowEdges(glow).Length == 0, "dispose is idempotent and late callbacks cannot recreate overlays");
        }
        // Exercise an actual DIB allocation failure after a compatible DC exists.
        var edgeType = production.GetType("EightWest.Desktop.ControlGlow+Edge");
        var failed = Activator.CreateInstance(edgeType, Hidden, null, new object[] { Point.Empty, (Action)(() => { }) }, null);
        var failedWindow = ((NativeWindow)failed).Handle;
        var gdi = GuiResources(0);
        try { Call(failed, "Paint", new Rectangle(0, 0, 0, 1), new int[0], (byte)255); Check(false, "zero-width DIB must fail"); }
        catch (TargetInvocationException error) {
            Check(error.InnerException is System.ComponentModel.Win32Exception && error.InnerException.Message == "CreateDIBSection returned NULL.",
                "failure came from actual CreateDIBSection after compatible DC allocation");
            Console.WriteLine("Native DIB failure error=" + ((System.ComponentModel.Win32Exception)error.InnerException).NativeErrorCode);
        }
        finally { ((IDisposable)failed).Dispose(); }
        Check(!IsWindow(failedWindow) && Field<IntPtr>(failed, "memory") == IntPtr.Zero && Field<IntPtr>(failed, "bitmap") == IntPtr.Zero
            && Property<bool>(failed, "CleanupSucceeded") && GuiResources(0) == gdi, "partial native allocation failure releases DC, bitmap and HWND");
    }
    private static bool CaptionFits(Form window)
    {
        var client = window.RectangleToScreen(window.ClientRectangle);
        return CaptionFits(window.Bounds, client.Top - window.Top,
            Screen.AllScreens.Select(s => s.WorkingArea).ToArray(), client.Left - window.Left);
    }
    private static void GlowRenderCost()
    {
        var edgeType = production.GetType("EightWest.Desktop.ControlGlow+Edge");
        foreach (var scenario in new[] { (3840, 2160, 22, 3, 1), (3840, 2160, 44, 6, 2), (7680, 4320, 66, 9, 3) })
        {
            var samples = new System.Collections.Generic.List<long>(); long bytes = 0;
            var pulseSamples = new System.Collections.Generic.List<double>();
            for (var sample = 0; sample < 6; sample++)
            {
                var allocated = new System.Collections.Generic.List<object>(); bytes = 0;
                var elapsed = Stopwatch.StartNew();
                try {
                    for (var monitorIndex = 0; monitorIndex < scenario.Item5; monitorIndex++)
                    {
                        var monitor = new Rectangle((monitorIndex - 1) * scenario.Item1, 0, scenario.Item1, scenario.Item2);
                        var alpha = Enumerable.Range(0, scenario.Item3).Select(d => (int)GlowCall("Alpha", d, scenario.Item3, scenario.Item4)).ToArray();
                        foreach (var strip in (Rectangle[])GlowCall("Strips", monitor, scenario.Item3))
                        {
                            var edge = Activator.CreateInstance(edgeType, Hidden, null, new object[] { strip.Location, (Action)(() => { }) }, null);
                            allocated.Add(edge);
                            Call(edge, "Paint", strip, (int[])GlowCall("Pixels", strip, monitor, alpha), (byte)255);
                            bytes += (long)strip.Width * strip.Height * 4;
                        }
                    }
                    // Time native resubmission separately from creation/disposal.
                    elapsed.Stop(); var pulse = Stopwatch.StartNew(); var succeeded = true;
                    for (var frame = 0; frame < 48; frame++) foreach (var edge in allocated)
                        succeeded &= (bool)Call(edge, "Fade", (byte)GlowCall("Level", frame));
                    pulse.Stop(); Check(succeeded, "synthetic large-display native pulse updates all succeeded");
                    if (sample > 0) pulseSamples.Add(pulse.Elapsed.TotalMilliseconds / 48);
                    elapsed.Start();
                } finally { foreach (var edge in allocated) ((IDisposable)edge).Dispose(); }
                elapsed.Stop();
                Check(allocated.All(e => ((NativeWindow)e).Handle == IntPtr.Zero && Property<bool>(e, "CleanupSucceeded")),
                    "synthetic large-display render releases every HWND and GDI object");
                if (sample > 0) samples.Add(elapsed.ElapsedMilliseconds);
            }
            Console.WriteLine("Synthetic private-desktop create/pixels/DIB/ULW/show/dispose: " + scenario.Item5 + " x "
                + scenario.Item1 + "x" + scenario.Item2 + " thickness=" + scenario.Item3 + ", DIB bytes=" + bytes
                + ", median=" + samples.OrderBy(x => x).ElementAt(2) + "ms max=" + samples.Max()
                + "ms (5 after warm-up); no physical monitor/DWM latency claim.");
            Console.WriteLine("Synthetic retained-strip pulse including reflection: median="
                + pulseSamples.OrderBy(x => x).ElementAt(2).ToString("F3") + "ms/frame max=" + pulseSamples.Max().ToString("F3")
                + "ms/frame (5 batches of 48 frames, all native calls succeeded; production interval 50ms).");
        }
    }
    private static void GlowStops()
    {
        // Do not run CompanionContext's constructor: it starts broker/network/tray
        // work. Wire only real in-memory Stop dependencies and owned fixture HWNDs.
        var contextType = production.GetType("EightWest.Desktop.CompanionContext");
        var context = FormatterServices.GetUninitializedObject(contextType);
        void Set(string name, object value) => contextType.GetField(name, Hidden).SetValue(context, value);
        Set("gate", Activator.CreateInstance(production.GetType("EightWest.Desktop.SessionGate")));
        Set("terminalRequests", 1);
        using (var terminal = (IDisposable)Activator.CreateInstance(production.GetType("EightWest.Endpoint.TerminalPeer"),
            new object[] { "unused-fixture-path", "unused-fixture-path", null }))
        using (var chat = Create("CompanionWindow"))
        using (var bar = Create("ControlBar", (Action)(() => Call(context, "Stop", "native_stop"))))
        {
            Set("terminal", terminal); Set("chat", chat); Set("bar", bar);
            foreach (var reason in new[] { "button", "hotkey", "desktop_locked", "session_unavailable", "connection_lost", "companion_closed", "chat_unavailable" })
            {
                Set("checksPaused", false);
                var generation = Field<int>(context, "controlPresentationGeneration");
                Call(context, "PresentTerminalPhase", generation, "running"); Pump(); var old = GlowHandles(bar);
                Check(bar.Visible && old.Length > 0, "current terminal presentation shows glow before " + reason);
                if (reason == "button") ((Button)bar.Controls[0]).PerformClick();
                else if (reason == "hotkey") SendMessage(bar.Handle, 0x0312, new IntPtr(1), IntPtr.Zero);
                else if (reason == "desktop_locked")
                    Call(context, "SessionSwitch", null, new Microsoft.Win32.SessionSwitchEventArgs(Microsoft.Win32.SessionSwitchReason.SessionLock));
                else Call(context, "Stop", reason);
                Pump();
                Check(!bar.Visible && GlowHandles(bar).Length == 0 && old.All(h => !IsWindow(h))
                    && Field<int>(context, "terminalRequests") == 1, "production Stop removes glow before pending terminal settles: " + reason);
                Check(Field<bool>(context, "checksPaused") == (reason == "button" || reason == "hotkey"),
                    "Stop preserves existing explicit-pause policy: " + reason);
                Call(context, "PresentTerminalPhase", generation, "claimed");
                Call(context, "PresentTerminalPhase", generation, "running");
                Check(!bar.Visible && GlowHandles(bar).Length == 0, "delayed stopped-generation callback cannot restore glow: " + reason);
                Call(context, "PresentTerminalPhase", Field<int>(context, "controlPresentationGeneration"), "claimed");
                Check(bar.Visible && GlowHandles(bar).Length > 0, "current-generation presentation still works after " + reason);
            }
            var current = Field<int>(context, "controlPresentationGeneration");
            Call(context, "Stop", "task_expired");
            Check(bar.Visible && Field<int>(context, "controlPresentationGeneration") == current,
                "ending a Cua task does not hide independent terminal work or change its presentation generation");
            Call(context, "Stop", "native_stop");
        }
        Console.WriteLine("Stop fixture: production Take control, hotkey, queued session-lock and all-work Stop hide immediately"
            + " with terminalRequests=1; stale presentation suppressed, current presentation retained; no actual session lock/input/network.");
    }
    private static void Chat()
    {
        using (var chat = Create("CompanionWindow"))
        {
            Call(chat, "Present"); Pump();
            var handle = chat.Handle; var area = Screen.FromControl(chat).WorkingArea;
            Check(CaptionFits(chat), "initial title bar and Close are reachable");
            var valid = chat.Bounds;
            chat.Top = area.Top - 70; Pump();
            Check(CaptionFits(chat) && chat.Handle == handle, "programmatic/OS move with clipped caption is corrected without recreating the chat");
            chat.WindowState = FormWindowState.Minimized; Pump(); chat.Hide(); Call(chat, "Present"); Pump();
            Check(chat.Visible && chat.WindowState == FormWindowState.Normal && CaptionFits(chat), "hidden minimized chat reopens reachable");
            chat.WindowState = FormWindowState.Minimized; Pump(); chat.WindowState = FormWindowState.Normal; Pump();
            Check(CaptionFits(chat) && chat.Handle == handle, "OS restore keeps caption reachable and WebView host handle stable");
            chat.Bounds = valid; chat.Hide(); Call(chat, "Present"); Pump();
            Check(chat.Bounds == valid, "valid user size and location survive reopen");
            chat.MinimumSize = new Size(area.Width + 100, area.Height + 100);
            chat.Bounds = new Rectangle(area.Left, area.Top - 80, area.Width + 200, area.Height + 200); Pump();
            Check(chat.MinimumSize.Width <= area.Width && chat.MinimumSize.Height <= area.Height && CaptionFits(chat),
                "minimum is capped to the actual work area before correcting the caption");
            chat.Bounds = valid;
            Call(chat, "OnResizeBegin", EventArgs.Empty); chat.Top = area.Top - 70; Pump();
            Check(chat.Top == area.Top - 70, "placement does not fight an in-progress user drag");
            Call(chat, "OnResizeEnd", EventArgs.Empty); Pump();
            Check(CaptionFits(chat), "finished user drag clamps unreachable caption");
        }
    }
    private static Rectangle ExpectedChatBounds(Rectangle bounds, Rectangle area, int dpi)
    {
        var rules = production.GetType("EightWest.Desktop.ChatWindowSize", true);
        var target = (Size)rules.GetMethod("Target", Static).Invoke(null, new object[] { area, dpi });
        return (Rectangle)rules.GetMethod("Grow", Static).Invoke(null, new object[] { bounds, target, area });
    }

    private static void ChatSize()
    {
        using (var chat = Create("CompanionWindow"))
        using (var other = new Form { Text = "Owned chat focus target" })
        {
            Call(chat, "Present"); Pump();
            var handle = chat.Handle;
            var area = Screen.FromControl(chat).WorkingArea;
            Call(chat, "OnResizeBegin", EventArgs.Empty);
            chat.Left = Math.Max(area.Left, chat.Left - 8);
            Call(chat, "OnResizeEnd", EventArgs.Empty); Pump();
            var before = chat.Bounds;
            var expected = ExpectedChatBounds(before, area, GetDpiForWindow(handle));
            other.Show(); other.Activate(); Pump();
            var foreground = GetForegroundWindow(); var focus = GetFocus(); var active = Form.ActiveForm;
            var activations = 0; chat.Activated += (s, e) => activations++;
            Check(active != chat && !chat.ContainsFocus, "the chat starts in the background");

            Call(chat, "UseChatSize"); Pump();
            Check(chat.Bounds == expected, "the presented chat grows at its own DPI after a move-only drag");
            if (expected.Width > before.Width || expected.Height > before.Height)
                Check(chat.Width > before.Width || chat.Height > before.Height, "the fixture has room for a larger chat");
            Check(chat.Handle == handle && CaptionFits(chat), "chat growth preserves the window handle and reachable caption");
            Check(activations == 0 && GetForegroundWindow() == foreground && GetFocus() == focus && Form.ActiveForm == active,
                "chat growth leaves focus with the other window");
            var resizes = 0; chat.Resize += (s, e) => resizes++;
            Call(chat, "UseChatSize"); Pump();
            Check(chat.Bounds == expected && resizes == 0, "a repeated chat size request leaves the window alone");
        }

        using (var chat = Create("CompanionWindow"))
        {
            Call(chat, "Present"); Pump();
            var chosen = chat.MinimumSize;
            chat.Size = new Size(chosen.Width + 64, chosen.Height + 64);
            Call(chat, "OnResizeBegin", EventArgs.Empty);
            chat.Size = chosen;
            Call(chat, "OnResizeEnd", EventArgs.Empty); Pump();
            Call(chat, "UseChatSize"); Pump();
            Check(chat.Size == chosen, "a smaller size chosen by hand before connecting is kept");
        }

        // The private desktop cannot reproduce a move between monitors with different DPIs.
        foreach (var createHandleFirst in new[] { false, true })
        using (var chat = Create("CompanionWindow"))
        {
            var originalHandle = createHandleFirst ? chat.Handle : IntPtr.Zero;
            var before = chat.Bounds;
            Rectangle? firstVisibleBounds = null;
            chat.VisibleChanged += (s, e) => { if (chat.Visible && !firstVisibleBounds.HasValue) firstVisibleBounds = chat.Bounds; };
            Call(chat, "UseChatSize");
            Check(!firstVisibleBounds.HasValue && !chat.Visible && chat.IsHandleCreated == createHandleFirst && chat.Bounds == before,
                "a pending chat size preserves the hidden window's bounds and handle state, precreated=" + createHandleFirst);

            var cursorArea = Screen.FromPoint(Cursor.Position).WorkingArea;
            Call(chat, "Present"); Pump();
            var area = Screen.FromHandle(chat.Handle).WorkingArea;
            var size = ExpectedChatBounds(before, area, GetDpiForWindow(chat.Handle)).Size;
            var corner = new Point(Math.Max(area.Left, area.Right - size.Width - 16), Math.Max(area.Top, area.Bottom - size.Height - 16));
            var expected = new Rectangle(corner, size);
            Check(area == cursorArea && firstVisibleBounds == expected && chat.Bounds == expected && CaptionFits(chat),
                "the first visible bounds have the chat size and bottom-right gap on the presentation monitor, precreated=" + createHandleFirst);
            if (createHandleFirst) Check(chat.Handle == originalHandle, "first presentation keeps the original hidden handle");
        }

        foreach (var state in new[] { FormWindowState.Minimized, FormWindowState.Maximized })
        using (var chat = Create("CompanionWindow"))
        {
            Call(chat, "Present"); Pump();
            var expected = ExpectedChatBounds(chat.Bounds, Screen.FromControl(chat).WorkingArea, GetDpiForWindow(chat.Handle));
            chat.WindowState = state; Pump();
            var before = chat.Bounds; var visible = chat.Visible;
            Call(chat, "UseChatSize"); Pump();
            Check(chat.WindowState == state && chat.Bounds == before && chat.Visible == visible, "chat sizing waits while " + state);
            chat.WindowState = FormWindowState.Normal; Pump();
            Check(chat.Bounds == expected && CaptionFits(chat), "restoring from " + state + " applies the pending chat size");
        }

        using (var chat = Create("CompanionWindow"))
        {
            Call(chat, "Present"); Pump();
            var expected = ExpectedChatBounds(chat.Bounds, Screen.FromControl(chat).WorkingArea, GetDpiForWindow(chat.Handle));
            chat.WindowState = FormWindowState.Minimized; Pump(); chat.Hide();
            var state = chat.WindowState; var before = chat.Bounds;
            Call(chat, "UseChatSize"); Pump();
            Check(!chat.Visible && chat.WindowState == state && chat.Bounds == before, "chat sizing leaves a hidden minimized window alone");
            Call(chat, "Present"); Pump();
            Check(chat.Bounds == expected && CaptionFits(chat), "a hidden minimized chat takes its pending size when reopened");
        }
    }

    private static void Bar()
    {
        var stopped = 0;
        using (var target = new Form { StartPosition = FormStartPosition.Manual, Bounds = new Rectangle(80, 80, 300, 220), Text = "Owned fixture target" })
        using (var bar = Create("ControlBar", (Action)(() => stopped++)))
        {
            target.Show(); target.Activate(); Pump(); var foreground = GetForegroundWindow();
            bar.Show(); Pump();
            var area = Screen.FromControl(bar).WorkingArea;
            Check(area.Contains(bar.Bounds), "shown bar stays within its real monitor work area");
            Check(GetForegroundWindow() == foreground, "showing the bar preserves foreground");
            GlowWindows(bar, foreground);
            Check(bar.Height <= 52 * Math.Max(96, GetDpiForWindow(bar.Handle)) / 96 && bar.FormBorderStyle == FormBorderStyle.None,
                "compact single-row bar removes the obstructive extra caption");
            var mouseActivate = Message.Create(bar.Handle, 0x0021, target.Handle, IntPtr.Zero);
            var messageArgs = new object[] { mouseActivate }; bar.GetType().GetMethod("WndProc", Hidden).Invoke(bar, messageArgs);
            Check(((Message)messageArgs[0]).Result == new IntPtr(3) && GetForegroundWindow() == foreground,
                "clicks request MA_NOACTIVATE while preserving delivery");
            var button = (Button)bar.Controls[0]; var notice = (Label)bar.Controls[1];
            bar.GetType().GetProperty("Controlling").SetValue(bar, true);
            Check(button.Text == "Take control · Ctrl+Alt+F12" && notice.Text.Contains("Stop"), "Take control and explicit Stop stay visible: " + button.Text + " / " + notice.Text);
            Check(button.Bounds.Width > 0 && button.Bounds.Height > 0 && bar.ClientRectangle.Contains(button.Bounds), "takeover button is fully visible");
            Check(!button.Bounds.IntersectsWith(notice.Bounds), "notice never covers the takeover button");
            Check(bar.GetChildAtPoint(new Point(button.Left + 10, button.Top + 10)) == button, "takeover button owns its visible hit target");
            button.PerformClick(); Check(stopped == 1, "production Take control callback remains usable");
            SendMessage(bar.Handle, 0x0312, new IntPtr(1), IntPtr.Zero); Check(stopped == 2, "registered emergency hotkey callback still stops");
            var focus = GetFocus(); var activeForm = Form.ActiveForm;
            var clickPoint = new IntPtr(10 | (10 << 16));
            SendMessage(button.Handle, 0x0201, new IntPtr(1), clickPoint);
            SendMessage(button.Handle, 0x0202, IntPtr.Zero, clickPoint); Pump();
            Check(stopped == 3, "real button window dispatch delivers a full press/release click");
            Console.WriteLine("Owned fixture focus before=" + focus + " after=" + GetFocus() + "; active before=" + activeForm?.Text
                + " after=" + Form.ActiveForm?.Text + "; foreground before=" + foreground + " after=" + GetForegroundWindow());
            Check(GetFocus() == focus && Form.ActiveForm == activeForm && GetForegroundWindow() == foreground,
                "button dispatch preserves focus, active form and foreground");
            var evidence = Environment.GetEnvironmentVariable("WESTY_UI_FIXTURE_OUTPUT");
            if (!string.IsNullOrEmpty(evidence))
            {
                using (var bitmap = new Bitmap(bar.Width, bar.Height))
                {
                    bar.DrawToBitmap(bitmap, new Rectangle(Point.Empty, bitmap.Size));
                    bitmap.Save(Path.Combine(evidence, "control-bar.png"));
                }
            }
            var glowing = GlowHandles(bar);
            var bounds = bar.Bounds; bar.Hide(); Pump();
            Check(GlowHandles(bar).Length == 0 && glowing.All(h => !IsWindow(h)), "hiding the bar removes the glow from every monitor");
            bar.Show(); Pump();
            Check(bar.Bounds == bounds && GetForegroundWindow() == foreground, "hide/reopen retains edge placement without focus theft");
            GlowWindows(bar, foreground);
            if (GetWindowDisplayAffinity(GlowHandles(bar)[0], out var glowAffinity) && glowAffinity == 0x11)
                Console.WriteLine("Glow capture exclusion accepted on the isolated desktop.");
            else Console.WriteLine("Glow capture exclusion unavailable on isolated desktop; no pixel-exclusion pass claimed.");
            var accepted = (bool)bar.GetType().GetProperty("CaptureExclusionRequested", Hidden).GetValue(bar);
            if (accepted)
            {
                Check(GetWindowDisplayAffinity(bar.Handle, out var affinity) && affinity == 0x11, "OS confirms capture exclusion on the actual owned HWND");
                Console.WriteLine("Capture exclusion affinity accepted; pixel composition on the user's/laptop desktop is not exercised.");
            }
            else Console.WriteLine("Capture exclusion unavailable on isolated desktop; no pixel-exclusion pass claimed.");
        }
    }
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateDesktop(string name, IntPtr device, IntPtr mode, uint flags, uint access, IntPtr security);
    [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll")] private static extern IntPtr GetThreadDesktop(uint thread);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern IntPtr GetFocus();
    [DllImport("user32.dll")] private static extern int GetDpiForWindow(IntPtr window);
    [DllImport("user32.dll")] private static extern bool GetWindowDisplayAffinity(IntPtr window, out uint affinity);
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool IsWindow(IntPtr window);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] private static extern int GetWindowLong(IntPtr window, int index);
    [DllImport("user32.dll")] private static extern int GetWindowTextLength(IntPtr window);
    [DllImport("user32.dll")] private static extern IntPtr GetTopWindow(IntPtr window);
    [DllImport("user32.dll")] private static extern IntPtr GetWindow(IntPtr window, uint command);
    [StructLayout(LayoutKind.Sequential)] private struct NativeRect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct NativeBitmap
    { public int Type, Width, Height, WidthBytes; public ushort Planes, BitCount; public IntPtr Bits; }
    [DllImport("gdi32.dll", EntryPoint = "GetObjectW")] private static extern int GetObject(IntPtr value, int size, out NativeBitmap bitmap);
    [DllImport("gdi32.dll")] private static extern bool GdiFlush();
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr window, out NativeRect rectangle);
    [DllImport("user32.dll")] private static extern uint GetGuiResources(IntPtr process, uint flags);
    [DllImport("user32.dll")] private static extern IntPtr GetWindowDpiAwarenessContext(IntPtr window);
    [DllImport("user32.dll")] private static extern bool AreDpiAwarenessContextsEqual(IntPtr first, IntPtr second);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool GetUserObjectInformation(IntPtr handle, int index, StringBuilder value, uint length, out uint needed);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct StartupInfo
    {
        public int Size; public string Reserved, Desktop, Title;
        public int X, Y, Width, Height, XChars, YChars, Fill, Flags;
        public short Show, ReservedSize; public IntPtr ReservedBytes, Input, Output, Error;
    }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessInfo { public IntPtr Process, Thread; public uint Id, ThreadId; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool CreateProcess(string app, StringBuilder command,
        IntPtr processSecurity, IntPtr threadSecurity, bool inherit, uint flags, IntPtr environment, string directory, ref StartupInfo start, out ProcessInfo process);
    [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int type);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll")] private static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll")] private static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
