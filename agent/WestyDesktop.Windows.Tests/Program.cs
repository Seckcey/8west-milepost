using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using EightWest.Desktop;

internal static partial class Program
{
    private static int assertions;
    private static void Check(bool value, string name)
    { assertions++; if (!value) throw new Exception(name); }

    // An update closes Westy through its menu. It has to know the menu of this Westy and the one of the version before.
    private static void TrayWords()
    {
        Check(CompanionLaunch.StopWesty == "Stop Westy computer control", "the tray item says whose control it stops");
        Check(EightWest.Agent.CompanionUpdateTray.StopNames.Contains(CompanionLaunch.StopWesty), "an update finds the menu of this Westy");
        Check(EightWest.Agent.CompanionUpdateTray.StopNames.Contains("Stop computer control"), "and of one that has been running since before the update");
    }

    [STAThread]
    private static int Main(string[] args)
    {
        try { return RunTests(args); }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }

    private static int RunTests(string[] args)
    {
        if (args.Length == 1 && args[0] == "--profile")
        {
            ChatProfileCases();
            Console.WriteLine("PASS " + assertions + " Windows profile assertions");
            return 0;
        }
        if (args.Length == 1 && args[0] == "--tray-words")
        {
            TrayWords();
            Console.WriteLine("PASS " + assertions + " tray word assertions");
            return 0;
        }
        if (args.Length == 1 && args[0] == "--fake-cua") return CuaMcpCases.Fake();
        if (args.Length == 1 && args[0] == "--session") { SessionEndCases.Run(); return 0; }
        if (args.Length == 1 && args[0] == "--restart-manager") { SessionEndCases.RunChild("restart-manager"); return 0; }
        if (args.Length == 2 && args[0] == "--session-child") return SessionEndCases.Child(args[1]);
        if (args.Length == 1 && args[0] == "--session-wait") { Console.ReadLine(); return 0; }
        if (args.Length == 2 && args[0] == "--session-browser") return SessionEndCases.Browser(args[1]);
        if (args.Length == 1 && args[0] == "--cua") return CuaMcpCases.Run().GetAwaiter().GetResult();
        if (args.Length == 2 && args[0] == "--module-image")
            return CuaMcpCases.CheckInstalledImage(args[1]).GetAwaiter().GetResult();
        // A second copy of this test executable exercises real cross-process
        // Windows events. It never instantiates the companion, broker or agent.
        int updateChildCode;
        if (CompanionUpdateCases.TryChild(args, out updateChildCode)) return updateChildCode;
        if (args.Length == 3 && args[0] == "--secondary")
        {
            using (var other = new CompanionInstance(args[1]))
            {
                if (other.IsPrimary) return 2;
                if (args[2] == "show") other.RequestShow();
                return 0;
            }
        }
        var name = "fixture-" + Guid.NewGuid().ToString("N");
        TrayWords();
        ChatProfileCases();
        using (var first = new CompanionInstance(name))
        {
            Check(first.IsPrimary, "first process owns the instance");
            Check(!first.TakeShowRequest(), "background starts without a launch request");
            Child(name, "background");
            Check(!first.TakeShowRequest(), "duplicate logon cannot reveal a window");
            Child(name, "show");
            Check(first.TakeShowRequest(), "second manual launch reaches the original process");
            Check(!first.TakeShowRequest(), "launch event is consumed once");
            Child(name, "show");
            Check(first.TakeShowRequest(), "later manual launch still works");
            using (var isolated = new CompanionInstance(name + "-isolated"))
            {
                Check(isolated.IsPrimary, "different instance has independent ownership");
                isolated.RequestShow();
                Check(!first.TakeShowRequest() && isolated.TakeShowRequest(), "signal stays in its named instance");
            }
            var signal = (EventWaitHandle)typeof(CompanionInstance).GetField("show", BindingFlags.NonPublic | BindingFlags.Instance).GetValue(first);
            var security = signal.GetAccessControl();
            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
            Check(security.AreAccessRulesProtected, "event does not inherit broad permissions");
            Check(rules.Count == 1 && rules[0].IdentityReference.Value == WindowsIdentity.GetCurrent().User.Value,
                "only the current user receives the activation event ACL");
        }
        using (var reopened = new CompanionInstance(name)) Check(reopened.IsPrimary, "exit releases ownership");
        CompanionUpdateCases.Run();
        Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
        SessionEndCases.Run();
        using (var window = new CompanionWindow())
        {
            window.Show(); Application.DoEvents();
            Check(window.Visible && window.Connect.Visible, "manual launch has a visible connection path");
            Check(!window.StopControl.Visible, "opening UI grants no computer control");
            Check(window.Text == "Westy Companion " + typeof(CompanionWindow).Assembly.GetName().Version.ToString(3),
                "native title includes the product name and running assembly version");
            Check(window.AccessibilityObject.Name == window.Text,
                "screen readers receive the running version through the native title");
            Check(window.Controls.Find("westy-brand-logo", true).Length == 0
                && window.Controls.Find("westy-running-version", true).Length == 0,
                "duplicate native branding and version banner is absent");
            Check(window.ControlBox && window.MinimizeBox && window.MaximizeBox && window.FormBorderStyle == FormBorderStyle.Sizable,
                "native close, minimize, maximize and resize controls are retained");
            Check(window.Icon != null, "Companion window and tray icon resource is available");
            var original = window.Handle;
            window.Hide(); window.Present(); Application.DoEvents();
            Check(window.Visible && window.Handle == original, "manual reopen preserves the same window");
            CheckLayout(window);
            if (args.Length == 1)
            {
                Directory.CreateDirectory(args[0]);
                Capture(window, Path.Combine(args[0], "westy-launch.png"));
                window.ClientSize = new Size(350, 470);
                window.Status.Text = CompanionLaunch.ConnectionMessage("revoked");
                window.Connect.Text = "Reconnect Westy"; Application.DoEvents();
                CheckLayout(window);
                Capture(window, Path.Combine(args[0], "westy-reconnect.png"));
            }
        }
        ReachableCases();
        PlacementCases();
        Console.WriteLine("PASS " + assertions + " Windows companion launch assertions");
        return 0;
    }

    // The pure placement rule with synthetic work areas, so monitor removal,
    // offsets, negative coordinates and taskbar sides need no real hardware.
    private static void ReachableCases()
    {
        var minimum = new Size(360, 480);
        var primary = new Rectangle(0, 0, 1920, 1040);
        Func<Rectangle, Rectangle[], Rectangle, Rectangle> reach = (window, areas, nearest)
            => CompanionWindow.Reachable(window, 31, minimum, areas, nearest);
        Check(reach(new Rectangle(700, -500, 436, 679), new[] { primary }, primary) == new Rectangle(700, 0, 436, 679),
            "a window left on a removed upper monitor moves straight down into the remaining work area");
        var lower = new Rectangle(1920, 300, 1280, 984);
        Check(reach(new Rectangle(2000, 100, 436, 679), new[] { primary, lower }, lower) == new Rectangle(2000, 300, 436, 679),
            "a caption above a lower-offset monitor's work area moves into that monitor");
        Check(reach(new Rectangle(2000, 400, 436, 679), new[] { primary, lower }, lower) == new Rectangle(2000, 400, 436, 679),
            "a reachable caption on a lower-offset monitor is kept");
        var leftMonitor = new Rectangle(-1920, 0, 1920, 1040);
        Check(reach(new Rectangle(-1500, 100, 436, 679), new[] { leftMonitor, primary }, leftMonitor) == new Rectangle(-1500, 100, 436, 679)
            && reach(new Rectangle(-1500, -200, 436, 679), new[] { leftMonitor, primary }, leftMonitor) == new Rectangle(-1500, 0, 436, 679),
            "negative virtual coordinates are kept when reachable and corrected when not");
        var topTaskbar = new Rectangle(0, 40, 1920, 1040);
        Check(reach(new Rectangle(100, 10, 436, 679), new[] { topTaskbar }, topTaskbar) == new Rectangle(100, 40, 436, 679),
            "a caption under a top taskbar moves below it");
        var leftTaskbar = new Rectangle(60, 0, 1860, 1080);
        Check(reach(new Rectangle(20, 100, 436, 679), new[] { leftTaskbar }, leftTaskbar) == new Rectangle(60, 100, 436, 679),
            "a caption under a left taskbar moves beside it");
        var right = new Rectangle(1920, 0, 1920, 1040);
        Check(reach(new Rectangle(1700, 100, 436, 679), new[] { primary, right }, primary) == new Rectangle(1700, 100, 436, 679),
            "a caption straddling two monitors with both ends reachable is kept");
        var shorter = new Rectangle(1920, 0, 1280, 700);
        Check(reach(new Rectangle(1800, 690, 436, 300), new[] { primary, shorter }, primary) == new Rectangle(1484, 690, 436, 300),
            "a close button over the gap below a shorter monitor is brought back into reach");
        Check(reach(new Rectangle(100, 10, 500, 1300), new[] { primary }, primary) == new Rectangle(100, 10, 500, 1300),
            "a reachable caption keeps the user's size even when taller than the work area");
        Check(reach(new Rectangle(100, -20, 500, 1300), new[] { primary }, primary) == new Rectangle(100, 0, 500, 1040),
            "only a dimension larger than the work area shrinks, then the window shifts inside");
        var tiny = new Rectangle(0, 0, 300, 400);
        Check(reach(new Rectangle(50, -50, 400, 500), new[] { tiny }, tiny) == new Rectangle(0, 0, 300, 400),
            "a work area smaller than the old minimum keeps both caption and Close in reach");
        Check(CompanionWindow.Reachable(new Rectangle(-7, 0, 974, 1047), 31, minimum, new[] { primary }, primary, 8)
            == new Rectangle(-7, 0, 974, 1047), "a snapped or edge-flush window's invisible resize border does not count against its caption");
    }

    // Real window placements on this machine's own work area, through the
    // production restore and reopen paths, on a separate window instance.
    private static void PlacementCases()
    {
        using (var window = new CompanionWindow())
        {
            window.Present(); Application.DoEvents();
            var handle = window.Handle; var size = window.Size;
            var area = Screen.FromRectangle(window.Bounds).WorkingArea;
            var offTop = new Point(area.Left + 100, area.Top - 60);
            window.Location = offTop; window.Hide(); window.Present(); Application.DoEvents();
            Check(CaptionReachable(window) && window.Size == size && window.Handle == handle,
                "an off-top window reopens with its caption reachable, the same size and the same window");
            window.Location = offTop; window.WindowState = FormWindowState.Minimized; Application.DoEvents();
            window.Present(); Application.DoEvents();
            Check(window.WindowState == FormWindowState.Normal && CaptionReachable(window) && window.Size == size && window.Handle == handle,
                "minimize then reopen restores an off-top window with its caption reachable");
            window.Location = offTop; window.WindowState = FormWindowState.Minimized; Application.DoEvents();
            window.WindowState = FormWindowState.Normal; Application.DoEvents();
            Check(CaptionReachable(window) && window.Size == size && window.Handle == handle,
                "a restore without Present (taskbar or Alt+Tab) still brings the caption into reach");
            var valid = new Rectangle(area.Left + 40, area.Top + 40, 500, 600);
            window.Bounds = valid; window.WindowState = FormWindowState.Minimized; Application.DoEvents();
            window.Present(); Application.DoEvents();
            Check(window.Bounds == valid && window.Handle == handle, "a valid user placement and size are kept across minimize and reopen");
            window.Bounds = new Rectangle(area.Left + 20, area.Top - 100, 500, area.Height + 200);
            Check(window.Height > area.Height, "fixture window is taller than its work area with an unreachable caption");
            window.Hide(); window.Present(); Application.DoEvents();
            Check(CaptionReachable(window) && window.Height == Math.Max(window.MinimumSize.Height, area.Height) && window.Width == 500,
                "an oversized unreachable window shrinks only its height to the work area and is never below its minimum");
            window.Bounds = valid; window.WindowState = FormWindowState.Minimized; Application.DoEvents();
            window.Hide(); window.Present(); Application.DoEvents();
            Check(window.Visible && !NativeMethods.IsIconic(window.Handle) && window.WindowState == FormWindowState.Normal
                && window.Bounds == valid && window.Handle == handle, "a window hidden while minimized reopens visible, restored and reachable");
        }
    }
    private static bool CaptionReachable(Form window)
    {
        var client = window.RectangleToScreen(window.ClientRectangle);
        var caption = client.Top - window.Top;
        var areas = Screen.AllScreens.Select(screen => screen.WorkingArea).ToArray();
        return caption > 0 && new[] { client.Left, client.Right - caption }.All(x =>
            areas.Any(area => area.Contains(new Rectangle(x, window.Top, caption, caption))));
    }

    private static void Child(string name, string action)
    {
        using (var child = Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,
            "--secondary " + name + " " + action) { UseShellExecute = false, CreateNoWindow = true }))
        {
            if (!child.WaitForExit(10000)) { child.Kill(); throw new Exception("fixture child timed out"); }
            Check(child.ExitCode == 0, "a second process never becomes the primary");
        }
    }
    private static void Capture(Form window, string path)
    {
        using (var bitmap = new Bitmap(window.Width, window.Height))
        { window.DrawToBitmap(bitmap, new Rectangle(Point.Empty, bitmap.Size)); bitmap.Save(path); }
    }
    private static void CheckLayout(CompanionWindow window)
    {
        foreach (var control in new Control[] { window.Connect, window.Status,
            window.Controls.Find("welcome-description", true)[0] })
        {
            var corner = window.PointToClient(control.PointToScreen(new Point(control.Width, control.Height)));
            Check(corner.X <= window.ClientSize.Width && corner.Y <= window.ClientSize.Height,
                "welcome and reconnect controls fit inside the visible window");
        }
        var description = (Label)window.Controls.Find("welcome-description", true)[0];
        Check(window.PointToClient(window.Content.PointToScreen(Point.Empty)).Y <= window.Content.Margin.Top,
            "content starts at the top of the client area without a branding row");
        Check(description.Height >= description.GetPreferredSize(new Size(description.Width, 0)).Height,
            "welcome text is fully wrapped");
    }
}
