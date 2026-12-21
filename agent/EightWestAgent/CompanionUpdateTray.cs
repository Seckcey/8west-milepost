using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace EightWest.Agent
{
    // Uses the legacy application's existing tray Exit action. Public UI Automation
    // interfaces are bound in this binary; no input synthesis or application injection.
    internal static class CompanionUpdateTray
    {
        internal static int Run(string[] args)
        {
            int pid; long creation, deadline;
            var monotonic = args.Length == 6 && args[4] == "monotonic";
            if ((!monotonic && args.Length != 4) || !Int32.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out pid)
                || !Int64.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out creation)
                || !Int64.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out deadline)
                || pid <= 0 || creation <= 0 || (monotonic ? !CompanionUpdatePreflight.HasTime(deadline) : deadline <= DateTime.UtcNow.Ticks)) return 42;
            try
            {
                if (monotonic && !CompanionUpdatePreflight.MatchesOwnImage(args[5])) return 42;
                using (var target = CompanionUpdateSession.Target.Open(pid))
                {
                    if (target.Creation != creation || !CompanionUpdateShutdown.IsInstalled(target.Path)) return 42;
                    return Close(target, deadline, monotonic) ? 0 : 42;
                }
            }
            catch (Exception error) { Console.Error.WriteLine("Companion tray exit unavailable: " + error.Message); return 42; }
        }

        internal static bool Close(CompanionUpdateSession.Target target, long deadlineUtcTicks, bool monotonic = false)
        {
            var current = CompanionUpdateSession.CurrentIdentity();
            if (!current.Ordinary || !target.User.Same(current))
                throw new InvalidOperationException("Tray helper does not have the exact ordinary-user Companion logon.");
            if (target.Exited) return true;
            var remaining = Math.Min(45000, monotonic ? deadlineUtcTicks - CompanionUpdatePreflight.Now
                : (deadlineUtcTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
            if (remaining <= 0) return false;
            var clock = Stopwatch.StartNew();
            Func<bool> available = () => clock.ElapsedMilliseconds < remaining && target.StillOwned();
            uint shellPid; GetWindowThreadProcessId(GetShellWindow(), out shellPid);
            if (shellPid == 0) throw new InvalidOperationException("User notification shell is unavailable.");
            using (var shell = CompanionUpdateSession.Target.Open(unchecked((int)shellPid)))
            {
                if (!shell.User.Same(current) || !String.Equals(shell.Path,
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Notification shell belongs to a different user or image.");
                using (var uia = new Uia())
                using (var overflow = new Overflow(uia, shellPid, available))
                {
                    var windows = WindowsFor(target.Pid, false);
                    if (windows.Count > 32) throw new InvalidOperationException("Companion notification-window inventory exceeds the bound.");
                    foreach (var window in windows)
                    for (uint iconId = 1; iconId <= 16 && available(); iconId++)
                    {
                        var iconIdentity = new NotifyIconIdentity { Size = (uint)Marshal.SizeOf(typeof(NotifyIconIdentity)), Window = window, Id = iconId };
                        Rect rect;
                        if (Shell_NotifyIconGetRect(ref iconIdentity, out rect) < 0 || !rect.Valid) continue;
                        using (var element = uia.ElementFromPoint(rect.Center))
                        {
                            if (element == null) continue;
                            Com icon = uia.NamedAncestor(element, "Westy Companion", rect, shellPid);
                            try
                            {
                                if (icon == null && overflow.TryOpen(element, rect))
                                {
                                    for (var i = 0; i < 10 && available() && icon == null; i++)
                                    {
                                        Thread.Sleep(100);
                                        if (Shell_NotifyIconGetRect(ref iconIdentity, out rect) < 0 || !rect.Valid) continue;
                                        icon = overflow.FindIcon("Westy Companion", rect);
                                    }
                                }
                                if (icon == null) continue;
                                Rect now; uint ownerPid;
                                GetWindowThreadProcessId(window, out ownerPid);
                                if (!available() || ownerPid != target.Pid || !shell.StillOwned()
                                    || Shell_NotifyIconGetRect(ref iconIdentity, out now) < 0 || !rect.Equals(now)
                                    || !uia.Matches(icon, "Westy Companion", now, shellPid)) continue;
                                if (!uia.ShowContextMenu(icon, available)) return target.Exited;
                                using (var exit = FindExit(uia, target, available))
                                {
                                    if (exit == null || !available() || uia.ProcessId(exit) != target.Pid) return target.Exited;
                                    using (var invoke = uia.Pattern(exit, 10000, Uia.InvokeId))
                                    {
                                        if (invoke == null) return false;
                                        if (!available()) return target.Exited;
                                        uia.Invoke(invoke);
                                    }
                                    while (clock.ElapsedMilliseconds < remaining && !target.Exited) Thread.Sleep(50);
                                    return target.Exited;
                                }
                            }
                            finally { icon?.Dispose(); }
                        }
                    }
                    return target.Exited;
                }
            }
        }
        // Westy's menu is known by its items. The second name is from before this version, and a Westy that has not been restarted since
        // then still has it.
        internal static readonly string[] StopNames = { "Stop Westy computer control", "Stop computer control" };

        private static Com FindStop(Uia uia, Com root)
        {
            foreach (var name in StopNames)
            {
                var found = uia.FindName(root, name);
                if (found != null) return found;
            }
            return null;
        }

        private static Com FindExit(Uia uia, CompanionUpdateSession.Target target, Func<bool> available)
        {
            for (var attempt = 0; attempt < 30 && available(); attempt++)
            {
                foreach (var hwnd in WindowsFor(target.Pid, true))
                using (var root = uia.ElementFromHandle(hwnd))
                {
                    if (root == null || uia.ProcessId(root) != target.Pid) continue;
                    using (var open = uia.FindName(root, "Open Westy"))
                    using (var stop = FindStop(uia, root))
                    using (var resume = uia.FindName(root, "Resume computer checks"))
                    {
                        if (open == null || stop == null || resume == null) continue;
                        var exit = uia.FindName(root, "Exit companion");
                        if (exit != null && uia.ProcessId(exit) == target.Pid) return exit;
                        exit?.Dispose();
                    }
                }
                Thread.Sleep(100);
            }
            return null;
        }
        private static List<IntPtr> WindowsFor(int pid, bool visible)
        {
            var result = new List<IntPtr>();
            EnumWindows((hwnd, state) =>
            {
                uint owner; GetWindowThreadProcessId(hwnd, out owner);
                if (owner == pid && (!visible || IsWindowVisible(hwnd))) result.Add(hwnd);
                return result.Count <= 32;
            }, IntPtr.Zero);
            return result;
        }

        private sealed class Overflow : IDisposable
        {
            private readonly Uia uia;
            private readonly uint shellPid;
            private readonly Func<bool> available;
            private IntPtr owned;
            private Com button;
            internal Overflow(Uia uia, uint shellPid, Func<bool> available) { this.uia = uia; this.shellPid = shellPid; this.available = available; }
            internal bool TryOpen(Com point, Rect iconRect)
            {
                if (owned != IntPtr.Zero) return IsWindowVisible(owned);
                // Supported shell providers differ between Windows10 and11. A
                // missing exact provider/container is a technical update failure.
                var candidate = FindWindow("TopLevelWindowForOverflowXamlIsland", null);
                if (candidate == IntPtr.Zero) candidate = FindWindow("NotifyIconOverflowWindow", null);
                uint pid; GetWindowThreadProcessId(candidate, out pid);
                if (candidate == IntPtr.Zero || pid != shellPid) return false;
                if (IsWindowVisible(candidate)) return false; // preserve user-opened container
                using (var anchor = uia.ButtonAncestor(point, iconRect, shellPid))
                {
                    if (anchor == null) return false;
                    var invoke = uia.Pattern(anchor, 10000, Uia.InvokeId);
                    if (invoke == null) return false;
                    if (!available()) { invoke.Dispose(); return false; }
                    button = invoke; owned = candidate;
                    uia.Invoke(button);
                    for (var i = 0; i < 10 && !IsWindowVisible(owned); i++) Thread.Sleep(100);
                    return IsWindowVisible(owned);
                }
            }
            internal Com FindIcon(string name, Rect bounds)
            {
                if (owned == IntPtr.Zero || !IsWindowVisible(owned)) return null;
                using (var root = uia.ElementFromHandle(owned))
                {
                    if (root == null || uia.ProcessId(root) != shellPid) return null;
                    // Bounds, rather than a first matching tooltip, distinguish
                    // two same-named icons within this user's notification area.
                    return uia.FindNameAndBounds(root, name, bounds, shellPid);
                }
            }
            public void Dispose()
            {
                try
                {
                    uint pid; GetWindowThreadProcessId(owned, out pid);
                    if (button != null && owned != IntPtr.Zero && pid == shellPid && IsWindowVisible(owned))
                    {
                        uia.Invoke(button);
                        for (var i = 0; i < 10 && IsWindowVisible(owned); i++) Thread.Sleep(100);
                        if (IsWindowVisible(owned)) throw new InvalidOperationException("Owned notification overflow did not restore closed.");
                    }
                }
                finally { button?.Dispose(); }
            }
        }

        internal sealed class Com : IDisposable
        {
            internal IntPtr Pointer;
            internal Com(IntPtr value) { Pointer = value; }
            public void Dispose() { if (Pointer != IntPtr.Zero) { Marshal.Release(Pointer); Pointer = IntPtr.Zero; } }
        }
        private sealed class Uia : IDisposable
        {
            // Stable, public SDK interface vtables. These pointers belong to this
            // helper's COM client, never to memory in the Companion process.
            internal static readonly Guid InvokeId = new Guid("fb377fbe-8ea6-46d5-9c73-6499642d3059");
            private Com client;
            internal Uia()
            {
                Check(CoInitializeEx(IntPtr.Zero, 0));
                try
                {
                    var cls = new Guid("e22ad333-b25f-460c-83d0-0581107395c9");
                    var iid = new Guid("34723aff-0c9d-49d0-9896-7ab52df8cd8a"); IntPtr value;
                    Check(CoCreateInstance(ref cls, IntPtr.Zero, 1, ref iid, out value)); client = Wrap(value);
                    Check(Call<SetTimeout>(client, 61)(client.Pointer, 1000));
                    Check(Call<SetTimeout>(client, 63)(client.Pointer, 1500));
                }
                catch { client?.Dispose(); CoUninitialize(); throw; }
            }
            internal Com ElementFromHandle(IntPtr hwnd)
            { IntPtr value; Check(Call<FromHandle>(client, 6)(client.Pointer, hwnd, out value)); return Wrap(value); }
            internal Com ElementFromPoint(Point point)
            { IntPtr value; Check(Call<FromPoint>(client, 7)(client.Pointer, point, out value)); return Wrap(value); }
            internal int ProcessId(Com element) { int value; Check(Call<GetInt>(element, 20)(element.Pointer, out value)); return value; }
            private int ControlType(Com element) { int value; Check(Call<GetInt>(element, 21)(element.Pointer, out value)); return value; }
            private string Name(Com element) => StringProperty(element, 23);
            private string AutomationId(Com element) => StringProperty(element, 29);
            private static string StringProperty(Com element, int slot)
            {
                IntPtr value; Check(Call<GetString>(element, slot)(element.Pointer, out value));
                try { return value == IntPtr.Zero ? null : Marshal.PtrToStringBSTR(value); }
                finally { if (value != IntPtr.Zero) Marshal.FreeBSTR(value); }
            }
            internal bool Matches(Com element, string name, Rect rect, uint pid)
            {
                Rect bounds; int offscreen;
                Check(Call<GetRect>(element, 43)(element.Pointer, out bounds));
                Check(Call<GetInt>(element, 38)(element.Pointer, out offscreen));
                return ProcessId(element) == pid && Name(element) == name && offscreen == 0 && bounds.Equals(rect);
            }
            internal Com NamedAncestor(Com point, string name, Rect rect, uint pid) =>
                Ancestor(point, e => Matches(e, name, rect, pid));
            internal Com ButtonAncestor(Com point, Rect rect, uint pid) => Ancestor(point, e =>
            {
                if (ProcessId(e) != pid || ControlType(e) != 50000) return false;
                Rect bounds; Check(Call<GetRect>(e, 43)(e.Pointer, out bounds));
                var id = AutomationId(e); var name = Name(e);
                return bounds.Equals(rect) && (id == "SystemTrayIcon" || name == "Show Hidden Icons" || name == "Notification Chevron");
            });
            private Com Ancestor(Com point, Func<Com, bool> matches)
            {
                IntPtr walkerPointer; Check(Call<GetObject>(client, 16)(client.Pointer, out walkerPointer));
                using (var walker = Wrap(walkerPointer))
                {
                    Marshal.AddRef(point.Pointer); var current = new Com(point.Pointer);
                    try
                    {
                        for (var i = 0; current != null && i < 6; i++)
                        {
                            if (matches(current)) { var found = current; current = null; return found; }
                            IntPtr parent; Check(Call<GetParent>(walker, 3)(walker.Pointer, current.Pointer, out parent));
                            current.Dispose(); current = Wrap(parent);
                        }
                        return null;
                    }
                    finally { current?.Dispose(); }
                }
            }
            internal Com FindName(Com root, string name)
            {
                using (var condition = NameCondition(name))
                { IntPtr value; Check(Call<FindFirst>(root, 5)(root.Pointer, 4, condition.Pointer, out value)); return Wrap(value); }
            }
            internal Com FindNameAndBounds(Com root, string name, Rect rect, uint pid)
            {
                using (var condition = NameCondition(name))
                {
                    IntPtr result; Check(Call<FindFirst>(root, 6)(root.Pointer, 4, condition.Pointer, out result));
                    using (var elements = Wrap(result))
                    {
                        if (elements == null) return null;
                        int length; Check(Call<GetInt>(elements, 3)(elements.Pointer, out length));
                        if (length > 32) return null;
                        for (var i = 0; i < length; i++)
                        {
                            IntPtr value; Check(Call<GetElement>(elements, 4)(elements.Pointer, i, out value));
                            var item = Wrap(value);
                            if (item != null && Matches(item, name, rect, pid)) return item;
                            item?.Dispose();
                        }
                        return null;
                    }
                }
            }
            private Com NameCondition(string name)
            { IntPtr value; Check(Call<PropertyCondition>(client, 23)(client.Pointer, 30005, name, out value)); return Wrap(value); }
            internal Com Pattern(Com element, int pattern, Guid iid)
            { IntPtr value; Check(Call<PatternAs>(element, 14)(element.Pointer, pattern, ref iid, out value)); return Wrap(value); }
            internal void Invoke(Com pattern) { Check(Call<NoArgs>(pattern, 3)(pattern.Pointer)); }
            internal bool ShowContextMenu(Com icon, Func<bool> available)
            {
                var iid = new Guid("8471df34-aee0-4a01-a7de-7db9af12c296"); IntPtr value;
                Check(Marshal.QueryInterface(icon.Pointer, ref iid, out value));
                using (var element3 = Wrap(value))
                {
                    if (!available()) return false;
                    Check(Call<NoArgs>(element3, 91)(element3.Pointer));
                    return true;
                }
            }
            public void Dispose() { client?.Dispose(); client = null; CoUninitialize(); }
            private static Com Wrap(IntPtr value) => value == IntPtr.Zero ? null : new Com(value);
            private static T Call<T>(Com instance, int slot) where T : class => (T)(object)Marshal.GetDelegateForFunctionPointer(
                Marshal.ReadIntPtr(Marshal.ReadIntPtr(instance.Pointer), slot * IntPtr.Size), typeof(T));
            private static void Check(int hr) { if (hr < 0) Marshal.ThrowExceptionForHR(hr); }
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int FromHandle(IntPtr self, IntPtr hwnd, out IntPtr result);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int FromPoint(IntPtr self, Point point, out IntPtr result);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int SetTimeout(IntPtr self, uint value);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int PropertyCondition(IntPtr self, int property, [MarshalAs(UnmanagedType.Struct)] object value, out IntPtr result);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int FindFirst(IntPtr self, int scope, IntPtr condition, out IntPtr result);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int PatternAs(IntPtr self, int pattern, ref Guid iid, out IntPtr result);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetInt(IntPtr self, out int value);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetString(IntPtr self, out IntPtr value);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetRect(IntPtr self, out Rect value);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetObject(IntPtr self, out IntPtr value);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetParent(IntPtr self, IntPtr element, out IntPtr value);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetElement(IntPtr self, int index, out IntPtr value);
            [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int NoArgs(IntPtr self);
            [DllImport("ole32.dll")] private static extern int CoInitializeEx(IntPtr reserved, uint mode);
            [DllImport("ole32.dll")] private static extern void CoUninitialize();
            [DllImport("ole32.dll")] private static extern int CoCreateInstance(ref Guid clsid, IntPtr outer, uint context, ref Guid iid, out IntPtr value);
        }
        [StructLayout(LayoutKind.Sequential)] private struct Point { internal int X, Y; }
        [StructLayout(LayoutKind.Sequential)] private struct Rect
        {
            internal int Left, Top, Right, Bottom;
            internal bool Valid => Right > Left && Bottom > Top;
            internal Point Center => new Point { X = (Left + Right) / 2, Y = (Top + Bottom) / 2 };
            internal bool Equals(Rect other) => Left == other.Left && Top == other.Top && Right == other.Right && Bottom == other.Bottom;
        }
        [StructLayout(LayoutKind.Sequential)] private struct NotifyIconIdentity
        { internal uint Size; internal IntPtr Window; internal uint Id; internal Guid Guid; }
        private delegate bool EnumWindow(IntPtr hwnd, IntPtr state);
        [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindow callback, IntPtr state);
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
        [DllImport("user32.dll")] private static extern IntPtr GetShellWindow();
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindow(string className, string name);
        [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
        [DllImport("shell32.dll")] private static extern int Shell_NotifyIconGetRect(ref NotifyIconIdentity identity, out Rect rect);
    }
}
