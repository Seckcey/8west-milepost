using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using EightWest.Desktop;

internal static partial class Program
{
    private static void ChatProfileCases()
    {
        const string portal = "https://portal.example/portal/desktop.php";
        const string page = "https://portal.example/portal/signed-out.php";
        bool Clear(int? count, string start = page, string end = page, bool current = true, bool exiting = false)
            => CompanionLaunch.ClearSignedOutProfile(portal, start, end, count, current, exiting);
        Check(Clear(0), "empty cookie list on the signed-out page");
        foreach (var cookie in new[] { "safeharbor_portal", "safeharbor_westy_pc", "other" })
            Check(!Clear(new[] { cookie }.Length), "a cookie keeps the profile: " + cookie);
        Check(!Clear(null) && !Clear(0, portal, portal) && !Clear(0, page, portal)
            && !Clear(0, page, page + "?next") && !Clear(0, current: false) && !Clear(0, exiting: true),
            "clearing needs a completed read on the same signed-out page in the current browser");
        var local = Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N"));
        var root = Path.Combine(local, "8WestIT", "Westy", "WebView");
        var opened = new List<string>();
        Task Open(string path) { opened.Add(path); return Task.CompletedTask; }
        void MoveWithOpenFile(string source, string destination)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT && Path.GetFileName(source) == "9") throw new IOException();
            Directory.Move(source, destination);
        }
        string Cookies(string name, int minutes, string suffix = "")
        {
            var folder = Directory.CreateDirectory(Path.Combine(root, name, "EBWebView", "Default", "Network"));
            var file = Path.Combine(folder.FullName, "Cookies" + suffix);
            File.WriteAllText(file, name);
            File.SetLastWriteTimeUtc(file, new DateTime(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMinutes(minutes));
            return file;
        }
        try
        {
            ProfilePathCases(local, root);
            ProfileResetCases(local);
            ProfileSwapCases(local);
            ReusedSessionCases(local);
            using (var first = new ChatProfile(local, 2))
            using (var second = new ChatProfile(local, 7))
            {
                Check(first.OpenAsync(Open).GetAwaiter().GetResult() && opened.Last() == Path.Combine(root, "profile"),
                    "first session uses the account folder");
                Check(second.OpenAsync(Open).GetAwaiter().GetResult() && opened.Last() == Path.Combine(root, "7"),
                    "another session uses its own folder");
                Check(first.OpenAsync(Open).GetAwaiter().GetResult() && opened.Last() == Path.Combine(root, "profile"),
                    "reconnect keeps the account folder");
                Check(File.Exists(Path.Combine(root, "profile.lock")) && File.Exists(Path.Combine(root, "7.lock")),
                    "both sessions keep their folder locks");
            }
            Check(Directory.GetFiles(root, "*.lock").Length == 0, "closing releases both locks");
            var shared = Cookies("profile", 2);
            var old = Cookies("3", 1);
            Cookies("4", 3);
            Cookies("4", 5, "-journal");
            var unrelated = Cookies("other", 9);
            var held = Cookies("7", 6);
            using (File.Open(Path.Combine(root, "7.lock"), FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            using (var account = new ChatProfile(local, 8))
            {
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && File.ReadAllText(shared) == "4",
                    "most recent cookie journal selects the account folder");
                Check(!Directory.Exists(Path.GetDirectoryName(old)) && !Directory.Exists(Path.Combine(root, "4"))
                    && File.Exists(held) && File.Exists(unrelated), "only unused numbered folders are consolidated");
            }
            Cookies("7", 5);
            var busy = Cookies("9", 8);
            using (File.Open(busy, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var account = new ChatProfile(local, 8, MoveWithOpenFile))
            {
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && File.ReadAllText(shared) == "4"
                    && !File.Exists(held) && File.Exists(busy), "ties keep the account folder and open files stay in place");
            }
            using (var account = new ChatProfile(local, 8))
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && File.ReadAllText(shared) == "9",
                    "an available numbered folder can be adopted on a later start");
            opened.Clear();
            using (var retry = new ChatProfile(local, 5))
            {
                Check(retry.OpenAsync(path => {
                    opened.Add(path);
                    return opened.Count == 1 ? Task.FromException(new IOException()) : Task.CompletedTask;
                }).GetAwaiter().GetResult() && opened.Count == 2 && opened[1] == Path.Combine(root, "5"),
                    "a second initialization uses the numbered folder");
            }
            var marker = Path.Combine(root, "reset-pending");
            var inactive = Cookies("5", 1);
            using (var account = new ChatProfile(local, 8))
            {
                Check(account.OpenAsync(Open).GetAwaiter().GetResult(), "open before clearing");
                Cookies("5", 1);
                var marked = false;
                account.ResetAsync(() => {
                    marked = File.Exists(marker);
                    return Task.CompletedTask;
                }).GetAwaiter().GetResult();
                Check(marked && !File.Exists(marker) && !File.Exists(inactive) && File.Exists(shared),
                    "clear runs with the marker and keeps the active directory");
                account.ResetAsync(() => Task.FromException(new IOException())).GetAwaiter().GetResult();
                Check(File.Exists(marker), "an incomplete clear leaves a marker");
            }
            Cookies("5", 10);
            busy = Cookies("9", 11);
            using (File.Open(busy, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var account = new ChatProfile(local, 8, MoveWithOpenFile))
            {
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && !File.Exists(shared) && !File.Exists(inactive)
                    && File.Exists(busy) && File.Exists(marker), "pending reset opens empty and defers busy folders");
            }
            using (var account = new ChatProfile(local, 8))
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && !File.Exists(busy)
                    && !File.Exists(marker) && File.Exists(unrelated), "next start completes the pending reset");
            using (var first = new ChatProfile(local, 2))
            using (var second = new ChatProfile(local, 7))
            {
                Check(first.OpenAsync(Open).GetAwaiter().GetResult(), "open primary session");
                opened.Clear();
                Check(!second.OpenAsync(path => {
                    opened.Add(path);
                    return Task.FromException(new IOException());
                }).GetAwaiter().GetResult() && opened.Count == 2 && opened.All(p => p == Path.Combine(root, "7")),
                    "a numbered session retries once and reports unavailable");
                Check(second.OpenAsync(Open).GetAwaiter().GetResult(), "open numbered session");
                Cookies("7", 10);
                first.ResetAsync(() => Task.CompletedTask).GetAwaiter().GetResult();
                Check(File.Exists(held) && File.Exists(marker), "sign-out defers a running session");
            }

            var outside = Directory.CreateDirectory(Path.Combine(local, "outside"));
            var sentinel = Path.Combine(outside.FullName, "keep");
            File.WriteAllText(sentinel, "keep");
            Junction(local, Path.Combine("8WestIT", "Westy", "WebView", "7", "link"), "outside");
            try
            {
                using var account = new ChatProfile(local, 8);
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && File.Exists(sentinel) && File.Exists(marker)
                    && File.Exists(held), "reset skips a folder containing a directory link");
            }
            finally { Directory.Delete(Path.Combine(root, "7", "link")); }

            File.Delete(marker);
            Directory.CreateDirectory(marker);
            using (var account = new ChatProfile(local, 8))
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && !File.Exists(held)
                    && Directory.Exists(marker) && !File.Exists(shared), "an occupied marker path still allows an empty start");
            Cookies("profile", 12);
            using (var account = new ChatProfile(local, 8))
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && File.Exists(shared),
                    "a later sign-in survives an occupied marker path");
            Directory.Delete(marker);
            using (var account = new ChatProfile(local, 8))
            {
                Check(account.OpenAsync(Open).GetAwaiter().GetResult(), "open before interrupted sign-out");
                var pending = new TaskCompletionSource<bool>();
                var clear = account.ResetAsync(() => pending.Task);
                account.Dispose();
                pending.SetResult(true);
                clear.GetAwaiter().GetResult();
                Check(File.Exists(marker), "exit during browser cleanup leaves reset pending");
            }
            var retained = Cookies("6", 1);
            File.SetAttributes(retained, FileAttributes.ReadOnly);
            try
            {
                using var account = new ChatProfile(local, 8);
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && File.Exists(marker)
                    && File.Exists(retained), "a deferred deletion remains available for retry");
            }
            finally { if (File.Exists(retained)) File.SetAttributes(retained, FileAttributes.Normal); }
            using (var account = new ChatProfile(local, 8))
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && !File.Exists(marker)
                    && !File.Exists(retained), "an available folder completes cleanup");
            var retired = Cookies(".removing-" + Guid.NewGuid().ToString("N"), 15);
            using (var account = new ChatProfile(local, 8))
                Check(account.OpenAsync(Open).GetAwaiter().GetResult() && !File.Exists(retired)
                    && !File.Exists(shared), "a retired folder is cleaned without becoming the account folder");
        }
        finally { if (Directory.Exists(local)) Directory.Delete(Extended(local), true); }
    }

    private static string Extended(string path) => Environment.OSVersion.Platform == PlatformID.Win32NT ? @"\\?\" + path : path;

    private static void ProfileSwapCases(string local)
    {
        Task Open(string path) => Task.CompletedTask;
        for (int step = -1; step <= 5; step++)
        {
            var home = Path.Combine(local, "swap" + step);
            var root = Path.Combine(home, "8WestIT", "Westy", "WebView");
            var account = Directory.CreateDirectory(Path.Combine(root, "profile")).FullName;
            var source = Directory.CreateDirectory(Path.Combine(root, "2")).FullName;
            var next = Path.Combine(root, ".incoming-2");
            var previous = Path.Combine(root, ".previous");
            var retired = Path.Combine(root, ".removing-" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(Path.Combine(account, "saved"), "account");
            File.WriteAllText(Path.Combine(source, "saved"), "numbered");
            var network = Directory.CreateDirectory(Path.Combine(source, "EBWebView", "Default", "Network"));
            File.WriteAllText(Path.Combine(network.FullName, "Cookies"), "numbered");
            if (step == -1)
            {
                using (var interrupted = new ChatProfile(home, 1, (from, to) =>
                {
                    if (to == account) throw new IOException();
                    Directory.Move(from, to);
                }))
                    Check(interrupted.OpenAsync(Open).GetAwaiter().GetResult() && Directory.Exists(previous)
                        && !Directory.Exists(account), "a deferred restore keeps the saved account folder");
                using var recovered = new ChatProfile(home, 1);
                Check(recovered.OpenAsync(Open).GetAwaiter().GetResult() && File.ReadAllText(Path.Combine(account, "saved")) == "account"
                    && File.Exists(Path.Combine(source, "saved")), "a later start restores both folders");
                continue;
            }
            if (step == 0)
            {
                var movedAccount = false;
                using var busy = new ChatProfile(home, 1, (from, to) =>
                {
                    if (from == source) throw new IOException();
                    if (from == account) movedAccount = true;
                    Directory.Move(from, to);
                });
                Check(busy.OpenAsync(Open).GetAwaiter().GetResult() && !movedAccount && File.Exists(Path.Combine(account, "saved")),
                    "the account stays in place when the numbered folder is busy");
                continue;
            }
            Directory.Move(source, next);
            if (step >= 2) Directory.Move(account, previous);
            if (step >= 3) Directory.Move(next, account);
            if (step >= 4) Directory.Move(previous, retired);
            if (step >= 5) Directory.Delete(retired, true);
            using var profile = new ChatProfile(home, 1);
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult()
                && File.ReadAllText(Path.Combine(account, "saved")) == (step < 3 ? "account" : "numbered")
                && (step >= 3 || File.Exists(Path.Combine(source, "saved")))
                && !Directory.Exists(next) && !Directory.Exists(previous) && !Directory.Exists(retired),
                "swap recovery after step " + step);
        }
    }

    private static void ReusedSessionCases(string local)
    {
        Task Open(string path) => Task.CompletedTask;
        var home = Path.Combine(local, "reused");
        var root = Path.Combine(home, "8WestIT", "Westy", "WebView");
        var account = Directory.CreateDirectory(Path.Combine(root, "profile")).FullName;
        var staged = Path.Combine(root, ".incoming-2");
        var network = Directory.CreateDirectory(Path.Combine(staged, "EBWebView", "Default", "Network"));
        File.WriteAllText(Path.Combine(network.FullName, "Cookies"), "staged");
        var occupied = Path.Combine(root, "2", "saved");
        using var session = new ChatProfile(home, 2);
        using (File.Open(account + ".lock", FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            Check(session.OpenAsync(Open).GetAwaiter().GetResult(), "session reopens its numbered folder");
            File.WriteAllText(occupied, "current");
        }
        using (File.Open(Path.Combine(root, "1.lock"), FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        using (var recovery = new ChatProfile(home, 3))
        {
            Check(recovery.OpenAsync(Open).GetAwaiter().GetResult() && !Directory.Exists(staged) && !Directory.Exists(Path.Combine(root, "1"))
                && Directory.GetDirectories(root).Any(path => Path.GetFileName(path).All(char.IsDigit)
                    && File.Exists(Path.Combine(path, "EBWebView", "Default", "Network", "Cookies")))
                && File.ReadAllText(occupied) == "current", "a staged folder gets a free number while its session is active");
        }
        var pending = Directory.CreateDirectory(Path.Combine(root, ".incoming-5")).FullName;
        using var later = new ChatProfile(home, 3, (from, to) =>
        {
            if (from == pending) throw new IOException();
            Directory.Move(from, to);
        });
        Check(later.OpenAsync(Open).GetAwaiter().GetResult()
            && File.ReadAllText(Path.Combine(account, "EBWebView", "Default", "Network", "Cookies")) == "staged"
            && File.ReadAllText(occupied) == "current" && Directory.Exists(pending),
            "the next start merges the recovered folder and keeps the live and deferred folders");
    }

    private static void ProfileResetCases(string local)
    {
        Task Open(string path) => Task.CompletedTask;
        var home = Path.Combine(local, "reset");
        var root = Path.Combine(home, "8WestIT", "Westy", "WebView");
        var marker = Path.Combine(root, "reset-pending");
        var account = Path.Combine(root, "profile");
        var saved = Path.Combine(account, "saved");
        using (var profile = new ChatProfile(home, 1))
        {
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult(), "open before reconnect");
            File.WriteAllText(saved, "before");
            profile.ResetAsync(() => Task.FromException(new IOException())).GetAwaiter().GetResult();
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && !File.Exists(saved),
                "reconnect after an incomplete clear opens empty");
        }

        var busy = Directory.CreateDirectory(Path.Combine(root, "3")).FullName;
        using (File.Open(busy + ".lock", FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            using (var profile = new ChatProfile(home, 1))
            {
                Check(profile.OpenAsync(Open).GetAwaiter().GetResult(), "open before shared cleanup");
                profile.ResetAsync(() => Task.CompletedTask).GetAwaiter().GetResult();
                File.WriteAllText(saved, "after");
            }
            for (int start = 0; start < 2; start++)
                using (var profile = new ChatProfile(home, 1))
                    Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && File.Exists(marker)
                        && File.Exists(saved) && Directory.Exists(busy), "later sign-in survives a deferred folder");
        }
        using (var profile = new ChatProfile(home, 1))
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && !File.Exists(marker)
                && !Directory.Exists(busy) && File.Exists(saved), "only the deferred folder is cleared");

        File.WriteAllBytes(marker, Guid.NewGuid().ToByteArray());
        Directory.CreateDirectory(busy);
        using (File.Open(busy + ".lock", FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            using (var profile = new ChatProfile(home, 1))
            {
                Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && !File.Exists(saved), "another reset starts empty");
                File.WriteAllText(saved, "after");
            }
            using var reopen = new ChatProfile(home, 1);
            Check(reopen.OpenAsync(Open).GetAwaiter().GetResult() && File.Exists(marker) && File.Exists(saved),
                "a fresh folder is recorded before accepting a sign-in");
        }

        // Reopen the layout after publishing the reset, clearing the browser, recording
        // the clear, retiring the peer, deleting the peer, and finishing the reset.
        for (int step = 0; step <= 5; step++)
        {
            var id = Guid.NewGuid().ToByteArray();
            File.WriteAllBytes(marker, id);
            Directory.CreateDirectory(busy);
            if (step == 1) File.Delete(saved);
            else File.WriteAllText(saved, step == 0 ? "before" : "after");
            if (step >= 2) File.WriteAllBytes(Path.Combine(account, ".reset"), id);
            var retired = Path.Combine(root, ".removing-" + Guid.NewGuid().ToString("N"));
            if (step >= 3) Directory.Move(busy, retired);
            if (step >= 4) Directory.Delete(retired);
            if (step >= 5) File.Delete(marker);
            using var profile = new ChatProfile(home, 1);
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && File.Exists(saved) == (step >= 2)
                && !Directory.Exists(busy) && !Directory.Exists(retired) && !File.Exists(marker),
                "reset recovery after step " + step);
        }
    }

    private static void Junction(string local, string relative, string target)
    {
        if (Environment.OSVersion.Platform == PlatformID.Win32NT)
        {
            using var create = Process.Start(new ProcessStartInfo("cmd.exe", "/d /c mklink /J " + relative + " " + target)
                { WorkingDirectory = local, UseShellExecute = false, CreateNoWindow = true });
            Check(create.WaitForExit(10000) && create.ExitCode == 0, "create test junction");
        }
#if !NETFRAMEWORK
        else Directory.CreateSymbolicLink(Path.Combine(local, relative), Path.Combine(local, target));
#endif
    }

    private static void ProfilePathCases(string local, string root)
    {
        Directory.CreateDirectory(root);
        var path = Path.Combine(root, "profile");
        string opened = null;
        Task Open(string folder) { opened = folder; return Task.CompletedTask; }
        Directory.CreateDirectory(Path.Combine(local, "data"));
        Junction(local, "redirected", "data");
        try
        {
            var redirected = Path.Combine(local, "redirected");
            using var profile = new ChatProfile(redirected, 6);
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && opened == Path.Combine(redirected, "8WestIT", "Westy", "WebView", "profile"),
                "the application folders can live below redirected local data");
        }
        finally { Directory.Delete(Path.Combine(local, "redirected")); }
        Junction(local, Path.Combine("8WestIT", "Westy", "WebView", "profile"), "data");
        try
        {
            using var profile = new ChatProfile(local, 6);
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && opened == Path.Combine(root, "6"),
                "a junction at the account folder uses the numbered folder");
            profile.ResetAsync(() => Task.CompletedTask).GetAwaiter().GetResult();
            Check(Directory.Exists(Path.Combine(local, "data", "8WestIT")), "the junction target stays intact");
        }
        finally { Directory.Delete(path); }
        using (var profile = new ChatProfile(local, 6))
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && opened == path, "account folder after junction removal");

        var nested = Path.Combine(path, "cache", new string('x', 120), new string('y', 100));
        nested = Extended(nested);
        Directory.CreateDirectory(nested);
        File.WriteAllText(Path.Combine(nested, "item"), "cache");
        var transient = Path.Combine(path, "transient");
        Directory.CreateDirectory(transient);
        bool removed = false;
        IEnumerable<FileSystemInfo> Entries(DirectoryInfo folder)
        {
            foreach (var entry in folder.EnumerateFileSystemInfos())
            {
                if (entry.Name == "transient") { Directory.Delete(transient); removed = true; }
                yield return entry;
            }
        }
        using (var profile = new ChatProfile(local, 6, entries: Entries))
        {
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && opened == path, "open with long cache paths");
            Check(removed, "a cache folder can disappear during start");
            Directory.CreateDirectory(transient);
            removed = false;
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && opened == path && removed,
                "reconnect with long paths and a changing cache");
            profile.ResetAsync(() => Task.FromException(new IOException())).GetAwaiter().GetResult();
        }
        using (var profile = new ChatProfile(local, 6))
            Check(profile.OpenAsync(Open).GetAwaiter().GetResult() && opened == path && !Directory.Exists(nested)
                && !File.Exists(Path.Combine(root, "reset-pending")), "long paths can be retired");
    }
}
