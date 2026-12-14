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
        var local = Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N"));
        var root = Path.Combine(local, "8WestIT", "Westy", "WebView");
        var opened = new List<string>();
        Task Open(string path) { opened.Add(path); return Task.CompletedTask; }
        void MoveWithOpenFile(string source, string destination)
        {
            if (!OperatingSystem.IsWindows() && Path.GetFileName(source) == "9") throw new IOException();
            Directory.Move(source, destination);
        }
        string Cookies(string name, int minutes, string suffix = "")
        {
            var folder = Directory.CreateDirectory(Path.Combine(root, name, "EBWebView", "Default", "Network"));
            var file = Path.Combine(folder.FullName, "Cookies" + suffix);
            File.WriteAllText(file, name);
            File.SetLastWriteTimeUtc(file, DateTime.UnixEpoch.AddMinutes(minutes));
            return file;
        }
        try
        {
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
            if (OperatingSystem.IsWindows())
            {
                using var create = Process.Start(new ProcessStartInfo("cmd.exe", @"/d /c mklink /J 8WestIT\Westy\WebView\7\link outside")
                    { WorkingDirectory = local, UseShellExecute = false, CreateNoWindow = true });
                Check(create.WaitForExit(10000) && create.ExitCode == 0, "create test junction");
            }
            else Directory.CreateSymbolicLink(Path.Combine(root, "7", "link"), outside.FullName);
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
                    && Directory.Exists(marker), "an occupied marker path still allows an empty start");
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
        finally { if (Directory.Exists(local)) Directory.Delete(local, true); }
    }
}
