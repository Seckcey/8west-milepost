using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace EightWest.Desktop
{
    internal sealed class ChatProfile : IDisposable
    {
        private const string Account = "profile";
        private const string Retired = ".removing-";
        private const string Incoming = ".incoming-";
        private readonly string app, root, numbered;
        private readonly Action<string, string> move;
        private readonly Func<DirectoryInfo, IEnumerable<FileSystemInfo>> entries;
        private string active;
        private FileStream lease;
        private Task maintenance = Task.CompletedTask;
        private bool disposed, emptyOnOpen;

        internal ChatProfile(string local, int session, Action<string, string> move = null,
            Func<DirectoryInfo, IEnumerable<FileSystemInfo>> entries = null)
        {
            this.move = move ?? Directory.Move;
            this.entries = entries ?? (folder => folder.EnumerateFileSystemInfos());
            if (Path.IsPathRooted(local))
            {
                app = Path.Combine(local, "8WestIT");
                root = Path.Combine(app, "Westy", "WebView");
            }
            numbered = session.ToString(CultureInfo.InvariantCulture);
        }

        internal async Task<bool> OpenAsync(Func<string, Task> initialize)
        {
            for (int attempt = 0; attempt < 2 && !disposed; attempt++)
            {
                try
                {
                    EnsureFolder(root);
                    var starting = lease == null;
                    if (starting)
                    {
                        if (attempt == 0)
                        {
                            try { lease = Lock(Account); active = Account; }
                            catch (Exception) { /* Another session may own the account folder. */ }
                        }
                        if (lease == null) { lease = Lock(numbered); active = numbered; }
                    }
                    var path = Path.Combine(root, active);
                    maintenance = Task.Run(() =>
                    {
                        if (starting || emptyOnOpen)
                        {
                            var reset = Pending();
                            if (reset.HasValue) ResetFolders(reset.Value, false, true);
                            else if (emptyOnOpen && CheckPath(path)) Remove(path);
                            else if (active == Account && !emptyOnOpen)
                            {
                                CleanRetired();
                                if (!RecoverSwap()) Consolidate();
                            }
                        }
                        EnsureFolder(path);
                        WalkTree(path, live: true);
                    });
                    await maintenance;
                    if (disposed) return false;
                    await initialize(path);
                    emptyOnOpen = false;
                    return !disposed;
                }
                catch (Exception)
                {
                    if (!disposed) Release();
                }
            }
            return false;
        }

        private string Marker => Path.Combine(root, "reset-pending");

        private string MarkerFile => CheckPath(Marker) && Directory.Exists(Marker)
            ? Path.Combine(Marker, "pending") : Marker;

        private static Guid? ReadId(string file)
        {
            if (!CheckPath(file)) return null;
            using (var stream = File.OpenRead(file))
            {
                var bytes = new byte[16];
                return stream.Length == bytes.Length && stream.Read(bytes, 0, bytes.Length) == bytes.Length
                    ? new Guid(bytes) : Guid.Empty;
            }
        }

        private static void WriteId(string file, Guid id)
        {
            CheckPath(file);
            using (var stream = File.Open(file, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                var bytes = id.ToByteArray();
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
            }
        }

        private Guid? Pending()
        {
            var file = MarkerFile;
            return ReadId(file) ?? (file == Marker ? (Guid?)null : Guid.Empty);
        }

        // Publish a reset ID before clearing. Stamp the cleared folder with that ID, then
        // retire and delete unstamped peers. Remove the marker last. A fresh folder gets
        // its stamp before the browser opens, even while another session delays cleanup.
        internal async Task ResetAsync(Func<Task> clear)
        {
            var id = Guid.NewGuid();
            var marked = false;
            try
            {
                EnsureFolder(root);
                WriteId(MarkerFile, id);
                marked = true;
            }
            catch (Exception) { /* Still clear the active browser. */ }
            var cleared = false;
            try { await clear(); cleared = true; }
            catch (Exception) { /* Keep the marker for the next start. */ }
            if (disposed) return;
            emptyOnOpen = !cleared;
            try
            {
                maintenance = Task.Run(() =>
                {
                    EnsureFolder(Path.Combine(root, active));
                    if (cleared && marked) WriteId(Path.Combine(root, active, ".reset"), id);
                    ResetFolders(id, true, marked && cleared);
                });
                await maintenance;
            }
            catch (Exception) { /* Retry on the next start. */ }
        }

        private void ResetFolders(Guid id, bool keepActive, bool complete)
        {
            EnsureFolder(root);
            if (active == Account) complete &= CleanRetired();
            foreach (var path in Staged())
            {
                if (active != Account) { complete = false; continue; }
                try { Remove(path); }
                catch (Exception) { complete = false; }
            }
            foreach (var name in Folders())
            {
                if (keepActive && name == active) continue;
                try
                {
                    using (name == active ? null : Lock(name))
                    {
                        var path = Path.Combine(root, name);
                        CheckPath(path);
                        var stamp = ReadId(Path.Combine(path, ".reset"));
                        if (name == active && emptyOnOpen) Remove(path);
                        else if (stamp != id && !(id == Guid.Empty && stamp.HasValue && MarkerFile != Marker)) Remove(path);
                    }
                }
                catch (Exception) when (name != active) { complete = false; }
            }
            var current = Path.Combine(root, active);
            if (!keepActive && !CheckPath(current))
            {
                EnsureFolder(current);
                WriteId(Path.Combine(current, ".reset"), id);
            }
            if (!complete) return;
            try { if (Pending() == id) File.Delete(MarkerFile); }
            catch (Exception) { /* An empty folder is still usable. */ }
        }

        private string[] Folders() => Directory.GetDirectories(root).Select(Path.GetFileName)
            .Select(name => string.Equals(name, Account, StringComparison.OrdinalIgnoreCase) ? Account : name)
            .Where(name => name == Account || name.All(c => c >= '0' && c <= '9')).ToArray();

        private string Previous => Path.Combine(root, ".previous");

        private IEnumerable<string> Staged()
        {
            if (CheckPath(Previous)) yield return Previous;
            foreach (var path in Directory.GetDirectories(root, Incoming + "*"))
            {
                var name = Path.GetFileName(path);
                if (name.StartsWith(Incoming, StringComparison.Ordinal) && name.Length > Incoming.Length
                    && name.Skip(Incoming.Length).All(c => c >= '0' && c <= '9')) yield return path;
            }
        }

        // Stage the numbered folder first, save profile as .previous, then publish the
        // staged folder as profile. Only then retire and delete .previous. Before
        // publication, restore both folders and defer another swap until the next start.
        private bool RecoverSwap()
        {
            var target = Path.Combine(root, Account);
            var recovered = false;
            foreach (var path in Staged())
            {
                if (path == Previous) recovered = true;
                if (path == Previous && !CheckPath(target))
                {
                    WalkTree(path);
                    move(path, target);
                    continue;
                }
                try
                {
                    if (path == Previous) { Remove(path); continue; }
                    WalkTree(path);
                    var name = Path.GetFileName(path).Substring(Incoming.Length);
                    if (TryRestore(path, name)) { recovered = true; continue; }
                    // The original session may already have opened a new folder.
                    var limit = Directory.GetFileSystemEntries(root).Length + 1;
                    for (int number = 1; number <= limit; number++)
                        if (TryRestore(path, number.ToString(CultureInfo.InvariantCulture))) { recovered = true; break; }
                }
                catch (Exception) { /* Leave the staged folder for a later start. */ }
            }
            return recovered;
        }

        private bool TryRestore(string path, string name)
        {
            var target = Path.Combine(root, name);
            FileStream held;
            try
            {
                if (CheckPath(target)) return false;
                held = Lock(name);
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            catch (InvalidOperationException) { return false; }
            using (held) move(path, target);
            return true;
        }

        private void Consolidate()
        {
            var target = Path.Combine(root, Account);
            DateTime? latest;
            try { latest = CheckPath(target) ? Inspect(target) : (DateTime?)null; }
            catch (IOException) { return; }
            catch (UnauthorizedAccessException) { return; }
            foreach (var name in Folders())
            {
                if (name == Account) continue;
                try
                {
                    using (Lock(name))
                    {
                        var path = Path.Combine(root, name);
                        WalkTree(path);
                        var stamp = Inspect(path);
                        if (latest.HasValue && stamp <= latest.Value) { Remove(path); continue; }
                        if (latest.HasValue) WalkTree(target);
                        var next = Path.Combine(root, Incoming + name);
                        move(path, next);
                        if (latest.HasValue) move(target, Previous);
                        move(next, target);
                        latest = stamp;
                        if (CheckPath(Previous)) Remove(Previous);
                    }
                }
                catch (Exception) { if (RecoverSwap()) return; }
            }
        }

        private static DateTime Inspect(string path)
        {
            foreach (var part in new[] { "EBWebView", "Default", "Network" })
            {
                path = Path.Combine(path, part);
                if (!CheckPath(path)) return DateTime.MinValue;
            }
            return Directory.GetFiles(path, "Cookies*").Where(CheckPath)
                .Select(File.GetLastWriteTimeUtc).DefaultIfEmpty().Max();
        }

        private void WalkTree(string path, bool delete = false, bool live = false)
        {
            // WebView can remove cache entries while a live folder is being checked.
            if (Path.DirectorySeparatorChar == '\\' && !path.StartsWith(@"\\?\", StringComparison.Ordinal))
                path = path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
            try
            {
                if (!CheckPath(path)) return;
                foreach (var entry in entries(new DirectoryInfo(path)))
                {
                    if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException();
                    if (entry is DirectoryInfo) WalkTree(entry.FullName, delete, live);
                    else if (delete)
                    {
                        if ((entry.Attributes & FileAttributes.ReadOnly) != 0) throw new IOException();
                        entry.Delete();
                    }
                }
                if (delete) Directory.Delete(path);
            }
            catch (IOException) when (live) { }
            catch (UnauthorizedAccessException) when (live) { }
        }

        private string Retire(string path)
        {
            var retired = Path.Combine(root, Retired + Guid.NewGuid().ToString("N"));
            move(path, retired);
            return retired;
        }

        private bool CleanRetired()
        {
            EnsureFolder(root);
            var complete = true;
            foreach (var path in Directory.GetDirectories(root, Retired + "*"))
            {
                var name = Path.GetFileName(path);
                if (!name.StartsWith(Retired, StringComparison.Ordinal) ||
                    !Guid.TryParseExact(name.Substring(Retired.Length), "N", out _)) continue;
                try { Remove(path); }
                catch (Exception) { complete = false; }
            }
            return complete;
        }

        private void Remove(string path)
        {
            WalkTree(path);
            var retired = Retire(path);
            try { WalkTree(retired, true); }
            catch
            {
                move(retired, path);
                throw;
            }
        }

        private FileStream Lock(string name)
        {
            var path = Path.Combine(root, name + ".lock");
            CheckPath(path);
            return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
        }

        private static bool CheckPath(string path)
        {
            try
            {
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException();
                return true;
            }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
        }

        private void EnsureFolder(string path)
        {
            if (path != app) EnsureFolder(Path.GetDirectoryName(path));
            if (!CheckPath(path)) Directory.CreateDirectory(path);
            else if (!Directory.Exists(path)) throw new IOException();
        }

        private void Release()
        {
            lease?.Dispose();
            lease = null;
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            // Keep the lease until any outstanding folder moves finish.
            if (maintenance.IsCompleted) Release();
            else maintenance.ContinueWith(_ => Release(), TaskScheduler.Default);
        }
    }
}
