using System;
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
        private readonly string root, numbered;
        private readonly Action<string, string> move;
        private string active;
        private FileStream lease;
        private Task maintenance = Task.CompletedTask;
        private bool disposed;

        internal ChatProfile(string local, int session, Action<string, string> move = null)
        {
            this.move = move ?? Directory.Move;
            if (Path.IsPathRooted(local)) root = Path.Combine(local, "8WestIT", "Westy", "WebView");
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
                        if (starting)
                        {
                            var complete = active != Account || CleanRetired();
                            if (Pending()) ResetFolders(false, complete);
                            else if (active == Account) Consolidate();
                        }
                        EnsureFolder(path);
                        WalkTree(path);
                    });
                    await maintenance;
                    if (disposed) return false;
                    await initialize(path);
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

        private bool Pending()
        {
            try { return CheckPath(Marker); }
            catch (Exception) { return true; }
        }

        internal async Task ResetAsync(Func<Task> clear)
        {
            var marked = false;
            try
            {
                EnsureFolder(root);
                CheckPath(Marker);
                using (File.Open(Marker, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read)) { }
                marked = true;
            }
            catch (Exception) { /* Still clear the active browser. */ }
            var cleared = false;
            try { await clear(); cleared = true; }
            catch (Exception) { /* Keep the marker for the next start. */ }
            if (disposed) return;
            try
            {
                maintenance = Task.Run(() => ResetFolders(true, (active != Account || CleanRetired()) && marked && cleared));
                await maintenance;
            }
            catch (Exception) { /* Retry on the next start. */ }
        }

        private void ResetFolders(bool keepActive, bool complete)
        {
            EnsureFolder(root);
            foreach (var name in Folders())
            {
                if (keepActive && name == active) continue;
                try
                {
                    using (name == active ? null : Lock(name))
                        Remove(Path.Combine(root, name));
                }
                catch (Exception) { complete = false; }
            }
            if (!keepActive && CheckPath(Path.Combine(root, active))) throw new IOException();
            if (!complete) return;
            try { if (CheckPath(Marker)) File.Delete(Marker); }
            catch (Exception) { /* An empty folder is still usable. */ }
        }

        private string[] Folders() => Directory.GetDirectories(root).Select(Path.GetFileName)
            .Select(name => string.Equals(name, Account, StringComparison.OrdinalIgnoreCase) ? Account : name)
            .Where(name => name == Account || name.All(c => c >= '0' && c <= '9')).ToArray();

        private void Consolidate()
        {
            var target = Path.Combine(root, Account);
            DateTime? latest = CheckPath(target) ? Inspect(target) : (DateTime?)null;
            foreach (var name in Folders())
            {
                if (name == Account) continue;
                try
                {
                    using (Lock(name))
                    {
                        var path = Path.Combine(root, name);
                        var stamp = Inspect(path);
                        if (latest.HasValue && stamp <= latest.Value) { Remove(path); continue; }
                        var previous = latest.HasValue ? Retire(target) : null;
                        try { move(path, target); }
                        catch
                        {
                            if (previous != null) move(previous, target);
                            throw;
                        }
                        latest = stamp;
                        if (previous != null) WalkTree(previous, true);
                    }
                }
                catch (Exception) { /* A busy folder can be tried on the next start. */ }
            }
        }

        private static DateTime Inspect(string path)
        {
            WalkTree(path);
            var network = Path.Combine(path, "EBWebView", "Default", "Network");
            return Directory.Exists(network) ? Directory.GetFiles(network, "Cookies*")
                .Select(File.GetLastWriteTimeUtc).DefaultIfEmpty().Max() : DateTime.MinValue;
        }

        private static void WalkTree(string path, bool delete = false)
        {
            CheckPath(path);
            foreach (var entry in new DirectoryInfo(path).EnumerateFileSystemInfos())
            {
                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
                if (entry is DirectoryInfo) WalkTree(entry.FullName, delete);
                else if (delete)
                {
                    if ((entry.Attributes & FileAttributes.ReadOnly) != 0) throw new IOException();
                    entry.Delete();
                }
            }
            if (delete) Directory.Delete(path);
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
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new IOException();
                return true;
            }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
        }

        private static void EnsureFolder(string path)
        {
            var parent = Path.GetDirectoryName(path);
            if (parent != null) EnsureFolder(parent);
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
