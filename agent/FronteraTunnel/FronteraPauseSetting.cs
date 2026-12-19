using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;

namespace EightWest.Agent
{
    // What somebody chose for this computer, and how often that changed.
    internal sealed class FronteraPauseState
    {
        internal readonly bool Paused, Saved;
        internal readonly long Revision;

        internal FronteraPauseState(bool paused, long revision, bool saved)
        {
            Paused = paused;
            Revision = revision;
            Saved = saved;
        }
    }

    internal interface IFronteraPauseStore
    {
        // Null when nothing was ever saved. Throws when that cannot be told.
        byte[] Read();
        // Replaces all of it or nothing.
        void Write(byte[] content);
    }

    // "Pause new Frontera sessions" for the whole computer. It belongs to the Agent, so it holds without Companion, while
    // nobody is signed in, and after a restart. A pause counts at once, even if it cannot be saved. A resume counts only once
    // it is saved, and only for the pause that the person saw.
    internal sealed class FronteraPauseSetting
    {
        private const string Format = "FRONTERA-PAUSE-1";
        private const int MaximumBytes = 64;
        private readonly object _gate = new object();
        private readonly object _saving = new object(); // Taken first. The gate is never held while the disk works.
        private readonly IFronteraPauseStore _store;
        private readonly Action _changed;
        private bool _paused, _saved;
        private long _revision;

        internal FronteraPauseSetting(IFronteraPauseStore store, Action changed)
        {
            _store = store ?? throw new ArgumentNullException(nameof(store));
            _changed = changed;
            try
            {
                var content = store.Read();
                _saved = content == null || TryDecode(content, out _paused, out _revision);
            }
            catch (Exception) { _saved = false; }
            if (!_saved) _paused = true; // Nobody can tell what was chosen. Somebody has to choose again.
        }

        internal bool Paused { get { lock (_gate) return _paused; } }
        internal FronteraPauseState Read() { lock (_gate) return new FronteraPauseState(_paused, _revision, _saved); }

        // Nobody changes the setting while this runs. It has to return at once.
        internal bool Hold(Func<bool> action) { lock (_gate) return action(); }

        internal FronteraPauseState Pause()
        {
            lock (_gate)
            {
                _paused = true;
                _saved = false;
                if (_revision != long.MaxValue) _revision++; // Every time, so that an older resume cannot undo it.
            }
            Notify();
            lock (_saving) Save();
            return Read();
        }

        internal FronteraPauseState Resume(long seen)
        {
            lock (_saving)
            {
                long next;
                lock (_gate)
                {
                    if (!_paused || _revision != seen || _revision == long.MaxValue) return new FronteraPauseState(_paused, _revision, _saved);
                    next = _revision + 1;
                }
                try { _store.Write(Encode(false, next)); }
                catch (Exception)
                {
                    lock (_gate) _saved = false; // The file may be either one now.
                    Save();
                    return Read();
                }
                bool resumed;
                lock (_gate)
                {
                    resumed = _revision == seen;
                    if (resumed)
                    {
                        _paused = false;
                        _revision = next;
                        _saved = true;
                    }
                    else _revision = Math.Max(_revision, next + 1); // Somebody paused meanwhile. That is written again, as the newer one.
                }
                if (!resumed) Save();
            }
            Notify();
            return Read();
        }

        // Writes what holds now. Only under the saving lock.
        private void Save()
        {
            var current = Read();
            if (current.Saved) return;
            try { _store.Write(Encode(current.Paused, current.Revision)); }
            catch (Exception) { return; }
            lock (_gate) if (_revision == current.Revision && _paused == current.Paused) _saved = true;
        }

        private void Notify()
        {
            try { _changed?.Invoke(); }
            catch (Exception) { /* The setting holds. Whoever reads it sees it at the next look. */ }
        }

        internal static byte[] Encode(bool paused, long revision)
            => Encoding.ASCII.GetBytes(string.Format(CultureInfo.InvariantCulture, "{0} {1} {2}\n", Format, paused ? 1 : 0, revision));

        internal static bool TryDecode(byte[] content, out bool paused, out long revision)
        {
            paused = false;
            revision = 0;
            if (content == null || content.Length > MaximumBytes) return false;
            var parts = Encoding.ASCII.GetString(content).TrimEnd('\n').Split(' ');
            if (parts.Length != 3 || parts[0] != Format || (parts[1] != "0" && parts[1] != "1")
                || !long.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return false;
            var same = Encode(parts[1] == "1", number);
            if (same.Length != content.Length) return false;
            for (var at = 0; at < same.Length; at++) if (same[at] != content[at]) return false;
            paused = parts[1] == "1";
            revision = number;
            return true;
        }
    }

    // One small file. A reader finds the old one or the new one, also after a power cut.
    internal sealed class FronteraPauseFile : IFronteraPauseStore
    {
        private const uint ReplaceExisting = 1, WriteThrough = 8;
        private readonly string _directory, _path;
        private readonly Func<FileSecurity> _security;

        // The new file keeps its own access list, whatever was there before.
        internal FronteraPauseFile(string directory, Func<FileSecurity> security = null, string name = "frontera-pause")
        {
            _directory = directory;
            _path = Path.Combine(directory, name);
            _security = security;
        }

        public byte[] Read()
        {
            try
            {
                using (var file = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                {
                    var content = new byte[(int)Math.Min(file.Length, 256)];
                    for (var done = 0; done < content.Length;)
                    {
                        var read = file.Read(content, done, content.Length - done);
                        if (read == 0) throw new EndOfStreamException();
                        done += read;
                    }
                    return content;
                }
            }
            catch (FileNotFoundException) { return null; }
            catch (DirectoryNotFoundException) { return null; }
        }

        public void Write(byte[] content)
        {
            Directory.CreateDirectory(_directory);
            var next = _path + ".tmp." + Guid.NewGuid().ToString("N");
            try
            {
                using (var file = _security == null
                    ? new FileStream(next, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)
                    : new FileStream(next, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.WriteThrough, _security()))
                {
                    file.Write(content, 0, content.Length);
                    file.Flush(true);
                }
                if (!MoveFileEx(next, _path, ReplaceExisting | WriteThrough)) throw new IOException("A Frontera setting was not saved.", Marshal.GetHRForLastWin32Error());
            }
            finally
            {
                try { File.Delete(next); }
                catch (Exception) { /* A leftover is never read. */ }
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileEx(string from, string to, uint flags);
    }
}
