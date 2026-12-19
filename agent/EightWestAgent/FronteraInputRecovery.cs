using System;
using System.Text;

namespace EightWest.Agent
{
    // Whether a key or button may still be down that Frontera has pressed. Windows keeps it down for a program that is gone, so this
    // has to outlive the Agent. It is written down before anybody may type, and taken back only when a helper has accounted for
    // everything, or when Windows has started anew. It holds yes or no, the number of the attempt and the number of this Windows
    // start. Never what was typed, where, or by whom.
    internal sealed class FronteraInputRecovery
    {
        private const string Format = "FRONTERA-INPUT-1";
        private const int MaximumBytes = 128, IdLetters = 32;
        private readonly object _gate = new object();
        private readonly IFronteraPauseStore _store;
        private readonly string _boot; // Of this Windows start, or null when nobody can say.
        private string _open;          // As in the file: the attempt that may have left something, or an empty word when nobody can say which.

        /// <param name="boot">The number of this Windows start. It changes with a full restart and with nothing else.</param>
        internal FronteraInputRecovery(IFronteraPauseStore store, Func<string> boot)
        {
            _store = store ?? throw new ArgumentNullException(nameof(store));
            try { _boot = boot(); }
            catch (Exception) { /* Then nothing from before can be taken back, and nobody may type. */ }
            if (!IsId(_boot)) _boot = null;
            _open = Read();
        }

        // What the file says now.
        private string Read()
        {
            try
            {
                var content = _store.Read();
                if (content == null) return null;
                if (!TryDecode(content, out var open, out var attempt, out var then)) return "";
                return open && (_boot == null || then == _boot) ? attempt : null;
            }
            catch (Exception) { return ""; }
        }

        // Nobody can say whether something is still down. No session begins before Windows has started anew.
        internal bool Unresolved { get { lock (_gate) return _open != null; } }

        // Before an attempt may type for the first time. False when that could not be written down, and then it may not.
        internal bool Begin(string attempt)
        {
            lock (_gate)
            {
                if (_open == attempt) return true;
                if (_open != null || _boot == null || !IsId(attempt)) return false;
                try { _store.Write(Encode(true, attempt)); }
                catch (Exception)
                {
                    _open = Read(); // It may be there all the same. Only what is really written down counts, now and after a restart.
                    return false;
                }
                _open = attempt;
                return true;
            }
        }

        // A helper has accounted for everything that this attempt has typed. Only then.
        internal void End(string attempt)
        {
            lock (_gate) if (_open == attempt && attempt.Length != 0) Close(attempt);
        }

        // Under the lock.
        private void Close(string attempt)
        {
            try { _store.Write(Encode(false, attempt)); }
            catch (Exception) { return; } // After a restart of this service it would look unresolved, so it is that now as well.
            _open = null;
        }

        private byte[] Encode(bool open, string attempt) => Encoding.ASCII.GetBytes(Format + " " + (open ? "1" : "0") + " " + attempt + " " + _boot + "\n");

        internal static bool TryDecode(byte[] content, out bool open, out string attempt, out string boot)
        {
            open = false;
            attempt = boot = null;
            if (content == null || content.Length > MaximumBytes) return false;
            var text = Encoding.ASCII.GetString(content);
            if (!text.EndsWith("\n", StringComparison.Ordinal)) return false;
            var parts = text.Substring(0, text.Length - 1).Split(' ');
            if (parts.Length != 4 || parts[0] != Format || (parts[1] != "0" && parts[1] != "1") || !IsId(parts[2]) || !IsId(parts[3])) return false;
            open = parts[1] == "1";
            attempt = parts[2];
            boot = parts[3];
            return true;
        }

        private static bool IsId(string text) => text?.Length == IdLetters && FronteraTunnelProof.TryHex(text, IdLetters / 2, out _);
    }
}
