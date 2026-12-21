using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace EightWest.Agent
{
    // Whether a key or button may still be down that Frontera has pressed. Windows keeps it down for a program that is gone, so this
    // has to outlive the Agent. It is written down before anybody may type, and taken back when a helper has accounted for
    // everything, when somebody has seen in that session that nothing is down any more, when that session has ended, or when Windows
    // has started anew. What is open holds up nobody who only looks. It names the state, this Windows start, the session, its sign-in
    // as a number, and the attempt. Never what was typed, where, or by whom.
    internal sealed class FronteraInputRecovery
    {
        private const string Format = "FRONTERA-INPUT-2", Older = "FRONTERA-INPUT-1";
        private const int MaximumBytes = 256, IdLetters = 32, LogonLetters = 16;
        private const int Clear = 0, Armed = 1, Unresolved = 2;
        internal const long Anything = -1; // See Open.
        private readonly object _gate = new object();
        private readonly IFronteraPauseStore _store;
        private readonly Func<string> _readBoot;
        private string _boot; // Of this Windows start, or null as long as nobody can say.
        private Record _last; // What the file says. Null when there is none, or when nobody can read it.

        private sealed class Record
        {
            internal int State;
            internal string Boot, Attempt;
            internal uint Session; // Zero when the version before has written it. That one did not say.
            internal ulong Logon; // Zero when nobody had signed in yet.
            internal long Number; // Goes up with every change.
        }

        /// <param name="boot">The number of this Windows start. It changes with a full restart and with nothing else.</param>
        internal FronteraInputRecovery(IFronteraPauseStore store, Func<string> boot)
        {
            _store = store ?? throw new ArgumentNullException(nameof(store));
            _readBoot = boot;
            Read();
        }

        // The file is there, and nobody can say what is in it. Then anything may be open, and only Replace ends that.
        internal bool Damaged { get; private set; }

        // The number of what is open, zero when nothing is, or Anything. Whoever says that nothing is down any more has to name it.
        internal long Open
        {
            get
            {
                lock (_gate)
                {
                    if (Damaged) return Anything;
                    return _last == null || _last.State == Clear || (KnowsBoot() && _last.Boot != _boot) ? 0 : _last.Number; // What was before this start of Windows is over.
                }
            }
        }

        // Before an attempt may type for the first time. False when that could not be written down, or while something is open. Then it
        // may not.
        internal bool Begin(string attempt, uint session, ulong logon)
        {
            lock (_gate)
            {
                if (Open != 0) return !Damaged && _last.State == Armed && _last.Attempt == attempt && _begun;
                return _begun = KnowsBoot() && IsId(attempt) && session != 0 && Write(Armed, attempt, session, logon);
            }
        }
        private bool _begun; // The open record was made in here, by the attempt that it names.

        // A helper has accounted for everything that this attempt has typed. Only then.
        internal void End(string attempt) => Finish(attempt, Clear);

        // This attempt is over, and nobody can say whether everything was let go.
        internal void Leave(string attempt) => Finish(attempt, Unresolved);

        private void Finish(string attempt, int state)
        {
            lock (_gate)
            {
                if (!_begun || _last?.State != Armed || _last.Attempt != attempt) return;
                Write(state, attempt, _last.Session, _last.Logon); // When that fails, the file still says that something is open.
                _begun = false;
            }
        }

        /// <summary>Somebody has seen that nothing is down any more. It counts only for what was open when they began to look, and only
        /// in the same session with the same sign-in. Keys of another session are none of theirs, unless that one has ended.</summary>
        /// <param name="sessions">Every session that Windows has now, or null when it did not name them all.</param>
        internal bool Recover(long number, uint session, ulong logon, IReadOnlyList<FronteraSessionEntry> sessions)
        {
            lock (_gate)
            {
                if (number <= 0 || Open != number || _begun || session == 0 || !KnowsBoot()) return false;
                var older = _last.Session == 0; // Nobody knows more about it than that somebody has typed.
                var same = _last.Session == session && (_last.Logon == 0 || _last.Logon == logon);
                if (!older && !same && !Ended(_last.Session, session, sessions)) return false;
                return Write(Clear, _last.Attempt, older ? session : _last.Session, older ? logon : _last.Logon);
            }
        }

        /// <summary>Somebody has seen that nothing is down, and nobody can say what the file was about. It may be any session in which
        /// Frontera can have typed. So this one has to be the only one that is left, and the disk has to keep what is written now.</summary>
        internal bool Replace(string attempt, uint session, ulong logon, IReadOnlyList<FronteraSessionEntry> sessions)
        {
            lock (_gate)
            {
                if (!Damaged) return false;
                Read();
                if (!Damaged) return Open == 0; // It can be read after all, and says by itself what is open.
                return !_begun && KnowsBoot() && IsId(attempt) && Alone(session, sessions) && Write(Clear, attempt, session, logon);
            }
        }

        // Windows takes every key and button of a session with it.
        private static bool Ended(uint before, uint session, IReadOnlyList<FronteraSessionEntry> sessions)
            => sessions != null && sessions.Any(it => it.Session == session) && sessions.All(it => it.Session != before);

        // Nobody can have typed in the session of the services, nor in one that only waits for somebody to connect.
        private static bool Alone(uint session, IReadOnlyList<FronteraSessionEntry> sessions)
            => session != 0 && sessions != null && sessions.Any(it => it.Session == session)
                && sessions.All(it => it.Session == session || it.Session == 0 || it.State == FronteraSessionEntry.Listening);

        // ---- under the lock

        private bool KnowsBoot()
        {
            if (_boot != null) return true;
            try { _boot = _readBoot(); }
            catch (Exception) { /* Then nothing from before can be taken back, and nobody may type. */ }
            if (!IsId(_boot)) _boot = null;
            return _boot != null;
        }

        private void Read()
        {
            _last = null;
            Damaged = false;
            try
            {
                var content = _store.Read();
                Damaged = content != null && !TryDecode(content, out _last);
            }
            catch (Exception) { Damaged = true; }
        }

        // Only what can be read again was written down.
        private bool Write(int state, string attempt, uint session, ulong logon)
        {
            var number = _last?.Number ?? 0;
            if (number == long.MaxValue) return false;
            var next = Encode(new Record { State = state, Boot = _boot, Attempt = attempt, Session = session, Logon = logon, Number = number + 1 });
            try { _store.Write(next); }
            catch (Exception) { /* It may be there all the same. */ }
            Read();
            return !Damaged && _last != null && Encode(_last).SequenceEqual(next);
        }

        private static byte[] Encode(Record it) => Encoding.ASCII.GetBytes(string.Format(CultureInfo.InvariantCulture, "{0} {1} {2} {3} {4:x16} {5} {6}\n", Format, it.State, it.Boot, it.Session, it.Logon, it.Attempt, it.Number));

        private static bool TryDecode(byte[] content, out Record record)
        {
            record = null;
            if (content.Length > MaximumBytes) return false;
            var text = Encoding.ASCII.GetString(content);
            if (!text.EndsWith("\n", StringComparison.Ordinal)) return false;
            var parts = text.Substring(0, text.Length - 1).Split(' ');
            if (parts.Length == 4 && parts[0] == Older) // Open or not, the attempt and the Windows start.
            {
                if ((parts[1] != "0" && parts[1] != "1") || !IsId(parts[2]) || !IsId(parts[3])) return false;
                record = new Record { State = parts[1] == "1" ? Unresolved : Clear, Attempt = parts[2], Boot = parts[3], Number = 1 };
                return true;
            }
            if (parts.Length != 7 || parts[0] != Format || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var state) || state > Unresolved || !IsId(parts[2])
                || !uint.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out var session) || parts[4].Length != LogonLetters || !FronteraTunnelProof.TryHex(parts[4], LogonLetters / 2, out var logon)
                || !IsId(parts[5]) || !long.TryParse(parts[6], NumberStyles.None, CultureInfo.InvariantCulture, out var number) || number == 0
                || (session == 0 && state != Clear)) return false; // Nobody types without a session.
            var read = new Record { State = state, Boot = parts[2], Session = session, Logon = FronteraTunnelProof.ReadUInt64(logon, 0), Attempt = parts[5], Number = number };
            if (!Encode(read).SequenceEqual(content)) return false; // One record, one way to write it.
            record = read;
            return true;
        }

        private static bool IsId(string text) => text?.Length == IdLetters && FronteraTunnelProof.TryHex(text, IdLetters / 2, out _);
    }
}
