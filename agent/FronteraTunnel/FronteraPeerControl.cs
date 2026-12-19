using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent
{
    // FPC1: what the Agent and its media peer say to each other on the private link between FPL1 Ready and FPL1 Close. Every
    // record names the launch and the attempt, and each direction counts its own records without gaps. No pictures, no typed
    // characters and no private keys ever go through here. Frontera has the same code in native/staff_peer_control.cpp, and
    // both run the same cases.
    //
    // Times are points on QueryPerformanceCounter in whole microseconds. That clock is one for the whole machine, so a record
    // that waited somewhere has lost that time, and nothing starts counting again when it arrives.
    internal enum FronteraControlOp : byte
    {
        // From the Agent.
        Open = 1,    // This attempt. The peer makes its keys.
        Begin,       // What the relay handed out. Once.
        Permit,      // What Windows shows and what is allowed on it. Each one replaces the one before.
        Revoke,      // Nothing up to this version is allowed any more.
        Helper,      // A verified helper and the memory it shares with the peer.
        HelperGone,  // That helper has ended for certain.
        Stop,
        Release,     // The helpers gave everything back, or not. Only now may the peer sign that the Stop was clean.
        Finish,      // The last one.
        // From the peer.
        Keys = 65,   // The open halves.
        Begun,       // The bootstrap was taken.
        Evidence,    // Exactly what the relay's authority signed.
        Granted,     // Leave to send and accept, with both signed leases that it comes from.
        Screen,      // The screen that now counts, and the permit it came from. No mapping while switching.
        Settled,     // What came back from an earlier screen.
        Closing,     // The peer has stopped, whoever wanted that. Nothing is sent or accepted any more.
        Account,     // Once, after that: everything that the peer itself held came back, or not.
        Ended,
        Finished,    // The last one.
    }

    // One record. Only the fields of its own kind are used.
    internal sealed class FronteraControlMessage
    {
        internal FronteraControlOp Op;
        internal ulong Enrollment;                                  // Open
        internal byte[] Connection;                                 // Open
        internal byte[] Run, BeginNonce;                            // Begin; Begun has the second one
        internal string Session, Binding, Authority, ViewerOrigin, SocketTarget, ControlTicket, MediaTicket; // Begin
        internal ulong HardExpiry;                                  // Begin
        internal ulong Version;                                     // Permit, Revoke, Screen
        internal ulong SeenAt, Until;                               // Permit: when Windows was looked at, and when all of it ends; Granted has the second one
        internal bool View, Control;                                // Permit
        internal FronteraConsoleObservation Seen;                   // Permit
        internal uint Helper, Process, Size;                        // Helper; HelperGone has the first one
        internal ulong Section, Channel;                            // Helper: handles in the peer
        internal byte[] Link;                                       // Helper: what both ends put into every record between them
        internal byte Reason;                                       // Stop: 1 stop, 2 revoked
        internal byte[] ExchangeKey, SigningKey;                    // Keys
        internal byte Kind;                                         // Evidence: 1 manifest, 2 stop, 3 ended
        internal string Envelope, Other;                            // Evidence; Granted: the host's lease and the viewer's
        internal ulong Sequence, Wall;                              // Granted; Ended has the time
        internal uint Generation, Mapping;                          // Screen; Settled, Account and Release have the first one
        internal byte Kinds;                                        // Settled: input 1, helper 2, peer 4, viewer 8
        internal bool Complete;                                     // Settled, Account, Release
        internal bool Expired, Signed, Confirmed;                   // Ended
        internal string Why;                                        // Ended

        internal FronteraControlMessage(FronteraControlOp op) { Op = op; }
    }

    internal static class FronteraControlRecord
    {
        internal const int HeaderBytes = 44, MaximumBytes = 4608, MaximumEnvelope = 2048, IdBytes = 16;
        private const ulong MaximumSafe = (1UL << 53) - 1, MaximumEnrollment = 1UL << 60; // The second is FronteraTunnelOffer.MaxGeneration.

        // Writing and reading walk over the same fields in the same order, so neither can drift from the other.
        private sealed class Fields
        {
            private readonly MemoryStream _to;
            private readonly byte[] _from;
            private int _at;

            internal Fields(MemoryStream to) { _to = to; }
            internal Fields(byte[] from, int at) { _from = from; _at = at; }
            internal bool AtEnd => _at == _from.Length;

            private bool Number(ref ulong value, int bytes)
            {
                if (_to != null)
                {
                    for (var shift = bytes * 8 - 8; shift >= 0; shift -= 8) _to.WriteByte((byte)(value >> shift));
                    return true;
                }
                if (_from.Length - _at < bytes) return false;
                value = 0;
                for (var end = _at + bytes; _at < end; _at++) value = value << 8 | _from[_at];
                return true;
            }
            internal bool U64(ref ulong value) => Number(ref value, 8);
            internal bool U32(ref uint value)
            {
                ulong wide = value;
                if (!Number(ref wide, 4)) return false;
                value = (uint)wide;
                return true;
            }
            // Yes and no, and the small lists, are single bytes with nothing else allowed.
            internal bool Choice(ref byte value, byte largest)
            {
                ulong wide = value;
                if ((_to != null && value > largest) || !Number(ref wide, 1) || wide > largest) return false;
                value = (byte)wide;
                return true;
            }
            internal bool Yes(ref bool value)
            {
                var number = value ? (byte)1 : (byte)0;
                if (!Choice(ref number, 1)) return false;
                value = number != 0;
                return true;
            }
            internal bool Raw(ref byte[] value, int bytes)
            {
                if (_to != null)
                {
                    if (value?.Length != bytes) return false;
                    _to.Write(value, 0, bytes);
                }
                else
                {
                    if (_from.Length - _at < bytes) return false;
                    value = new byte[bytes];
                    Buffer.BlockCopy(_from, _at, value, 0, bytes);
                    _at += bytes;
                }
                return value.Any(item => item != 0);
            }
            internal bool Word(ref string value, int limit)
            {
                ulong size = 0;
                if (_to != null)
                {
                    if (string.IsNullOrEmpty(value) || value.Length > limit || !Printable(value)) return false;
                    size = (ulong)value.Length;
                    Number(ref size, 2);
                    var bytes = Encoding.ASCII.GetBytes(value);
                    _to.Write(bytes, 0, bytes.Length);
                    return true;
                }
                if (!Number(ref size, 2) || size == 0 || size > (ulong)limit || _from.Length - _at < (int)size) return false;
                var letters = new char[(int)size];
                for (var index = 0; index < letters.Length; index++) letters[index] = (char)_from[_at++];
                value = new string(letters);
                return Printable(value);
            }
            private static bool Printable(string text) => text.All(letter => letter > 0x20 && letter < 0x7F);
        }

        private static bool Walk(Fields f, FronteraControlMessage m)
        {
            switch (m.Op)
            {
                case FronteraControlOp.Open: return f.U64(ref m.Enrollment) && m.Enrollment != 0 && m.Enrollment <= MaximumEnrollment && f.Raw(ref m.Connection, IdBytes);
                case FronteraControlOp.Begin:
                    return f.Raw(ref m.Run, IdBytes) && f.Raw(ref m.BeginNonce, IdBytes) && f.Word(ref m.Session, 22) && f.Word(ref m.Binding, 43) && f.Word(ref m.Authority, 43)
                        && f.U64(ref m.HardExpiry) && m.HardExpiry != 0 && m.HardExpiry <= MaximumSafe && f.Word(ref m.ViewerOrigin, 512) && f.Word(ref m.SocketTarget, 512)
                        && f.Word(ref m.ControlTicket, 43) && f.Word(ref m.MediaTicket, 43);
                case FronteraControlOp.Permit: return WalkPermit(f, m);
                case FronteraControlOp.Revoke: return f.U64(ref m.Version) && m.Version != 0;
                case FronteraControlOp.Helper:
                    return f.U32(ref m.Helper) && m.Helper != 0 && f.U32(ref m.Process) && m.Process != 0 && f.U64(ref m.Section) && m.Section != 0 && f.U32(ref m.Size) && m.Size != 0
                        && f.U64(ref m.Channel) && m.Channel != 0 && m.Channel != m.Section && f.Raw(ref m.Link, IdBytes);
                case FronteraControlOp.HelperGone: return f.U32(ref m.Helper) && m.Helper != 0;
                case FronteraControlOp.Stop: return f.Choice(ref m.Reason, 2) && m.Reason != 0;
                case FronteraControlOp.Closing:
                case FronteraControlOp.Finish:
                case FronteraControlOp.Finished: return true;
                case FronteraControlOp.Keys: return f.Raw(ref m.ExchangeKey, 32) && f.Raw(ref m.SigningKey, 32) && !m.ExchangeKey.SequenceEqual(m.SigningKey);
                case FronteraControlOp.Begun: return f.Raw(ref m.BeginNonce, IdBytes);
                case FronteraControlOp.Evidence: return f.Choice(ref m.Kind, 3) && m.Kind != 0 && f.Word(ref m.Envelope, MaximumEnvelope);
                case FronteraControlOp.Granted:
                    return f.U64(ref m.Sequence) && m.Sequence != 0 && m.Sequence <= MaximumSafe && Moment(f, ref m.Until)
                        && f.U64(ref m.Wall) && m.Wall != 0 && m.Wall <= MaximumSafe && f.Word(ref m.Envelope, MaximumEnvelope) && f.Word(ref m.Other, MaximumEnvelope);
                case FronteraControlOp.Screen: return f.U64(ref m.Version) && f.U32(ref m.Generation) && m.Generation != 0 && f.U32(ref m.Mapping) && (m.Version != 0 || m.Mapping == 0);
                case FronteraControlOp.Account:
                case FronteraControlOp.Release: return f.U32(ref m.Generation) && f.Yes(ref m.Complete); // No generation when no screen was ever announced.
                case FronteraControlOp.Settled: return f.U32(ref m.Generation) && m.Generation != 0 && f.Choice(ref m.Kinds, 15) && m.Kinds != 0 && f.Yes(ref m.Complete);
                case FronteraControlOp.Ended:
                    return f.Yes(ref m.Expired) && f.Yes(ref m.Signed) && f.Yes(ref m.Confirmed) && (m.Signed || !m.Confirmed) && f.U64(ref m.Wall) && m.Wall <= MaximumSafe && f.Word(ref m.Why, 64);
                default: return false;
            }
        }

        private static bool Moment(Fields f, ref ulong value) => f.U64(ref value) && value != 0 && value <= MaximumSafe;

        private static bool WalkPermit(Fields f, FronteraControlMessage m)
        {
            var seen = m.Seen;
            bool console = seen.Console, prelogon = seen.Prelogon, uac = seen.Uac;
            uint session = seen.Session, logon = seen.Logon, context = seen.Context, helper = seen.Helper, layout = seen.Layout, width = seen.Width, height = seen.Height;
            byte locked = (byte)seen.Lock, desktop = (byte)seen.Desktop, coverage = (byte)seen.Coverage;
            if (!f.U64(ref m.Version) || m.Version == 0 || !Moment(f, ref m.SeenAt) || !Moment(f, ref m.Until) || !f.Yes(ref m.View) || !f.Yes(ref m.Control) || (m.Control && !m.View)
                || !f.Yes(ref console) || !f.U32(ref session) || !f.Choice(ref locked, 2) || !f.U32(ref logon) || !f.Yes(ref prelogon) || !f.Choice(ref desktop, 2) || !f.Yes(ref uac)
                || !f.U32(ref context) || !f.U32(ref helper) || !f.U32(ref layout) || !f.U32(ref width) || !f.U32(ref height) || !f.Choice(ref coverage, 2)) return false;
            m.Seen = new FronteraConsoleObservation(console, session, (FronteraConsoleLock)locked, logon, prelogon, (FronteraConsoleDesktop)desktop, uac, context, helper, layout, width, height,
                (FronteraStopCoverage)coverage);
            return true;
        }

        // The whole size of the record that begins with these 8 bytes, or zero.
        internal static int Size(byte[] start)
        {
            if (start == null || start.Length < 8 || start[0] != 'F' || start[1] != 'P' || start[2] != 'C' || start[3] != '1' || start[5] != 0) return 0;
            var size = start[6] << 8 | start[7];
            return size >= HeaderBytes && size <= MaximumBytes ? size : 0;
        }

        // Null for a message that the other side would refuse.
        internal static byte[] Encode(FronteraControlMessage message, byte[] launch, byte[] attempt, uint sequence)
        {
            using (var to = new MemoryStream())
            {
                to.Write(new[] { (byte)'F', (byte)'P', (byte)'C', (byte)'1', (byte)message.Op, (byte)0, (byte)0, (byte)0 }, 0, 8);
                var fields = new Fields(to);
                if (sequence == 0 || !fields.U32(ref sequence) || !fields.Raw(ref launch, IdBytes) || !fields.Raw(ref attempt, IdBytes) || !Walk(fields, message) || to.Length > MaximumBytes) return null;
                var bytes = to.ToArray();
                bytes[6] = (byte)(bytes.Length >> 8);
                bytes[7] = (byte)bytes.Length;
                return bytes;
            }
        }

        internal static bool TryDecode(byte[] bytes, byte[] launch, byte[] attempt, uint sequence, out FronteraControlMessage message)
        {
            message = null;
            if (bytes == null || bytes.Length < HeaderBytes || Size(bytes) != bytes.Length || sequence == 0) return false;
            var fields = new Fields(bytes, 8);
            uint number = 0;
            byte[] fromLaunch = null, fromAttempt = null;
            if (!fields.U32(ref number) || number != sequence || !fields.Raw(ref fromLaunch, IdBytes) || !fromLaunch.SequenceEqual(launch)
                || !fields.Raw(ref fromAttempt, IdBytes) || !fromAttempt.SequenceEqual(attempt)) return false;
            var read = new FronteraControlMessage((FronteraControlOp)bytes[4]);
            if (!Walk(fields, read) || !fields.AtEnd) return false;
            message = read;
            return true;
        }
    }

    // The one clock that the Agent, its media peer and its helpers share. The Agent's own elapsed time starts somewhere else and
    // counts whole milliseconds, so it is turned into this one right when something is said, and always to the safe side.
    internal static class FronteraSharedClock
    {
        internal static ulong Now => Point(System.Diagnostics.Stopwatch.GetTimestamp(), System.Diagnostics.Stopwatch.Frequency);

        // The same numbers as native code gets, also after years of uptime.
        internal static ulong Point(long ticks, long frequency) => (ulong)(ticks / frequency * 1_000_000 + ticks % frequency * 1_000_000 / frequency);

        // `shared` has to be read before `elapsed`. Then time that passes in between only makes things older.
        internal static ulong At(ulong shared, long elapsed, long point)
        {
            var distance = (elapsed - point + 1) * 1000; // Both were cut to whole milliseconds. The one covers that.
            return distance >= 0 ? (ulong)Math.Max(1, (long)shared - distance) : shared + (ulong)-distance;
        }
    }

    // Which record may come next. Both ends ask for what they send and for what they receive.
    internal sealed class FronteraControlOrder
    {
        private bool _opened, _keyed, _begin, _begun, _stopping, _released, _closing, _accounted, _ended, _finishing, _finished;

        internal bool Finished => _finished;

        private static bool Once(ref bool done, bool allowed)
        {
            if (!allowed || done) return false;
            done = true;
            return true;
        }

        internal bool Next(FronteraControlOp op)
        {
            if (_finished) return false;
            switch (op)
            {
                case FronteraControlOp.Open: return Once(ref _opened, true);
                case FronteraControlOp.Begin: return Once(ref _begin, _keyed && !_stopping && !_finishing);
                case FronteraControlOp.Permit:
                case FronteraControlOp.Helper: return _opened && !_stopping && !_finishing;
                case FronteraControlOp.Revoke:
                case FronteraControlOp.HelperGone: return _opened && !_finishing;
                case FronteraControlOp.Stop: return Once(ref _stopping, _opened && !_finishing);
                case FronteraControlOp.Release: return Once(ref _released, _accounted && !_finishing);
                case FronteraControlOp.Finish: return Once(ref _finishing, _opened);
                case FronteraControlOp.Keys: return Once(ref _keyed, _opened);
                case FronteraControlOp.Begun: return Once(ref _begun, _begin);
                case FronteraControlOp.Granted:
                case FronteraControlOp.Screen: return _begun && !_closing;
                case FronteraControlOp.Evidence: return _begun && !_ended;
                case FronteraControlOp.Settled: return _begun && !_accounted;
                case FronteraControlOp.Closing: return Once(ref _closing, _begun);
                case FronteraControlOp.Account: return Once(ref _accounted, _closing);
                case FronteraControlOp.Ended: return Once(ref _ended, _closing);
                case FronteraControlOp.Finished: return Once(ref _finished, _finishing);
                default: return false;
            }
        }
    }

    // The Agent's end of one attempt on a pipe that FPL1 has already verified. One reader, and one writer at a time. Anything
    // that does not follow ends it. Whoever owns the pipe ends pending work by disconnecting it, never with a token.
    internal sealed class FronteraPeerChannel
    {
        private readonly Stream _pipe;
        private readonly byte[] _launch, _attempt;
        private readonly object _gate = new object();
        private readonly FronteraControlOrder _order = new FronteraControlOrder();
        private readonly SemaphoreSlim _writing = new SemaphoreSlim(1, 1);
        private uint _sent, _received;
        private bool _broken;

        internal FronteraPeerChannel(Stream pipe, byte[] launch, byte[] attempt)
        {
            _pipe = pipe;
            _launch = (byte[])launch.Clone();
            _attempt = (byte[])attempt.Clone();
        }

        // False when it may not be sent now. Nothing has left then, and the channel goes on. A message that could never be sent is a
        // mistake in here and throws, because nobody would ever answer it.
        internal async Task<bool> SendAsync(FronteraControlMessage message)
        {
            await _writing.WaitAsync().ConfigureAwait(false);
            try
            {
                byte[] bytes;
                lock (_gate)
                {
                    if (_broken || (byte)message.Op > (byte)FronteraControlOp.Finish || _sent == uint.MaxValue) return false;
                    bytes = FronteraControlRecord.Encode(message, _launch, _attempt, _sent + 1);
                    if (bytes == null) { _broken = true; throw new InvalidDataException("Invalid peer message " + message.Op + "."); }
                    if (!_order.Next(message.Op)) return false;
                    _sent++;
                }
                try { await _pipe.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false); }
                catch (Exception) { lock (_gate) _broken = true; throw; }
                return true;
            }
            finally { _writing.Release(); }
        }

        // The next message. Null once the peer has said its last word. Throws for anything that does not follow.
        internal async Task<FronteraControlMessage> ReceiveAsync()
        {
            lock (_gate)
            {
                if (_order.Finished) return null;
                if (_broken) throw new IOException("The peer link is over.");
            }
            try
            {
                var start = new byte[8];
                await ReadAsync(start, 0).ConfigureAwait(false);
                var size = FronteraControlRecord.Size(start);
                if (size == 0) throw new InvalidDataException("Invalid peer record.");
                var bytes = new byte[size];
                Buffer.BlockCopy(start, 0, bytes, 0, start.Length);
                await ReadAsync(bytes, start.Length).ConfigureAwait(false);
                lock (_gate)
                {
                    if (_received == uint.MaxValue || !FronteraControlRecord.TryDecode(bytes, _launch, _attempt, _received + 1, out var message)
                        || (byte)message.Op < (byte)FronteraControlOp.Keys || !_order.Next(message.Op)) throw new InvalidDataException("Invalid peer message.");
                    _received++;
                    return message;
                }
            }
            catch (Exception) { lock (_gate) _broken = true; throw; }
        }

        private async Task ReadAsync(byte[] into, int from)
        {
            while (from < into.Length)
            {
                var read = await _pipe.ReadAsync(into, from, into.Length - from).ConfigureAwait(false);
                if (read <= 0) throw new EndOfStreamException();
                from += read;
            }
        }
    }
}
