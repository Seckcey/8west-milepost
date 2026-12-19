using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent
{
    // FHC1: what the Agent and a helper inside the Windows session say to each other. It is the helper's only permission. No
    // picture, no name of an account and nothing typed is ever in here. Times are points on FronteraSharedClock. Frontera has the
    // same code in native/secure_console_link.cpp, and both run the same cases.
    internal enum FronteraHelperOp : byte
    {
        // From the Agent.
        Open = 1,   // The other end and the memory. The two handles are already the helper's own.
        Permit,     // Until then this screen may be looked at. Without a mapping it may only be compared, and nobody gets to see it.
        Revoke,     // Nothing may be looked at any more.
        Finish,     // The last one.
        Wake,       // Once at most: the display is off, and may be turned on for this screen until then.
        Keep,       // The display stays on from now, or no longer.
        // From the helper.
        Ready = 65,
        Look,       // What has the input, and on which display.
        Page,       // How the sign-in page compares with its first picture.
        Account,    // After a withdrawal: what was going on has ended, and what came back.
        Finished,   // The last one.
        Display,    // What became of a wake, and whether the display is being kept on.
    }

    // What became of the one event that wakes a display.
    internal enum FronteraWakeResult : byte { None, Sent, Late, OtherScreen, ScreenSaver, Unknown, Refused, DisplayOn, Unlocked }

    internal sealed class FronteraHelperMessage
    {
        internal FronteraHelperOp Op;
        internal uint Helper, SectionBytes;            // Open
        internal byte[] PeerLink;                      // Open
        internal ulong Section, Channel;               // Open
        internal ulong Cancel;                         // Open: an event. Once it is signaled, no display is woken any more
        internal ulong Revision;                       // Permit, Revoke, Wake, Keep; Account and Display name the one that they answer
        internal ulong Look;                           // Permit, Wake: the look that it rests on; Look: its own number; Page: the display it was of
        internal ulong At;                             // Permit, Wake, Keep: its end; Look, Page: when Windows was asked
        internal uint Generation, Mapping;             // Permit; Account has the last ones
        internal uint Context, Layout;                 // Permit: the Agent's own numbers
        internal uint Session;                         // Look; Wake: the one that it is for
        internal bool Prelogon;                        // Wake: nobody has signed in there. Otherwise somebody has, and it is locked
        internal FronteraConsoleDesktop Desktop;       // Look
        internal bool UiAccess;                        // Look
        internal FronteraLayoutIdentity Display;       // Look, or null
        internal ulong Sequence;                       // Page
        internal uint PageRevision;                    // Page; Permit: the page that it names, or zero when it names none
        internal FronteraPageComparison Comparison;    // Page
        internal uint Capture, Publication;            // Account: the last ones there were, or zero
        internal bool WorkSettled, InputsReleased, PrivateWiped, SharedReturned; // Account
        internal bool On;                              // Keep; Display: it is being kept on
        internal FronteraWakeResult Woken;             // Display

        internal FronteraHelperMessage(FronteraHelperOp op) { Op = op; }
        internal bool EverythingBack => WorkSettled && InputsReleased && PrivateWiped && SharedReturned;
    }

    internal static class FronteraHelperRecord
    {
        internal const int HeaderBytes = 28, MaximumBytes = 1024, IdBytes = 16, MaximumMonitor = 256;
        private const ulong MaximumSafe = (1UL << 53) - 1;

        private static bool Moment(FronteraRecordFields f, ref ulong value) => f.U64(ref value) && value != 0 && value <= MaximumSafe;

        private static bool Walk(FronteraRecordFields f, FronteraHelperMessage m)
        {
            switch (m.Op)
            {
                case FronteraHelperOp.Open:
                    return f.U32(ref m.Helper) && m.Helper != 0 && f.Raw(ref m.PeerLink, IdBytes) && f.U64(ref m.Section) && m.Section != 0 && f.U32(ref m.SectionBytes) && m.SectionBytes != 0
                        && f.U64(ref m.Channel) && m.Channel != 0 && m.Channel != m.Section && f.U64(ref m.Cancel) && m.Cancel != 0 && m.Cancel != m.Section && m.Cancel != m.Channel;
                case FronteraHelperOp.Permit:
                    return f.U64(ref m.Revision) && m.Revision != 0 && Moment(f, ref m.Look) && Moment(f, ref m.At) && f.U32(ref m.Generation) && f.U32(ref m.Mapping) && (m.Generation != 0 || m.Mapping == 0)
                        && f.U32(ref m.Context) && f.U32(ref m.Layout) && (m.Layout != 0 || m.Mapping == 0) && f.U32(ref m.PageRevision) && (m.Mapping != 0 || m.PageRevision == 0);
                case FronteraHelperOp.Revoke: return f.U64(ref m.Revision) && m.Revision != 0;
                case FronteraHelperOp.Wake: return f.U64(ref m.Revision) && m.Revision != 0 && Moment(f, ref m.Look) && Moment(f, ref m.At) && f.U32(ref m.Session) && m.Session != 0 && f.Yes(ref m.Prelogon);
                case FronteraHelperOp.Keep: return f.U64(ref m.Revision) && m.Revision != 0 && f.Yes(ref m.On) && Moment(f, ref m.At);
                case FronteraHelperOp.Display:
                    var woken = (byte)m.Woken;
                    if (!f.U64(ref m.Revision) || m.Revision == 0 || !f.Choice(ref woken, 8) || !f.Yes(ref m.On)) return false;
                    m.Woken = (FronteraWakeResult)woken;
                    return true;
                case FronteraHelperOp.Finish:
                case FronteraHelperOp.Ready:
                case FronteraHelperOp.Finished: return true;
                case FronteraHelperOp.Look: return WalkLook(f, m);
                case FronteraHelperOp.Page:
                    var comparison = (byte)m.Comparison;
                    if (!Moment(f, ref m.Sequence) || !Moment(f, ref m.Look) || !Moment(f, ref m.At) || !f.U32(ref m.PageRevision) || !f.Choice(ref comparison, 3)) return false;
                    m.Comparison = (FronteraPageComparison)comparison;
                    return true;
                case FronteraHelperOp.Account:
                    return f.U64(ref m.Revision) && m.Revision != 0 && f.U32(ref m.Generation) && f.U32(ref m.Mapping) && f.U32(ref m.Capture) && f.U32(ref m.Publication)
                        && f.Yes(ref m.WorkSettled) && f.Yes(ref m.InputsReleased) && f.Yes(ref m.PrivateWiped) && f.Yes(ref m.SharedReturned);
                default: return false;
            }
        }

        private static bool WalkLook(FronteraRecordFields f, FronteraHelperMessage m)
        {
            var desktop = (byte)m.Desktop;
            var shown = m.Display != null;
            if (!Moment(f, ref m.Look) || !Moment(f, ref m.At) || !f.U32(ref m.Session) || !f.Choice(ref desktop, 2) || !f.Yes(ref m.UiAccess) || !f.Yes(ref shown)) return false;
            m.Desktop = (FronteraConsoleDesktop)desktop;
            if (!shown) return true;
            var d = m.Display;
            ulong adapter = d?.Adapter ?? 0;
            uint source = d?.Source ?? 0, target = d?.Target ?? 0, width = d?.Width ?? 0, height = d?.Height ?? 0, rotation = d?.Rotation ?? 0, dpi = d?.Dpi ?? 0;
            int left = d?.Left ?? 0, top = d?.Top ?? 0;
            var monitor = d?.Monitor;
            if (!f.U64(ref adapter) || !f.U32(ref source) || !f.U32(ref target) || !f.Wide(ref monitor, MaximumMonitor) || !f.I32(ref left) || !f.I32(ref top) || !f.U32(ref width) || !f.U32(ref height)
                || !f.U32(ref rotation) || !f.U32(ref dpi)) return false;
            m.Display = new FronteraLayoutIdentity(adapter, source, target, monitor, left, top, width, height, rotation, dpi);
            return m.Display.IsValid;
        }

        // The whole size of the record that begins with these 8 bytes, or zero.
        internal static int Size(byte[] start)
        {
            if (start == null || start.Length < 8 || start[0] != 'F' || start[1] != 'H' || start[2] != 'C' || start[3] != '1' || start[5] != 0) return 0;
            var size = start[6] << 8 | start[7];
            return size >= HeaderBytes && size <= MaximumBytes ? size : 0;
        }

        // Null for a message that the other side would refuse.
        internal static byte[] Encode(FronteraHelperMessage message, byte[] link, uint sequence)
        {
            using (var to = new MemoryStream())
            {
                to.Write(new[] { (byte)'F', (byte)'H', (byte)'C', (byte)'1', (byte)message.Op, (byte)0, (byte)0, (byte)0 }, 0, 8);
                var fields = new FronteraRecordFields(to);
                if (sequence == 0 || !fields.U32(ref sequence) || !fields.Raw(ref link, IdBytes) || !Walk(fields, message) || to.Length > MaximumBytes) return null;
                var bytes = to.ToArray();
                bytes[6] = (byte)(bytes.Length >> 8);
                bytes[7] = (byte)bytes.Length;
                return bytes;
            }
        }

        internal static bool TryDecode(byte[] bytes, byte[] link, uint sequence, out FronteraHelperMessage message)
        {
            message = null;
            if (bytes == null || bytes.Length < HeaderBytes || Size(bytes) != bytes.Length || sequence == 0) return false;
            var fields = new FronteraRecordFields(bytes, 8);
            uint number = 0;
            byte[] from = null;
            if (!fields.U32(ref number) || number != sequence || !fields.Raw(ref from, IdBytes) || !from.SequenceEqual(link)) return false;
            var read = new FronteraHelperMessage((FronteraHelperOp)bytes[4]);
            if (!Walk(fields, read) || !fields.AtEnd) return false;
            message = read;
            return true;
        }
    }

    internal sealed class FronteraHelperOrder
    {
        private bool _opened, _ready, _finishing, _finished, _woken;
        internal bool Finished => _finished;

        private static bool Once(ref bool done, bool allowed)
        {
            if (!allowed || done) return false;
            done = true;
            return true;
        }

        internal bool Next(FronteraHelperOp op)
        {
            if (_finished) return false;
            switch (op)
            {
                case FronteraHelperOp.Open: return Once(ref _opened, true);
                case FronteraHelperOp.Ready: return Once(ref _ready, _opened);
                case FronteraHelperOp.Permit:
                case FronteraHelperOp.Revoke:
                case FronteraHelperOp.Keep: return _ready && !_finishing;
                case FronteraHelperOp.Wake: return Once(ref _woken, _ready && !_finishing);
                case FronteraHelperOp.Finish: return Once(ref _finishing, _opened);
                case FronteraHelperOp.Look:
                case FronteraHelperOp.Page:
                case FronteraHelperOp.Account:
                case FronteraHelperOp.Display: return _ready;
                case FronteraHelperOp.Finished: return Once(ref _finished, _finishing);
                default: return false;
            }
        }
    }

    // The Agent's end, on a pipe whose other end it has verified. One reader, and one writer at a time. Anything that does not
    // follow ends it. Whoever owns the pipe ends pending work by closing it, never with a token.
    internal sealed class FronteraHelperChannel
    {
        private readonly Stream _pipe;
        private readonly byte[] _link;
        private readonly object _gate = new object();
        private readonly FronteraHelperOrder _order = new FronteraHelperOrder();
        private readonly SemaphoreSlim _writing = new SemaphoreSlim(1, 1);
        private uint _sent, _received;
        private bool _broken;

        internal FronteraHelperChannel(Stream pipe, byte[] link)
        {
            _pipe = pipe;
            _link = (byte[])link.Clone();
        }

        // False when it may not be sent now. A message that could never be sent is a mistake in here and throws.
        internal async Task<bool> SendAsync(FronteraHelperMessage message)
        {
            await _writing.WaitAsync().ConfigureAwait(false);
            try
            {
                byte[] bytes;
                lock (_gate)
                {
                    if (_broken || message.Op >= FronteraHelperOp.Ready || _sent == uint.MaxValue) return false;
                    bytes = FronteraHelperRecord.Encode(message, _link, _sent + 1);
                    if (bytes == null) { _broken = true; throw new InvalidDataException("Invalid helper message " + message.Op + "."); }
                    if (!_order.Next(message.Op)) return false;
                    _sent++;
                }
                try { await _pipe.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false); }
                catch (Exception) { lock (_gate) _broken = true; throw; }
                return true;
            }
            finally { _writing.Release(); }
        }

        // The next message. Null once the helper has said its last word. Throws for anything that does not follow.
        internal async Task<FronteraHelperMessage> ReceiveAsync()
        {
            lock (_gate)
            {
                if (_order.Finished) return null;
                if (_broken) throw new IOException("The helper link is over.");
            }
            try
            {
                var start = new byte[8];
                await ReadAsync(start, 0).ConfigureAwait(false);
                var size = FronteraHelperRecord.Size(start);
                if (size == 0) throw new InvalidDataException("Invalid helper record.");
                var bytes = new byte[size];
                Buffer.BlockCopy(start, 0, bytes, 0, start.Length);
                await ReadAsync(bytes, start.Length).ConfigureAwait(false);
                lock (_gate)
                {
                    if (_received == uint.MaxValue || !FronteraHelperRecord.TryDecode(bytes, _link, _received + 1, out var message) || message.Op < FronteraHelperOp.Ready || !_order.Next(message.Op))
                        throw new InvalidDataException("Invalid helper message.");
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
