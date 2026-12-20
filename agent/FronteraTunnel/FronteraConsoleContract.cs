using System;

namespace EightWest.Agent
{
    internal enum FronteraScreenKind : byte { Locked, SignIn, Ordinary, Uac, Unknown }
    internal enum FronteraStopCoverage : byte { None, LocalVerified, MilepostOnly }
    internal enum FronteraConsoleOp : byte { Switch = 1, Screen = 2, Ack = 4, Cleared = 6, Resync = 8, Paused = 9 }

    internal sealed class FronteraConsoleMessage
    {
        internal FronteraConsoleOp Op;
        internal uint Generation, Mapping, Width, Height;
        internal FronteraScreenKind Kind;
        internal FronteraStopCoverage Coverage;
        internal bool Control; // Of a screen, see TakesInput.
        internal bool Paused; // Of that message: the host refuses what is typed on this desktop now, or no longer. It allows nothing.
        internal byte[] Frame; // The 24-byte picture number in an ACK, a cleared receipt or a resync. Never picture content.
    }

    internal readonly struct FronteraTileRect
    {
        internal readonly uint Left, Top, Width, Height;
        internal FronteraTileRect(uint left, uint top, uint width, uint height) { Left = left; Top = top; Width = width; Height = height; }
    }

    // Times that more than one part keeps, in milliseconds. Other kinds of session have their own.
    //
    // Suspended input is a state of its own. Each end suspends it by itself. The viewer does after SlowMs without a newly painted
    // picture, or without any since the screen was announced. The host does after SlowMs without an acknowledged picture or without a
    // renewal from the viewer, whichever comes first. The viewer forgets what is held, the host lets go of it, and nothing is ever
    // typed later. Generation, mapping, the numbers of the events and the picture under the tiles all stay. So it is not withdrawn
    // permission: permission that ends, a covered Stop and another screen still end the generation.
    //
    // On the ordinary desktop input comes back by itself. The late picture is painted, behind the cover if there is one, and
    // acknowledged. The next one has to be begun after the host got that acknowledgment, and painted less than RecoveryMs after the
    // viewer sent it. When this one is acknowledged as well, both leases hold and everything was let go of, the viewer uncovers and
    // takes input again. Otherwise it goes on with the next one. Lock, sign-in and UAC screens need a resync instead, and a click
    // before anything is typed.
    //
    // The host can notice a silence that the viewer does not: pictures go on, and only the viewer's renewals are missing. So it says on
    // the desktop that it has paused, as soon as it refuses what is typed, and says so again when that is over. Until then the viewer
    // sends nothing, and keeps nothing for later.
    internal static class FronteraConsoleTiming
    {
        internal const int LeaseMs = 10000; // The longest signed lease.
        internal const int OutstandingMs = 12000; // A picture without its acknowledgment ends the attempt after this,
        internal const int VisibleMs = 12000; // a painted picture that no other one follows does,
        internal const int FirstPictureMs = 12000; // and a screen without any, from its announcement.
        internal const int ViewerSettleMs = 12000; // After a screen has ended, for the viewer's cleared receipt.
        internal const int LocalSettleMs = 2500; // And for input, helper and peer, which do not need the line.
        internal const int SlowMs = 1500; // Input is suspended.
        internal const int CoveredMs = 3000; // The viewer covers the old picture.
        internal const int RecoveryMs = 1000; // See above.
        internal const int RefreshMs = 1000; // A desktop at rest still gets a new picture this often.
    }

    // The Agent's part of frontera_console_v2: ASCII "FC02", opcode (1 byte), generation and mapping
    // (4 bytes each), then the fields of that message, in network byte order. The Agent handles screen
    // changes, acknowledgments, cleared receipts, resyncs and pauses only. Pictures (3), tiles (7) and typed input (5) are refused here on
    // purpose, so this service never holds a screen or a password. Frontera's C++ and
    // TypeScript versions run the same fixtures/console-v2.txt.
    internal static class FronteraConsoleContract
    {
        // FC02 remains the inner screen, proof and input format. One matched
        // product build has one outer protocol. No fallback on a rejected grant.
        internal const string InstalledPayload = FronteraDirectContract.Payload;
        internal const string InstalledRecords = "FC03";
        internal const string Payload = "frontera_console_v2"; // Frozen legacy fixture. InstalledPayload selects the new admission.
        internal const string Records = "FC02";
        // The grid of an ordinary desktop: 512 x 64 pixels from the top left, row after row. At the right and at the bottom a tile has
        // what is left of the screen, without padding. A desktop that is wider or higher than this has no tiles, only whole pictures.
        internal const uint TileWidth = 512, TileHeight = 64, MaxTiledWidth = 3840, MaxTiledHeight = 2160;
        private const int HeaderBytes = 13, FrameBytes = 24, ScreenBytes = 11;
        private const uint MaxDimension = 16384;
        private const ulong MaxPixels = 16777216; // 64 MiB uncompressed, the existing capture limit.

        internal static bool ValidScreen(uint width, uint height)
            => width != 0 && height != 0 && width <= MaxDimension && height <= MaxDimension && (ulong)width * height <= MaxPixels;

        // Stop may be Milepost-only on the lock and sign-in screens. The desktop and a UAC prompt need the local one.
        internal static bool CoverageAllows(FronteraScreenKind kind, FronteraStopCoverage coverage)
        {
            switch (kind)
            {
                case FronteraScreenKind.Locked:
                case FronteraScreenKind.SignIn:
                    return coverage == FronteraStopCoverage.LocalVerified || coverage == FronteraStopCoverage.MilepostOnly;
                case FronteraScreenKind.Ordinary:
                case FronteraScreenKind.Uac:
                    return coverage == FronteraStopCoverage.LocalVerified;
                default:
                    return false;
            }
        }

        // Whether a screen takes keys and clicks. The control byte is what the host has announced with it, and a change needs a new
        // screen. A UAC prompt can only be answered at the computer, whatever was announced.
        internal static bool TakesInput(FronteraScreenKind kind, bool control)
            => control && (kind == FronteraScreenKind.Locked || kind == FronteraScreenKind.SignIn || kind == FronteraScreenKind.Ordinary);

        // How many tiles a desktop of this size has. Zero when it gets whole pictures only.
        internal static uint TileCount(uint width, uint height)
            => width == 0 || height == 0 || width > MaxTiledWidth || height > MaxTiledHeight ? 0
                : ((width - 1) / TileWidth + 1) * ((height - 1) / TileHeight + 1);

        // Where a tile is on such a desktop. False when there is no such tile.
        internal static bool TryTileRect(uint width, uint height, uint index, out FronteraTileRect rect)
        {
            rect = default;
            if (index >= TileCount(width, height)) return false;
            var columns = (width - 1) / TileWidth + 1;
            uint left = index % columns * TileWidth, top = index / columns * TileHeight;
            rect = new FronteraTileRect(left, top, Math.Min(TileWidth, width - left), Math.Min(TileHeight, height - top));
            return true;
        }

        internal static bool TryDecode(byte[] bytes, bool fromHost, out FronteraConsoleMessage message)
        {
            message = null;
            if (bytes == null || bytes.Length < HeaderBytes || bytes[0] != 'F' || bytes[1] != 'C' || bytes[2] != '0' || bytes[3] != '2')
                return false;
            var read = new FronteraConsoleMessage { Op = (FronteraConsoleOp)bytes[4], Generation = Read(bytes, 5), Mapping = Read(bytes, 9) };
            var rest = bytes.Length - HeaderBytes;
            switch (read.Op)
            {
                case FronteraConsoleOp.Switch:
                    if (rest != 0) return false;
                    break;
                case FronteraConsoleOp.Screen:
                    if (rest != ScreenBytes || bytes[HeaderBytes + 10] > 1) return false;
                    read.Kind = (FronteraScreenKind)bytes[HeaderBytes];
                    read.Coverage = (FronteraStopCoverage)bytes[HeaderBytes + 1];
                    read.Width = Read(bytes, HeaderBytes + 2);
                    read.Height = Read(bytes, HeaderBytes + 6);
                    read.Control = bytes[HeaderBytes + 10] == 1;
                    break;
                case FronteraConsoleOp.Paused:
                    if (rest != 1 || bytes[HeaderBytes] > 1) return false;
                    read.Paused = bytes[HeaderBytes] == 1;
                    break;
                case FronteraConsoleOp.Ack:
                case FronteraConsoleOp.Cleared:
                case FronteraConsoleOp.Resync:
                    if (rest != FrameBytes) return false;
                    read.Frame = new byte[FrameBytes];
                    Buffer.BlockCopy(bytes, HeaderBytes, read.Frame, 0, FrameBytes);
                    break;
                default:
                    return false;
            }
            if (!IsValid(read, fromHost)) return false;
            message = read;
            return true;
        }

        internal static byte[] Encode(FronteraConsoleMessage message, bool fromHost)
        {
            if (message == null || !IsValid(message, fromHost)) return null;
            var framed = message.Op == FronteraConsoleOp.Ack || message.Op == FronteraConsoleOp.Cleared || message.Op == FronteraConsoleOp.Resync;
            var body = message.Op == FronteraConsoleOp.Screen ? ScreenBytes : framed ? FrameBytes : message.Op == FronteraConsoleOp.Paused ? 1 : 0;
            var bytes = new byte[HeaderBytes + body];
            bytes[0] = (byte)'F';
            bytes[1] = (byte)'C';
            bytes[2] = (byte)'0';
            bytes[3] = (byte)'2';
            bytes[4] = (byte)message.Op;
            Write(bytes, 5, message.Generation);
            Write(bytes, 9, message.Mapping);
            if (framed) Buffer.BlockCopy(message.Frame, 0, bytes, HeaderBytes, FrameBytes);
            if (message.Op == FronteraConsoleOp.Paused) bytes[HeaderBytes] = message.Paused ? (byte)1 : (byte)0;
            if (message.Op == FronteraConsoleOp.Screen)
            {
                bytes[HeaderBytes] = (byte)message.Kind;
                bytes[HeaderBytes + 1] = (byte)message.Coverage;
                Write(bytes, HeaderBytes + 2, message.Width);
                Write(bytes, HeaderBytes + 6, message.Height);
                bytes[HeaderBytes + 10] = message.Control ? (byte)1 : (byte)0;
            }
            return bytes;
        }

        private static bool IsValid(FronteraConsoleMessage message, bool fromHost)
        {
            if (message.Generation == 0 || (message.Op == FronteraConsoleOp.Switch) != (message.Mapping == 0)) return false;
            switch (message.Op)
            {
                case FronteraConsoleOp.Switch:
                case FronteraConsoleOp.Paused:
                    return fromHost;
                case FronteraConsoleOp.Screen:
                    return fromHost && CoverageAllows(message.Kind, message.Coverage) && ValidScreen(message.Width, message.Height);
                case FronteraConsoleOp.Ack:
                case FronteraConsoleOp.Cleared: // The viewer dropped this picture after a switch. Never proof that it was seen.
                case FronteraConsoleOp.Resync: // The viewer asks for a new screen that begins with a whole picture. It allows nothing.
                    return !fromHost && FrameSequence(message.Frame) != 0;
                default:
                    return false;
            }
        }

        // The picture's number (1 to 2^53 - 1), then 16 random bytes that cannot all be zero. Returns zero when not valid.
        internal static ulong FrameSequence(byte[] frame)
        {
            if (frame == null || frame.Length != FrameBytes) return 0;
            var sequence = (ulong)Read(frame, 0) << 32 | Read(frame, 4);
            if (sequence > 0x1FFFFFFFFFFFFFUL) return 0;
            for (var index = 8; index < FrameBytes; index++) if (frame[index] != 0) return sequence;
            return 0;
        }

        private static uint Read(byte[] bytes, int at)
            => (uint)bytes[at] << 24 | (uint)bytes[at + 1] << 16 | (uint)bytes[at + 2] << 8 | bytes[at + 3];

        private static void Write(byte[] bytes, int at, uint value)
        {
            for (var index = 0; index < 4; index++) bytes[at + index] = (byte)(value >> (24 - 8 * index));
        }
    }
}
