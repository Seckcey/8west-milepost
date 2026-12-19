using System;

namespace EightWest.Agent
{
    internal enum FronteraScreenKind : byte { Locked, SignIn, Ordinary, Uac, Unknown }
    internal enum FronteraStopCoverage : byte { None, LocalVerified, MilepostOnly }
    internal enum FronteraConsoleOp : byte { Switch = 1, Screen = 2, Ack = 4, Cleared = 6 }

    internal sealed class FronteraConsoleMessage
    {
        internal FronteraConsoleOp Op;
        internal uint Generation, Mapping, Width, Height;
        internal FronteraScreenKind Kind;
        internal FronteraStopCoverage Coverage;
        internal byte[] Frame; // The 24-byte picture number in an ACK or a cleared receipt. Never picture content.
    }

    // The Agent's part of frontera_console_v1: ASCII "FC01", opcode (1 byte), generation and mapping
    // (4 bytes each), then the fields of that message, in network byte order. The Agent handles screen
    // changes, acknowledgments and cleared receipts only. Pictures (3) and typed input (5) are refused here on purpose, so
    // this service never holds a screen or a password. Nothing uses this yet. Frontera's C++ and
    // TypeScript versions run the same fixtures/console-v1.txt.
    internal static class FronteraConsoleContract
    {
        private const int HeaderBytes = 13, FrameBytes = 24, ScreenBytes = 10;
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

        internal static bool TryDecode(byte[] bytes, bool fromHost, out FronteraConsoleMessage message)
        {
            message = null;
            if (bytes == null || bytes.Length < HeaderBytes || bytes[0] != 'F' || bytes[1] != 'C' || bytes[2] != '0' || bytes[3] != '1')
                return false;
            var read = new FronteraConsoleMessage { Op = (FronteraConsoleOp)bytes[4], Generation = Read(bytes, 5), Mapping = Read(bytes, 9) };
            var rest = bytes.Length - HeaderBytes;
            switch (read.Op)
            {
                case FronteraConsoleOp.Switch:
                    if (rest != 0) return false;
                    break;
                case FronteraConsoleOp.Screen:
                    if (rest != ScreenBytes) return false;
                    read.Kind = (FronteraScreenKind)bytes[HeaderBytes];
                    read.Coverage = (FronteraStopCoverage)bytes[HeaderBytes + 1];
                    read.Width = Read(bytes, HeaderBytes + 2);
                    read.Height = Read(bytes, HeaderBytes + 6);
                    break;
                case FronteraConsoleOp.Ack:
                case FronteraConsoleOp.Cleared:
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
            var framed = message.Op == FronteraConsoleOp.Ack || message.Op == FronteraConsoleOp.Cleared;
            var body = message.Op == FronteraConsoleOp.Screen ? ScreenBytes : framed ? FrameBytes : 0;
            var bytes = new byte[HeaderBytes + body];
            bytes[0] = (byte)'F';
            bytes[1] = (byte)'C';
            bytes[2] = (byte)'0';
            bytes[3] = (byte)'1';
            bytes[4] = (byte)message.Op;
            Write(bytes, 5, message.Generation);
            Write(bytes, 9, message.Mapping);
            if (framed) Buffer.BlockCopy(message.Frame, 0, bytes, HeaderBytes, FrameBytes);
            if (message.Op == FronteraConsoleOp.Screen)
            {
                bytes[HeaderBytes] = (byte)message.Kind;
                bytes[HeaderBytes + 1] = (byte)message.Coverage;
                Write(bytes, HeaderBytes + 2, message.Width);
                Write(bytes, HeaderBytes + 6, message.Height);
            }
            return bytes;
        }

        private static bool IsValid(FronteraConsoleMessage message, bool fromHost)
        {
            if (message.Generation == 0 || (message.Op == FronteraConsoleOp.Switch) != (message.Mapping == 0)) return false;
            switch (message.Op)
            {
                case FronteraConsoleOp.Switch:
                    return fromHost;
                case FronteraConsoleOp.Screen:
                    return fromHost && CoverageAllows(message.Kind, message.Coverage) && ValidScreen(message.Width, message.Height);
                case FronteraConsoleOp.Ack:
                case FronteraConsoleOp.Cleared: // The viewer dropped this picture after a switch. Never proof that it was seen.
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
