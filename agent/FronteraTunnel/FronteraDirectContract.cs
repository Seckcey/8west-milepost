using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace EightWest.Agent
{
    // FC03 framing and proof inputs. No Agent media routing or admission here.
    // Decoding alone never proves a signature, lease or authentication tag.
    internal static class FronteraDirectContract
    {
        internal const string Payload = "frontera_console_v3";
        internal const int HeaderBytes = 50, PieceHeaderBytes = 182, ReceiptBytes = 149;
        internal const byte Wss = 1, Direct = 2, ReservedTurn = 3;
        private const ulong MaxNumber = (1UL << 53) - 1;
        internal enum Sender : byte { Viewer = 1, Host = 2, Authority = 3 }
        internal enum Op : byte
        {
            Hello = 1,
            Open = 2,
            Offer = 3,
            Answer = 4,
            Candidate = 5,
            Gathered = 6,
            Probe = 7,
            EchoProbe = 8,
            DirectReady = 9,
            Abandon = 10,
            Barrier = 11,
            Clear = 12,
            CopyFrom = 13,
            LeaseSeen = 14,
            PauseRequest = 15,
            Pause = 16,
            Resume = 17,
            InputRefused = 18,
            NeedWhole = 19,
            WssFrame = 20,
            Ack = 21,
            Piece = 22,
            Hint = 23,
            Stop = 24,
            HostStopped = 25,
            ViewerStopped = 26,
            Ended = 27,
            Visibility = 28,
        }
        // Only the fields named by Layout for this opcode go on the wire.
        internal sealed class Record
        {
            internal Op Code;
            internal Sender Role;
            internal byte Features, Route, Reason, Recovery, Codec, Flags;
            internal ushort Chunk, Lifetime, Turn, Width, Height, Config, Part, Count, Settled;
            internal uint Epoch, Generation, Mapping, NextEpoch, Request, Pause, Total;
            internal ulong First, Index, Lease, Started, Deadline, Ended;
            internal byte[] Digest, Screen, Fingerprint, Sdp, OfferHash, Candidate, Token;
            internal byte[] Signature, Highest, Echo, Frame, Picture, Proof;
            internal byte[] Base, WholeHash, Sealed, Challenge, Evidence;
            internal Record Copy() => (Record)MemberwiseClone();
        }

        private static byte[] Slice(byte[] src, int at, int n)
        {
            var bytes = new byte[n];
            Buffer.BlockCopy(src, at, bytes, 0, n);
            return bytes;
        }
        private static ulong Read(byte[] b, int at, int n)
        {
            ulong x = 0;
            while (n-- > 0) x = x << 8 | b[at++];
            return x;
        }
        private static void Put(Stream dst, ulong x, int n)
        {
            while (n-- > 0) dst.WriteByte((byte)(x >> (8 * n)));
        }

        // One layout for reads and writes. Validate lengths before copying.
        private sealed class Codec
        {
            private readonly byte[] input;
            private readonly Stream output;
            private int at = 6;
            internal Codec(byte[] wire) { input = wire; }
            internal Codec(Stream stream) { output = stream; }
            internal bool Done => at == input.Length;
            internal bool Number(ref byte x)
            {
                if (output != null) Put(output, x, 1);
                else
                {
                    if (input.Length - at < 1) return false;
                    x = (byte)Read(input, at, 1);
                    at += 1;
                }
                return true;
            }
            internal bool Number(ref ushort x)
            {
                if (output != null) Put(output, x, 2);
                else
                {
                    if (input.Length - at < 2) return false;
                    x = (ushort)Read(input, at, 2);
                    at += 2;
                }
                return true;
            }
            internal bool Number(ref uint x)
            {
                if (output != null) Put(output, x, 4);
                else
                {
                    if (input.Length - at < 4) return false;
                    x = (uint)Read(input, at, 4);
                    at += 4;
                }
                return true;
            }
            internal bool Number(ref ulong x)
            {
                if (output != null) Put(output, x, 8);
                else
                {
                    if (input.Length - at < 8) return false;
                    x = (ulong)Read(input, at, 8);
                    at += 8;
                }
                return x <= MaxNumber;
            }
            internal bool Fixed(ref byte[] x, int n)
            {
                if (output != null)
                {
                    if (x == null || x.Length != n) return false;
                    output.Write(x, 0, n);
                }
                else
                {
                    if (input.Length - at < n) return false;
                    x = Slice(input, at, n);
                    at += n;
                }
                return true;
            }
            internal bool Tail(ref byte[] x, int max, int after = 0)
            {
                int n = output == null ? input.Length - at - after : x?.Length ?? 0;
                if (n == 0 && x == null) x = Array.Empty<byte>();
                return n >= 0 && n <= max && Fixed(ref x, n);
            }
        }

        private static bool Layout(Codec c, Record r)
        {
            if (!(c.Fixed(ref r.Digest, 32) &&
                        c.Number(ref r.Epoch) &&
                        c.Number(ref r.Generation) &&
                        c.Number(ref r.Mapping))) return false;
            bool endpoint = r.Role == Sender.Viewer || r.Role == Sender.Host;
            switch (r.Code)
            {
                case Op.Hello:
                    return endpoint &&
                        c.Number(ref r.Features) &&
                        c.Number(ref r.Chunk) &&
                        c.Number(ref r.Lifetime) &&
                        c.Number(ref r.Turn);
                case Op.Open:
                    return r.Role == Sender.Host &&
                        c.Number(ref r.Route) &&
                        c.Number(ref r.First) &&
                        c.Fixed(ref r.Screen, 24);
                case Op.Offer:
                    return r.Role == Sender.Host &&
                        c.Fixed(ref r.Fingerprint, 32) &&
                        c.Tail(ref r.Sdp, 12288);
                case Op.Answer:
                    return r.Role == Sender.Viewer &&
                        c.Fixed(ref r.OfferHash, 32) &&
                        c.Fixed(ref r.Fingerprint, 32) &&
                        c.Tail(ref r.Sdp, 12288);
                case Op.Candidate:
                    return endpoint &&
                        c.Tail(ref r.Candidate, 1024);
                case Op.Gathered:
                    return endpoint;
                case Op.Probe:
                    return endpoint &&
                        c.Fixed(ref r.Token, 32) &&
                        c.Fixed(ref r.Signature, 64);
                case Op.EchoProbe:
                    return endpoint &&
                        c.Fixed(ref r.Token, 32) &&
                        c.Fixed(ref r.Signature, 64);
                case Op.DirectReady:
                    return r.Role == Sender.Viewer;
                case Op.Abandon:
                    return endpoint &&
                        c.Number(ref r.Reason);
                case Op.Barrier:
                    return r.Role == Sender.Host &&
                        c.Number(ref r.NextEpoch) &&
                        c.Number(ref r.Route) &&
                        c.Fixed(ref r.Highest, 24);
                case Op.Clear:
                    return r.Role == Sender.Viewer &&
                        c.Number(ref r.NextEpoch) &&
                        c.Number(ref r.Route) &&
                        c.Fixed(ref r.Highest, 24) &&
                        c.Fixed(ref r.Signature, 64);
                case Op.CopyFrom:
                    return r.Role == Sender.Viewer &&
                        c.Number(ref r.Index);
                case Op.LeaseSeen:
                    return r.Role == Sender.Viewer &&
                        c.Number(ref r.Lease);
                case Op.Visibility: return r.Role == Sender.Viewer && c.Number(ref r.Flags);
                case Op.PauseRequest:
                    return r.Role == Sender.Viewer &&
                        c.Number(ref r.Request);
                case Op.Pause:
                    return r.Role == Sender.Host &&
                        c.Number(ref r.Request) &&
                        c.Number(ref r.Pause);
                case Op.Resume:
                    return r.Role == Sender.Host &&
                        c.Number(ref r.Pause) &&
                        c.Fixed(ref r.Echo, 24) &&
                        c.Fixed(ref r.Frame, 24);
                case Op.InputRefused:
                    return r.Role == Sender.Host && c.Number(ref r.Request);
                case Op.NeedWhole:
                    return r.Role == Sender.Viewer;
                case Op.WssFrame:
                    return r.Role == Sender.Host &&
                        c.Number(ref r.Pause) &&
                        c.Fixed(ref r.Echo, 24) &&
                        c.Tail(ref r.Picture, 245646);
                case Op.Ack:
                    return r.Role == Sender.Viewer &&
                        c.Number(ref r.Lease) &&
                        c.Number(ref r.Pause) &&
                        c.Number(ref r.Recovery) &&
                        c.Fixed(ref r.Proof, 109);
                case Op.Piece:
                    return r.Role == Sender.Host &&
                        c.Number(ref r.Lease) &&
                        c.Fixed(ref r.Frame, 24) &&
                        c.Number(ref r.Width) &&
                        c.Number(ref r.Height) &&
                        c.Number(ref r.Codec) &&
                        c.Number(ref r.Config) &&
                        c.Number(ref r.Flags) &&
                        c.Fixed(ref r.Base, 24) &&
                        c.Number(ref r.Total) &&
                        c.Number(ref r.Part) &&
                        c.Number(ref r.Count) &&
                        c.Fixed(ref r.WholeHash, 32) &&
                        c.Fixed(ref r.Echo, 24) &&
                        c.Number(ref r.Pause) &&
                        c.Tail(ref r.Sealed, 916);
                case Op.Hint:
                    return endpoint &&
                        c.Fixed(ref r.Signature, 64);
                case Op.Stop:
                    return r.Role == Sender.Authority &&
                        c.Fixed(ref r.Challenge, 32) &&
                        c.Number(ref r.Started) &&
                        c.Number(ref r.Deadline) &&
                        c.Fixed(ref r.Signature, 64);
                case Op.HostStopped:
                    return r.Role == Sender.Host &&
                        c.Fixed(ref r.Challenge, 32) &&
                        c.Number(ref r.Flags) &&
                        c.Number(ref r.Settled) &&
                        c.Fixed(ref r.Signature, 64);
                case Op.ViewerStopped:
                    return r.Role == Sender.Viewer &&
                        c.Fixed(ref r.Challenge, 32) &&
                        c.Number(ref r.Flags) &&
                        c.Number(ref r.Settled) &&
                        c.Fixed(ref r.Signature, 64);
                case Op.Ended:
                    return r.Role == Sender.Authority &&
                        c.Fixed(ref r.Challenge, 32) &&
                        c.Number(ref r.Ended) &&
                        c.Number(ref r.Reason) &&
                        c.Tail(ref r.Evidence, 298, 64) &&
                        c.Fixed(ref r.Signature, 64);
                default: return false;
            }
        }

        private static bool Nonzero(byte[] b) => b.Any(x => x != 0);
        private static ulong Seq(byte[] id) => Read(id, 0, 8);
        private static bool Frame(byte[] id, bool optional = false) =>
            id.Length == 24 && ((optional && !Nonzero(id)) || (Seq(id) > 0 && Seq(id) <= MaxNumber && id.Skip(8).Any(x => x != 0)));
        private static bool Earlier(byte[] echo, byte[] id) => Frame(echo, true) && Seq(echo) < Seq(id);
        private static bool Geometry(ulong w, ulong h) =>
            w > 0 && h > 0 && w <= 16384 && h <= 16384 && w * h <= 16777216;
        private static bool Prefix(byte[] b, string text)
        {
            if (b.Length < text.Length) return false;
            for (int i = 0; i < text.Length; i++) if (b[i] != text[i]) return false;
            return true;
        }
        private static bool Inner(Record r, byte[] b, byte op)
        {
            if (b.Length < 13 || !Prefix(b, "FC02") || b[4] != op ||
                Read(b, 5, 4) != r.Generation || Read(b, 9, 4) != r.Mapping) return false;
            if (op == 2) return b.Length == 24 && b[13] <= 3 && (b[14] == 1 || (b[13] < 2 && b[14] == 2))
                && b[23] <= 1 && (b[13] != 3 || b[23] == 0) && Geometry(Read(b, 15, 4), Read(b, 19, 4));
            if (op == 7)
            {
                if (r.Pause != 0 || b.Length < 63 || !Frame(Slice(b, 13, 24)) ||
                    !Frame(r.Echo) || !r.Echo.SequenceEqual(Slice(b, 37, 24))) return false;
                int count = (int)Read(b, 61, 2), at = 63, last = -1;
                for (int i = 0; i < count; ++i)
                {
                    if (at > b.Length - 7 || b[at + 2] < 1 || b[at + 2] > 2) return false;
                    int index = (int)Read(b, at, 2);
                    ulong size = Read(b, at + 3, 4);
                    if (index <= last || index >= 272 || size == 0 || size > (ulong)(b.Length - at - 7)) return false;
                    last = index;
                    at += 7 + (int)size;
                }
                return count > 0 && at == b.Length;
            }
            return (op == 3 ? b.Length > 37 : op == 4 && b.Length == 37) && Frame(Slice(b, 13, 24));
        }
        private static bool Signal(byte[] b, bool sdp)
        {
            string start = sdp ? "v=0\r\n" : "candidate:";
            if (b.Length <= start.Length || !Prefix(b, start)) return false;
            int line = 0;
            for (int i = 0; i < b.Length; i++)
            {
                if (sdp && b[i] == 13)
                {
                    if (line == 0 || ++i == b.Length || b[i] != 10) return false;
                    line = 0;
                }
                else if (b[i] < 32 || b[i] > 126 || ++line > 1024) return false;
            }
            return !sdp || line == 0;
        }

        private static bool Signed(Op op) =>
            op == Op.Probe || op == Op.EchoProbe || op == Op.Clear || (op >= Op.Hint && op <= Op.Ended);
        private static bool Valid(Record r, bool signing)
        {
            if (!Nonzero(r.Digest) || (!signing && Signed(r.Code) && !Nonzero(r.Signature))) return false;
            if (r.Code == Op.Hello || r.Code >= Op.Hint)
            {
                if ((r.Epoch | r.Generation | r.Mapping) != 0) return false;
            }
            else if (r.Epoch == 0 || r.Generation == 0 || r.Mapping == 0) return false;
            bool route = r.Route == Wss || r.Route == Direct;
            switch (r.Code)
            {
                case Op.Hello: return (r.Features == 7 || r.Features == 15) && r.Chunk == 900 && r.Lifetime == 150 && r.Turn == 0;
                case Op.Open: return route && r.First > 0 && Inner(r, r.Screen, 2) && (r.Route == Wss || r.Screen[13] == 2);
                case Op.Offer: case Op.Answer:
                    return (r.Code == Op.Offer || Nonzero(r.OfferHash)) && Nonzero(r.Fingerprint) && Signal(r.Sdp, true);
                case Op.Candidate: return Signal(r.Candidate, false);
                case Op.Gathered: case Op.DirectReady: case Op.NeedWhole: case Op.Hint: return true;
                case Op.Probe: case Op.EchoProbe: return Nonzero(r.Token);
                case Op.Abandon: return r.Reason >= 1 && r.Reason <= 5;
                case Op.Barrier: case Op.Clear: return route && r.NextEpoch > r.Epoch && Frame(r.Highest, true);
                case Op.CopyFrom: return r.Index > 0 && r.Index < MaxNumber;
                case Op.LeaseSeen: return r.Lease > 0;
                case Op.Visibility: return r.Flags <= 1;
                case Op.PauseRequest: return r.Request > 0;
                case Op.Pause: return r.Pause > 0;
                case Op.Resume: return r.Pause > 0 && Frame(r.Frame) && Frame(r.Echo) && Earlier(r.Echo, r.Frame);
                case Op.InputRefused: return r.Request > 0;
                case Op.WssFrame: return (Inner(r, r.Picture, 3) || Inner(r, r.Picture, 7)) && Earlier(r.Echo, Slice(r.Picture, 13, 24));
                case Op.Ack:
                    return r.Lease > 0 && (r.Recovery == 0 || (r.Recovery == 1 && r.Pause > 0))
                        && Prefix(r.Proof, "FVI2") && Read(r.Proof, 4, 4) == 0
                        && Inner(r, Slice(r.Proof, 8, 37), 4) && Nonzero(Slice(r.Proof, 45, 64));
                case Op.Piece:
                    return r.Lease > 0 && Frame(r.Frame) && Geometry(r.Width, r.Height) &&
                        r.Codec == 1 && r.Config == 1 && r.Flags == 1 && !Nonzero(r.Base) &&
                        r.Total > 37 && r.Total <= 245760 && r.Count == (r.Total + 899) / 900 && r.Part < r.Count &&
                        Nonzero(r.WholeHash) && Earlier(r.Echo, r.Frame) &&
                        r.Sealed.Length == 16 + Math.Min(900, (int)r.Total - 900 * r.Part);
                case Op.Stop: return Nonzero(r.Challenge) && r.Started > 0 && r.Deadline > r.Started && r.Deadline - r.Started <= 3000;
                case Op.HostStopped: case Op.ViewerStopped: return Nonzero(r.Challenge) && r.Flags == 7 && r.Settled < 2500;
                case Op.Ended:
                    if (r.Ended == 0 || r.Reason < 1 || r.Reason > 7 || !Nonzero(r.Challenge)) return false;
                    if (r.Reason != 1) return r.Evidence.Length == 0;
                    if (r.Evidence.Length != 2 * ReceiptBytes) return false;
                    var h = Decode(Slice(r.Evidence, 0, ReceiptBytes), Sender.Host);
                    var v = Decode(Slice(r.Evidence, ReceiptBytes, ReceiptBytes), Sender.Viewer);
                    return h?.Code == Op.HostStopped && v?.Code == Op.ViewerStopped &&
                        h.Digest.SequenceEqual(r.Digest) && v.Digest.SequenceEqual(r.Digest) &&
                        h.Challenge.SequenceEqual(r.Challenge) && v.Challenge.SequenceEqual(r.Challenge);
                default: return false;
            }
        }

        internal static Record Decode(byte[] wire, Sender from)
        {
            if (wire == null || wire.Length < HeaderBytes || wire.Length > 245724 || !Prefix(wire, "FC03") || wire[5] != (byte)from) return null;
            var r = new Record { Code = (Op)wire[4], Role = from };
            var c = new Codec(wire);
            return Layout(c, r) && c.Done && Valid(r, false) ? r : null;
        }
        internal static byte[] Encode(Record r) => EncodeWire(r, false);
        internal static byte[] SigningBytes(Record r) => EncodeWire(r, true);
        private static byte[] EncodeWire(Record source, bool signing)
        {
            if (source == null || (signing && !Signed(source.Code))) return null;
            var r = source.Copy();
            if (signing) r.Signature = new byte[64];
            using (var dst = new MemoryStream())
            {
                dst.Write(new byte[] { 70, 67, 48, 51, (byte)r.Code, (byte)r.Role }, 0, 6);
                if (!Layout(new Codec(dst), r) || !Valid(r, signing)) return null;
                if (signing) dst.SetLength(dst.Length - 64);
                return dst.ToArray();
            }
        }

        // Endpoint interoperability only. The Agent does not receive KX secrets or pixels.
        internal static byte[] PieceContext(Record source, out byte[] nonce)
        {
            nonce = null;
            if (source?.Code != Op.Piece || source.Total > 245760 || source.Part * 900 >= source.Total) return null;
            var r = source.Copy();
            r.Sealed = new byte[16 + Math.Min(900, (int)r.Total - 900 * r.Part)];
            var wire = Encode(r);
            if (wire == null) return null;
            using (var dst = new MemoryStream())
            {
                dst.Write(System.Text.Encoding.ASCII.GetBytes("FC03-PIECE"), 0, 10);
                Put(dst, r.Epoch, 4);
                Put(dst, Seq(r.Frame), 8);
                Put(dst, r.Part, 2);
                nonce = dst.ToArray();
            }
            return Slice(wire, 0, PieceHeaderBytes);
        }

        internal static byte[] DeriveKey(byte[] directionKey, byte[] digest, Sender sender, byte purpose)
        {
            if (digest?.Length != 32 || directionKey?.Length != 32 || !Nonzero(digest) || !Nonzero(directionKey)
                || (sender != Sender.Host && sender != Sender.Viewer) || (purpose != 1 && !(purpose == 2 && sender == Sender.Host))) return null;
            using (var extract = new HMACSHA256(digest))
            {
                var prk = extract.ComputeHash(directionKey);
                try
                {
                    using (var expand = new HMACSHA256(prk))
                        return expand.ComputeHash(new byte[] { 70, 67, 48, 51, (byte)sender, purpose, 1 });
                }
                finally { Array.Clear(prk, 0, prk.Length); }
            }
        }

        internal delegate bool Verify(Sender role, byte[] text, byte[] signature);
        internal enum Lane { Media, Probe, Picture, Control }
        internal static Lane Channel(Op code)
        {
            if (code >= Op.Stop && code <= Op.Ended) return Lane.Control;
            if (code == Op.Piece) return Lane.Picture;
            if (code == Op.Probe || code == Op.EchoProbe || code == Op.Hint) return Lane.Probe;
            return Lane.Media;
        }
        // Choose active, proposed, retiring or session scope from trusted local state.
        internal static Record DecodeScoped(byte[] wire, Sender from, Lane lane, byte[] digest,
            uint epoch, uint generation, uint mapping)
        {
            var r = Decode(wire, from);
            return r != null && Channel(r.Code) == lane && digest != null && r.Digest.SequenceEqual(digest) &&
                r.Epoch == epoch && r.Generation == generation && r.Mapping == mapping ? r : null;
        }
        internal static bool Cleared(byte[] barrier, byte[] clear, Verify verify)
        {
            var b = Decode(barrier, Sender.Host);
            if (b?.Code != Op.Barrier || verify == null) return false;
            var c = DecodeScoped(clear, Sender.Viewer, Lane.Media, b.Digest, b.Epoch, b.Generation, b.Mapping);
            return c?.Code == Op.Clear && c.NextEpoch == b.NextEpoch && c.Route == b.Route &&
                c.Highest.SequenceEqual(b.Highest) && verify(Sender.Viewer, Slice(clear, 0, clear.Length - 64), c.Signature);
        }

        internal const ulong ClockSkew = 2000;
        // First Stop starts the clock. Clean includes prior debt, settlement and no contradiction.
        internal static bool Confirmed(byte[] digest, byte[] stop, byte[] ended, long nowMs, long elapsedMs, bool clean, Verify verify)
        {
            if (!clean || nowMs <= 0 || elapsedMs < 0 || elapsedMs >= 3000 || digest?.Length != 32 || verify == null) return false;
            var s = Decode(stop, Sender.Authority);
            var e = Decode(ended, Sender.Authority);
            if (s?.Code != Op.Stop || e?.Code != Op.Ended || e.Reason != 1 ||
                !s.Digest.SequenceEqual(digest) || !e.Digest.SequenceEqual(digest) || !s.Challenge.SequenceEqual(e.Challenge) ||
                e.Ended < s.Started || e.Ended >= s.Deadline || (ulong)nowMs >= s.Deadline || e.Ended > (ulong)nowMs + ClockSkew) return false;
            bool Check(Sender role, byte[] b) => verify(role, Slice(b, 0, b.Length - 64), Slice(b, b.Length - 64, 64));
            return Check(Sender.Authority, stop) && Check(Sender.Authority, ended) &&
                Check(Sender.Host, Slice(e.Evidence, 0, ReceiptBytes)) &&
                Check(Sender.Viewer, Slice(e.Evidence, ReceiptBytes, ReceiptBytes));
        }
    }
}
