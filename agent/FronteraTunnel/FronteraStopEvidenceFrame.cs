using System;
using System.Text;
using System.Linq;
using Wire = EightWest.Agent.FronteraTunnelWire;

namespace EightWest.Agent
{
    internal enum FronteraStopEvidenceKind { Manifest, Stop, Ended }

    internal sealed class FronteraStopEvidenceFrame
    {
        internal const int MaxFrameBytes = 4096;
        internal const int MaxEnvelopeBytes = 2048;

        internal readonly string Attempt, Run, BeginNonce;
        internal readonly FronteraStopEvidenceKind Kind;
        private readonly byte[] _envelope;

        private FronteraStopEvidenceFrame(string attempt, string run, string beginNonce,
            FronteraStopEvidenceKind kind, byte[] envelope)
        { Attempt = attempt; Run = run; BeginNonce = beginNonce; Kind = kind; _envelope = envelope; }

        // From the verified media peer, which sends the authority's own bytes. They are checked like any others.
        internal static FronteraStopEvidenceFrame FromPeer(string attempt, string run, string beginNonce, FronteraStopEvidenceKind kind, string envelope)
            => IsIdentity(attempt) && IsIdentity(run) && IsIdentity(beginNonce) && !string.IsNullOrEmpty(envelope) && envelope.Length <= MaxEnvelopeBytes
                && kind >= FronteraStopEvidenceKind.Manifest && kind <= FronteraStopEvidenceKind.Ended && envelope.All(c => c >= 0x20 && c <= 0x7e)
                ? new FronteraStopEvidenceFrame(attempt, run, beginNonce, kind, Encoding.ASCII.GetBytes(envelope)) : null;

        // The extra base64url layer is inside the evidence envelope. The
        // manifest and all non-FC03 evidence keep their existing encodings.
        internal static bool DirectWire(byte[] envelope, FronteraDirectContract.Op op, out byte[] wire)
        {
            wire = null;
            if (envelope == null || envelope.Length > MaxEnvelopeBytes || envelope.Any(b => b > 127)) return false;
            int n = envelope.Length * 6 / 8;
            if (!(op == FronteraDirectContract.Op.Stop ? n == 162 : op == FronteraDirectContract.Op.Ended && (n == 155 || n == 453))) return false;
            return Wire.TryBase64Url(Encoding.ASCII.GetString(envelope), n, out wire);
        }

        internal byte[] CopyEnvelope() => (byte[])_envelope.Clone();

        internal static bool TryDecode(byte[] frame, out FronteraStopEvidenceFrame value)
        {
            value = null;
            if (frame == null || frame.Length < 1 || frame.Length > MaxFrameBytes) return false;
            frame = (byte[])frame.Clone();
            if (frame[frame.Length - 1] != '\n') return false;
            for (int index = 0; index < frame.Length - 1; index++)
                if (frame[index] < 0x20 || frame[index] > 0x7e) return false;

            var fields = Encoding.ASCII.GetString(frame, 0, frame.Length - 1).Split(' ');
            if (fields.Length != 7 || fields[0] != "FRONTERA-MEDIA-2" || fields[1] != "EVIDENCE"
                || !IsIdentity(fields[2]) || !IsIdentity(fields[3]) || !IsIdentity(fields[4])) return false;

            FronteraStopEvidenceKind kind;
            switch (fields[5])
            {
                case "MANIFEST": kind = FronteraStopEvidenceKind.Manifest; break;
                case "STOP": kind = FronteraStopEvidenceKind.Stop; break;
                case "ENDED": kind = FronteraStopEvidenceKind.Ended; break;
                default: return false;
            }

            var length = fields[6].Length * 6 / 8;
            if (length < 1 || length > MaxEnvelopeBytes || fields[6].Length != (length * 8 + 5) / 6) return false;
            byte[] envelope;
            try
            {
                envelope = Convert.FromBase64String(fields[6].Replace('-', '+').Replace('_', '/')
                    + new string('=', (4 - fields[6].Length % 4) % 4));
            }
            catch (FormatException) { return false; }
            if (envelope.Length != length || Wire.Base64Url(envelope) != fields[6]) return false;
            value = new FronteraStopEvidenceFrame(fields[2], fields[3], fields[4], kind, envelope);
            return true;
        }

        internal static bool IsIdentity(string value)
        {
            if (value?.Length != 32) return false;
            bool nonzero = false;
            foreach (char digit in value)
            {
                if ((digit < '0' || digit > '9') && (digit < 'a' || digit > 'f')) return false;
                nonzero |= digit != '0';
            }
            return nonzero;
        }
    }
}
