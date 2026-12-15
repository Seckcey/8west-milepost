using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.FronteraLocal
{
    internal static class FronteraCompanionProtocol
    {
        internal const string AvailabilityPipe = @"\\.\pipe\8WestIT.Frontera.Availability.v2";
        internal const string ForegroundPipe = @"\\.\pipe\8WestIT.Frontera.Foreground.v2.";
        internal const string LaunchArgument = "--frontera-tunnel-v2";
        internal const string Availability = "FRONTERA-AVAILABILITY-2";
        internal const string Panel = "FRONTERA-PANEL-2";
        internal const int Startup = 5000, Pulse = 3000, Freshness = 6000;
        // The longest line is channel + PRESENT + three 32-digit fields, including spaces and LF.
        internal const int MaxFrame = 131;

        internal static bool IsNonce(string value)
        {
            if (value == null || value.Length != 32) return false;
            bool nonzero = false;
            foreach (char digit in value)
            {
                if ((digit < '0' || digit > '9') && (digit < 'a' || digit > 'f')) return false;
                nonzero |= digit != '0';
            }
            return nonzero;
        }

        internal static string NewNonce()
        {
            using (var random = RandomNumberGenerator.Create())
            {
                var bytes = new byte[16];
                random.GetNonZeroBytes(bytes);
                return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
            }
        }

        internal static string Check(string nonce) => Availability + " CHECK " + nonce;
        internal static string Ready(string nonce) => Availability + " READY " + nonce;
        internal static string Present(string nonce, string attempt, string rendezvous)
            => Availability + " PRESENT " + nonce + " " + attempt + " " + rendezvous;
        internal static string Spawned(string nonce, uint pid)
            => Availability + " SPAWNED " + nonce + " " + pid.ToString(CultureInfo.InvariantCulture);
        internal static string Visible(string attempt, string rendezvous) => Panel + " VISIBLE " + attempt + " " + rendezvous;

        internal static bool TryReadRequest(string line, out string nonce, out string attempt, out string rendezvous)
        {
            nonce = attempt = rendezvous = null;
            if (line == null) return false;
            var parts = line.Split(' ');
            if ((parts.Length != 3 && parts.Length != 5) || parts[0] != Availability || !IsNonce(parts[2])) return false;
            if (parts.Length == 3 && parts[1] == "CHECK") { nonce = parts[2]; return true; }
            if (parts.Length != 5 || parts[1] != "PRESENT" || !IsNonce(parts[3]) || !IsNonce(parts[4])
                || parts[2] == parts[3] || parts[2] == parts[4] || parts[3] == parts[4]) return false;
            nonce = parts[2];
            attempt = parts[3];
            rendezvous = parts[4];
            return true;
        }

        internal static bool TryReadSpawned(string line, string nonce, out uint process)
        {
            process = 0;
            if (line == null) return false;
            var parts = line.Split(' ');
            return parts.Length == 4 && parts[0] == Availability && parts[1] == "SPAWNED" && parts[2] == nonce
                && IsNonce(nonce) && uint.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out process)
                && process != 0 && parts[3] == process.ToString(CultureInfo.InvariantCulture);
        }

        internal static Task WriteLine(Stream pipe, string line, CancellationToken cancellation)
        {
            var bytes = Encoding.ASCII.GetBytes(line + "\n");
            return pipe.WriteAsync(bytes, 0, bytes.Length, cancellation);
        }
    }

    // One instance owns all reads from an IPC connection. Retain bytes after LF so adjacent
    // frames, including a STOP following a reply, are consumed independently.
    internal sealed class FronteraPipeReader
    {
        private readonly Stream _pipe;
        private readonly byte[] _block = new byte[4096];
        private int _next, _end;

        internal FronteraPipeReader(Stream pipe) { _pipe = pipe; }

        internal async Task<byte[]> ReadAsync(int maximum, CancellationToken cancellation)
        {
            var frame = new byte[maximum];
            for (int size = 0; size < maximum; size++)
            {
                if (_next == _end)
                {
                    _end = await _pipe.ReadAsync(_block, 0, _block.Length, cancellation).ConfigureAwait(false);
                    _next = 0;
                    if (_end == 0)
                    {
                        if (size == 0) return null;
                        throw new InvalidDataException("Partial Frontera frame.");
                    }
                }
                var value = _block[_next++];
                frame[size] = value;
                if (value == '\n')
                {
                    Array.Resize(ref frame, size + 1);
                    return frame;
                }
                if (value < 0x20 || value > 0x7e) throw new InvalidDataException("Invalid Frontera frame.");
            }
            throw new InvalidDataException("Oversized Frontera frame.");
        }

        internal async Task<string> ReadLineAsync(CancellationToken cancellation)
        {
            var frame = await ReadAsync(FronteraCompanionProtocol.MaxFrame, cancellation).ConfigureAwait(false);
            return frame == null ? null : Encoding.ASCII.GetString(frame, 0, frame.Length - 1);
        }
    }
}
