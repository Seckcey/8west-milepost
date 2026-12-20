using System;
using System.IO;
using System.Linq;
using System.Text;

namespace EightWest.Agent
{
    // How the private records between our own processes are put into bytes: network order, no padding, nothing left over.
    // Writing and reading walk over the same fields in the same order, so neither can drift from the other.
    internal sealed class FronteraRecordFields
    {
        private readonly MemoryStream _to;
        private readonly byte[] _from;
        private int _at;

        internal FronteraRecordFields(MemoryStream to) { _to = to; }
        internal FronteraRecordFields(byte[] from, int at) { _from = from; _at = at; }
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
        internal bool U16(ref ushort value)
        {
            ulong wide = value;
            if (!Number(ref wide, 2)) return false;
            value = (ushort)wide;
            return true;
        }
        internal bool I32(ref int value)
        {
            var number = unchecked((uint)value);
            if (!U32(ref number)) return false;
            value = unchecked((int)number);
            return true;
        }
        // As Windows has it, in UTF-16.
        internal bool Wide(ref string value, int limit)
        {
            ulong size = 0;
            if (_to != null)
            {
                if (string.IsNullOrEmpty(value) || value.Length > limit) return false;
                size = (ulong)value.Length;
                Number(ref size, 2);
                foreach (var letter in value) { ulong unit = letter; Number(ref unit, 2); }
                return true;
            }
            if (!Number(ref size, 2) || size == 0 || size > (ulong)limit || _from.Length - _at < (int)size * 2) return false;
            var letters = new char[(int)size];
            for (var index = 0; index < letters.Length; index++) { ulong unit = 0; Number(ref unit, 2); letters[index] = (char)unit; }
            value = new string(letters);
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
        // The same, or null. Null is as many zeros, and nothing else is.
        internal bool RawOrNone(ref byte[] value, int bytes)
        {
            if (_to != null && value == null) { _to.Write(new byte[bytes], 0, bytes); return true; }
            if (_to != null) return Raw(ref value, bytes);
            if (_from.Length - _at < bytes) return false;
            if (!Raw(ref value, bytes)) value = null;
            return true;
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
        // One line in ASCII, with spaces, or nothing at all.
        internal bool Line(ref string value, int limit)
        {
            ulong size = 0;
            if (_to != null)
            {
                value = value ?? "";
                if (value.Length > limit || !OneLine(value)) return false;
                size = (ulong)value.Length;
                Number(ref size, 2);
                var bytes = Encoding.ASCII.GetBytes(value);
                _to.Write(bytes, 0, bytes.Length);
                return true;
            }
            if (!Number(ref size, 2) || size > (ulong)limit || _from.Length - _at < (int)size) return false;
            value = new string(_from.Skip(_at).Take((int)size).Select(letter => (char)letter).ToArray());
            _at += (int)size;
            return OneLine(value);
        }
        private static bool Printable(string text) => text.All(letter => letter > 0x20 && letter < 0x7F);
        private static bool OneLine(string text) => text.All(letter => letter >= 0x20 && letter < 0x7F);

    }
}
