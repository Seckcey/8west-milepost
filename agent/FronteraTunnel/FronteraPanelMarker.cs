using System;
using System.IO;
using System.Linq;
using System.Text;

namespace EightWest.FronteraLocal
{
    internal static class FronteraPanelMarker
    {
        private const uint Directory = 0x80000000;
        private static readonly byte[] Value = Encoding.ASCII.GetBytes("FRONTERA-TUNNEL-2 PANEL-ONLY 1");

        // Read the signed, already pinned file itself. Win32 resource lookup may consult
        // language sidecars when a caller asks for language zero.
        internal static bool Matches(Stream image) => Matches(image, Value);

        private static readonly byte[] StaffMedia = Encoding.ASCII.GetBytes("FRONTERA-TUNNEL-2 STAFF-MEDIA 1");
        internal static bool MatchesStaffMedia(Stream image) => Matches(image, StaffMedia);

        // The helper for the Windows screen that knows both of its parts, with the Stop panel of its own for the ordinary desktop.
        private static readonly byte[] ConsoleHelper = Encoding.ASCII.GetBytes("FRONTERA-CONSOLE-1 HELPER 1");
        internal static bool MatchesConsoleHelper(Stream image) => Matches(image, ConsoleHelper);
        private static readonly byte[] Position = Encoding.ASCII.GetBytes("FRONTERA-CONSOLE-1 POSITION 1");
        internal static bool SupportsPanelPosition(Stream image) => Matches(image, Position, 42003);

        private static bool Matches(Stream image, byte[] expected, uint resource = 42002)
        {
            try
            {
                using (var reader = new BinaryReader(image, Encoding.ASCII, leaveOpen: true))
                {
                    if (Read16(reader, 0) != 0x5a4d) return false;
                    long pe = Read32(reader, 60);
                    if (pe < 64 || Read32(reader, pe) != 0x00004550) return false;
                    var sections = Read16(reader, pe + 6);
                    var optionalSize = Read16(reader, pe + 20);
                    var optional = pe + 24;
                    if (sections == 0 || sections > 96 || optionalSize < 2) return false;
                    var magic = Read16(reader, optional);
                    var directories = magic == 0x20b ? 112 : magic == 0x10b ? 96 : 0;
                    if (directories == 0 || optionalSize < directories + 24
                        || Read32(reader, optional + directories - 4) <= 2) return false;
                    long resourceRva = Read32(reader, optional + directories + 16);
                    long resourceSize = Read32(reader, optional + directories + 20);
                    if (resourceRva == 0 || resourceSize < 16) return false;
                    var root = SectionOffset(reader, optional + optionalSize, sections, resourceRva, resourceSize);
                    if (root < 0 || !Find(reader, root, resourceSize, 0, 10, out var type) || (type & Directory) == 0
                        || !Find(reader, root, resourceSize, type & ~Directory, resource, out var name) || (name & Directory) == 0)
                        return false;
                    var languages = name & ~Directory;
                    if (languages > resourceSize - 24 || Read16(reader, root + languages + 12) != 0
                        || Read16(reader, root + languages + 14) != 1
                        || !Find(reader, root, resourceSize, languages, 0, out var entry) || (entry & Directory) != 0
                        || entry > resourceSize - 16) return false;
                    long valueRva = Read32(reader, root + entry);
                    if (Read32(reader, root + entry + 4) != expected.Length || Read32(reader, root + entry + 12) != 0
                        || valueRva < resourceRva || valueRva - resourceRva > resourceSize - expected.Length) return false;
                    reader.BaseStream.Position = root + valueRva - resourceRva;
                    return expected.SequenceEqual(reader.ReadBytes(expected.Length));
                }
            }
            catch (IOException) { return false; }
        }

        private static long SectionOffset(BinaryReader reader, long first, int count, long rva, long size)
        {
            long found = -1;
            for (int index = 0; index < count; index++)
            {
                var row = first + index * 40;
                long actual = Read32(reader, row + 12);
                long available = Math.Min(Read32(reader, row + 8), Read32(reader, row + 16));
                long start = Read32(reader, row + 20);
                var delta = rva - actual;
                if (delta < 0 || delta > available - size) continue;
                if (found >= 0 || start == 0 || start + delta > reader.BaseStream.Length - size) return -1;
                found = start + delta;
            }
            return found;
        }

        private static bool Find(BinaryReader reader, long root, long size, uint table, uint id, out uint entry)
        {
            entry = 0;
            if (table > size - 16) return false;
            var named = Read16(reader, root + table + 12);
            var numbered = Read16(reader, root + table + 14);
            var first = table + 16L + named * 8;
            if (first + numbered * 8 > size) return false;
            for (int index = 0; index < numbered; index++)
            {
                var row = root + first + index * 8;
                if (Read32(reader, row) != id) continue;
                if (entry != 0) return false;
                entry = Read32(reader, row + 4);
                if (entry == 0) return false;
            }
            return entry != 0;
        }

        private static ushort Read16(BinaryReader reader, long offset)
        { reader.BaseStream.Position = offset; return reader.ReadUInt16(); }

        private static uint Read32(BinaryReader reader, long offset)
        { reader.BaseStream.Position = offset; return reader.ReadUInt32(); }
    }
}
