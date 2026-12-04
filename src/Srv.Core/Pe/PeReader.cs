using System.Buffers.Binary;
using System.Text;

namespace Srv.Core.Pe;

/// <summary>
/// Reads PE headers, sections, imports, the debug directory and the version resource from a file
/// or stream. Platform-independent, bounds-checked everywhere: a malformed or hostile file yields
/// <see cref="PeInfo.Problems"/> or null, never an exception or a huge allocation.
/// </summary>
public static class PeReader
{
    private const int MaxSections = 96;
    private const int MaxImportDlls = 256;
    private const int MaxImportFunctions = 20_000;
    private const int MaxResourceBytes = 1 << 20;
    private const long MaxEntropyBytesPerSection = 16L << 20;

    /// <summary>Reads <paramref name="path"/>. Null if it is not a PE file or cannot be opened.</summary>
    public static PeInfo? TryRead(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024);
            return TryRead(fs);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Reads a seekable stream from its start. Null if it is not a PE file.</summary>
    public static PeInfo? TryRead(Stream stream)
    {
        if (!stream.CanSeek || !stream.CanRead)
        {
            throw new ArgumentException("stream must be seekable and readable", nameof(stream));
        }

        var r = new RangeReader(stream);
        var dos = r.Read(0, 64);
        if (dos.Length < 64 || dos[0] != 'M' || dos[1] != 'Z')
        {
            return null;
        }

        var peOffset = BinaryPrimitives.ReadInt32LittleEndian(dos.AsSpan(0x3C));
        if (peOffset < 4 || peOffset > 16 * 1024 * 1024 || peOffset + 24 > r.Length)
        {
            return null;
        }

        var coff = r.Read(peOffset, 24);
        if (coff.Length < 24 || coff[0] != 'P' || coff[1] != 'E' || coff[2] != 0 || coff[3] != 0)
        {
            return null;
        }

        var problems = new List<string>();
        var machine = BinaryPrimitives.ReadUInt16LittleEndian(coff.AsSpan(4));
        int sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(coff.AsSpan(6));
        var timestamp = BinaryPrimitives.ReadUInt32LittleEndian(coff.AsSpan(8));
        int optSize = BinaryPrimitives.ReadUInt16LittleEndian(coff.AsSpan(20));
        var characteristics = BinaryPrimitives.ReadUInt16LittleEndian(coff.AsSpan(22));
        if (sectionCount > MaxSections)
        {
            problems.Add($"{sectionCount} sections, read the first {MaxSections}");
            sectionCount = MaxSections;
        }

        var optStart = peOffset + 24L;
        var opt = r.Read(optStart, optSize);
        if (opt.Length < 2)
        {
            return null;
        }

        var magic = BinaryPrimitives.ReadUInt16LittleEndian(opt);
        var is64 = magic == 0x20B;
        if (magic is not (0x10B or 0x20B))
        {
            problems.Add($"unknown optional header magic 0x{magic:x}");
        }

        uint U32(int at) => at + 4 <= opt.Length ? BinaryPrimitives.ReadUInt32LittleEndian(opt.AsSpan(at)) : 0;
        ushort U16(int at) => at + 2 <= opt.Length ? BinaryPrimitives.ReadUInt16LittleEndian(opt.AsSpan(at)) : (ushort)0;

        var entryPoint = U32(16);
        var sizeOfHeaders = U32(60);
        var subsystem = U16(68);
        var dirCountAt = is64 ? 108 : 92;
        var dirStart = is64 ? 112 : 96;
        var dirCount = (int)Math.Min(U32(dirCountAt), 16);
        (uint Rva, uint Size) Dir(int index) =>
            index < dirCount ? (U32(dirStart + (index * 8)), U32(dirStart + (index * 8) + 4)) : (0, 0);

        // Section table.
        var table = r.Read(optStart + optSize, sectionCount * 40);
        var raw = new List<RawSection>();
        for (var i = 0; (i * 40) + 40 <= table.Length && raw.Count < sectionCount; i++)
        {
            var s = table.AsSpan(i * 40, 40);
            var name = Encoding.ASCII.GetString(s[..8]).TrimEnd('\0');
            raw.Add(new RawSection(
                Clean(name),
                BinaryPrimitives.ReadUInt32LittleEndian(s[8..]),
                BinaryPrimitives.ReadUInt32LittleEndian(s[12..]),
                BinaryPrimitives.ReadUInt32LittleEndian(s[16..]),
                BinaryPrimitives.ReadUInt32LittleEndian(s[20..]),
                BinaryPrimitives.ReadUInt32LittleEndian(s[36..])));
        }

        if (raw.Count < sectionCount)
        {
            problems.Add("section table truncated");
        }

        var map = new RvaMap(raw, sizeOfHeaders, r.Length);
        var sections = new List<PeSection>();
        long endOfSections = sizeOfHeaders;
        foreach (var s in raw)
        {
            var available = Math.Max(0, Math.Min((long)s.RawSize, r.Length - s.RawPointer));
            if (s.RawSize > 0 && available < s.RawSize)
            {
                problems.Add($"section {s.Name} extends past the end of the file");
            }

            if (s.RawSize > 0)
            {
                endOfSections = Math.Max(endOfSections, Math.Min(r.Length, (long)s.RawPointer + s.RawSize));
            }

            sections.Add(new PeSection(
                s.Name,
                s.VirtualSize,
                s.RawSize,
                Math.Round(r.Entropy(s.RawPointer, Math.Min(available, MaxEntropyBytesPerSection)), 3),
                (s.Characteristics & 0x20000000) != 0,
                (s.Characteristics & 0x80000000) != 0));
        }

        string? entrySection = raw.FirstOrDefault(s => entryPoint >= s.VirtualAddress && entryPoint < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize))?.Name;

        var (dlls, functions) = Imports(r, map, Dir(1), is64, problems);
        var (reproducible, pdb) = Debug(r, map, Dir(6));
        var version = VersionResource(r, map, Dir(2));

        // The security directory holds a file offset, not an RVA.
        var (secOffset, secSize) = Dir(4);
        var hasSignature = secSize >= 8 && secOffset > 0 && (long)secOffset + secSize <= r.Length;
        var overlay = r.Length - endOfSections;
        if (hasSignature && secOffset >= endOfSections)
        {
            overlay -= secSize;
        }

        return new PeInfo(
            MachineName(machine),
            is64,
            (characteristics & 0x2000) != 0,
            subsystem == 1,
            subsystem,
            Dir(14).Rva != 0,
            timestamp,
            reproducible,
            reproducible || timestamp == 0 ? null : DateTime.UnixEpoch.AddSeconds(timestamp),
            entryPoint,
            entrySection,
            sections,
            dlls,
            functions,
            hasSignature,
            Math.Max(0, overlay),
            pdb,
            version,
            problems);
    }

    private static string MachineName(ushort machine) => machine switch
    {
        0x014C => "x86",
        0x8664 => "x64",
        0xAA64 => "arm64",
        0x01C4 => "arm",
        _ => "0x" + machine.ToString("x4", System.Globalization.CultureInfo.InvariantCulture),
    };

    private static string Clean(string s) => new(s.Select(c => char.IsControl(c) ? '?' : c).ToArray());

    private static (List<string> Dlls, int Functions) Imports(RangeReader r, RvaMap map, (uint Rva, uint Size) dir, bool is64, List<string> problems)
    {
        var dlls = new List<string>();
        var functions = 0;
        if (dir.Rva == 0 || map.ToOffset(dir.Rva) is not { } at)
        {
            return (dlls, functions);
        }

        var thunkSize = is64 ? 8 : 4;
        for (var i = 0; i < MaxImportDlls; i++)
        {
            var d = r.Read(at + (i * 20L), 20);
            if (d.Length < 20)
            {
                problems.Add("import table truncated");
                break;
            }

            var originalThunk = BinaryPrimitives.ReadUInt32LittleEndian(d);
            var nameRva = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(12));
            var firstThunk = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(16));
            if (originalThunk == 0 && nameRva == 0 && firstThunk == 0)
            {
                break;
            }

            if (map.ToOffset(nameRva) is { } nameAt)
            {
                dlls.Add(Clean(r.AsciiZ(nameAt, 256)));
            }

            var thunks = map.ToOffset(originalThunk != 0 ? originalThunk : firstThunk);
            if (thunks is null)
            {
                continue;
            }

            for (var t = 0; functions < MaxImportFunctions; t++)
            {
                var entry = r.Read(thunks.Value + ((long)t * thunkSize), thunkSize);
                if (entry.Length < thunkSize)
                {
                    break;
                }

                var value = is64 ? BinaryPrimitives.ReadUInt64LittleEndian(entry) : BinaryPrimitives.ReadUInt32LittleEndian(entry);
                if (value == 0)
                {
                    break;
                }

                functions++;
            }
        }

        return (dlls, functions);
    }

    private static (bool Reproducible, string? Pdb) Debug(RangeReader r, RvaMap map, (uint Rva, uint Size) dir)
    {
        if (dir.Rva == 0 || dir.Size < 28 || map.ToOffset(dir.Rva) is not { } at)
        {
            return (false, null);
        }

        var reproducible = false;
        string? pdb = null;
        var count = Math.Min(dir.Size / 28, 32);
        for (var i = 0; i < count; i++)
        {
            var e = r.Read(at + (i * 28L), 28);
            if (e.Length < 28)
            {
                break;
            }

            var type = BinaryPrimitives.ReadUInt32LittleEndian(e.AsSpan(12));
            var size = BinaryPrimitives.ReadUInt32LittleEndian(e.AsSpan(16));
            var pointer = BinaryPrimitives.ReadUInt32LittleEndian(e.AsSpan(24));
            if (type == 16)
            {
                reproducible = true;
            }
            else if (type == 2 && size >= 24 && size < 4096)
            {
                var cv = r.Read(pointer, (int)size);
                if (cv.Length >= 24 && cv[0] == 'R' && cv[1] == 'S' && cv[2] == 'D' && cv[3] == 'S')
                {
                    var end = Array.IndexOf(cv, (byte)0, 24);
                    pdb = Clean(Encoding.UTF8.GetString(cv, 24, (end < 0 ? cv.Length : end) - 24));
                }
            }
        }

        return (reproducible, string.IsNullOrEmpty(pdb) ? null : pdb);
    }

    private static PeVersionInfo? VersionResource(RangeReader r, RvaMap map, (uint Rva, uint Size) dir)
    {
        if (dir.Rva == 0 || map.ToOffset(dir.Rva) is not { } root)
        {
            return null;
        }

        // Type 16 (RT_VERSION) → first name → first language → data entry.
        var typeDir = FindEntry(r, root, root, id: 16);
        var nameDir = typeDir is { IsDirectory: true } ? FindEntry(r, root, typeDir.Value.Offset, id: null) : null;
        var langEntry = nameDir is { IsDirectory: true } ? FindEntry(r, root, nameDir.Value.Offset, id: null) : null;
        if (langEntry is not { IsDirectory: false } leaf)
        {
            return null;
        }

        var data = r.Read(leaf.Offset, 16);
        if (data.Length < 16)
        {
            return null;
        }

        var dataRva = BinaryPrimitives.ReadUInt32LittleEndian(data);
        var dataSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4));
        if (dataSize < 6 || dataSize > MaxResourceBytes || map.ToOffset(dataRva) is not { } dataAt)
        {
            return null;
        }

        var block = r.Read(dataAt, (int)dataSize);
        return VersionInfoParser.Parse(block);
    }

    private readonly record struct ResourceEntry(bool IsDirectory, long Offset);

    /// <summary>Entry of the resource directory at <paramref name="dirOffset"/> with integer id <paramref name="id"/>, or its first entry when id is null.</summary>
    private static ResourceEntry? FindEntry(RangeReader r, long root, long dirOffset, int? id)
    {
        var header = r.Read(dirOffset, 16);
        if (header.Length < 16)
        {
            return null;
        }

        int named = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(12));
        int ids = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(14));
        var total = Math.Min(named + ids, 512);
        for (var i = 0; i < total; i++)
        {
            var e = r.Read(dirOffset + 16 + (i * 8L), 8);
            if (e.Length < 8)
            {
                return null;
            }

            var nameField = BinaryPrimitives.ReadUInt32LittleEndian(e);
            var target = BinaryPrimitives.ReadUInt32LittleEndian(e.AsSpan(4));
            var isNamed = (nameField & 0x80000000) != 0;
            if (id is null || (!isNamed && nameField == id))
            {
                var offset = root + (target & 0x7FFFFFFF);
                return offset < r.Length ? new ResourceEntry((target & 0x80000000) != 0, offset) : null;
            }
        }

        return null;
    }

    private sealed record RawSection(string Name, uint VirtualSize, uint VirtualAddress, uint RawSize, uint RawPointer, uint Characteristics);

    private sealed class RvaMap(IReadOnlyList<RawSection> sections, uint sizeOfHeaders, long fileLength)
    {
        public long? ToOffset(uint rva)
        {
            if (rva == 0)
            {
                return null;
            }

            if (rva < sizeOfHeaders)
            {
                return rva < fileLength ? rva : null;
            }

            foreach (var s in sections)
            {
                var span = Math.Max(s.VirtualSize, s.RawSize);
                if (rva >= s.VirtualAddress && rva < (long)s.VirtualAddress + span)
                {
                    var delta = rva - s.VirtualAddress;
                    if (delta >= s.RawSize)
                    {
                        return null; // zero-filled, not in the file
                    }

                    var offset = (long)s.RawPointer + delta;
                    return offset < fileLength ? offset : null;
                }
            }

            return null;
        }
    }

    private sealed class RangeReader(Stream stream)
    {
        public long Length { get; } = stream.Length;

        public byte[] Read(long offset, int count)
        {
            if (offset < 0 || count <= 0 || offset >= Length)
            {
                return [];
            }

            var n = (int)Math.Min(count, Length - offset);
            var buffer = new byte[n];
            stream.Position = offset;
            var read = 0;
            while (read < n)
            {
                var got = stream.Read(buffer, read, n - read);
                if (got == 0)
                {
                    break;
                }

                read += got;
            }

            return read == n ? buffer : buffer[..read];
        }

        public string AsciiZ(long offset, int max)
        {
            var b = Read(offset, max);
            var end = Array.IndexOf(b, (byte)0);
            return Encoding.ASCII.GetString(b, 0, end < 0 ? b.Length : end);
        }

        public double Entropy(long offset, long count)
        {
            if (count <= 0 || offset >= Length)
            {
                return 0;
            }

            Span<long> freq = stackalloc long[256];
            var buffer = new byte[64 * 1024];
            stream.Position = offset;
            long total = 0;
            while (total < count)
            {
                var got = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, count - total));
                if (got == 0)
                {
                    break;
                }

                for (var i = 0; i < got; i++)
                {
                    freq[buffer[i]]++;
                }

                total += got;
            }

            if (total == 0)
            {
                return 0;
            }

            double h = 0;
            foreach (var f in freq)
            {
                if (f > 0)
                {
                    var p = (double)f / total;
                    h -= p * Math.Log2(p);
                }
            }

            return h;
        }
    }
}
