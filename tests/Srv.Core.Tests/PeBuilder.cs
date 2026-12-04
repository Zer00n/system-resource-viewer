using System.Buffers.Binary;
using System.Text;

namespace Srv.Core.Tests;

/// <summary>Builds small PE32+ files in memory for the PE reader tests. Nothing here is executable.</summary>
internal sealed class PeBuilder
{
    private const int FileAlign = 0x200;
    private const int SectionAlign = 0x1000;
    private const int HeadersSize = 0x400;
    private const int PeOffset = 0x80;

    private readonly List<(string Name, Func<uint, byte[]> Content, uint Characteristics)> _sections = [];
    private int _importDir = -1;
    private int _debugDir = -1;
    private int _resourceDir = -1;

    public ushort Machine { get; init; } = 0x8664;

    public uint Timestamp { get; init; } = 0x5F000000;

    public bool Dll { get; init; }

    public ushort Subsystem { get; init; } = 2;

    public bool DotNet { get; init; }

    public byte[] Overlay { get; init; } = [];

    public int SignatureBytes { get; init; }

    public uint EntryPoint { get; init; } = SectionAlign;

    public const uint Code = 0x60000020; // code, execute, read
    public const uint Data = 0x40000040; // initialized data, read
    public const uint ReadWriteExecute = 0xE0000020;

    public PeBuilder Section(string name, byte[] content, uint characteristics = Code)
    {
        _sections.Add((name, _ => content, characteristics));
        return this;
    }

    public PeBuilder Imports(params (string Dll, string[] Functions)[] imports)
    {
        _importDir = _sections.Count;
        _sections.Add((".idata", va => BuildImports(va, imports), Data));
        return this;
    }

    public PeBuilder Debug(bool repro, string? pdb)
    {
        _debugDir = _sections.Count;
        _sections.Add((".rdata", va => BuildDebug(va, repro, pdb), Data));
        return this;
    }

    public PeBuilder Version(params (string Key, string Value)[] strings)
    {
        _resourceDir = _sections.Count;
        _sections.Add((".rsrc", va => BuildResources(va, strings), Data));
        return this;
    }

    private static uint Va(int index) => (uint)(SectionAlign * (index + 1));

    private static int AlignUp(int n, int a) => (n + a - 1) / a * a;

    public byte[] Build()
    {
        var contents = _sections.Select((s, i) => s.Content(Va(i))).ToList();
        var rawPointers = new List<int>();
        var at = HeadersSize;
        foreach (var c in contents)
        {
            rawPointers.Add(at);
            at += AlignUp(Math.Max(c.Length, 1), FileAlign);
        }

        var endOfSections = at;
        var total = endOfSections + Overlay.Length + SignatureBytes;
        var file = new byte[total];
        var span = file.AsSpan();

        span[0] = (byte)'M';
        span[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(span[0x3C..], PeOffset);
        Encoding.ASCII.GetBytes("PE\0\0").CopyTo(span[PeOffset..]);

        var coff = span[(PeOffset + 4)..];
        BinaryPrimitives.WriteUInt16LittleEndian(coff, Machine);
        BinaryPrimitives.WriteUInt16LittleEndian(coff[2..], (ushort)_sections.Count);
        BinaryPrimitives.WriteUInt32LittleEndian(coff[4..], Timestamp);
        BinaryPrimitives.WriteUInt16LittleEndian(coff[16..], 240);
        BinaryPrimitives.WriteUInt16LittleEndian(coff[18..], (ushort)(0x0022 | (Dll ? 0x2000 : 0)));

        var opt = span[(PeOffset + 24)..];
        BinaryPrimitives.WriteUInt16LittleEndian(opt, 0x20B);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[16..], EntryPoint);
        BinaryPrimitives.WriteUInt64LittleEndian(opt[24..], 0x140000000);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[32..], SectionAlign);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[36..], FileAlign);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[56..], Va(_sections.Count));
        BinaryPrimitives.WriteUInt32LittleEndian(opt[60..], HeadersSize);
        BinaryPrimitives.WriteUInt16LittleEndian(opt[68..], Subsystem);
        BinaryPrimitives.WriteUInt32LittleEndian(opt[108..], 16);

        void SetDir(int index, uint rva, uint size)
        {
            var at = PeOffset + 24 + 112 + (index * 8);
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(at), rva);
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(at + 4), size);
        }

        if (_importDir >= 0)
        {
            SetDir(1, Va(_importDir), 40);
        }

        if (_resourceDir >= 0)
        {
            SetDir(2, Va(_resourceDir), (uint)contents[_resourceDir].Length);
        }

        if (_debugDir >= 0)
        {
            var entries = BinaryPrimitives.ReadInt32LittleEndian(contents[_debugDir]);
            SetDir(6, Va(_debugDir) + 4, (uint)(entries * 28));
            FixDebugPointers(contents[_debugDir], rawPointers[_debugDir], Va(_debugDir));
        }

        if (DotNet)
        {
            SetDir(14, Va(0), 72);
        }

        if (SignatureBytes > 0)
        {
            SetDir(4, (uint)(endOfSections + Overlay.Length), (uint)SignatureBytes);
        }

        var table = PeOffset + 24 + 240;
        for (var i = 0; i < _sections.Count; i++)
        {
            var s = span[(table + (i * 40))..];
            Encoding.ASCII.GetBytes(_sections[i].Name.PadRight(8, '\0')[..8]).CopyTo(s);
            BinaryPrimitives.WriteUInt32LittleEndian(s[8..], (uint)Math.Max(contents[i].Length, 1));
            BinaryPrimitives.WriteUInt32LittleEndian(s[12..], Va(i));
            BinaryPrimitives.WriteUInt32LittleEndian(s[16..], (uint)AlignUp(Math.Max(contents[i].Length, 1), FileAlign));
            BinaryPrimitives.WriteUInt32LittleEndian(s[20..], (uint)rawPointers[i]);
            BinaryPrimitives.WriteUInt32LittleEndian(s[36..], _sections[i].Characteristics);
            contents[i].CopyTo(span[rawPointers[i]..]);
        }

        Overlay.CopyTo(span[endOfSections..]);
        return file;
    }

    private static byte[] BuildImports(uint va, (string Dll, string[] Functions)[] imports)
    {
        var buf = new byte[4096];
        var span = buf.AsSpan();
        var at = (imports.Length + 1) * 20;
        for (var i = 0; i < imports.Length; i++)
        {
            var (dll, functions) = imports[i];
            var thunks = at;
            at += (functions.Length + 1) * 8;
            var name = at;
            Encoding.ASCII.GetBytes(dll + "\0").CopyTo(span[name..]);
            at += dll.Length + 2;
            for (var f = 0; f < functions.Length; f++)
            {
                var hint = at;
                Encoding.ASCII.GetBytes("\0\0" + functions[f] + "\0").CopyTo(span[hint..]);
                at += functions[f].Length + 4;
                BinaryPrimitives.WriteUInt64LittleEndian(span[(thunks + (f * 8))..], va + (uint)hint);
            }

            var d = span[(i * 20)..];
            BinaryPrimitives.WriteUInt32LittleEndian(d, va + (uint)thunks);
            BinaryPrimitives.WriteUInt32LittleEndian(d[12..], va + (uint)name);
            BinaryPrimitives.WriteUInt32LittleEndian(d[16..], va + (uint)thunks);
        }

        return buf[..AlignUp(at, 8)];
    }

    // Layout: [int count][entries × 28][RSDS blob]. File pointers are fixed once the raw offset is known.
    private static byte[] BuildDebug(uint va, bool repro, string? pdb)
    {
        var entries = (repro ? 1 : 0) + (pdb is null ? 0 : 1);
        var cv = pdb is null ? [] : Encoding.ASCII.GetBytes("RSDS").Concat(new byte[20]).Concat(Encoding.UTF8.GetBytes(pdb + "\0")).ToArray();
        var buf = new byte[4 + (entries * 28) + cv.Length];
        var span = buf.AsSpan();
        BinaryPrimitives.WriteInt32LittleEndian(span, entries);
        var e = 0;
        if (repro)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(span[(4 + 12)..], 16);
            e++;
        }

        if (pdb is not null)
        {
            var entry = span[(4 + (e * 28))..];
            BinaryPrimitives.WriteUInt32LittleEndian(entry[12..], 2);
            BinaryPrimitives.WriteUInt32LittleEndian(entry[16..], (uint)cv.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(entry[20..], va + 4 + (uint)(entries * 28));
            BinaryPrimitives.WriteUInt32LittleEndian(entry[24..], (uint)(4 + (entries * 28))); // relative, fixed later
            cv.CopyTo(span[(4 + (entries * 28))..]);
        }

        return buf;
    }

    private static void FixDebugPointers(byte[] content, int rawPointer, uint va)
    {
        var entries = BinaryPrimitives.ReadInt32LittleEndian(content);
        for (var i = 0; i < entries; i++)
        {
            var entry = content.AsSpan(4 + (i * 28));
            if (BinaryPrimitives.ReadUInt32LittleEndian(entry[12..]) == 2)
            {
                var relative = BinaryPrimitives.ReadUInt32LittleEndian(entry[24..]);
                BinaryPrimitives.WriteUInt32LittleEndian(entry[24..], (uint)rawPointer + relative);
            }
        }
    }

    private static byte[] BuildResources(uint va, (string Key, string Value)[] strings)
    {
        var block = VersionBlock(strings);
        var buf = new byte[0x60 + block.Length];
        var span = buf.AsSpan();
        void Dir(int at, uint id, uint target)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(at + 14), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(at + 16), id);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(at + 20), target);
        }

        Dir(0x00, 16, 0x80000000 | 0x18);
        Dir(0x18, 1, 0x80000000 | 0x30);
        Dir(0x30, 0x409, 0x48);
        BinaryPrimitives.WriteUInt32LittleEndian(span[0x48..], va + 0x60);
        BinaryPrimitives.WriteUInt32LittleEndian(span[0x4C..], (uint)block.Length);
        block.CopyTo(span[0x60..]);
        return buf;
    }

    public static byte[] VersionBlock(params (string Key, string Value)[] strings)
    {
        var fixedInfo = new byte[52];
        BinaryPrimitives.WriteUInt32LittleEndian(fixedInfo, 0xFEEF04BD);
        var stringNodes = strings.Select(s => Node(s.Key, Encoding.Unicode.GetBytes(s.Value + "\0"), (ushort)(s.Value.Length + 1), 1, [])).ToArray();
        var table = Node("040904b0", [], 0, 1, stringNodes);
        var sfi = Node("StringFileInfo", [], 0, 1, [table]);
        return Node("VS_VERSION_INFO", fixedInfo, 52, 0, [sfi]);
    }

    private static byte[] Node(string key, byte[] value, ushort valueLength, ushort type, byte[][] children)
    {
        var ms = new List<byte>(new byte[6]);
        ms.AddRange(Encoding.Unicode.GetBytes(key + "\0"));
        while (ms.Count % 4 != 0)
        {
            ms.Add(0);
        }

        ms.AddRange(value);
        foreach (var child in children)
        {
            while (ms.Count % 4 != 0)
            {
                ms.Add(0);
            }

            ms.AddRange(child);
        }

        var bytes = ms.ToArray();
        BinaryPrimitives.WriteUInt16LittleEndian(bytes, (ushort)bytes.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(2), valueLength);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(4), type);
        return bytes;
    }
}
