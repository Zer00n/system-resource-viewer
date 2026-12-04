using System.Buffers.Binary;
using System.Text;

namespace Srv.Core.Pe;

/// <summary>
/// Parses a VS_VERSIONINFO resource block: VS_VERSION_INFO → StringFileInfo → first string table
/// → name / value pairs. Each node is { wLength, wValueLength, wType, szKey, padding, Value, padding, Children }.
/// </summary>
public static class VersionInfoParser
{
    public static PeVersionInfo? Parse(ReadOnlySpan<byte> block)
    {
        if (!TryNode(block, 0, out var root) || root.Key != "VS_VERSION_INFO")
        {
            return null;
        }

        var strings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var child in Children(block, root))
        {
            if (child.Key != "StringFileInfo")
            {
                continue;
            }

            // Take the first string table (usually 040904b0); values in later tables are translations.
            foreach (var table in Children(block, child))
            {
                foreach (var s in Children(block, table))
                {
                    if (s.ValueLength > 0 && s.Type == 1)
                    {
                        var bytes = Math.Min(s.ValueLength * 2, s.End - s.ValueStart);
                        if (bytes > 0)
                        {
                            var value = Encoding.Unicode.GetString(block.Slice(s.ValueStart, bytes)).Split('\0')[0].Trim();
                            if (value.Length > 0)
                            {
                                strings.TryAdd(s.Key, value);
                            }
                        }
                    }
                }

                break;
            }
        }

        if (strings.Count == 0)
        {
            return new PeVersionInfo(null, null, null, null, null, null, null, null);
        }

        string? Get(string key) => strings.TryGetValue(key, out var v) ? v : null;
        return new PeVersionInfo(
            Get("CompanyName"),
            Get("FileDescription"),
            Get("FileVersion"),
            Get("InternalName"),
            Get("LegalCopyright"),
            Get("OriginalFilename"),
            Get("ProductName"),
            Get("ProductVersion"));
    }

    private readonly record struct Node(int Start, int End, int ValueLength, int Type, string Key, int ValueStart, int ChildrenStart);

    private static bool TryNode(ReadOnlySpan<byte> block, int start, out Node node)
    {
        node = default;
        if (start < 0 || start + 6 > block.Length)
        {
            return false;
        }

        int length = BinaryPrimitives.ReadUInt16LittleEndian(block[start..]);
        int valueLength = BinaryPrimitives.ReadUInt16LittleEndian(block[(start + 2)..]);
        int type = BinaryPrimitives.ReadUInt16LittleEndian(block[(start + 4)..]);
        if (length < 6)
        {
            return false;
        }

        var end = Math.Min(block.Length, start + length);

        // Key: UTF-16, null-terminated.
        var keyStart = start + 6;
        var p = keyStart;
        while (p + 1 < end && (block[p] != 0 || block[p + 1] != 0))
        {
            p += 2;
        }

        if (p + 1 >= end && p > keyStart)
        {
            // Key runs to the end of the node: tolerate, no value.
            node = new Node(start, end, 0, type, Encoding.Unicode.GetString(block[keyStart..p]), end, end);
            return true;
        }

        var key = Encoding.Unicode.GetString(block[keyStart..p]);
        var valueStart = Align(p + 2);

        // Binary values (wType 0) give wValueLength in bytes, text values (wType 1) in words.
        var valueBytes = type == 1 ? valueLength * 2 : valueLength;
        var childrenStart = Align(valueStart + valueBytes);
        node = new Node(start, end, valueLength, type, key, Math.Min(valueStart, end), Math.Min(childrenStart, end));
        return true;
    }

    private static IEnumerable<Node> Children(ReadOnlySpan<byte> block, Node parent)
    {
        var list = new List<Node>();
        var at = parent.ChildrenStart;
        for (var guard = 0; at + 6 <= parent.End && guard < 1024; guard++)
        {
            if (!TryNode(block, at, out var child))
            {
                break;
            }

            list.Add(child);
            var next = Align(child.End);
            if (next <= at)
            {
                break;
            }

            at = next;
        }

        return list;
    }

    private static int Align(int offset) => (offset + 3) & ~3;
}
