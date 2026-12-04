namespace Srv.Core.CommandLines;

/// <summary>Windows path helpers that behave the same on every OS (System.IO.Path does not on Linux).</summary>
public static class WinPath
{
    public static string TrimEnd(string path) =>
        path.Length > 3 || (path.Length == 3 && path[1] != ':') ? path.TrimEnd('\\') : path;

    public static string Combine(string dir, string name) => TrimEnd(dir) + "\\" + name.TrimStart('\\');

    /// <summary>"C:\…", "\\server\share\…".</summary>
    public static bool IsAbsolute(string path) =>
        (path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\') || IsUnc(path);

    public static bool IsUnc(string path) => path.StartsWith(@"\\", StringComparison.Ordinal);

    public static bool IsUrl(string text) =>
        text.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || text.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the text names a file in a folder (has a backslash or a drive) rather than a bare name.</summary>
    public static bool HasDirectory(string path) => path.Contains('\\') || path.Contains('/') || (path.Length >= 2 && path[1] == ':');

    public static string FileName(string path)
    {
        var i = path.LastIndexOfAny(['\\', '/']);
        return i < 0 ? path : path[(i + 1)..];
    }

    /// <summary>".exe" (lower case) or "" when the file name has no extension.</summary>
    public static string Extension(string path)
    {
        var name = FileName(path);
        var dot = name.LastIndexOf('.');
        if (dot <= 0 || dot == name.Length - 1)
        {
            return string.Empty;
        }

        var ext = name[dot..];
        return ext.Length <= 6 && ext.Skip(1).All(char.IsAsciiLetterOrDigit) ? ext.ToLowerInvariant() : string.Empty;
    }

    /// <summary>
    /// Kernel and registry spellings to a normal path: "\??\C:\x", "\\?\C:\x", "\SystemRoot\x",
    /// forward slashes, ".\" and "..\" segments.
    /// </summary>
    public static string Normalize(string path, string systemRoot)
    {
        var p = path.Trim().Replace('/', '\\');
        if (p.StartsWith(@"\??\", StringComparison.Ordinal) || p.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            p = p[4..];
            if (p.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase))
            {
                p = @"\\" + p[4..];
            }
        }

        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            p = Combine(systemRoot, p[12..]);
        }

        if (!p.Contains(@"\.", StringComparison.Ordinal))
        {
            return p;
        }

        var unc = IsUnc(p);
        var parts = (unc ? p[2..] : p).Split('\\');
        var stack = new List<string>();
        foreach (var part in parts)
        {
            if (part == ".")
            {
                continue;
            }

            if (part == ".." && stack.Count > (unc ? 2 : 1))
            {
                stack.RemoveAt(stack.Count - 1);
                continue;
            }

            if (part == "..")
            {
                continue;
            }

            stack.Add(part);
        }

        return (unc ? @"\\" : string.Empty) + string.Join('\\', stack);
    }
}
