namespace Srv.Core.CommandLines;

/// <summary>
/// Where and for whom a command line is resolved: the target user's environment variables, the
/// system folders and a file-existence check. Tests pass a fake file system; the collector passes
/// the real one with the environment of the user the item runs as.
/// </summary>
public sealed class ResolveContext
{
    private readonly Dictionary<string, string> _env;

    /// <param name="environment">Variables of the user the command runs as (USERPROFILE, APPDATA, PATH, …). Names are case-insensitive.</param>
    /// <param name="fileExists">Existence check for a full Windows path.</param>
    /// <param name="systemRoot">%SystemRoot%, default taken from <paramref name="environment"/> or C:\Windows.</param>
    public ResolveContext(IReadOnlyDictionary<string, string> environment, Func<string, bool> fileExists, string? systemRoot = null)
    {
        _env = new Dictionary<string, string>(environment, StringComparer.OrdinalIgnoreCase);
        FileExists = fileExists;
        SystemRoot = WinPath.TrimEnd(systemRoot ?? Lookup("SystemRoot") ?? Lookup("windir") ?? @"C:\Windows");
        _env.TryAdd("SystemRoot", SystemRoot);
        _env.TryAdd("windir", SystemRoot);

        // CreateProcess search order without an application directory or current directory, which a
        // persistence entry does not have: System32, System, Windows, then PATH.
        var search = new List<string> { SystemRoot + @"\System32", SystemRoot + @"\System", SystemRoot };
        if (Lookup("PATH") is { } path)
        {
            foreach (var part in path.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var expanded = Expand(part, out var complete);
                if (complete && WinPath.IsAbsolute(expanded) && !search.Contains(WinPath.TrimEnd(expanded), StringComparer.OrdinalIgnoreCase))
                {
                    search.Add(WinPath.TrimEnd(expanded));
                }
            }
        }

        SearchPaths = search;
    }

    public string SystemRoot { get; }

    public IReadOnlyList<string> SearchPaths { get; }

    public Func<string, bool> FileExists { get; }

    /// <summary>The current process's environment and the real file system.</summary>
    public static ResolveContext Current()
    {
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables())
        {
            if (e.Key is string k && e.Value is string v)
            {
                env[k] = v;
            }
        }

        return new ResolveContext(env, path =>
        {
            try
            {
                return System.IO.File.Exists(path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                return false;
            }
        });
    }

    private string? Lookup(string name) => _env.TryGetValue(name, out var v) && v.Length > 0 ? v : null;

    /// <summary>Expands %NAME% as the target user would see it. Unknown names are left as they are.</summary>
    public string Expand(string text, out bool complete)
    {
        complete = true;
        if (!text.Contains('%'))
        {
            return text;
        }

        var sb = new System.Text.StringBuilder(text.Length + 32);
        var i = 0;
        var allKnown = true;
        while (i < text.Length)
        {
            var start = text.IndexOf('%', i);
            if (start < 0)
            {
                sb.Append(text, i, text.Length - i);
                break;
            }

            var end = text.IndexOf('%', start + 1);
            if (end < 0)
            {
                sb.Append(text, i, text.Length - i);
                break;
            }

            sb.Append(text, i, start - i);
            var name = text[(start + 1)..end];
            if (name.Length > 0 && Lookup(name) is { } value)
            {
                sb.Append(value);
                i = end + 1;
            }
            else
            {
                // Not a variable we know: keep the first % and look again from the second one.
                if (name.Length > 0 && !name.Any(char.IsWhiteSpace))
                {
                    allKnown = false;
                }

                sb.Append('%');
                i = start + 1;
            }
        }

        complete = allKnown;
        return sb.ToString();
    }
}
