using System.Globalization;
using System.Xml.Linq;

namespace Srv.Core.Watch;

/// <summary>A change seen by a targeted watcher, before it is stored as a watch event.</summary>
/// <param name="Area">registry, file, service, task, msi, defender.</param>
/// <param name="Operation">add, set, delete, create, rename, install, uninstall, register, update, config, detect, action.</param>
/// <param name="Target">The key\value, file path, service name, task path, product or threat.</param>
/// <param name="Detail">New value, image path, account and so on; untrusted text from the system.</param>
public sealed record WatchChange(DateTime TimeUtc, string Area, string Operation, string Target, string? Image, string? Detail);

/// <summary>One System-log style source read incrementally: a channel and the event IDs wanted from it.</summary>
public sealed record LogSource(string Channel, string? Provider, IReadOnlyList<int> EventIds)
{
    /// <summary>Task book §4.6: new services, scheduled tasks, MSI installs, Defender configuration and detections.</summary>
    public static readonly IReadOnlyList<LogSource> Default =
    [
        new("System", "Service Control Manager", [7045]),
        new("Microsoft-Windows-TaskScheduler/Operational", null, [106, 140, 141]),
        new("Application", "MsiInstaller", [1033, 1034, 11707, 11724]),
        new("Microsoft-Windows-Windows Defender/Operational", null, [5007, 1116, 1117]),
    ];

    /// <summary>XPath for records after <paramref name="afterRecordId"/>, or (first read) not older than <paramref name="maxAge"/>.</summary>
    public string Query(long afterRecordId, TimeSpan? maxAge)
    {
        var ids = string.Join(" or ", EventIds.Select(i => "EventID=" + i.ToString(CultureInfo.InvariantCulture)));
        var parts = new List<string> { "(" + ids + ")" };
        if (Provider is not null)
        {
            parts.Add($"Provider[@Name='{Provider}']");
        }

        if (afterRecordId > 0)
        {
            parts.Add("EventRecordID > " + afterRecordId.ToString(CultureInfo.InvariantCulture));
        }
        else if (maxAge is { } age)
        {
            parts.Add("TimeCreated[timediff(@SystemTime) <= " + ((long)age.TotalMilliseconds).ToString(CultureInfo.InvariantCulture) + "]");
        }

        return "*[System[" + string.Join(" and ", parts) + "]]";
    }
}

/// <summary>Turns event-log records of the <see cref="LogSource.Default"/> sources into watch changes.</summary>
public static class LogEventMapper
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    /// <summary>Record ID, and the change (null for an event of no interest or unreadable XML).</summary>
    public static (long RecordId, WatchChange? Change) Parse(string xml)
    {
        XElement? root;
        try
        {
            root = XDocument.Parse(xml).Root;
        }
        catch (System.Xml.XmlException)
        {
            return (0, null);
        }

        var system = root?.Element(Ns + "System");
        if (root is null || system is null)
        {
            return (0, null);
        }

        _ = long.TryParse(system.Element(Ns + "EventRecordID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var recordId);
        _ = int.TryParse(system.Element(Ns + "EventID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id);
        var provider = system.Element(Ns + "Provider")?.Attribute("Name")?.Value ?? string.Empty;
        var time = DateTime.TryParse(system.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value, CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t) ? t : DateTime.UtcNow;

        // Named <Data Name="..."> in EventData, or unnamed <Data> in order (MsiInstaller).
        var data = root.Element(Ns + "EventData")?.Elements(Ns + "Data").ToList() ?? [];
        var named = data.Where(d => d.Attribute("Name") is not null)
            .GroupBy(d => d.Attribute("Name")!.Value, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => Clean(g.First().Value), StringComparer.OrdinalIgnoreCase);
        var ordered = data.Select(d => Clean(d.Value)).ToList();
        string? N(string name) => named.TryGetValue(name, out var v) ? v : null;
        string? Join(params string?[] parts) => parts.Any(p => p is not null) ? string.Join(" | ", parts.Where(p => p is not null)) : null;

        WatchChange? change = (provider, id) switch
        {
            ("Service Control Manager", 7045) when N("ServiceName") is { } name =>
                new(time, "service", "install", name, N("ImagePath"), Join(N("ServiceType"), N("StartType"), N("AccountName"))),
            (_, 106) when provider.Contains("TaskScheduler", StringComparison.OrdinalIgnoreCase) && N("TaskName") is { } task =>
                new(time, "task", "register", task, null, N("UserContext")),
            (_, 140) when provider.Contains("TaskScheduler", StringComparison.OrdinalIgnoreCase) && N("TaskName") is { } task =>
                new(time, "task", "update", task, null, N("UserName")),
            (_, 141) when provider.Contains("TaskScheduler", StringComparison.OrdinalIgnoreCase) && N("TaskName") is { } task =>
                new(time, "task", "delete", task, null, N("UserName")),
            ("MsiInstaller", 1033 or 11707) when ordered.Count > 0 && ordered[0] is { } product =>
                new(time, "msi", "install", Product(product), null, Join([.. ordered.Skip(1)])),
            ("MsiInstaller", 1034 or 11724) when ordered.Count > 0 && ordered[0] is { } product =>
                new(time, "msi", "uninstall", Product(product), null, Join([.. ordered.Skip(1)])),
            (_, 5007) when provider.Contains("Defender", StringComparison.OrdinalIgnoreCase) =>
                new(time, "defender", "config", N("New Value") ?? N("Old Value") ?? "(unknown setting)", null, N("Old Value") is { } old ? "was: " + old : null),
            (_, 1116) when provider.Contains("Defender", StringComparison.OrdinalIgnoreCase) =>
                new(time, "defender", "detect", N("Threat Name") ?? "(unknown threat)", N("Process Name"), Join(N("Path"), N("Severity Name"), N("Detection User"))),
            (_, 1117) when provider.Contains("Defender", StringComparison.OrdinalIgnoreCase) =>
                new(time, "defender", "action", N("Threat Name") ?? "(unknown threat)", N("Process Name"), Join(N("Action Name"), N("Path"))),
            _ => null,
        };

        return (recordId, change);
    }

    private static string? Clean(string value)
    {
        var v = value.Trim();
        return v.Length == 0 || v == "-" || v == "%%" ? null : v.Length > 2000 ? v[..2000] : v;
    }

    /// <summary>"Product: Foo -- Installation completed successfully." → "Foo"; other text unchanged.</summary>
    private static string Product(string text)
    {
        const string Prefix = "Product: ";
        if (!text.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            return text;
        }

        var end = text.IndexOf(" -- ", StringComparison.Ordinal);
        return end > Prefix.Length ? text[Prefix.Length..end] : text[Prefix.Length..];
    }
}

/// <summary>Compares two readings of watched registry values: value path → data as text.</summary>
public static class RegistryDiff
{
    public static IReadOnlyList<WatchChange> Compare(IReadOnlyDictionary<string, string> before, IReadOnlyDictionary<string, string> after, DateTime timeUtc)
    {
        var changes = new List<WatchChange>();
        foreach (var (path, value) in after)
        {
            if (!before.TryGetValue(path, out var old))
            {
                changes.Add(new WatchChange(timeUtc, "registry", "add", path, null, value));
            }
            else if (!string.Equals(old, value, StringComparison.Ordinal))
            {
                changes.Add(new WatchChange(timeUtc, "registry", "set", path, null, value + " (was: " + old + ")"));
            }
        }

        foreach (var (path, old) in before)
        {
            if (!after.ContainsKey(path))
            {
                changes.Add(new WatchChange(timeUtc, "registry", "delete", path, null, "was: " + old));
            }
        }

        return changes;
    }
}

/// <summary>Which new files under the watched folders are worth a record (task book §4.5).</summary>
public static class FileWatchRules
{
    /// <summary>Executable and script types: exe, dll, sys, scr, ps1, vbs, js, hta, bat, cmd, lnk.</summary>
    public static readonly IReadOnlySet<string> Extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd", ".lnk",
    };

    /// <summary>
    /// True for a new executable under a watched place, and for anything in a startup folder or the
    /// scheduled-task folder. Under <c>C:\Users</c> only AppData, Downloads, Public and the startup
    /// folder count, so documents and pictures are never recorded.
    /// </summary>
    public static bool IsInteresting(string path)
    {
        if (IsStartupOrTasks(path))
        {
            return true;
        }

        if (!Extensions.Contains(Path.GetExtension(path)))
        {
            return false;
        }

        var p = path.Replace('/', '\\');
        var parts = p.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 3 && parts[1].Equals("Users", StringComparison.OrdinalIgnoreCase))
        {
            return parts[2].Equals("Public", StringComparison.OrdinalIgnoreCase)
                || (parts.Length >= 5 && (parts[3].Equals("AppData", StringComparison.OrdinalIgnoreCase) || parts[3].Equals("Downloads", StringComparison.OrdinalIgnoreCase)));
        }

        return true; // Program Files, ProgramData, Windows\Temp: the watcher only covers those.
    }

    /// <summary>A startup folder (per user or all users) or <c>System32\Tasks</c>.</summary>
    public static bool IsStartupOrTasks(string path)
    {
        var p = path.Replace('/', '\\');
        return p.Contains(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase)
            || p.Contains(@"\System32\Tasks\", StringComparison.OrdinalIgnoreCase);
    }
}
