namespace Srv.Core;

/// <summary>What kind of thing an <see cref="InventoryItem"/> is.</summary>
public static class InventoryKind
{
    /// <summary>Installed program (Uninstall registry keys).</summary>
    public const string Software = "software";

    /// <summary>Windows service (a program run by the service manager).</summary>
    public const string Service = "service";

    /// <summary>Kernel or file-system driver.</summary>
    public const string Driver = "driver";

    /// <summary>Scheduled task.</summary>
    public const string Task = "task";

    /// <summary>Run / RunOnce registry value or a shortcut in a Startup folder.</summary>
    public const string Startup = "startup";

    public static readonly IReadOnlyList<string> All = [Software, Service, Driver, Task, Startup];
}

/// <summary>One thing found on the system.</summary>
/// <param name="Kind">One of <see cref="InventoryKind"/>.</param>
/// <param name="Key">Stable identity within the kind (registry key, service name, task path).</param>
/// <param name="Name">What to show: display name, falling back to the key.</param>
/// <param name="Path">Program or command line it runs, or where it is installed.</param>
/// <param name="Detail">Short facts that, when they change, count as a change (version, start type, enabled).</param>
/// <param name="Publisher">Publisher or author, when known.</param>
/// <param name="DateUtc">When Windows says it was installed or registered, when known.</param>
public sealed record InventoryItem(
    string Kind,
    string Key,
    string Name,
    string? Path,
    string? Detail,
    string? Publisher,
    DateTime? DateUtc);

/// <summary>A full read of the system at one moment.</summary>
/// <param name="ScannedKinds">
/// Kinds that were read completely. A kind left out (e.g. scheduled tasks without administrator
/// rights) is not compared, so a partial read never shows up as things being removed.
/// </param>
public sealed record InventorySnapshot(DateTime TakenUtc, IReadOnlyList<InventoryItem> Items, IReadOnlyCollection<string> ScannedKinds);

/// <summary>"added", "removed" or "changed".</summary>
public sealed record InventoryChange(DateTime TimeUtc, string Change, InventoryItem Item, string? OldDetail, string? OldPath);

public static class InventoryDiff
{
    public const string Added = "added";
    public const string Removed = "removed";
    public const string Changed = "changed";

    /// <summary>
    /// Compares two reads of the same kinds. Only kinds in both <paramref name="before"/>'s and
    /// <paramref name="after"/>'s scanned sets are compared.
    /// </summary>
    public static IReadOnlyList<InventoryChange> Compare(
        IReadOnlyList<InventoryItem> before,
        IReadOnlyCollection<string> beforeKinds,
        InventorySnapshot after)
    {
        var kinds = after.ScannedKinds.Where(beforeKinds.Contains).ToHashSet(StringComparer.Ordinal);
        var old = before.Where(i => kinds.Contains(i.Kind)).ToDictionary(Id, StringComparer.OrdinalIgnoreCase);
        var now = after.Items.Where(i => kinds.Contains(i.Kind)).GroupBy(Id, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var changes = new List<InventoryChange>();
        foreach (var (id, item) in now)
        {
            if (!old.TryGetValue(id, out var was))
            {
                changes.Add(new InventoryChange(after.TakenUtc, Added, item, null, null));
            }
            else if (!string.Equals(was.Detail, item.Detail, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(was.Path, item.Path, StringComparison.OrdinalIgnoreCase))
            {
                changes.Add(new InventoryChange(after.TakenUtc, Changed, item, was.Detail, was.Path));
            }
        }

        foreach (var (id, item) in old)
        {
            if (!now.ContainsKey(id))
            {
                changes.Add(new InventoryChange(after.TakenUtc, Removed, item, null, null));
            }
        }

        return changes
            .OrderBy(c => KindOrder(c.Item.Kind))
            .ThenBy(c => c.Change, StringComparer.Ordinal)
            .ThenBy(c => c.Item.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static string Id(InventoryItem i) => i.Kind + "|" + i.Key;

    private static int KindOrder(string kind)
    {
        for (var i = 0; i < InventoryKind.All.Count; i++)
        {
            if (InventoryKind.All[i] == kind)
            {
                return i;
            }
        }

        return InventoryKind.All.Count;
    }
}

/// <summary>Platform-independent parsing used by the Windows inventory reader.</summary>
public static class InventoryParsing
{
    private static readonly System.Xml.Linq.XNamespace TaskNs = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    /// <summary>An Uninstall key's InstallDate ("20261203") as UTC midnight local time, or null.</summary>
    public static DateTime? InstallDate(string? value) =>
        DateTime.TryParseExact(value?.Trim(), "yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeLocal, out var d)
            ? d.ToUniversalTime()
            : null;

    /// <summary>
    /// A scheduled task from its XML file (as in %SystemRoot%\System32\Tasks). <paramref name="key"/>
    /// is its path, e.g. "\Microsoft\Windows\Defrag\ScheduledDefrag". Null if the XML is unreadable.
    /// </summary>
    public static InventoryItem? Task(string key, string xml, DateTime? fileCreatedUtc)
    {
        System.Xml.Linq.XDocument doc;
        try
        {
            doc = System.Xml.Linq.XDocument.Parse(xml);
        }
        catch (System.Xml.XmlException)
        {
            return null;
        }

        var root = doc.Root;
        if (root is null)
        {
            return null;
        }

        var ns = root.Name.Namespace == System.Xml.Linq.XNamespace.None ? System.Xml.Linq.XNamespace.None : TaskNs;
        var info = root.Element(ns + "RegistrationInfo");
        var actions = root.Element(ns + "Actions")?.Elements().ToList() ?? [];
        var commands = new List<string>();
        foreach (var a in actions)
        {
            if (a.Name.LocalName == "Exec")
            {
                var cmd = a.Element(ns + "Command")?.Value.Trim();
                var args = a.Element(ns + "Arguments")?.Value.Trim();
                if (!string.IsNullOrEmpty(cmd))
                {
                    commands.Add(string.IsNullOrEmpty(args) ? cmd : cmd + " " + args);
                }
            }
            else if (a.Name.LocalName == "ComHandler")
            {
                commands.Add("COM " + a.Element(ns + "ClassId")?.Value.Trim());
            }
        }

        var enabled = !string.Equals(root.Element(ns + "Settings")?.Element(ns + "Enabled")?.Value.Trim(), "false", StringComparison.OrdinalIgnoreCase);
        var author = Clean(info?.Element(ns + "Author")?.Value);
        DateTime? date = DateTime.TryParse(info?.Element(ns + "Date")?.Value, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeLocal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var d)
            ? d
            : fileCreatedUtc;
        var name = key.TrimStart('\\');
        return new InventoryItem(
            InventoryKind.Task,
            key,
            name,
            commands.Count == 0 ? null : string.Join(" ; ", commands),
            enabled ? "已启用" : "已禁用",
            author,
            date);
    }

    /// <summary>Drops unresolved resource strings such as "$(@%SystemRoot%\system32\x.dll,-600)" and "@x.dll,-1".</summary>
    public static string? Clean(string? s)
    {
        s = s?.Trim();
        return string.IsNullOrEmpty(s) || s.StartsWith("$(", StringComparison.Ordinal) || s.StartsWith('@') ? null : s;
    }
}

/// <summary>Reads what is installed or registered on this PC; implemented by the Windows collector.</summary>
public interface IInventorySource
{
    Task<InventorySnapshot> ReadAsync(CancellationToken ct);
}
