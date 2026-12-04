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

    /// <summary>Winlogon Shell / Userinit: what Windows starts at sign-in instead of, or besides, the desktop.</summary>
    public const string Winlogon = "winlogon";

    /// <summary>Image File Execution Options Debugger, and SilentProcessExit monitors: run something whenever a program starts or exits.</summary>
    public const string Ifeo = "ifeo";

    /// <summary>A path, extension, process or address Microsoft Defender does not scan.</summary>
    public const string DefenderExclusion = "defender_exclusion";

    /// <summary>WMI permanent event subscription: a filter bound to a consumer that runs a command or script.</summary>
    public const string Wmi = "wmi";

    /// <summary>A packaged app's StartupTask (Settings → Apps → Startup).</summary>
    public const string AppxStartup = "appx_startup";

    /// <summary>Explorer extension (context menu and similar handlers) and the DLL it loads.</summary>
    public const string ShellExtension = "shell_ext";

    /// <summary>COM server registered for the user, or one whose DLL is in a folder users can change.</summary>
    public const string Com = "com";

    /// <summary>URL protocol handler (xyz:// links) and the command it runs.</summary>
    public const string UrlProtocol = "url_protocol";

    /// <summary>Firewall rule for a program.</summary>
    public const string Firewall = "firewall";

    /// <summary>A folder in the PATH variable (programs there are found by name).</summary>
    public const string PathDir = "path";

    /// <summary>
    /// Other places Windows loads a program or DLL from: BootExecute, Active Setup, Winlogon helpers,
    /// credential providers, Group Policy extensions, LSA packages, print monitors, network providers,
    /// AppInit_DLLs, font drivers.
    /// </summary>
    public const string SystemHook = "system_hook";

    public static readonly IReadOnlyList<string> All =
        [Software, Service, Driver, Task, Startup, Winlogon, Ifeo, DefenderExclusion, Wmi, AppxStartup, ShellExtension, Com, UrlProtocol, Firewall, PathDir, SystemHook];

    /// <summary>Kinds that make something run by themselves (everything but installed software).</summary>
    public static readonly IReadOnlyList<string> Persistence =
        [Service, Driver, Task, Startup, Winlogon, Ifeo, DefenderExclusion, Wmi, AppxStartup, ShellExtension, Com, UrlProtocol, Firewall, PathDir, SystemHook];

    /// <summary>Persistence kinds whose target is not a program file (folders, exclusions, packages).</summary>
    public static readonly IReadOnlyList<string> WithoutProgram = [DefenderExclusion, AppxStartup, PathDir];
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
    DateTime? DateUtc)
{
    /// <summary>
    /// False when the item is switched off (disabled service or task, startup item disabled in Task
    /// Manager), true when on, null when the idea does not apply (installed software, an exclusion).
    /// </summary>
    public bool? Enabled { get; init; }

    /// <summary>The file that really runs, from the command-line parser (host programs such as rundll32 unwrapped).</summary>
    public string? Target { get; init; }

    /// <summary>Parser and reader markers, comma-separated (unquoted_path, encoded_command, hidden, non_default, unresolved…).</summary>
    public string? Flags { get; init; }
}

/// <summary>A full read of the system at one moment.</summary>
/// <param name="ScannedKinds">
/// Kinds that were read completely. A kind left out (e.g. scheduled tasks without administrator
/// rights) is not compared, so a partial read never shows up as things being removed.
/// </param>
public sealed record InventorySnapshot(DateTime TakenUtc, IReadOnlyList<InventoryItem> Items, IReadOnlyCollection<string> ScannedKinds)
{
    /// <summary>Install facts of the software items read this time (folder, key write time, MSI event…).</summary>
    public IReadOnlyList<Apps.AppFacts> Apps { get; init; } = [];

    /// <summary>Runs Windows recorded (BAM, Prefetch) and runs this program saw; merged into the stored ones.</summary>
    public IReadOnlyList<Apps.ExecutionTrace> Runs { get; init; } = [];
}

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
    /// A <c>StartupApproved</c> value (Run, Run32, StartupFolder) to the item's state: the first byte is
    /// even (02, 06) when enabled and odd (03, 07) when switched off in Task Manager or Settings; no value
    /// means enabled. Verified on Windows 11 (T2).
    /// </summary>
    public static bool StartupApproved(byte[]? value) => value is not { Length: > 0 } || (value[0] & 1) == 0;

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

        var settings = root.Element(ns + "Settings");
        var enabled = !string.Equals(settings?.Element(ns + "Enabled")?.Value.Trim(), "false", StringComparison.OrdinalIgnoreCase);
        var hidden = string.Equals(settings?.Element(ns + "Hidden")?.Value.Trim(), "true", StringComparison.OrdinalIgnoreCase);
        var triggers = root.Element(ns + "Triggers")?.Elements().Select(t => TriggerName(t.Name.LocalName)).Distinct().ToList() ?? [];
        var principal = root.Element(ns + "Principals")?.Elements().FirstOrDefault();
        var runAs = Clean(principal?.Element(ns + "UserId")?.Value) ?? Clean(principal?.Element(ns + "GroupId")?.Value);
        var elevated = string.Equals(principal?.Element(ns + "RunLevel")?.Value.Trim(), "HighestAvailable", StringComparison.OrdinalIgnoreCase);
        var author = Clean(info?.Element(ns + "Author")?.Value);
        DateTime? date = DateTime.TryParse(info?.Element(ns + "Date")?.Value, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeLocal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var d)
            ? d
            : fileCreatedUtc;
        var name = key.TrimStart('\\');
        var detail = new List<string> { enabled ? "已启用" : "已禁用" };
        if (hidden)
        {
            detail.Add("隐藏");
        }

        if (triggers.Count > 0)
        {
            detail.Add("触发：" + string.Join("、", triggers));
        }

        if (runAs is not null)
        {
            detail.Add("以 " + Account(runAs) + (elevated ? " 最高权限" : string.Empty) + " 运行");
        }

        return new InventoryItem(
            InventoryKind.Task,
            key,
            name,
            commands.Count == 0 ? null : string.Join(" ; ", commands),
            string.Join(" | ", detail),
            author,
            date)
        {
            Enabled = enabled,
            Flags = hidden ? "hidden" : null,
        };
    }

    private static string TriggerName(string element) => element switch
    {
        "LogonTrigger" => "登录时",
        "BootTrigger" => "开机时",
        "TimeTrigger" => "一次",
        "CalendarTrigger" => "按日程",
        "IdleTrigger" => "空闲时",
        "EventTrigger" => "事件",
        "RegistrationTrigger" => "注册时",
        "SessionStateChangeTrigger" => "会话变化",
        "WnfStateChangeTrigger" => "系统状态变化",
        _ => element,
    };

    /// <summary>Well-known SIDs to names: S-1-5-18 → SYSTEM and so on; others unchanged.</summary>
    public static string Account(string account) => account.Trim() switch
    {
        "S-1-5-18" => "SYSTEM",
        "S-1-5-19" => "LOCAL SERVICE",
        "S-1-5-20" => "NETWORK SERVICE",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-32-545" => "Users",
        "S-1-5-4" => "INTERACTIVE",
        var a when a.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase) => "SYSTEM",
        var a when a.StartsWith(@"NT AUTHORITY\", StringComparison.OrdinalIgnoreCase) => a[13..].ToUpperInvariant(),
        var a => a,
    };

    /// <summary>
    /// Whether a Winlogon value is what Windows ships: Shell "explorer.exe", Userinit
    /// "C:\Windows\system32\userinit.exe," (with or without the trailing comma).
    /// </summary>
    public static bool IsDefaultWinlogon(string name, string? value, string systemRoot = @"C:\Windows")
    {
        var v = (value ?? string.Empty).Trim().TrimEnd(',').Trim();
        return name.ToLowerInvariant() switch
        {
            "shell" => v.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase)
                || v.Equals(systemRoot + @"\explorer.exe", StringComparison.OrdinalIgnoreCase),
            "userinit" => v.Equals(systemRoot + @"\system32\userinit.exe", StringComparison.OrdinalIgnoreCase)
                || v.Equals("userinit.exe", StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    /// <summary>
    /// A firewall rule value ("v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\x.exe|Name=X|") to its
    /// fields; keys may repeat (LPort), the first wins.
    /// </summary>
    public static IReadOnlyDictionary<string, string> FirewallRule(string value)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in value.Split('|'))
        {
            var eq = part.IndexOf('=');
            if (eq > 0)
            {
                d.TryAdd(part[..eq], part[(eq + 1)..]);
            }
        }

        return d;
    }

    /// <summary>A StartupTask "State" value: 2 and 4 (by policy) are on; 0, 1 (by the user) and 3 (by policy) off.</summary>
    public static (bool Enabled, string Text) AppxStartupState(int? state) => state switch
    {
        2 => (true, "已启用"),
        4 => (true, "已启用（策略）"),
        1 => (false, "已被用户禁用"),
        3 => (false, "已被策略禁用"),
        _ => (false, "未启用"),
    };

    /// <summary>The folders of a PATH value, in order, without empty or repeated entries.</summary>
    public static IReadOnlyList<string> PathEntries(string? value) =>
        (value ?? string.Empty).Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Trim('"').TrimEnd('\\'))
            .Where(p => p.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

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

/// <summary>Adds the real target and the parser's flags to persistence items (task book §5.4).</summary>
public static class InventoryTargets
{
    /// <summary>
    /// Parses the item's command line (services: with their ServiceDll) and fills <see cref="InventoryItem.Target"/>
    /// and <see cref="InventoryItem.Flags"/>. Items without a command (software, exclusions) are returned unchanged.
    /// </summary>
    /// <param name="context">Environment of the user the item runs as.</param>
    public static InventoryItem Annotate(InventoryItem item, CommandLines.ResolveContext context)
    {
        if (item.Kind == InventoryKind.Software || InventoryKind.WithoutProgram.Contains(item.Kind) || string.IsNullOrWhiteSpace(item.Path))
        {
            return item;
        }

        // Services store "ImagePath → ServiceDll"; tasks may hold several actions joined by " ; ".
        var command = item.Path;
        string? dll = null;
        var arrow = command.IndexOf(" → ", StringComparison.Ordinal);
        if (arrow > 0)
        {
            dll = command[(arrow + 3)..].Trim();
            command = command[..arrow];
        }

        var first = command.Split(" ; ")[0];

        // Winlogon Userinit is a comma-separated list ("C:\Windows\system32\userinit.exe,"): the first program.
        if (item.Kind == InventoryKind.Winlogon)
        {
            first = first.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? first;
        }
        if (first.StartsWith("COM ", StringComparison.Ordinal))
        {
            // "COM {clsid} = server": the reader looked up the class's InprocServer32 / LocalServer32.
            var eq = first.IndexOf(" = ", StringComparison.Ordinal);
            if (eq < 0)
            {
                return item with { Flags = Join(item.Flags, "com_handler,unresolved") };
            }

            var server = CommandLines.CommandLineParser.Parse(first[(eq + 3)..].Trim(), context);
            var comDll = server.Targets.Select(t => t.Path).FirstOrDefault(p => p is not null) ?? server.Image;
            return item with { Target = comDll, Flags = Join(item.Flags, comDll is null ? "com_handler,unresolved" : "com_handler") };
        }

        var parsed = CommandLines.CommandLineParser.Parse(first, context, dll);
        var target = parsed.Targets.Select(t => t.Path).FirstOrDefault(p => p is not null) ?? parsed.Image;
        var flags = parsed.Flags.ToList();
        if (parsed.Unresolved)
        {
            flags.Add("unresolved");
        }

        return item with { Target = target, Flags = Join(item.Flags, flags.Count == 0 ? null : string.Join(",", flags.Distinct().Order(StringComparer.Ordinal))) };
    }

    private static string? Join(string? a, string? b) =>
        string.IsNullOrEmpty(a) ? b : string.IsNullOrEmpty(b) ? a : a + "," + b;
}
