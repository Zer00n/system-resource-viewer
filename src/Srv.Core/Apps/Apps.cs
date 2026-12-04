using System.Buffers.Binary;
using System.Text;

namespace Srv.Core.Apps;

/// <summary>Where an install time came from, most trusted first (task book §5.2).</summary>
public static class InstallTimeSource
{
    /// <summary>This program first saw it after it started watching (a new install).</summary>
    public const string FirstSeen = "first_seen";

    /// <summary>MsiInstaller's "installed the product" event in the Application log.</summary>
    public const string MsiEvent = "msi_event";

    /// <summary>When the Uninstall (or package) key was last written; an update moves it.</summary>
    public const string KeyWriteTime = "key_write_time";

    /// <summary>The InstallDate value the installer wrote (a date, no time).</summary>
    public const string InstallDate = "install_date";

    /// <summary>When the install folder was created.</summary>
    public const string DirCreated = "dir_created";

    public static readonly IReadOnlyList<string> Order = [FirstSeen, MsiEvent, KeyWriteTime, InstallDate, DirCreated];

    /// <summary>high, medium or low, for the page and MCP.</summary>
    public static string Confidence(string source) => source switch
    {
        FirstSeen or MsiEvent => "high",
        KeyWriteTime or InstallDate => "medium",
        _ => "low",
    };
}

public sealed record InstallTime(DateTime Utc, string Source)
{
    public string Confidence => InstallTimeSource.Confidence(Source);

    /// <summary>The most trusted time available, or null when none is known.</summary>
    public static InstallTime? Pick(DateTime? firstSeen, DateTime? msiEvent, DateTime? keyWrite, DateTime? installDate, DateTime? dirCreated)
    {
        DateTime?[] times = [firstSeen, msiEvent, keyWrite, installDate, dirCreated];
        for (var i = 0; i < times.Length; i++)
        {
            if (times[i] is { } t && t.Year > 1990)
            {
                return new InstallTime(t, InstallTimeSource.Order[i]);
            }
        }

        return null;
    }
}

/// <summary>Facts about an installed app beyond its inventory item, read with each scan.</summary>
/// <param name="Key">The software item's key.</param>
/// <param name="Source">"uninstall" (an Uninstall key) or "msix" (a packaged app).</param>
/// <param name="InstallLocation">Its folder, when the installer recorded one.</param>
/// <param name="UninstallDir">Folder of the uninstaller, when it is not a Windows program (msiexec).</param>
public sealed record AppFacts(
    string Key,
    string Source,
    string? InstallLocation,
    string? UninstallDir,
    DateTime? KeyWriteUtc,
    DateTime? DirCreatedUtc,
    DateTime? MsiEventUtc);

/// <summary>An installed app with the install time it is shown with.</summary>
public sealed record AppEntry(
    string Key,
    string Name,
    string? Version,
    string? Publisher,
    string Source,
    string? InstallLocation,
    InstallTime? Installed,
    DateTime FirstSeenUtc,
    DateTime? RemovedUtc);

/// <summary>Where a run of a program was seen.</summary>
public static class ExecutionSource
{
    /// <summary>Started while this program collected (ETW).</summary>
    public const string Etw = "etw";

    /// <summary>Background Activity Moderator: last run per user, kept by Windows for about a week.</summary>
    public const string Bam = "bam";

    /// <summary>Prefetch file: up to eight last runs.</summary>
    public const string Prefetch = "prefetch";
}

/// <summary>Runs of one program from one source.</summary>
public sealed record ExecutionTrace(string Path, string Source, DateTime FirstRunUtc, DateTime LastRunUtc, int Runs = 1, string? User = null);

/// <summary>What a program in the list is (task book §5.1).</summary>
public static class ProgramOrigin
{
    /// <summary>Belongs to an installed app (by its folder).</summary>
    public const string Installed = "installed";

    /// <summary>Part of Windows (under the Windows folder).</summary>
    public const string System = "system";

    /// <summary>Not installed, but sits in an ordinary folder: likely a portable program.</summary>
    public const string Portable = "portable";

    /// <summary>Not installed, and in a temporary or download folder, or its file is gone.</summary>
    public const string Unknown = "unknown";
}

/// <summary>A persistence point that runs the program.</summary>
public sealed record PersistenceRef(string Kind, string Key, string Name, bool? Enabled);

/// <summary>One program of the list: installed, started at boot or run.</summary>
public sealed record ProgramEntry(
    string Path,
    string Origin,
    string? AppKey,
    string? AppName,
    IReadOnlyList<PersistenceRef> Persistence,
    IReadOnlyList<string> RunSources,
    DateTime? FirstRunUtc,
    DateTime? LastRunUtc,
    int Runs);

/// <summary>Builds the program list as the union of installed apps, persistence targets and runs.</summary>
public static class ProgramCatalog
{
    private static readonly string[] Loose = [@"\appdata\local\temp\", @"\downloads\", @"\users\public\", @"\windows\temp\", @"\$recycle.bin\"];

    /// <param name="persistence">Present persistence items with their resolved target.</param>
    /// <param name="fileExists">Whether a program file still exists; null when that is not checked.</param>
    public static IReadOnlyList<ProgramEntry> Build(
        IReadOnlyList<AppEntry> apps,
        IReadOnlyDictionary<string, string?> appDirs,
        IReadOnlyList<InventoryItem> persistence,
        IReadOnlyList<ExecutionTrace> runs,
        string systemRoot = @"C:\Windows",
        Func<string, bool>? fileExists = null)
    {
        // Longest folder first, so C:\Program Files\A\B wins over C:\Program Files\A.
        var folders = apps
            .Where(a => a.RemovedUtc is null)
            .SelectMany(a => new[] { a.InstallLocation, appDirs.GetValueOrDefault(a.Key) }
                .Where(d => !string.IsNullOrWhiteSpace(d) && IsUsableFolder(d!, systemRoot))
                .Select(d => (Dir: Dir(d!), App: a)))
            .DistinctBy(x => (x.Dir, x.App.Key), EqualityComparer<(string, string)>.Default)
            .OrderByDescending(x => x.Dir.Length)
            .ToList();

        var byPath = new Dictionary<string, (List<PersistenceRef> Refs, List<ExecutionTrace> Runs)>(StringComparer.OrdinalIgnoreCase);
        (List<PersistenceRef> Refs, List<ExecutionTrace> Runs) Slot(string path)
        {
            if (!byPath.TryGetValue(path, out var s))
            {
                byPath[path] = s = ([], []);
            }

            return s;
        }

        foreach (var i in persistence.Where(i => !InventoryKind.WithoutProgram.Contains(i.Kind)))
        {
            if (i.Target is { Length: > 3 } t && t[1] == ':')
            {
                Slot(t).Refs.Add(new PersistenceRef(i.Kind, i.Key, i.Name, i.Enabled));
            }
        }

        foreach (var r in runs)
        {
            if (r.Path is { Length: > 3 } p && p[1] == ':')
            {
                Slot(p).Runs.Add(r);
            }
        }

        var list = new List<ProgramEntry>(byPath.Count);
        foreach (var (path, (refs, rs)) in byPath)
        {
            var app = folders.FirstOrDefault(f => path.StartsWith(f.Dir, StringComparison.OrdinalIgnoreCase)).App;
            var origin = app is not null ? ProgramOrigin.Installed
                : path.StartsWith(Dir(systemRoot), StringComparison.OrdinalIgnoreCase) ? ProgramOrigin.System
                : IsLoose(path) || fileExists?.Invoke(path) == false ? ProgramOrigin.Unknown
                : ProgramOrigin.Portable;
            list.Add(new ProgramEntry(
                path,
                origin,
                app?.Key,
                app?.Name,
                refs.DistinctBy(r => (r.Kind, r.Key)).ToList(),
                rs.Select(r => r.Source).Distinct().Order(StringComparer.Ordinal).ToList(),
                rs.Count == 0 ? null : rs.Min(r => r.FirstRunUtc),
                rs.Count == 0 ? null : rs.Max(r => r.LastRunUtc),
                rs.Sum(r => r.Runs)));
        }

        return list.OrderBy(e => e.Path, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Temporary, download and shared folders where installed software does not live.</summary>
    public static bool IsLoose(string path)
    {
        var p = path.Replace('/', '\\');
        return Loose.Any(l => p.Contains(l, StringComparison.OrdinalIgnoreCase));
    }

    private static string Dir(string d) => d.Trim().Trim('"').TrimEnd('\\') + "\\";

    // A drive root or the Windows folder would claim everything under it.
    private static bool IsUsableFolder(string d, string systemRoot)
    {
        var dir = Dir(d);
        return dir.Length > 4 && dir[1] == ':'
            && !dir.StartsWith(Dir(systemRoot), StringComparison.OrdinalIgnoreCase)
            && !string.Equals(dir.TrimEnd('\\'), @"C:\Program Files", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(dir.TrimEnd('\\'), @"C:\Program Files (x86)", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(dir.TrimEnd('\\'), @"C:\ProgramData", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>Windows' own run records: BAM values and Prefetch files.</summary>
public static class RunTraces
{
    /// <summary>
    /// A BAM value (bam\State\UserSettings\&lt;SID&gt;): its name is the program as a device path
    /// (\Device\HarddiskVolume3\…), its data starts with the last run as a FILETIME. Null for
    /// packaged-app entries and unreadable data.
    /// </summary>
    public static (string DevicePath, DateTime LastRunUtc)? Bam(string valueName, byte[]? data)
    {
        if (!valueName.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) || data is not { Length: >= 8 })
        {
            return null;
        }

        var ft = BinaryPrimitives.ReadInt64LittleEndian(data);
        return ft <= 0 || ft > DateTime.MaxValue.ToFileTimeUtc() ? null : (valueName, DateTime.FromFileTimeUtc(ft));
    }

    /// <summary>\Device\HarddiskVolume3\x → C:\x with a map of volume names to drives; null if unknown.</summary>
    public static string? FromDevicePath(string devicePath, IReadOnlyDictionary<string, string> volumes)
    {
        const string prefix = @"\Device\";
        if (!devicePath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var rest = devicePath[prefix.Length..];
        var slash = rest.IndexOf('\\');
        return slash > 0 && volumes.TryGetValue(rest[..slash], out var drive) ? drive + rest[slash..] : null;
    }

    /// <summary>A parsed Prefetch file.</summary>
    /// <param name="Path">The program, as \VOLUME{…}\… (map it with <see cref="FromVolumePath"/>), or null when not listed.</param>
    public sealed record PrefetchInfo(string ExeName, string? Path, int RunCount, IReadOnlyList<DateTime> RunsUtc);

    /// <summary>
    /// A decompressed Prefetch file (SCCA, versions 26, 30 and 31). Null when it is not one.
    /// </summary>
    public static PrefetchInfo? Prefetch(ReadOnlySpan<byte> scca)
    {
        if (scca.Length < 0x100 || BinaryPrimitives.ReadUInt32LittleEndian(scca[4..]) != 0x41434353) // "SCCA"
        {
            return null;
        }

        var version = BinaryPrimitives.ReadInt32LittleEndian(scca);
        if (version is not (26 or 30 or 31))
        {
            return null;
        }

        var name = Encoding.Unicode.GetString(scca.Slice(0x10, 60));
        name = name[..(name.IndexOf('\0') is var z and >= 0 ? z : name.Length)];

        var stringsOffset = BinaryPrimitives.ReadInt32LittleEndian(scca[0x64..]);
        var stringsSize = BinaryPrimitives.ReadInt32LittleEndian(scca[0x68..]);
        var runs = new List<DateTime>();
        for (var i = 0; i < 8; i++)
        {
            var ft = BinaryPrimitives.ReadInt64LittleEndian(scca[(0x80 + (i * 8))..]);
            if (ft > 0 && ft < DateTime.MaxValue.ToFileTimeUtc())
            {
                runs.Add(DateTime.FromFileTimeUtc(ft));
            }
        }

        // The run count follows the run times at 0xD0; a later layout of version 30 moved it to 0xC8.
        var count = BinaryPrimitives.ReadInt32LittleEndian(scca[0xD0..]);
        if (count <= 0 || count > 1_000_000)
        {
            count = BinaryPrimitives.ReadInt32LittleEndian(scca[0xC8..]);
        }

        string? path = null;
        if (stringsOffset > 0 && stringsSize > 0 && stringsOffset + stringsSize <= scca.Length)
        {
            var all = Encoding.Unicode.GetString(scca.Slice(stringsOffset, stringsSize));
            path = all.Split('\0').FirstOrDefault(s => s.EndsWith("\\" + name, StringComparison.OrdinalIgnoreCase));
        }

        return new PrefetchInfo(name, path, Math.Max(count, runs.Count), runs.OrderByDescending(t => t).ToList());
    }

    /// <summary>
    /// \VOLUME{01d2c3…-1a2b3c4d}\PROGRAM FILES\X.EXE → D:\PROGRAM FILES\X.EXE, by the volume serial
    /// number after the dash; null when no drive has that serial.
    /// </summary>
    public static string? FromVolumePath(string path, IReadOnlyDictionary<uint, string> serials)
    {
        if (!path.StartsWith(@"\VOLUME{", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var close = path.IndexOf('}');
        var dash = path.LastIndexOf('-', close < 0 ? 0 : close);
        if (close < 0 || dash < 0 || !uint.TryParse(path.AsSpan(dash + 1, close - dash - 1), System.Globalization.NumberStyles.HexNumber, null, out var serial))
        {
            return null;
        }

        return serials.TryGetValue(serial, out var drive) ? drive + path[(close + 1)..] : null;
    }
}

/// <summary>Version information of a program file, when it has been inspected.</summary>
public sealed record FileIdentity(string? Company, string? Product, string? Signer);

/// <summary>Programs grouped into one application (task book §5.6).</summary>
/// <param name="Origin">installed / system / portable / unknown, as for its programs.</param>
/// <param name="UserWritable">Whether its folder can be changed without administrator rights.</param>
public sealed record AppCluster(
    string Id,
    string Name,
    string Origin,
    string? Root,
    bool UserWritable,
    string? AppKey,
    string? Publisher,
    string? Version,
    InstallTime? Installed,
    IReadOnlyList<string> Programs,
    IReadOnlyList<PersistenceRef> Persistence,
    int Runs,
    DateTime? LastRunUtc);

/// <summary>A persistence point that belongs to no application: its program is gone, unknown, or never resolved.</summary>
/// <param name="Reason">"unresolved" (no file found in the command), "missing" (the file is gone) or "loose" (a temporary or download folder).</param>
public sealed record OrphanItem(string Kind, string Key, string Name, string? Path, string? Target, bool? Enabled, string Reason);

/// <summary>Groups the program list into applications and finds orphaned persistence points.</summary>
public static class AppClustering
{
    private static readonly string[] Containers =
    [
        @"\AppData\Local\Programs\", @"\AppData\Local\Microsoft\", @"\AppData\Local\", @"\AppData\Roaming\Microsoft\", @"\AppData\Roaming\", @"\AppData\LocalLow\",
        @":\Program Files\", @":\Program Files (x86)\", @":\ProgramData\",
    ];

    /// <summary>
    /// The folder an application lives in: the first folder below Program Files, ProgramData or an
    /// AppData folder (one deeper under AppData\Local\Programs and the Microsoft folders), the first
    /// folder of a non-system drive, otherwise the program's own folder.
    /// </summary>
    public static string Root(string path)
    {
        var p = path.Replace('/', '\\');
        foreach (var c in Containers)
        {
            var i = p.IndexOf(c, StringComparison.OrdinalIgnoreCase);
            if (i >= 0)
            {
                var start = i + c.Length;
                var end = p.IndexOf('\\', start);
                return end < 0 ? Parent(p) : p[..end];
            }
        }

        if (p.Length > 3 && p[1] == ':' && p[2] == '\\' && !p.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase))
        {
            var end = p.IndexOf('\\', 3);
            if (end > 0 && p.IndexOf('\\', end + 1) > 0)
            {
                return p[..end];
            }
        }

        return Parent(p);
    }

    /// <summary>Program Files and the Windows folder need administrator rights to change; everything else does not.</summary>
    public static bool IsUserWritable(string path, string systemRoot = @"C:\Windows")
    {
        var p = path.Replace('/', '\\');
        return !(p.StartsWith(systemRoot.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)
            || p.Length > 3 && p[1] == ':' && (p[2..].StartsWith(@"\Program Files\", StringComparison.OrdinalIgnoreCase) || p[2..].StartsWith(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase)));
    }

    public static (IReadOnlyList<AppCluster> Apps, IReadOnlyList<OrphanItem> Orphans) Build(
        IReadOnlyList<ProgramEntry> programs,
        IReadOnlyList<AppEntry> apps,
        IReadOnlyList<InventoryItem> persistence,
        IReadOnlyDictionary<string, FileIdentity> identities,
        string systemRoot = @"C:\Windows",
        Func<string, bool>? fileExists = null)
    {
        var installed = apps.Where(a => a.RemovedUtc is null).ToDictionary(a => a.Key, StringComparer.OrdinalIgnoreCase);
        var groups = new Dictionary<string, List<ProgramEntry>>(StringComparer.OrdinalIgnoreCase);
        string Id(ProgramEntry p) => p.Origin switch
        {
            ProgramOrigin.Installed => "app:" + p.AppKey,
            ProgramOrigin.System => "system",
            _ => "dir:" + Root(p.Path),
        };

        foreach (var p in programs)
        {
            var id = Id(p);
            if (!groups.TryGetValue(id, out var g))
            {
                groups[id] = g = [];
            }

            g.Add(p);
        }

        // A folder of an installed app's maker and product joins that app (its updater in ProgramData, say).
        FileIdentity? Identity(IEnumerable<ProgramEntry> ps) => ps.Select(p => identities.GetValueOrDefault(p.Path))
            .FirstOrDefault(i => i is { Company: { Length: > 0 }, Product: { Length: > 0 } });
        var byProduct = groups.Where(g => g.Key.StartsWith("app:", StringComparison.Ordinal))
            .Select(g => (g.Key, Id: Identity(g.Value)))
            .Where(x => x.Id is not null)
            .GroupBy(x => (x.Id!.Company!.ToUpperInvariant(), x.Id.Product!.ToUpperInvariant()))
            .ToDictionary(x => x.Key, x => x.First().Key);
        foreach (var key in groups.Keys.Where(k => k.StartsWith("dir:", StringComparison.Ordinal)).ToList())
        {
            if (Identity(groups[key]) is { } id && byProduct.TryGetValue((id.Company!.ToUpperInvariant(), id.Product!.ToUpperInvariant()), out var app))
            {
                groups[app].AddRange(groups[key]);
                groups.Remove(key);
            }
        }

        var clusters = new List<AppCluster>();
        foreach (var (id, ps) in groups)
        {
            var app = id.StartsWith("app:", StringComparison.Ordinal) ? installed.GetValueOrDefault(id[4..]) : null;
            var ident = Identity(ps) ?? ps.Select(p => identities.GetValueOrDefault(p.Path)).FirstOrDefault(i => i is not null);
            var root = id == "system" ? systemRoot : app?.InstallLocation?.TrimEnd('\\') ?? (id.StartsWith("dir:", StringComparison.Ordinal) ? id[4..] : Root(ps[0].Path));
            var origin = app is not null ? ProgramOrigin.Installed
                : id == "system" ? ProgramOrigin.System
                : ps.All(p => p.Origin == ProgramOrigin.Unknown) ? ProgramOrigin.Unknown
                : ProgramOrigin.Portable;
            var name = app?.Name ?? (id == "system" ? "Windows" : ident?.Product is { Length: > 0 } product ? product : Path.GetFileName(root.TrimEnd('\\')) is { Length: > 0 } f ? f : root);
            clusters.Add(new AppCluster(
                id,
                name,
                origin,
                root,
                id != "system" && ps.Any(p => IsUserWritable(p.Path, systemRoot)),
                app?.Key,
                app?.Publisher ?? ident?.Company ?? ident?.Signer,
                app?.Version,
                app?.Installed,
                ps.Select(p => p.Path).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList(),
                ps.SelectMany(p => p.Persistence).DistinctBy(r => (r.Kind, r.Key)).ToList(),
                ps.Sum(p => p.Runs),
                ps.Max(p => p.LastRunUtc)));
        }

        // Installed apps without any program in the list still show, with nothing attached.
        foreach (var a in installed.Values.Where(a => !groups.ContainsKey("app:" + a.Key)))
        {
            clusters.Add(new AppCluster("app:" + a.Key, a.Name, ProgramOrigin.Installed, a.InstallLocation?.TrimEnd('\\'),
                a.InstallLocation is { } l && IsUserWritable(l + "\\", systemRoot), a.Key, a.Publisher, a.Version, a.Installed, [], [], 0, null));
        }

        var orphans = new List<OrphanItem>();
        // An item with no command (a file-system driver loaded by name, say) has nothing left behind.
        foreach (var i in persistence.Where(i => !InventoryKind.WithoutProgram.Contains(i.Kind) && !string.IsNullOrWhiteSpace(i.Path)))
        {
            var reason = i.Target is not { Length: > 3 } t || t[1] != ':' ? "unresolved"
                : fileExists?.Invoke(t) == false ? "missing"
                : ProgramCatalog.IsLoose(t) ? "loose"
                : null;
            if (reason is not null && i.Flags?.Contains("com_handler", StringComparison.Ordinal) != true || reason is "missing")
            {
                orphans.Add(new OrphanItem(i.Kind, i.Key, i.Name, i.Path, i.Target, i.Enabled, reason!));
            }
        }

        return (clusters.OrderBy(c => c.Origin == ProgramOrigin.System).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList(), orphans);
    }

    private static string Parent(string p) => p.LastIndexOf('\\') is var i and >= 2 ? p[..i] : p;
}
