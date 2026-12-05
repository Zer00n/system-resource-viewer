using Srv.Core.Metrics;
using Srv.Core.Pe;
using Srv.Storage;
using Srv.Storage.Events;
using Srv.Storage.Fixtures;
using Srv.Web;

namespace Srv.Mcp;

/// <summary>The ring buffer's recent frames, or why they cannot be had.</summary>
public sealed record RecentFrames(IReadOnlyList<MetricFrame>? Frames, string? Unavailable);

/// <summary>Where the MCP server reads from and what it may use. Everything is opened read-only.</summary>
public sealed class McpContext
{
    public McpContext(
        string dataDir,
        Redactor? redactor = null,
        TimeZoneInfo? zone = null,
        Func<DateTime>? clock = null,
        string? systemRoot = null,
        Func<string, bool>? fileExists = null,
        Func<int, CancellationToken, Task<RecentFrames>>? recent = null,
        Func<string, MarkOfTheWeb?>? motw = null,
        Func<string, PeInfo?>? peReader = null,
        IProgramInspector? inspector = null,
        Func<string, FileStat?>? stat = null)
    {
        DataDir = dataDir;
        Redactor = redactor ?? new Redactor();
        Time = new McpTime(zone);
        Clock = clock ?? (() => DateTime.UtcNow);
        SystemRoot = systemRoot ?? (OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : @"C:\Windows");
        FileExists = fileExists ?? (OperatingSystem.IsWindows() ? File.Exists : null);
        Recent = recent ?? ((_, _) => Task.FromResult(new RecentFrames(null, "Recent metrics come from the collector's ring buffer; no collector is reachable from here.")));
        Motw = motw ?? MarkOfTheWeb.TryRead;
        PeReader = peReader ?? (p => OperatingSystem.IsWindows() ? Srv.Core.Pe.PeReader.TryRead(p) : null);
        Stat = stat ?? DiskStat;
        Inspector = inspector;
        Inventory = new InventoryStore(dataDir);
        Programs = new ProgramStore(dataDir) { ReadOnly = true };
        Sessions = new SessionStore(dataDir);
        Events = new EventReader(dataDir);
        Reports = new AwayReportBuilder(dataDir);
        // Scoring sees files the way this context does: the given stat, else the disk for files that exist.
        var exists = FileExists;
        Func<string, FileStat?>? scoringStat = stat
            ?? (exists is null ? null : p => exists(p) ? DiskStat(p) ?? new FileStat(0, DateTime.MinValue, DateTime.MinValue) : null);
        Suspects = new SuspectService(Inventory, Programs, inspector, PeReader, SystemRoot, FileExists, Clock, Events, scoringStat);
    }

    public string DataDir { get; }

    public Redactor Redactor { get; }

    public McpTime Time { get; }

    public Func<DateTime> Clock { get; }

    public string SystemRoot { get; }

    public Func<string, bool>? FileExists { get; }

    public Func<int, CancellationToken, Task<RecentFrames>> Recent { get; }

    public Func<string, MarkOfTheWeb?> Motw { get; }

    public Func<string, PeInfo?> PeReader { get; }

    /// <summary>Size and times of a file, or null when it does not exist or cannot be read.</summary>
    public Func<string, FileStat?> Stat { get; }

    public IProgramInspector? Inspector { get; }

    /// <summary>Set when replaying a fixture (task book §9.1) instead of a live data folder.</summary>
    public FixtureManifest? Fixture { get; private init; }

    public InventoryStore Inventory { get; }

    public ProgramStore Programs { get; }

    public SessionStore Sessions { get; }

    public EventReader Events { get; }

    public AwayReportBuilder Reports { get; }

    public SuspectService Suspects { get; }

    /// <summary>
    /// A context over a fixture: its databases, its recorded file facts instead of the disk, its
    /// window end as "now" and its source PC's time zone, so answers do not depend on this PC.
    /// </summary>
    public static McpContext FromFixture(FixtureStore fixture, Redactor? redactor = null) =>
        new(
            fixture.Directory,
            redactor,
            fixture.Zone(),
            () => fixture.Manifest.ToUtc,
            fixture.Manifest.SystemRoot,
            fixture.Exists,
            (_, _) => Task.FromResult(new RecentFrames(null, "This is a recorded fixture: the collector's in-memory ring buffer is not part of it. Use resource_hotspots for the per-minute records.")),
            fixture.Motw,
            fixture.Pe,
            // Without recorded inspector facts the export used the profile store; so does the replay.
            fixture.Files.Any(f => f.Facts is not null) ? fixture : null,
            fixture.Stat)
        {
            Fixture = fixture.Manifest,
        };

    private static FileStat? DiskStat(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? new FileStat(info.Length, info.CreationTimeUtc, info.LastWriteTimeUtc) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Redacted, length-limited system text for an <c>_untrusted</c> field.</summary>
    public string? U(string? s) => McpLimits.Cut(Redactor.Text(s));
}
