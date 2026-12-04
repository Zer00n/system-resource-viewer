using Srv.Core.Metrics;
using Srv.Core.Pe;
using Srv.Storage;
using Srv.Storage.Events;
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
        IProgramInspector? inspector = null)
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
        Inventory = new InventoryStore(dataDir);
        Programs = new ProgramStore(dataDir) { ReadOnly = true };
        Sessions = new SessionStore(dataDir);
        Events = new EventReader(dataDir);
        Reports = new AwayReportBuilder(dataDir);
        Suspects = new SuspectService(Inventory, Programs, inspector, PeReader, SystemRoot, FileExists, Clock, Events);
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

    public InventoryStore Inventory { get; }

    public ProgramStore Programs { get; }

    public SessionStore Sessions { get; }

    public EventReader Events { get; }

    public AwayReportBuilder Reports { get; }

    public SuspectService Suspects { get; }

    /// <summary>Redacted, length-limited system text for an <c>_untrusted</c> field.</summary>
    public string? U(string? s) => McpLimits.Cut(Redactor.Text(s));
}
