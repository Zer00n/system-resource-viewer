using Srv.Core;
using Srv.Storage;

namespace Srv.Web;

/// <summary>Builds the model prompt for a time range and calls the configured model. Used by the page and by exports.</summary>
public sealed class LlmService(string dataDir, AwayReportBuilder reports, InventoryStore inventory, ProgramStore programs, HttpMessageHandler? handler = null)
{
    public LlmSettingsStore Store { get; } = new(dataDir);

    public LlmClient Client { get; } = new(handler);

    public static string? CheckRange(DateTime fromUtc, DateTime toUtc) =>
        toUtc <= fromUtc || toUtc - fromUtc > TimeSpan.FromDays(31) ? "时段无效：结束要晚于开始，且不超过 31 天" : null;

    /// <summary>The system prompt and the data message for one range.</summary>
    public (string System, string User) Build(DateTime fromUtc, DateTime toUtc)
    {
        var bucket = (int)Math.Max(10, Math.Ceiling((toUtc - fromUtc).TotalSeconds / 200 / 10) * 10);
        var summary = reports.Summarize(fromUtc, toUtc, 10);
        var network = reports.Network(fromUtc, toUtc, 12, 5);
        var resources = reports.Resources(fromUtc, toUtc, 10);
        var paths = summary.DiskPrograms.Concat(summary.FilePrograms).Select(p => p.ProcessPath)
            .Concat(summary.ProcessStarts.Select(s => (string?)s.ProcessPath))
            .Concat(resources.Programs.Select(p => p.ProcessPath))
            .Concat(network.Programs.Select(p => (string?)p.ProcessPath))
            .OfType<string>();
        var user = LlmPrompt.Build(
            summary,
            reports.Build(fromUtc, toUtc, TimeSpan.FromMinutes(5), 3),
            reports.Series(fromUtc, toUtc, bucket),
            network: network,
            systemChanges: inventory.Changes(fromUtc, toUtc),
            resources: resources,
            profiles: programs.Get(paths));
        var system = Store.Load().Settings.SystemPrompt is { Length: > 0 } custom ? custom : LlmPrompt.DefaultSystemPrompt;
        return (system, user);
    }

    public Task<LlmAnswer> ExplainAsync(DateTime fromUtc, DateTime toUtc, CancellationToken ct)
    {
        var (system, user) = Build(fromUtc, toUtc);
        var (settings, key) = Store.Load();
        return Client.CompleteAsync(settings, key, system, user, ct);
    }
}
