using System.Globalization;
using System.Text;

namespace Srv.Core;

/// <summary>Extra context shown next to a <see cref="WindowReport"/>.</summary>
public sealed record ReportContext(
    TimeSpan? UserIdle,
    SysmonSummary Sysmon,
    bool SysmonAvailable,
    long EtwEventsLost)
{
    /// <summary>CPU, memory, GPU and network use in the same window, when sampled.</summary>
    public ResourceReport? Resources { get; init; }
}

/// <summary>Renders one window as plain text for the console.</summary>
public static class ConsoleReportFormatter
{
    /// <param name="maxProcesses">Processes shown per layer; the report may hold more (for storage).</param>
    /// <param name="maxDirectories">Folders shown per process.</param>
    public static string Format(WindowReport report, ReportContext context, int maxProcesses = int.MaxValue, int maxDirectories = int.MaxValue)
    {
        var sb = new StringBuilder();
        var start = report.StartUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        var end = report.EndUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        sb.Append(CultureInfo.InvariantCulture, $"=== {start} - {end}");
        sb.Append(context.UserIdle is { } idle
            ? $"  | user idle {FormatIdle(idle)}"
            : "  | user idle: n/a");
        if (context.EtwEventsLost > 0)
        {
            sb.Append(CultureInfo.InvariantCulture, $"  | ETW events lost: {context.EtwEventsLost}");
        }

        sb.AppendLine();

        AppendLayer(sb, "Physical disk (what makes the drive busy)", report.DiskTotals, report.DiskUnnamedBytes, report.TopDiskProcesses.Take(maxProcesses).ToList(), maxDirectories);
        AppendLayer(sb, "File read/write (includes cache hits)", report.FileTotals, report.FileUnnamedBytes, report.TopFileProcesses.Take(maxProcesses).ToList(), maxDirectories);
        var monitor = report.MonitorDiskTotals.TotalBytes + report.MonitorFileTotals.TotalBytes;
        if (monitor > 0)
        {
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"  Monitoring tools (not ranked): disk {ByteFormat.Human(report.MonitorDiskTotals.TotalBytes)}, file {ByteFormat.Human(report.MonitorFileTotals.TotalBytes)}");
        }

        AppendSysmon(sb, context);
        return sb.ToString();
    }

    private static void AppendLayer(StringBuilder sb, string title, IoTotals totals, long unnamedBytes, IReadOnlyList<ProcessStat> top, int maxDirectories)
    {
        var unnamed = totals.TotalBytes > 0 && unnamedBytes > 0
            ? $", file unknown for {100.0 * unnamedBytes / totals.TotalBytes:0}%"
            : string.Empty;
        sb.AppendLine(CultureInfo.InvariantCulture,
            $"  {title}: read {ByteFormat.Human(totals.ReadBytes)}, write {ByteFormat.Human(totals.WriteBytes)}, {totals.Operations} ops{unnamed}");
        if (top.Count == 0)
        {
            sb.AppendLine("    (no activity)");
            return;
        }

        var rank = 1;
        foreach (var p in top)
        {
            var name = p.ProcessName.Length > 0 ? p.ProcessName : "?";
            var label = string.IsNullOrEmpty(p.Label) ? string.Empty : $" [{p.Label}]";
            var viaKernel = p.ViaKernelBytes > 0 ? $"  ({ByteFormat.Human(p.ViaKernelBytes)} flushed by System)" : string.Empty;
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"    {rank,2}. {name} (pid {p.ProcessId}){label}  R {ByteFormat.Human(p.Totals.ReadBytes)}  W {ByteFormat.Human(p.Totals.WriteBytes)}{viaKernel}");
            foreach (var d in p.TopDirectories.Take(maxDirectories))
            {
                sb.AppendLine(CultureInfo.InvariantCulture,
                    $"          {d.Directory}  {ByteFormat.Human(d.Totals.TotalBytes)} ({d.Totals.Operations} ops)");
            }

            rank++;
        }
    }

    private static void AppendSysmon(StringBuilder sb, ReportContext context)
    {
        if (!context.SysmonAvailable)
        {
            sb.AppendLine("  Sysmon: not available (see README: enabling Sysmon)");
            return;
        }

        var counts = context.Sysmon.CountsByEventId;
        if (counts.Count == 0)
        {
            sb.AppendLine("  Sysmon: no events");
            return;
        }

        var parts = counts
            .OrderBy(kv => kv.Key)
            .Select(kv => $"{SysmonSummary.EventName(kv.Key)} {kv.Value}");
        sb.AppendLine("  Sysmon: " + string.Join(", ", parts));
        foreach (var s in context.Sysmon.ProcessStarts)
        {
            var parent = s.ParentImage is null ? string.Empty : $"  <- {FileName(s.ParentImage)}";
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"    started {FileName(s.Image)} (pid {s.ProcessId}){parent}");
        }
    }

    /// <summary>Last segment of a Windows path, independent of the OS this runs on.</summary>
    private static string FileName(string path)
    {
        var i = path.LastIndexOfAny(['\\', '/']);
        return i >= 0 ? path[(i + 1)..] : path;
    }

    private static string FormatIdle(TimeSpan idle) =>
        idle.TotalHours >= 1
            ? $"{(int)idle.TotalHours}h{idle.Minutes:D2}m"
            : idle.TotalMinutes >= 1
                ? $"{(int)idle.TotalMinutes}m{idle.Seconds:D2}s"
                : $"{idle.Seconds}s";
}
