using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Srv.Core;
using Srv.Storage;

namespace Srv.Web;

/// <summary>
/// Turns the aggregated data for a time range into the text sent to the model. Only summaries go
/// out: program names and paths, folders, byte counts, start counts. No file names, no command
/// lines, and the Windows account name is replaced by %USERPROFILE%.
/// </summary>
public static partial class LlmPrompt
{
    public const string DefaultSystemPrompt = """
        你是一名 Windows 系统分析助手。用户在电脑上运行了一个采集器，记录了每个程序的硬盘读写、读写最多的目录、新启动的进程，以及网络连接和 DNS 查询的次数。下面会给出某个时段的汇总数据。

        请用中文回答，按下面的顺序：
        1. 一句话结论：这段时间硬盘主要在忙什么。
        2. 主要来源：逐个说明占比较大的程序是什么软件、它在那些目录里大概在做什么（同步、缓存、索引、更新、日志等），这种行为是否正常。
        3. 值得注意的地方：计划任务、系统维护、更新程序、不常见的路径或启动关系。如果有看起来可疑的进程，说明理由和核实办法；没有就直接说没有。
        4. 建议：如果用户想让硬盘安静一些，可以怎么做（关闭或推迟同步、调整计划任务、排除目录等），每条建议说明影响。

        只根据给出的数据判断。数据不足以下结论时，要明确说“不确定”，并说明还需要看什么。不要编造数据里没有的程序或数字。
        """;

    /// <summary>Builds the user message for one range.</summary>
    /// <param name="toLocal">Converts UTC to the time shown to the model (the user's local time).</param>
    public static string Build(
        AwayReport summary,
        IReadOnlyList<AwayReport> awayPeriods,
        IReadOnlyList<SeriesPoint> series,
        Func<DateTime, DateTime>? toLocal = null)
    {
        toLocal ??= t => t.ToLocalTime();
        var sb = new StringBuilder();
        var inv = CultureInfo.InvariantCulture;
        var from = toLocal(summary.StartUtc);
        var to = toLocal(summary.EndUtc);
        sb.AppendLine(inv, $"时段：{from:yyyy-MM-dd HH:mm} 至 {to:yyyy-MM-dd HH:mm}（本地时间，共 {Minutes(summary.Duration)}），有数据的统计窗口 {summary.Windows} 个。");

        if (awayPeriods.Count > 0)
        {
            sb.AppendLine("其中用户离开电脑的时段：");
            foreach (var a in awayPeriods)
            {
                sb.AppendLine(inv, $"- {toLocal(a.StartUtc):HH:mm} 至 {toLocal(a.EndUtc):HH:mm}（{Minutes(a.Duration)}）");
            }
        }
        else
        {
            sb.AppendLine("这段时间用户一直在使用电脑（没有超过 5 分钟的空闲）。");
        }

        sb.AppendLine();
        var unknown = summary.Disk.TotalBytes > 0 ? 100.0 * summary.DiskUnnamedBytes / summary.Disk.TotalBytes : 0;
        sb.AppendLine(inv, $"物理磁盘合计：读 {ByteFormat.Human(summary.Disk.ReadBytes)}，写 {ByteFormat.Human(summary.Disk.WriteBytes)}，{unknown:0.#}% 的字节没有拿到文件名。");
        Programs(sb, "物理磁盘读写最多的程序（“延迟写入”指由系统缓存稍后写盘、已归回该程序的部分）：", summary.DiskPrograms, summary.Disk.TotalBytes, 10);
        sb.AppendLine();
        sb.AppendLine(inv, $"文件读写合计（含缓存命中，不一定落盘）：读 {ByteFormat.Human(summary.File.ReadBytes)}，写 {ByteFormat.Human(summary.File.WriteBytes)}。");
        Programs(sb, "文件读写最多的程序：", summary.FilePrograms, summary.File.TotalBytes, 5);

        var peaks = series.OrderByDescending(p => p.DiskReadBytes + p.DiskWriteBytes).Take(5).OrderBy(p => p.StartUtc).ToList();
        if (peaks.Count > 0 && peaks[0].Seconds > 0)
        {
            sb.AppendLine();
            sb.AppendLine(inv, $"硬盘最忙的 {peaks.Count} 个时间点（每点 {peaks[0].Seconds} 秒）：");
            foreach (var p in peaks)
            {
                sb.AppendLine(inv, $"- {toLocal(p.StartUtc):HH:mm:ss}：读 {ByteFormat.Human(p.DiskReadBytes)}，写 {ByteFormat.Human(p.DiskWriteBytes)}");
            }
        }

        sb.AppendLine();
        if (summary.ProcessStarts.Count == 0)
        {
            sb.AppendLine("期间没有记录到进程启动（可能没有开启 Sysmon）。");
        }
        else
        {
            var groups = summary.ProcessStarts
                .GroupBy(s => (Path: s.ProcessPath.ToUpperInvariant(), Parent: s.ParentPath?.ToUpperInvariant()))
                .Select(g => (First: g.First(), Count: g.Count()))
                .OrderBy(g => g.Count > 1)
                .ThenBy(g => g.First.TimeUtc)
                .ToList();
            sb.AppendLine(inv, $"期间启动的进程（共 {summary.ProcessStarts.Count} 次，{groups.Count} 种；同一程序由同一父进程多次启动合并为一行）：");
            foreach (var (s, count) in groups.Take(40))
            {
                var parent = s.ParentPath is null ? "父进程未知" : "父进程 " + Mask(s.ParentPath);
                sb.AppendLine(inv, $"- {toLocal(s.TimeUtc):HH:mm:ss} {Mask(s.ProcessPath)}，{parent}{(count > 1 ? $"，共 {count} 次" : string.Empty)}");
            }

            if (groups.Count > 40)
            {
                sb.AppendLine(inv, $"- 另有 {groups.Count - 40} 种未列出");
            }
        }

        var c = summary.SysmonCounts;
        if (c.Count > 0)
        {
            sb.AppendLine(inv,
                $"Sysmon 事件次数：网络连接 {c.GetValueOrDefault(3)}，DNS 查询 {c.GetValueOrDefault(22)}，文件创建 {c.GetValueOrDefault(11)}，文件删除 {c.GetValueOrDefault(26) + c.GetValueOrDefault(23)}，进程结束 {c.GetValueOrDefault(5)}。");
        }

        return sb.ToString();
    }

    /// <summary>Replaces X:\Users\&lt;name&gt; with %USERPROFILE% so the account name is not sent.</summary>
    public static string Mask(string path) => UserProfile().Replace(path, "%USERPROFILE%");

    private static void Programs(StringBuilder sb, string title, IReadOnlyList<AwayProgram> programs, long total, int max)
    {
        if (programs.Count == 0)
        {
            sb.AppendLine("（没有记录）");
            return;
        }

        sb.AppendLine(title);
        foreach (var p in programs.Take(max))
        {
            var share = total > 0 ? string.Create(CultureInfo.InvariantCulture, $"{100.0 * p.TotalBytes / total:0}%") : "-";
            var label = p.Label is null ? string.Empty : $"（Windows 服务：{p.Label}）";
            var via = p.ViaKernelBytes > 0 ? $"，其中延迟写入 {ByteFormat.Human(p.ViaKernelBytes)}" : string.Empty;
            var path = p.ProcessPath is null ? "路径未知或系统进程" : Mask(p.ProcessPath);
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"- {p.ProcessName}{label}，{path}，占 {share}，读 {ByteFormat.Human(p.ReadBytes)}，写 {ByteFormat.Human(p.WriteBytes)}{via}");
            foreach (var d in p.TopDirectories)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"    目录 {Mask(d.Directory)}：{ByteFormat.Human(d.Bytes)}");
            }
        }
    }

    private static string Minutes(TimeSpan d) =>
        d.TotalHours >= 1
            ? $"{(int)d.TotalHours} 小时 {d.Minutes} 分钟"
            : $"{Math.Max(1, (int)Math.Round(d.TotalMinutes))} 分钟";

    [GeneratedRegex(@"(?<![^\s""'(])[A-Za-z]:\\Users\\(?!(?:Public|Default)(?:\\|$))[^\\]+", RegexOptions.IgnoreCase)]
    private static partial Regex UserProfile();
}
