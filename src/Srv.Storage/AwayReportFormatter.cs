using System.Globalization;
using System.Text;
using Srv.Core;

namespace Srv.Storage;

/// <summary>Renders an <see cref="AwayReport"/> as plain Chinese text for the console.</summary>
public static class AwayReportFormatter
{
    public static string Text(AwayReport r, Func<DateTime, DateTime>? toLocal = null)
    {
        toLocal ??= t => t.ToLocalTime();
        var sb = new StringBuilder();
        var from = toLocal(r.StartUtc);
        var to = toLocal(r.EndUtc);
        var sameDay = from.Date == to.Date;
        var toText = to.ToString(sameDay ? "HH:mm" : "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        var fromText = from.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        sb.AppendLine($"=== 离开期间报告：{fromText} – {toText}（{Duration(r.Duration)}）===");
        sb.AppendLine(Summary(r));
        sb.AppendLine();

        var unnamed = r.Disk.TotalBytes > 0 && r.DiskUnnamedBytes > 0
            ? string.Create(CultureInfo.InvariantCulture, $"，其中 {100.0 * r.DiskUnnamedBytes / r.Disk.TotalBytes:0}% 未能识别文件")
            : string.Empty;
        sb.AppendLine($"物理磁盘：读 {ByteFormat.Human(r.Disk.ReadBytes)}，写 {ByteFormat.Human(r.Disk.WriteBytes)}{unnamed}");
        AppendPrograms(sb, r.DiskPrograms, r.Disk.TotalBytes);

        sb.AppendLine(CultureInfo.InvariantCulture,
            $"文件读写（含缓存命中）：读 {ByteFormat.Human(r.File.ReadBytes)}，写 {ByteFormat.Human(r.File.WriteBytes)}");
        AppendPrograms(sb, r.FilePrograms, r.File.TotalBytes);

        if (r.ProcessStarts.Count > 0)
        {
            // Same program from the same parent is one line with a count, so a browser spawning
            // a hundred child processes does not hide the one scheduled task that matters.
            var groups = r.ProcessStarts
                .GroupBy(s => (Path: s.ProcessPath.ToUpperInvariant(), Parent: s.ParentPath?.ToUpperInvariant()))
                .Select(g => (First: g.First(), Count: g.Count()))
                .OrderBy(g => g.Count > 1)
                .ThenBy(g => g.First.TimeUtc)
                .ToList();
            sb.AppendLine(CultureInfo.InvariantCulture, $"期间启动的程序（{r.ProcessStarts.Count} 次，{groups.Count} 种）：");
            foreach (var (s, count) in groups.Take(15))
            {
                var parent = s.ParentPath is null ? string.Empty : $"，由 {FileName(s.ParentPath)} 启动";
                var times = count > 1 ? $" ×{count}" : string.Empty;
                sb.AppendLine(CultureInfo.InvariantCulture,
                    $"  {toLocal(s.TimeUtc):HH:mm:ss}  {s.ProcessName}{times}{parent}  {s.ProcessPath}");
            }

            if (groups.Count > 15)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"  …另有 {groups.Count - 15} 种");
            }
        }

        if (r.SystemChanges.Count > 0)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"期间的系统改动（{r.SystemChanges.Count} 条）：");
            foreach (var c in r.SystemChanges.Take(10))
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"  {toLocal(c.TimeUtc):HH:mm:ss}  {c.Area}/{c.Operation}  {c.Target}");
            }

            if (r.SystemChanges.Count > 10)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"  …另有 {r.SystemChanges.Count - 10} 条");
            }
        }

        var net = r.SysmonCounts.GetValueOrDefault(3);
        var dns = r.SysmonCounts.GetValueOrDefault(22);
        if (net + dns > 0)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"网络：{net} 次连接，{dns} 次 DNS 查询");
        }

        if (r.WarmupWindowsSkipped > 0)
        {
            sb.AppendLine("（采集器启动后的第一个窗口未计入：那时写盘的数据无法归属到程序）");
        }

        return sb.ToString();
    }

    /// <summary>One sentence: how long, how much disk I/O, and who caused most of it.</summary>
    public static string Summary(AwayReport r)
    {
        var text = $"离开 {Duration(r.Duration)}，硬盘读 {ByteFormat.Human(r.Disk.ReadBytes)}、写 {ByteFormat.Human(r.Disk.WriteBytes)}。";
        if (r.DiskPrograms.Count > 0 && r.Disk.TotalBytes > 0)
        {
            var top = r.DiskPrograms[0];
            var share = 100.0 * top.TotalBytes / r.Disk.TotalBytes;
            text += string.Create(CultureInfo.InvariantCulture,
                $"硬盘活动主要来自 {top.ProcessName}{(top.Label is null ? string.Empty : $"（{top.Label}）")}，占 {share:0}%。");
        }
        else
        {
            text += "期间几乎没有硬盘活动。";
        }

        return text;
    }

    private static void AppendPrograms(StringBuilder sb, IReadOnlyList<AwayProgram> programs, long layerTotal)
    {
        if (programs.Count == 0)
        {
            sb.AppendLine("  （无）");
            return;
        }

        var rank = 1;
        foreach (var p in programs)
        {
            var share = layerTotal > 0 ? $"{100.0 * p.TotalBytes / layerTotal:0}%" : "-";
            var label = p.Label is null ? string.Empty : $" [{p.Label}]";
            var via = p.ViaKernelBytes > 0 ? $"，其中 {ByteFormat.Human(p.ViaKernelBytes)} 由系统延迟写入" : string.Empty;
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"  {rank}. {p.ProcessName}{label}  {share}  读 {ByteFormat.Human(p.ReadBytes)} 写 {ByteFormat.Human(p.WriteBytes)}{via}");
            if (p.ProcessPath is not null)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"     {p.ProcessPath}");
            }

            foreach (var (dir, bytes) in p.TopDirectories)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"     └ {dir}  {ByteFormat.Human(bytes)}");
            }

            rank++;
        }
    }

    private static string Duration(TimeSpan d) =>
        d.TotalHours >= 1
            ? $"{(int)d.TotalHours} 小时 {d.Minutes} 分钟"
            : $"{Math.Max(1, (int)Math.Round(d.TotalMinutes))} 分钟";

    private static string FileName(string path)
    {
        var i = path.LastIndexOfAny(['\\', '/']);
        return i >= 0 ? path[(i + 1)..] : path;
    }
}
