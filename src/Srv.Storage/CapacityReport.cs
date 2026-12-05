using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using Srv.Storage.Events;

namespace Srv.Storage;

/// <summary>One day of collection: bytes on disk and the collector's own cost.</summary>
/// <param name="EventsBytes">events-YYYY-MM-DD.db with its side files.</param>
/// <param name="DiskBytes">srv-YYYY-MM-DD.db (per-window disk detail) with its side files.</param>
/// <param name="Minutes">Minutes with per-program metrics, i.e. minutes the collector ran.</param>
/// <param name="SelfCpuAvg">SystemResourceViewer.exe CPU as a share of the whole machine, averaged over <paramref name="Minutes"/>.</param>
/// <param name="SelfMemoryMax">Largest SystemResourceViewer.exe memory in a minute.</param>
/// <param name="EventsLost">ETW events the kernel dropped (from the per-window records).</param>
public sealed record CapacityDay(
    DateOnly Day,
    long EventsBytes,
    long DiskBytes,
    int Minutes,
    double? SelfCpuAvg,
    double? SelfCpuMax,
    long? SelfMemoryMax,
    long EventsLost,
    long ProcessEvents,
    long NetRows,
    long DnsRows);

/// <summary>The 3-day capacity and overhead report (task book §7.3, §7.4; M6 acceptance).</summary>
public sealed record CapacityReport(
    string DataDir,
    DateTime TimeUtc,
    IReadOnlyList<CapacityDay> Days,
    long MetricsBytes,
    long StateBytes,
    long OtherBytes,
    long TotalBytes)
{
    /// <summary>Target: at most 50 MB a day (§7.3).</summary>
    public const long DayTargetBytes = 50L * 1024 * 1024;

    /// <summary>Target: service CPU below 1 % on average (§7.4).</summary>
    public const double CpuTarget = 1.0;

    /// <summary>Target: resident memory below 200 MB (§7.4).</summary>
    public const long MemoryTargetBytes = 200L * 1024 * 1024;

    /// <summary>Days with at least <paramref name="minMinutes"/> minutes of collection (partial first and last days are left out of averages).</summary>
    public IReadOnlyList<CapacityDay> FullDays(int minMinutes = 20 * 60) => Days.Where(d => d.Minutes >= minMinutes).ToList();

    public static CapacityReport Build(string dataDir, Func<DateTime>? clock = null)
    {
        var days = new SortedDictionary<DateOnly, (long Events, long Disk)>();
        long metrics = 0, state = 0, other = 0;
        foreach (var dir in new[] { dataDir, Path.Combine(dataDir, Srv.Core.DataLayout.UserFolder) }.Where(Directory.Exists))
        {
            foreach (var f in Directory.EnumerateFiles(dir))
            {
                var name = Path.GetFileName(f);
                var len = new FileInfo(f).Length;
                var stem = name;
                foreach (var side in new[] { "-wal", "-shm", "-journal" })
                {
                    if (stem.EndsWith(side, StringComparison.Ordinal))
                    {
                        stem = stem[..^side.Length];
                    }
                }

                if (Day(stem, "events-") is { } e)
                {
                    var v = days.GetValueOrDefault(e);
                    days[e] = (v.Events + len, v.Disk);
                }
                else if (Day(stem, SqliteWindowStore.FilePrefix) is { } d)
                {
                    var v = days.GetValueOrDefault(d);
                    days[d] = (v.Events, v.Disk + len);
                }
                else if (stem.StartsWith(MetricsStore.FilePrefix, StringComparison.Ordinal))
                {
                    metrics += len;
                }
                else if (stem is "state.db" or "sessions.db" or "programs.db" or "inventory.db")
                {
                    state += len;
                }
                else
                {
                    other += len;
                }
            }
        }

        var list = days.Select(kv => Measure(dataDir, kv.Key, kv.Value.Events, kv.Value.Disk)).ToList();
        return new CapacityReport(dataDir, (clock ?? (() => DateTime.UtcNow))(), list, metrics, state, other,
            list.Sum(d => d.EventsBytes + d.DiskBytes) + metrics + state + other);
    }

    private static DateOnly? Day(string name, string prefix) =>
        name.StartsWith(prefix, StringComparison.Ordinal) && name.EndsWith(".db", StringComparison.Ordinal)
        && DateOnly.TryParseExact(name[prefix.Length..^3], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;

    private static CapacityDay Measure(string dataDir, DateOnly day, long eventsBytes, long diskBytes)
    {
        int minutes = 0;
        double? cpuAvg = null, cpuMax = null;
        long? memMax = null;
        long lost = 0, procs = 0, net = 0, dns = 0;
        var events = Path.Combine(dataDir, DayFileName(day));
        if (File.Exists(events))
        {
            using var c = ReadOnlyDb.Open(events);
            minutes = (int)Scalar(c, "SELECT COUNT(DISTINCT minute_ms) FROM minute_metrics;");
            using (var cmd = c.CreateCommand())
            {
                // Every copy of this program (page and service) summed per minute, averaged over the minutes collected:
                // SystemResourceViewer.exe, the download as named (SystemResourceViewer-1.0.42-win-x64.exe),
                // and srv-collector.exe from before the rename.
                cmd.CommandText = """
                    SELECT SUM(cpu), MAX(cpu), MAX(mem) FROM (
                        SELECT m.minute_ms, SUM(m.cpu_avg) AS cpu, SUM(m.memory_max) AS mem
                        FROM minute_metrics m JOIN strings s ON s.id = m.image_id
                        WHERE lower(s.text) LIKE '%systemresourceviewer%.exe' OR lower(s.text) LIKE '%srv-collector.exe'
                        GROUP BY m.minute_ms);
                    """;
                using var r = cmd.ExecuteReader();
                if (r.Read() && !r.IsDBNull(0) && minutes > 0)
                {
                    cpuAvg = r.GetDouble(0) / minutes;
                    cpuMax = r.GetDouble(1);
                    memMax = r.GetInt64(2);
                }
            }

            procs = Scalar(c, "SELECT COUNT(*) FROM process_events;");
            net = Scalar(c, "SELECT COUNT(*) FROM net_flows;");
            dns = Scalar(c, "SELECT COUNT(*) FROM dns_queries;");
        }

        var disk = Path.Combine(dataDir, SqliteWindowStore.FileNameFor(day));
        if (File.Exists(disk))
        {
            using var c = ReadOnlyDb.Open(disk);
            lost = Scalar(c, "SELECT COALESCE(SUM(etw_events_lost), 0) FROM windows;");
            if (memMax is null)
            {
                var self = Scalar(c, "SELECT COALESCE(MAX(self_private_bytes), 0) FROM system_usage;");
                memMax = self > 0 ? self : null;
            }
        }

        return new CapacityDay(day, eventsBytes, diskBytes, minutes, cpuAvg, cpuMax, memMax, lost, procs, net, dns);
    }

    private static string DayFileName(DateOnly day) => "events-" + day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + ".db";

    private static long Scalar(SqliteConnection c, string sql)
    {
        try
        {
            using var cmd = c.CreateCommand();
            cmd.CommandText = sql;
            return Convert.ToInt64(cmd.ExecuteScalar() ?? 0L, CultureInfo.InvariantCulture);
        }
        catch (SqliteException)
        {
            return 0;
        }
    }

    public string Markdown()
    {
        static string Mb(long b) => (b / 1024d / 1024d).ToString("0.0", CultureInfo.InvariantCulture) + " MB";
        static string Pct(double? v) => v is { } x ? x.ToString("0.00", CultureInfo.InvariantCulture) + "%" : "—";

        var sb = new StringBuilder();
        sb.AppendLine("| 日期 | 事件库 | 磁盘明细库 | 合计 | 采集分钟 | 自身 CPU 平均 | 自身 CPU 峰值（分钟） | 自身内存峰值 | 丢事件 | 进程事件 | 网络行 | DNS 行 |");
        sb.AppendLine("|---|---|---|---|---|---|---|---|---|---|---|---|");
        foreach (var d in Days)
        {
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"| {d.Day:yyyy-MM-dd} | {Mb(d.EventsBytes)} | {Mb(d.DiskBytes)} | {Mb(d.EventsBytes + d.DiskBytes)} | {d.Minutes} | {Pct(d.SelfCpuAvg)} | {Pct(d.SelfCpuMax)} | {(d.SelfMemoryMax is { } m ? Mb(m) : "—")} | {d.EventsLost} | {d.ProcessEvents} | {d.NetRows} | {d.DnsRows} |");
        }

        var full = FullDays();
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"月指标库 {Mb(MetricsBytes)}，状态库（state / sessions / programs）{Mb(StateBytes)}，其他 {Mb(OtherBytes)}，数据目录合计 {Mb(TotalBytes)}。");
        if (full.Count == 0)
        {
            sb.AppendLine();
            sb.AppendLine("还没有采集满 20 小时的整天，下面的验收结论要等连续运行 3 天后再看。");
            return sb.ToString();
        }

        var perDay = full.Average(d => (double)(d.EventsBytes + d.DiskBytes));
        var cpu = full.Where(d => d.SelfCpuAvg is not null).Select(d => d.SelfCpuAvg!.Value).DefaultIfEmpty().Average();
        var mem = full.Max(d => d.SelfMemoryMax ?? 0);
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"按 {full.Count} 个整天：");
        sb.AppendLine();
        var steady = full.Average(d => (double)d.EventsBytes) * 14 + full.Average(d => (double)d.DiskBytes) * 7 + MetricsBytes * 3 + StateBytes;
        sb.AppendLine(CultureInfo.InvariantCulture, $"- 每天数据量平均 {Mb((long)perDay)}（目标 ≤ 50 MB）：{(perDay <= DayTargetBytes ? "达标" : "未达标")}；保留期满后的稳定占用约 {Mb((long)steady)}（事件 14 天、磁盘明细 7 天、月指标 90 天、状态永久；目标一年 ≤ 2 GB）");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- 自身 CPU 平均 {Pct(cpu)}（目标 < 1%）：{(cpu < CpuTarget ? "达标" : "未达标")}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- 自身内存峰值 {Mb(mem)}（目标 < 200 MB）：{(mem < MemoryTargetBytes ? "达标" : "未达标")}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- 丢事件合计 {full.Sum(d => d.EventsLost)}");
        return sb.ToString();
    }
}
