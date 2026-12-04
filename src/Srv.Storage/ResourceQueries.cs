using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Srv.Storage;

/// <summary>Whole-machine use over one bucket of time, for charts.</summary>
public sealed record ResourcePoint(
    DateTime StartUtc,
    int Seconds,
    double? CpuAvg,
    double? CpuMax,
    long MemoryUsedAvg,
    long MemoryTotal,
    double? GpuAvg,
    double? GpuMax,
    long NetSentBytes,
    long NetRecvBytes,
    long? SelfPrivateMax,
    int? FileNamesMax,
    double CoveredSeconds);

/// <summary>A program's CPU, memory, GPU and network use over a time range.</summary>
/// <param name="AvgCpuPercent">Average share of the whole machine over the covered time.</param>
/// <param name="Windows">Windows in which the program was among the top users.</param>
public sealed record ResourceProgram(
    string ProcessName,
    string? ProcessPath,
    double AvgCpuPercent,
    double PeakCpuPercent,
    double CpuSeconds,
    long AvgWorkingSetBytes,
    long PeakWorkingSetBytes,
    double? AvgGpuPercent,
    double? PeakGpuPercent,
    long? PeakGpuMemoryBytes,
    long NetSentBytes,
    long NetRecvBytes,
    int MaxProcesses,
    int Windows);

/// <summary>CPU, memory, GPU and network over a time range.</summary>
/// <param name="Recorded">False when no window in the range has resource data (older version, or not collected).</param>
public sealed record ResourceSummary(
    DateTime FromUtc,
    DateTime ToUtc,
    bool Recorded,
    int Windows,
    double CoveredSeconds,
    double? AvgCpuPercent,
    double? PeakCpuPercent,
    long AvgMemoryUsedBytes,
    long MemoryTotalBytes,
    double? AvgGpuPercent,
    double? PeakGpuPercent,
    long NetSentBytes,
    long NetRecvBytes,
    IReadOnlyList<ResourceProgram> Programs);

/// <summary>One stored window reduced to what the alert rules need.</summary>
public sealed record ActivityWindow(DateTime StartUtc, DateTime EndUtc, double? IdleSeconds, long DiskWriteBytes, long DiskReadBytes, long NetSentBytes, long NetRecvBytes);

/// <summary>A program path seen in the stored data, with the first and last time it appeared.</summary>
public sealed record SeenProgram(string Path, string Name, DateTime FirstUtc, DateTime LastUtc);

public sealed partial class AwayReportBuilder
{
    /// <summary>The daily files that can hold windows between the two times (±1 day for time zones).</summary>
    private IEnumerable<string> FilesFor(DateTime fromUtc, DateTime toUtc)
    {
        if (!Directory.Exists(dataDir))
        {
            yield break;
        }

        var firstDay = DateOnly.FromDateTime(fromUtc).AddDays(-1);
        var lastDay = DateOnly.FromDateTime(toUtc).AddDays(1);
        for (var day = firstDay; day <= lastDay; day = day.AddDays(1))
        {
            var path = Path.Combine(dataDir, SqliteWindowStore.FileNameFor(day));
            if (System.IO.File.Exists(path))
            {
                yield return path;
            }
        }
    }

    private sealed record UsageRow(
        DateTime StartUtc, DateTime EndUtc, double? Cpu, long MemUsed, long MemTotal, double? Gpu,
        long Sent, long Recv, long? SelfPrivate, int? FileNames);

    private List<UsageRow> ReadUsage(DateTime fromUtc, DateTime toUtc)
    {
        var rows = new List<UsageRow>();
        foreach (var file in FilesFor(fromUtc, toUtc))
        {
            using var c = Open(file);
            if (!HasTable(c, "system_usage"))
            {
                continue;
            }

            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                SELECT w.start_utc, w.end_utc, s.cpu_percent, s.memory_used_bytes, s.memory_total_bytes, s.gpu_percent,
                       s.net_sent_bytes, s.net_recv_bytes, s.self_private_bytes, s.file_names
                FROM system_usage s JOIN windows w ON w.id = s.window_id
                WHERE w.end_utc > $from AND w.end_utc <= $to;
                """;
            cmd.Parameters.AddWithValue("$from", Iso(fromUtc));
            cmd.Parameters.AddWithValue("$to", Iso(toUtc));
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                rows.Add(new UsageRow(
                    ParseUtc(r.GetString(0)), ParseUtc(r.GetString(1)),
                    r.IsDBNull(2) ? null : r.GetDouble(2), r.GetInt64(3), r.GetInt64(4),
                    r.IsDBNull(5) ? null : r.GetDouble(5), r.GetInt64(6), r.GetInt64(7),
                    r.IsDBNull(8) ? null : r.GetInt64(8), r.IsDBNull(9) ? null : r.GetInt32(9)));
            }
        }

        return rows.OrderBy(r => r.StartUtc).ToList();
    }

    /// <summary>CPU, memory, GPU and network over time, in buckets of <paramref name="bucketSeconds"/>.</summary>
    public IReadOnlyList<ResourcePoint> ResourceSeries(DateTime fromUtc, DateTime toUtc, int bucketSeconds)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(bucketSeconds, 1);
        var bucketTicks = TimeSpan.FromSeconds(bucketSeconds).Ticks;
        return ReadUsage(fromUtc, toUtc)
            .GroupBy(u => u.StartUtc.Ticks / bucketTicks)
            .OrderBy(g => g.Key)
            .Select(g =>
            {
                var cpu = g.Where(u => u.Cpu.HasValue).Select(u => u.Cpu!.Value).ToList();
                var gpu = g.Where(u => u.Gpu.HasValue).Select(u => u.Gpu!.Value).ToList();
                return new ResourcePoint(
                    new DateTime(g.Key * bucketTicks, DateTimeKind.Utc),
                    bucketSeconds,
                    cpu.Count > 0 ? Math.Round(cpu.Average(), 2) : null,
                    cpu.Count > 0 ? cpu.Max() : null,
                    (long)g.Average(u => u.MemUsed),
                    g.Max(u => u.MemTotal),
                    gpu.Count > 0 ? Math.Round(gpu.Average(), 2) : null,
                    gpu.Count > 0 ? gpu.Max() : null,
                    g.Sum(u => u.Sent),
                    g.Sum(u => u.Recv),
                    g.Max(u => u.SelfPrivate),
                    g.Max(u => u.FileNames),
                    g.Sum(u => (u.EndUtc - u.StartUtc).TotalSeconds));
            })
            .ToList();
    }

    /// <summary>Per-program CPU, memory, GPU and network over a range.</summary>
    /// <param name="sort">"cpu", "memory", "gpu" or "net".</param>
    public ResourceSummary Resources(DateTime fromUtc, DateTime toUtc, int top = 15, string sort = "cpu")
    {
        var usage = ReadUsage(fromUtc, toUtc);
        var covered = usage.Sum(u => (u.EndUtc - u.StartUtc).TotalSeconds);
        var programs = new Dictionary<string, ProgramAcc>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in FilesFor(fromUtc, toUtc))
        {
            using var c = Open(file);
            if (!HasTable(c, "process_resources"))
            {
                continue;
            }

            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                SELECT p.process_name, p.process_path, p.processes, p.cpu_percent, p.cpu_seconds, p.working_set_bytes,
                       p.gpu_percent, p.gpu_memory_bytes, p.net_sent_bytes, p.net_recv_bytes,
                       (julianday(w.end_utc) - julianday(w.start_utc)) * 86400.0
                FROM process_resources p JOIN windows w ON w.id = p.window_id
                WHERE w.end_utc > $from AND w.end_utc <= $to;
                """;
            cmd.Parameters.AddWithValue("$from", Iso(fromUtc));
            cmd.Parameters.AddWithValue("$to", Iso(toUtc));
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var name = r.GetString(0);
                var path = r.IsDBNull(1) ? null : r.GetString(1);
                var key = path ?? name;
                if (!programs.TryGetValue(key, out var a))
                {
                    a = new ProgramAcc(name, path);
                    programs[key] = a;
                }

                var seconds = r.IsDBNull(10) ? 10 : r.GetDouble(10);
                var cpu = r.GetDouble(3);
                a.Windows++;
                a.MaxProcesses = Math.Max(a.MaxProcesses, r.GetInt32(2));
                a.CpuWeighted += cpu * seconds;
                a.PeakCpu = Math.Max(a.PeakCpu, cpu);
                a.CpuSeconds += r.GetDouble(4);
                var ws = r.GetInt64(5);
                a.WorkingSetSum += ws;
                a.PeakWorkingSet = Math.Max(a.PeakWorkingSet, ws);
                if (!r.IsDBNull(6))
                {
                    var g = r.GetDouble(6);
                    a.GpuWeighted = (a.GpuWeighted ?? 0) + g * seconds;
                    a.PeakGpu = Math.Max(a.PeakGpu ?? 0, g);
                }

                if (!r.IsDBNull(7))
                {
                    a.PeakGpuMemory = Math.Max(a.PeakGpuMemory ?? 0, r.GetInt64(7));
                }

                a.Sent += r.GetInt64(8);
                a.Recv += r.GetInt64(9);
            }
        }

        var list = programs.Values.Select(a => new ResourceProgram(
            a.Name,
            a.Path,
            covered > 0 ? Math.Round(a.CpuWeighted / covered, 2) : 0,
            Math.Round(a.PeakCpu, 2),
            Math.Round(a.CpuSeconds, 1),
            a.Windows > 0 ? a.WorkingSetSum / a.Windows : 0,
            a.PeakWorkingSet,
            a.GpuWeighted is { } gw && covered > 0 ? Math.Round(gw / covered, 2) : null,
            a.PeakGpu,
            a.PeakGpuMemory,
            a.Sent,
            a.Recv,
            a.MaxProcesses,
            a.Windows));

        Func<ResourceProgram, double> metric = sort switch
        {
            "memory" => p => p.PeakWorkingSetBytes,
            "gpu" => p => p.AvgGpuPercent ?? 0,
            "net" => p => p.NetSentBytes + p.NetRecvBytes,
            _ => p => p.CpuSeconds,
        };

        var cpus = usage.Where(u => u.Cpu.HasValue).Select(u => (u.Cpu!.Value, (u.EndUtc - u.StartUtc).TotalSeconds)).ToList();
        var gpus = usage.Where(u => u.Gpu.HasValue).Select(u => (u.Gpu!.Value, (u.EndUtc - u.StartUtc).TotalSeconds)).ToList();
        return new ResourceSummary(
            fromUtc,
            toUtc,
            usage.Count > 0,
            usage.Count,
            covered,
            Weighted(cpus),
            cpus.Count > 0 ? cpus.Max(c => c.Item1) : null,
            usage.Count > 0 ? (long)usage.Average(u => u.MemUsed) : 0,
            usage.Count > 0 ? usage.Max(u => u.MemTotal) : 0,
            Weighted(gpus),
            gpus.Count > 0 ? gpus.Max(g => g.Item1) : null,
            usage.Sum(u => u.Sent),
            usage.Sum(u => u.Recv),
            list.Where(p => metric(p) > 0).OrderByDescending(metric).ThenBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase).Take(top).ToList());
    }

    private static double? Weighted(List<(double Value, double Seconds)> values)
    {
        var total = values.Sum(v => v.Seconds);
        return total > 0 ? Math.Round(values.Sum(v => v.Value * v.Seconds) / total, 2) : null;
    }

    /// <summary>Windows with idle time, disk writes and network bytes, for alert rules.</summary>
    public IReadOnlyList<ActivityWindow> Activity(DateTime fromUtc, DateTime toUtc)
    {
        var net = ReadUsage(fromUtc, toUtc).ToDictionary(u => u.StartUtc.Ticks, u => (u.Sent, u.Recv));
        return ReadWindows(fromUtc, toUtc)
            .Where(w => w.EndUtc > fromUtc && w.EndUtc <= toUtc)
            .Select(w =>
            {
                var n = net.GetValueOrDefault(w.StartUtc.Ticks);
                return new ActivityWindow(w.StartUtc, w.EndUtc, w.IdleSeconds, w.IsWarmup ? 0 : w.DiskWrite, w.IsWarmup ? 0 : w.DiskRead, n.Sent, n.Recv);
            })
            .ToList();
    }

    /// <summary>
    /// Every program path that shows up in windows ending between the two times: disk and file I/O,
    /// CPU/memory, process starts and network connections.
    /// </summary>
    public IReadOnlyList<SeenProgram> ProgramsSeen(DateTime fromUtc, DateTime toUtc)
    {
        var seen = new Dictionary<string, SeenProgram>(StringComparer.OrdinalIgnoreCase);
        void Add(string? path, string name, DateTime first, DateTime last)
        {
            if (string.IsNullOrWhiteSpace(path) || path.Length < 4 || path[1] != ':')
            {
                return; // only real files, not "System" or \Device\ paths
            }

            seen[path] = seen.TryGetValue(path, out var s)
                ? s with { FirstUtc = first < s.FirstUtc ? first : s.FirstUtc, LastUtc = last > s.LastUtc ? last : s.LastUtc }
                : new SeenProgram(path, name.Length > 0 ? name : System.IO.Path.GetFileName(path), first, last);
        }

        var tables = new (string Table, string Time)[]
        {
            ("process_io", "w.end_utc"),
            ("process_resources", "w.end_utc"),
            ("process_starts", "t.time_utc"),
            ("network_connections", "t.first_utc"),
        };
        foreach (var file in FilesFor(fromUtc, toUtc))
        {
            using var c = Open(file);
            foreach (var (table, time) in tables)
            {
                if (!HasTable(c, table))
                {
                    continue;
                }

                using var cmd = c.CreateCommand();
                cmd.CommandText = $"""
                    SELECT t.process_path, MAX(t.process_name), MIN({time}), MAX({time})
                    FROM {table} t JOIN windows w ON w.id = t.window_id
                    WHERE w.end_utc > $from AND w.end_utc <= $to AND t.process_path IS NOT NULL
                    GROUP BY t.process_path COLLATE NOCASE;
                    """;
                cmd.Parameters.AddWithValue("$from", Iso(fromUtc));
                cmd.Parameters.AddWithValue("$to", Iso(toUtc));
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    Add(r.GetString(0), r.IsDBNull(1) ? string.Empty : r.GetString(1), ParseUtc(r.GetString(2)), ParseUtc(r.GetString(3)));
                }
            }
        }

        return seen.Values.OrderBy(s => s.FirstUtc).ToList();
    }

    private sealed class ProgramAcc(string name, string? path)
    {
        public readonly string Name = name;
        public readonly string? Path = path;
        public int Windows;
        public int MaxProcesses;
        public double CpuWeighted;
        public double PeakCpu;
        public double CpuSeconds;
        public long WorkingSetSum;
        public long PeakWorkingSet;
        public double? GpuWeighted;
        public double? PeakGpu;
        public long? PeakGpuMemory;
        public long Sent;
        public long Recv;
    }
}
