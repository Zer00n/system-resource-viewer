using System.Globalization;
using Microsoft.Data.Sqlite;
using Srv.Core;

namespace Srv.Storage;

/// <summary>A program's I/O over a whole away period.</summary>
public sealed record AwayProgram(
    string ProcessName,
    string? ProcessPath,
    string? Label,
    long ReadBytes,
    long WriteBytes,
    long ViaKernelBytes,
    IReadOnlyList<AwayDirectory> TopDirectories)
{
    public long TotalBytes => ReadBytes + WriteBytes;
}

/// <summary>A folder a program read or wrote during an away period, with bytes read plus written.</summary>
public sealed record AwayDirectory(string Directory, long Bytes);

/// <summary>A program started while the user was away (Sysmon event 1).</summary>
public sealed record AwayProcessStart(DateTime TimeUtc, string ProcessName, string ProcessPath, string? CommandLine, string? ParentPath);

/// <summary>Everything that happened during one away period.</summary>
public sealed record AwayReport(
    DateTime StartUtc,
    DateTime EndUtc,
    int Windows,
    int WarmupWindowsSkipped,
    IoTotals Disk,
    long DiskUnnamedBytes,
    IoTotals File,
    IReadOnlyList<AwayProgram> DiskPrograms,
    IReadOnlyList<AwayProgram> FilePrograms,
    IReadOnlyList<AwayProcessStart> ProcessStarts,
    IReadOnlyDictionary<int, long> SysmonCounts)
{
    public TimeSpan Duration => EndUtc - StartUtc;

    /// <summary>What the targeted watchers recorded in the period (persistence keys, new executables, services, tasks, installs, Defender).</summary>
    public IReadOnlyList<Events.WatchEventRow> SystemChanges { get; init; } = [];
}

/// <summary>
/// I/O summed over one bucket of time, for charts. <see cref="CoveredSeconds"/> is how much of the
/// bucket had windows, so a rate is bytes / CoveredSeconds even for a bucket the collector only partly saw.
/// </summary>
public sealed record SeriesPoint(
    DateTime StartUtc,
    int Seconds,
    long DiskReadBytes,
    long DiskWriteBytes,
    long FileReadBytes,
    long FileWriteBytes,
    double? MaxIdleSeconds,
    int Windows,
    double CoveredSeconds);

/// <summary>Reads the daily databases and builds <see cref="AwayReport"/>s.</summary>
public sealed partial class AwayReportBuilder(string dataDir)
{
    /// <summary>
    /// Finds away periods between <paramref name="fromUtc"/> and <paramref name="toUtc"/> and builds a report for each.
    /// </summary>
    public IReadOnlyList<AwayReport> Build(DateTime fromUtc, DateTime toUtc, TimeSpan awayThreshold, int topPrograms = 5)
    {
        var windows = ReadWindows(fromUtc, toUtc);
        if (windows.Count == 0)
        {
            return [];
        }

        // A gap of more than three typical windows means the collector was not running.
        var typical = windows.Select(w => (w.EndUtc - w.StartUtc).TotalSeconds).Order().ElementAt(windows.Count / 2);
        var periods = AwayDetector.Find(
            windows.Select(w => new WindowIdle(w.StartUtc, w.EndUtc, w.IdleSeconds)),
            awayThreshold,
            TimeSpan.FromSeconds(Math.Max(typical * 3, 30)));

        return periods.Select(p => BuildOne(p, windows, topPrograms)).ToList();
    }

    /// <summary>
    /// Sums everything in one time range (any range, not only an away period): the same numbers an
    /// away report shows. Used by the web UI for the range the user selected.
    /// </summary>
    public AwayReport Summarize(DateTime fromUtc, DateTime toUtc, int topPrograms = 10) =>
        BuildOne(new AwayPeriod(fromUtc, toUtc), ReadWindows(fromUtc, toUtc), topPrograms);

    /// <summary>
    /// Disk and file I/O over time, summed into buckets of <paramref name="bucketSeconds"/>.
    /// Buckets with no stored window are left out, so gaps (collector not running) stay visible.
    /// </summary>
    public IReadOnlyList<SeriesPoint> Series(DateTime fromUtc, DateTime toUtc, int bucketSeconds)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(bucketSeconds, 1);
        var bucketTicks = TimeSpan.FromSeconds(bucketSeconds).Ticks;
        return ReadWindows(fromUtc, toUtc)
            .GroupBy(w => w.StartUtc.Ticks / bucketTicks)
            .OrderBy(g => g.Key)
            .Select(g => new SeriesPoint(
                new DateTime(g.Key * bucketTicks, DateTimeKind.Utc),
                bucketSeconds,
                g.Sum(w => w.DiskRead),
                g.Sum(w => w.DiskWrite),
                g.Sum(w => w.FileRead),
                g.Sum(w => w.FileWrite),
                g.Max(w => w.IdleSeconds),
                g.Count(),
                g.Sum(w => (w.EndUtc - w.StartUtc).TotalSeconds)))
            .ToList();
    }

    private AwayReport BuildOne(AwayPeriod period, IReadOnlyList<StoredWindow> all, int topPrograms)
    {
        // Windows that end inside the period. The window in which the user left counts too.
        var inPeriod = all.Where(w => w.EndUtc > period.StartUtc && w.EndUtc <= period.EndUtc).ToList();
        var used = inPeriod.Where(w => !w.IsWarmup).ToList();

        var disk = new Dictionary<(string Name, string? Path), ProgramSum>();
        var file = new Dictionary<(string Name, string? Path), ProgramSum>();
        var starts = new List<AwayProcessStart>();
        var sysmon = new Dictionary<int, long>();
        long dr = 0, dw = 0, dops = 0, dun = 0, fr = 0, fw = 0, fops = 0;

        foreach (var group in used.GroupBy(w => w.File))
        {
            using var c = Open(group.Key);
            var ids = string.Join(",", group.Select(w => w.Id.ToString(CultureInfo.InvariantCulture)));
            foreach (var w in group)
            {
                dr += w.DiskRead; dw += w.DiskWrite; dops += w.DiskOps; dun += w.DiskUnnamed;
                fr += w.FileRead; fw += w.FileWrite; fops += w.FileOps;
            }

            ReadPrograms(c, ids, disk, file);
            ReadStarts(c, ids, starts);
            ReadSysmon(c, ids, sysmon);
        }

        // Kernel ETW sees every process start, also those Sysmon is not installed for: prefer it when present.
        if (StartsFromEvents(period.StartUtc, period.EndUtc) is { Count: > 0 } etw)
        {
            starts = etw;
        }

        return new AwayReport(
            period.StartUtc,
            period.EndUtc,
            inPeriod.Count,
            inPeriod.Count - used.Count,
            new IoTotals(dr, dw, dops),
            dun,
            new IoTotals(fr, fw, fops),
            Top(disk, topPrograms),
            Top(file, topPrograms),
            starts.OrderBy(s => s.TimeUtc).ToList(),
            sysmon)
        {
            SystemChanges = WatchEvents(period.StartUtc, period.EndUtc, 500),
        };
    }

    private static void ReadPrograms(
        SqliteConnection c,
        string ids,
        Dictionary<(string, string?), ProgramSum> disk,
        Dictionary<(string, string?), ProgramSum> file)
    {
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = $"""
                SELECT layer, process_name, process_path, MAX(label),
                       SUM(read_bytes), SUM(write_bytes), SUM(via_kernel_bytes)
                FROM process_io WHERE window_id IN ({ids})
                GROUP BY layer, process_name, process_path;
                """;
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var target = r.GetString(0) == "disk" ? disk : file;
                var key = (r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2));
                if (!target.TryGetValue(key, out var sum))
                {
                    sum = new ProgramSum();
                    target[key] = sum;
                }

                sum.Label ??= r.IsDBNull(3) ? null : r.GetString(3);
                sum.Read += r.GetInt64(4);
                sum.Write += r.GetInt64(5);
                sum.ViaKernel += r.GetInt64(6);
            }
        }

        using (var cmd = c.CreateCommand())
        {
            // Directories are stored per (window, layer, pid); join back to the program by pid within the window.
            cmd.CommandText = $"""
                SELECT d.layer, p.process_name, p.process_path, d.directory, SUM(d.read_bytes + d.write_bytes)
                FROM directory_io d
                JOIN process_io p ON p.window_id = d.window_id AND p.layer = d.layer AND p.process_id = d.process_id
                WHERE d.window_id IN ({ids})
                GROUP BY d.layer, p.process_name, p.process_path, d.directory;
                """;
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var target = r.GetString(0) == "disk" ? disk : file;
                var key = (r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2));
                if (target.TryGetValue(key, out var sum))
                {
                    var dir = r.GetString(3);
                    sum.Directories[dir] = sum.Directories.GetValueOrDefault(dir) + r.GetInt64(4);
                }
            }
        }
    }

    /// <summary>Changes the targeted watchers recorded (M2-5): persistence keys, startup and task folders, new executables, service / task / MSI / Defender events.</summary>
    public IReadOnlyList<Events.WatchEventRow> WatchEvents(DateTime fromUtc, DateTime toUtc, int limit = 2000) =>
        new Events.EventReader(dataDir).WatchEvents(fromUtc, toUtc, limit);

    /// <summary>The file name of a Windows path, also when this code runs elsewhere (tests).</summary>
    private static string WinFileName(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    /// <summary>At most this many starts per report from the day files (a build can start thousands).</summary>
    public const int MaxEventStarts = 5000;

    /// <summary>Process starts from the day files (M2-2), with the parent's program found by its process key.</summary>
    private List<AwayProcessStart> StartsFromEvents(DateTime fromUtc, DateTime toUtc)
    {
        var reader = new Events.EventReader(dataDir);
        var inRange = reader.ProcessEvents(fromUtc, toUtc, 200_000).Where(e => e.Kind == "start").ToList();
        if (inRange.Count == 0)
        {
            return [];
        }

        // Parents usually started earlier: look back a day for their start or backfilled row.
        var images = reader.ProcessEvents(fromUtc.AddDays(-1), toUtc, 500_000)
            .Where(e => e.Kind != "stop" && e.Image is not null)
            .GroupBy(e => e.ProcessKey)
            .ToDictionary(g => g.Key, g => g.First().Image!);
        return inRange
            .OrderByDescending(e => e.TimeUtc)
            .Take(MaxEventStarts)
            .Select(e => new AwayProcessStart(
                e.TimeUtc,
                WinFileName(e.Image ?? "?"),
                e.Image ?? "?",
                e.CommandLine,
                e.ParentKey is { } pk && images.TryGetValue(pk, out var parent) ? parent : null))
            .ToList();
    }

    private static void ReadStarts(SqliteConnection c, string ids, List<AwayProcessStart> starts)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = $"""
            SELECT time_utc, process_name, process_path, command_line, parent_path
            FROM process_starts WHERE window_id IN ({ids});
            """;
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            starts.Add(new AwayProcessStart(
                ParseUtc(r.GetString(0)),
                r.GetString(1),
                r.GetString(2),
                r.IsDBNull(3) ? null : r.GetString(3),
                r.IsDBNull(4) ? null : r.GetString(4)));
        }
    }

    private static void ReadSysmon(SqliteConnection c, string ids, Dictionary<int, long> counts)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = $"SELECT event_id, SUM(count) FROM sysmon_counts WHERE window_id IN ({ids}) GROUP BY event_id;";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var id = r.GetInt32(0);
            counts[id] = counts.GetValueOrDefault(id) + r.GetInt64(1);
        }
    }

    private static List<AwayProgram> Top(Dictionary<(string Name, string? Path), ProgramSum> data, int n) =>
        data.OrderByDescending(kv => kv.Value.Read + kv.Value.Write)
            .ThenBy(kv => kv.Key.Name, StringComparer.OrdinalIgnoreCase)
            .Where(kv => kv.Value.Read + kv.Value.Write > 0)
            .Take(n)
            .Select(kv => new AwayProgram(
                kv.Key.Name,
                kv.Key.Path,
                kv.Value.Label,
                kv.Value.Read,
                kv.Value.Write,
                kv.Value.ViaKernel,
                kv.Value.Directories.OrderByDescending(d => d.Value).Take(3).Select(d => new AwayDirectory(d.Key, d.Value)).ToList()))
            .ToList();

    private List<StoredWindow> ReadWindows(DateTime fromUtc, DateTime toUtc)
    {
        var result = new List<StoredWindow>();
        if (!Directory.Exists(dataDir))
        {
            return result;
        }

        // Daily files are named by local date; read every file that can overlap the range (±1 day for time zones).
        var firstDay = DateOnly.FromDateTime(fromUtc).AddDays(-1);
        var lastDay = DateOnly.FromDateTime(toUtc).AddDays(1);
        for (var day = firstDay; day <= lastDay; day = day.AddDays(1))
        {
            var path = Path.Combine(dataDir, SqliteWindowStore.FileNameFor(day));
            if (!System.IO.File.Exists(path))
            {
                continue;
            }

            using var c = Open(path);
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                SELECT id, start_utc, end_utc, user_idle_seconds, is_warmup,
                       disk_read_bytes, disk_write_bytes, disk_ops, disk_unnamed_bytes,
                       file_read_bytes, file_write_bytes, file_ops
                FROM windows WHERE end_utc > $from AND start_utc < $to ORDER BY start_utc;
                """;
            cmd.Parameters.AddWithValue("$from", Iso(fromUtc));
            cmd.Parameters.AddWithValue("$to", Iso(toUtc));
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                result.Add(new StoredWindow(
                    path,
                    r.GetInt64(0),
                    ParseUtc(r.GetString(1)),
                    ParseUtc(r.GetString(2)),
                    r.IsDBNull(3) ? null : r.GetDouble(3),
                    r.GetInt64(4) != 0,
                    r.GetInt64(5), r.GetInt64(6), r.GetInt64(7), r.GetInt64(8),
                    r.GetInt64(9), r.GetInt64(10), r.GetInt64(11)));
            }
        }

        return result.OrderBy(w => w.StartUtc).ToList();
    }

    private static SqliteConnection Open(string path)
    {
        var c = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        }.ToString());
        c.Open();
        return c;
    }

    private static string Iso(DateTime utc) =>
        utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    private static DateTime ParseUtc(string s) =>
        DateTime.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);

    private sealed record StoredWindow(
        string File, long Id, DateTime StartUtc, DateTime EndUtc, double? IdleSeconds, bool IsWarmup,
        long DiskRead, long DiskWrite, long DiskOps, long DiskUnnamed, long FileRead, long FileWrite, long FileOps);

    private sealed class ProgramSum
    {
        public string? Label;
        public long Read;
        public long Write;
        public long ViaKernel;
        public readonly Dictionary<string, long> Directories = new(StringComparer.OrdinalIgnoreCase);
    }
}
