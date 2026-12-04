using System.Globalization;
using Microsoft.Data.Sqlite;
using Srv.Core;

namespace Srv.Storage;

/// <summary>
/// Writes one row set per aggregation window into a SQLite database, one file per local day
/// (<c>srv-YYYY-MM-DD.db</c>), and deletes files older than the retention period.
/// </summary>
/// <remarks>
/// One file per day keeps retention trivial (delete a file) and keeps each file small enough to
/// copy or open in any SQLite tool. Each window is written in one transaction.
/// Not thread-safe: call <see cref="Write"/> from one thread (the collector's report loop).
/// </remarks>
public sealed class SqliteWindowStore : IDisposable
{
    public const int SchemaVersion = 3;
    public const string FilePrefix = "srv-";
    public const string FileSuffix = ".db";

    private readonly string _dataDir;
    private readonly int _retainDays;
    private readonly Func<DateTime> _localNow;
    private SqliteConnection? _connection;
    private DateOnly _openDay;
    private long _writes;

    /// <summary>Windows between WAL truncations (one hour at 10 s windows).</summary>
    public const int CheckpointEvery = 360;

    /// <param name="dataDir">Folder for the daily files, e.g. D:\srv\data. Created if missing.</param>
    /// <param name="retainDays">Days kept, counting today. 7 keeps today and the six days before.</param>
    /// <param name="localNow">Clock in local time; injectable for tests.</param>
    public SqliteWindowStore(string dataDir, int retainDays, Func<DateTime>? localNow = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(retainDays, 1);
        _dataDir = Path.GetFullPath(dataDir);
        _retainDays = retainDays;
        _localNow = localNow ?? (() => DateTime.Now);
        Directory.CreateDirectory(_dataDir);
    }

    public string? CurrentFile => _connection?.DataSource;

    public static string FileNameFor(DateOnly day) =>
        FilePrefix + day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + FileSuffix;

    /// <summary>Stores one window. Opens the day's file (and applies retention) when the day changes.</summary>
    /// <param name="isWarmup">
    /// True for the first window after start: the kernel may flush data that was written before the
    /// collector started, which cannot be attributed to a process.
    /// </param>
    public long Write(WindowReport report, ReportContext context, bool isWarmup)
    {
        var connection = ConnectionFor(DateOnly.FromDateTime(_localNow()));
        using var tx = connection.BeginTransaction();

        long windowId;
        using (var cmd = connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO windows (
                    start_utc, end_utc, user_idle_seconds, is_warmup, etw_events_lost,
                    disk_read_bytes, disk_write_bytes, disk_ops, disk_unnamed_bytes,
                    file_read_bytes, file_write_bytes, file_ops, file_unnamed_bytes,
                    monitor_disk_bytes, monitor_file_bytes)
                VALUES ($start, $end, $idle, $warmup, $lost,
                    $dr, $dw, $dops, $dun, $fr, $fw, $fops, $fun, $md, $mf);
                SELECT last_insert_rowid();
                """;
            cmd.Parameters.AddWithValue("$start", Iso(report.StartUtc));
            cmd.Parameters.AddWithValue("$end", Iso(report.EndUtc));
            cmd.Parameters.AddWithValue("$idle", (object?)context.UserIdle?.TotalSeconds ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$warmup", isWarmup ? 1 : 0);
            cmd.Parameters.AddWithValue("$lost", context.EtwEventsLost);
            cmd.Parameters.AddWithValue("$dr", report.DiskTotals.ReadBytes);
            cmd.Parameters.AddWithValue("$dw", report.DiskTotals.WriteBytes);
            cmd.Parameters.AddWithValue("$dops", report.DiskTotals.Operations);
            cmd.Parameters.AddWithValue("$dun", report.DiskUnnamedBytes);
            cmd.Parameters.AddWithValue("$fr", report.FileTotals.ReadBytes);
            cmd.Parameters.AddWithValue("$fw", report.FileTotals.WriteBytes);
            cmd.Parameters.AddWithValue("$fops", report.FileTotals.Operations);
            cmd.Parameters.AddWithValue("$fun", report.FileUnnamedBytes);
            cmd.Parameters.AddWithValue("$md", report.MonitorDiskTotals.TotalBytes);
            cmd.Parameters.AddWithValue("$mf", report.MonitorFileTotals.TotalBytes);
            windowId = (long)cmd.ExecuteScalar()!;
        }

        WriteProcesses(connection, tx, windowId, "disk", report.TopDiskProcesses);
        WriteProcesses(connection, tx, windowId, "file", report.TopFileProcesses);
        WriteSysmon(connection, tx, windowId, context.Sysmon);
        WriteNetwork(connection, tx, windowId, context.Sysmon);
        if (context.Resources is { } resources)
        {
            WriteResources(connection, tx, windowId, resources);
        }

        tx.Commit();

        // Keep the -wal file from growing while the page reads the database all day.
        if (++_writes % CheckpointEvery == 0)
        {
            Checkpoint();
        }

        return windowId;
    }

    private static void WriteProcesses(SqliteConnection c, SqliteTransaction tx, long windowId, string layer, IReadOnlyList<ProcessStat> processes)
    {
        using var proc = c.CreateCommand();
        proc.Transaction = tx;
        proc.CommandText = """
            INSERT INTO process_io (window_id, layer, process_id, process_name, process_path, label,
                read_bytes, write_bytes, ops, via_kernel_bytes)
            VALUES ($w, $layer, $pid, $name, $path, $label, $r, $wr, $ops, $via);
            """;
        var pw = proc.Parameters.Add("$w", SqliteType.Integer);
        var pl = proc.Parameters.Add("$layer", SqliteType.Text);
        var ppid = proc.Parameters.Add("$pid", SqliteType.Integer);
        var pname = proc.Parameters.Add("$name", SqliteType.Text);
        var ppath = proc.Parameters.Add("$path", SqliteType.Text);
        var plabel = proc.Parameters.Add("$label", SqliteType.Text);
        var pr = proc.Parameters.Add("$r", SqliteType.Integer);
        var pwr = proc.Parameters.Add("$wr", SqliteType.Integer);
        var pops = proc.Parameters.Add("$ops", SqliteType.Integer);
        var pvia = proc.Parameters.Add("$via", SqliteType.Integer);

        using var dir = c.CreateCommand();
        dir.Transaction = tx;
        dir.CommandText = """
            INSERT INTO directory_io (window_id, layer, process_id, directory, read_bytes, write_bytes, ops)
            VALUES ($w, $layer, $pid, $dir, $r, $wr, $ops);
            """;
        var dw = dir.Parameters.Add("$w", SqliteType.Integer);
        var dl = dir.Parameters.Add("$layer", SqliteType.Text);
        var dpid = dir.Parameters.Add("$pid", SqliteType.Integer);
        var ddir = dir.Parameters.Add("$dir", SqliteType.Text);
        var dr = dir.Parameters.Add("$r", SqliteType.Integer);
        var dwr = dir.Parameters.Add("$wr", SqliteType.Integer);
        var dops = dir.Parameters.Add("$ops", SqliteType.Integer);

        foreach (var p in processes)
        {
            pw.Value = windowId;
            pl.Value = layer;
            ppid.Value = p.ProcessId;
            pname.Value = p.ProcessName;
            ppath.Value = (object?)p.ProcessPath ?? DBNull.Value;
            plabel.Value = (object?)p.Label ?? DBNull.Value;
            pr.Value = p.Totals.ReadBytes;
            pwr.Value = p.Totals.WriteBytes;
            pops.Value = p.Totals.Operations;
            pvia.Value = p.ViaKernelBytes;
            proc.ExecuteNonQuery();

            foreach (var d in p.TopDirectories)
            {
                dw.Value = windowId;
                dl.Value = layer;
                dpid.Value = p.ProcessId;
                ddir.Value = d.Directory;
                dr.Value = d.Totals.ReadBytes;
                dwr.Value = d.Totals.WriteBytes;
                dops.Value = d.Totals.Operations;
                dir.ExecuteNonQuery();
            }
        }
    }

    private static void WriteSysmon(SqliteConnection c, SqliteTransaction tx, long windowId, SysmonSummary sysmon)
    {
        foreach (var (eventId, count) in sysmon.CountsByEventId)
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "INSERT INTO sysmon_counts (window_id, event_id, count) VALUES ($w, $e, $n);";
            cmd.Parameters.AddWithValue("$w", windowId);
            cmd.Parameters.AddWithValue("$e", eventId);
            cmd.Parameters.AddWithValue("$n", count);
            cmd.ExecuteNonQuery();
        }

        foreach (var s in sysmon.ProcessStarts)
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO process_starts (window_id, time_utc, process_id, process_name, process_path,
                    command_line, parent_path, user_name)
                VALUES ($w, $t, $pid, $name, $path, $cmd, $parent, $user);
                """;
            cmd.Parameters.AddWithValue("$w", windowId);
            cmd.Parameters.AddWithValue("$t", Iso(s.TimestampUtc));
            cmd.Parameters.AddWithValue("$pid", s.ProcessId);
            cmd.Parameters.AddWithValue("$name", FileName(s.Image));
            cmd.Parameters.AddWithValue("$path", s.Image);
            cmd.Parameters.AddWithValue("$cmd", (object?)s.CommandLine ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$parent", (object?)s.ParentImage ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$user", (object?)s.User ?? DBNull.Value);
            cmd.ExecuteNonQuery();
        }
    }

    private static void WriteNetwork(SqliteConnection c, SqliteTransaction tx, long windowId, SysmonSummary sysmon)
    {
        if (sysmon.Connections.Count > 0)
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO network_connections (window_id, process_name, process_path, protocol, outbound,
                    remote_ip, remote_port, remote_host, count, first_utc, last_utc)
                VALUES ($w, $name, $path, $proto, $out, $ip, $port, $host, $n, $first, $last);
                """;
            var p = Params(cmd, "$w", "$name", "$path", "$proto", "$out", "$ip", "$port", "$host", "$n", "$first", "$last");
            foreach (var f in sysmon.Connections)
            {
                Set(p, windowId, FileName(f.Image), f.Image, f.Protocol, f.Outbound ? 1 : 0, f.RemoteIp, f.Port,
                    f.RemoteHost, f.Count, Iso(f.FirstUtc), Iso(f.LastUtc));
                cmd.ExecuteNonQuery();
            }
        }

        if (sysmon.DnsQueries.Count > 0)
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO dns_queries (window_id, process_name, process_path, query_name, status, addresses,
                    count, first_utc, last_utc)
                VALUES ($w, $name, $path, $q, $status, $addr, $n, $first, $last);
                """;
            var p = Params(cmd, "$w", "$name", "$path", "$q", "$status", "$addr", "$n", "$first", "$last");
            foreach (var l in sysmon.DnsQueries)
            {
                Set(p, windowId, FileName(l.Image), l.Image, l.QueryName, l.Status, l.Addresses, l.Count, Iso(l.FirstUtc), Iso(l.LastUtc));
                cmd.ExecuteNonQuery();
            }
        }
    }

    private static void WriteResources(SqliteConnection c, SqliteTransaction tx, long windowId, ResourceReport r)
    {
        using (var cmd = c.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO system_usage (window_id, cpu_percent, memory_used_bytes, memory_total_bytes, gpu_percent,
                    net_sent_bytes, net_recv_bytes, self_private_bytes, self_working_set_bytes, file_names)
                VALUES ($w, $cpu, $mu, $mt, $gpu, $ns, $nr, $sp, $sw, $fn);
                """;
            Set(Params(cmd, "$w", "$cpu", "$mu", "$mt", "$gpu", "$ns", "$nr", "$sp", "$sw", "$fn"),
                windowId, r.CpuPercent, r.MemoryUsedBytes, r.MemoryTotalBytes, r.GpuPercent, r.NetSentBytes, r.NetRecvBytes,
                r.SelfPrivateBytes, r.SelfWorkingSetBytes, r.FileNames);
            cmd.ExecuteNonQuery();
        }

        if (r.Programs.Count == 0)
        {
            return;
        }

        using var ins = c.CreateCommand();
        ins.Transaction = tx;
        ins.CommandText = """
            INSERT INTO process_resources (window_id, process_name, process_path, processes, cpu_percent, cpu_seconds,
                working_set_bytes, private_bytes, gpu_percent, gpu_memory_bytes, net_sent_bytes, net_recv_bytes)
            VALUES ($w, $name, $path, $n, $cpu, $cs, $ws, $pb, $gpu, $gm, $ns, $nr);
            """;
        var p = Params(ins, "$w", "$name", "$path", "$n", "$cpu", "$cs", "$ws", "$pb", "$gpu", "$gm", "$ns", "$nr");
        foreach (var x in r.Programs)
        {
            Set(p, windowId, x.ProcessName, x.ProcessPath, x.Processes, x.CpuPercent, x.CpuSeconds, x.WorkingSetBytes,
                x.PrivateBytes, x.GpuPercent, x.GpuMemoryBytes, x.NetSentBytes, x.NetRecvBytes);
            ins.ExecuteNonQuery();
        }
    }

    /// <summary>Moves the write-ahead log into the database file and truncates it.</summary>
    public void Checkpoint()
    {
        if (_connection is null)
        {
            return;
        }

        try
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            cmd.ExecuteNonQuery();
        }
        catch (SqliteException)
        {
            // A reader holds the log; the next checkpoint will catch up.
        }
    }

    private static SqliteParameter[] Params(SqliteCommand cmd, params string[] names) =>
        names.Select(n => cmd.Parameters.Add(new SqliteParameter { ParameterName = n })).ToArray();

    private static void Set(SqliteParameter[] p, params object?[] values)
    {
        for (var i = 0; i < p.Length; i++)
        {
            p[i].Value = values[i] ?? DBNull.Value;
        }
    }

    private SqliteConnection ConnectionFor(DateOnly day)
    {
        if (_connection is not null && day == _openDay)
        {
            return _connection;
        }

        _connection?.Dispose();
        var path = Path.Combine(_dataDir, FileNameFor(day));
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        connection.Open();
        Schema.Apply(connection);
        _connection = connection;
        _openDay = day;
        DeleteExpired(day);
        return connection;
    }

    /// <summary>Deletes daily files older than the retention period. Returns the deleted paths.</summary>
    public IReadOnlyList<string> DeleteExpired(DateOnly today)
    {
        var oldestKept = today.AddDays(-(_retainDays - 1));
        var deleted = new List<string>();
        foreach (var file in Directory.EnumerateFiles(_dataDir, FilePrefix + "*" + FileSuffix))
        {
            var name = Path.GetFileName(file);
            var datePart = name[FilePrefix.Length..^FileSuffix.Length];
            if (!DateOnly.TryParseExact(datePart, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day)
                || day >= oldestKept)
            {
                continue;
            }

            DeleteFiles(file);
            deleted.Add(file);
        }

        return deleted;
    }

    /// <summary>The days that have a daily file in <paramref name="dataDir"/>, oldest first.</summary>
    public static IReadOnlyList<(DateOnly Day, string Path)> DailyFiles(string dataDir)
    {
        var result = new List<(DateOnly, string)>();
        if (!Directory.Exists(dataDir))
        {
            return result;
        }

        foreach (var file in Directory.EnumerateFiles(dataDir, FilePrefix + "*" + FileSuffix))
        {
            var name = Path.GetFileName(file);
            if (DateOnly.TryParseExact(name[FilePrefix.Length..^FileSuffix.Length], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
            {
                result.Add((day, file));
            }
        }

        return result.OrderBy(r => r.Item1).ToList();
    }

    /// <summary>Deletes one daily file with its -wal and -shm. Returns false when something stayed (in use).</summary>
    public static bool DeleteFiles(string file)
    {
        var ok = true;
        foreach (var f in new[] { file, file + "-wal", file + "-shm" })
        {
            try
            {
                if (File.Exists(f))
                {
                    File.Delete(f);
                }
            }
            catch (IOException)
            {
                // In use by a viewer; retry later.
                ok = false;
            }
            catch (UnauthorizedAccessException)
            {
                ok = false;
            }
        }

        return ok;
    }

    private static string Iso(DateTime utc) =>
        utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    private static string FileName(string path)
    {
        var i = path.LastIndexOfAny(['\\', '/']);
        return i >= 0 ? path[(i + 1)..] : path;
    }

    public void Dispose()
    {
        _connection?.Dispose();
        _connection = null;
    }
}
