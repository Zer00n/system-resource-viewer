using Microsoft.Data.Sqlite;

namespace Srv.Storage.Events;

/// <summary>Reads the day files read-only, turning string IDs back into text. Missing days are skipped.</summary>
public sealed class EventReader(string dataDir)
{
    public IReadOnlyList<ProcessEventRow> ProcessEvents(DateTime fromUtc, DateTime toUtc, int limit = 10_000) =>
        Query(fromUtc, toUtc, limit, """
            SELECT e.time_ms, e.kind, e.process_key, e.parent_key, e.pid, e.ppid, i.text, c.text, u.text, e.session_id, e.integrity,
                   o.text, h.text, s.text, e.sign_status, e.source, e.exit_code
            FROM process_events e
            LEFT JOIN strings i ON i.id = e.image_id LEFT JOIN strings c ON c.id = e.command_id LEFT JOIN strings u ON u.id = e.user_id
            LEFT JOIN strings o ON o.id = e.original_id LEFT JOIN strings h ON h.id = e.sha256_id LEFT JOIN strings s ON s.id = e.signer_id
            WHERE e.time_ms >= $f AND e.time_ms < $t ORDER BY e.time_ms LIMIT $l;
            """,
            r => new ProcessEventRow(DayFile.Utc(r.GetInt64(0)), r.GetString(1), r.GetInt64(2), N<long>(r, 3), r.GetInt32(4), N<int>(r, 5),
                S(r, 6), S(r, 7), S(r, 8), N<int>(r, 9), S(r, 10), S(r, 11), S(r, 12), S(r, 13), S(r, 14), r.GetString(15), N<int>(r, 16)));

    public IReadOnlyList<NetFlowRow> NetFlows(DateTime fromUtc, DateTime toUtc, int limit = 10_000) =>
        Query(fromUtc, toUtc, limit, """
            SELECT n.bucket_ms, i.text, a.text, n.remote_port, n.protocol, n.outbound, n.connections, n.bytes_sent, n.bytes_recv
            FROM net_flows n LEFT JOIN strings i ON i.id = n.image_id JOIN strings a ON a.id = n.remote_id
            WHERE n.bucket_ms >= $f AND n.bucket_ms < $t ORDER BY n.bucket_ms LIMIT $l;
            """,
            r => new NetFlowRow(DayFile.Utc(r.GetInt64(0)), S(r, 1), r.GetString(2), r.GetInt32(3), r.GetString(4), r.GetInt64(5) != 0, r.GetInt32(6), r.GetInt64(7), r.GetInt64(8)));

    public IReadOnlyList<DnsRow> Dns(DateTime fromUtc, DateTime toUtc, int limit = 10_000) =>
        Query(fromUtc, toUtc, limit, """
            SELECT d.bucket_ms, i.text, n.text, d.status, d.count, a.text
            FROM dns_queries d LEFT JOIN strings i ON i.id = d.image_id JOIN strings n ON n.id = d.name_id LEFT JOIN strings a ON a.id = d.answers_id
            WHERE d.bucket_ms >= $f AND d.bucket_ms < $t ORDER BY d.bucket_ms LIMIT $l;
            """,
            r => new DnsRow(DayFile.Utc(r.GetInt64(0)), S(r, 1), r.GetString(2), r.GetInt32(3), r.GetInt32(4), S(r, 5)));

    public IReadOnlyList<WatchEventRow> WatchEvents(DateTime fromUtc, DateTime toUtc, int limit = 10_000) =>
        Query(fromUtc, toUtc, limit, """
            SELECT w.time_ms, w.area, w.operation, t.text, w.process_key, i.text, d.text
            FROM watch_events w JOIN strings t ON t.id = w.target_id LEFT JOIN strings i ON i.id = w.image_id LEFT JOIN strings d ON d.id = w.detail_id
            WHERE w.time_ms >= $f AND w.time_ms < $t ORDER BY w.time_ms LIMIT $l;
            """,
            r => new WatchEventRow(DayFile.Utc(r.GetInt64(0)), r.GetString(1), r.GetString(2), r.GetString(3), N<long>(r, 4), S(r, 5), S(r, 6)));

    public IReadOnlyList<MinuteMetricRow> MinuteMetrics(DateTime fromUtc, DateTime toUtc, int limit = 100_000) =>
        Query(fromUtc, toUtc, limit, """
            SELECT m.minute_ms, i.text, m.cpu_avg, m.cpu_max, m.memory_max, m.read_bytes, m.write_bytes
            FROM minute_metrics m JOIN strings i ON i.id = m.image_id
            WHERE m.minute_ms >= $f AND m.minute_ms < $t ORDER BY m.minute_ms LIMIT $l;
            """,
            r => new MinuteMetricRow(DayFile.Utc(r.GetInt64(0)), r.GetString(1), r.GetDouble(2), r.GetDouble(3), r.GetInt64(4), r.GetInt64(5), r.GetInt64(6)));

    public IReadOnlyList<FileFactRow> FileFacts(DateTime fromUtc, DateTime toUtc, int limit = 10_000) =>
        Query(fromUtc, toUtc, limit, """
            SELECT f.time_ms, p.text, f.size, f.modified_ms, h.text, o.text, s.text, f.sign_status
            FROM file_facts f JOIN strings p ON p.id = f.path_id LEFT JOIN strings h ON h.id = f.sha256_id
            LEFT JOIN strings o ON o.id = f.original_id LEFT JOIN strings s ON s.id = f.signer_id
            WHERE f.time_ms >= $f AND f.time_ms < $t ORDER BY f.time_ms LIMIT $l;
            """,
            r => new FileFactRow(DayFile.Utc(r.GetInt64(0)), r.GetString(1), r.GetInt64(2), DayFile.Utc(r.GetInt64(3)), S(r, 4), S(r, 5), S(r, 6), S(r, 7)));

    public IReadOnlyList<BeaconRow> Beacons(DateTime fromUtc, DateTime toUtc, int limit = 10_000) =>
        Query(fromUtc, toUtc, limit, """
            SELECT b.hour_ms, i.text, a.text, b.remote_port, b.connections, b.interval_mean, b.interval_sd
            FROM beacons b LEFT JOIN strings i ON i.id = b.image_id JOIN strings a ON a.id = b.remote_id
            WHERE b.hour_ms >= $f AND b.hour_ms < $t ORDER BY b.hour_ms LIMIT $l;
            """,
            r => new BeaconRow(DayFile.Utc(r.GetInt64(0)), S(r, 1), r.GetString(2), r.GetInt32(3), r.GetInt32(4), r.GetDouble(5), r.GetDouble(6)));

    public IReadOnlyList<ImageLoadRow> ImageLoads(DateTime fromUtc, DateTime toUtc, int limit = 10_000) =>
        Query(fromUtc, toUtc, limit, """
            SELECT l.time_ms, l.process_key, i.text, d.text
            FROM image_loads l JOIN strings i ON i.id = l.image_id JOIN strings d ON d.id = l.dll_id
            WHERE l.time_ms >= $f AND l.time_ms < $t ORDER BY l.time_ms LIMIT $l;
            """,
            r => new ImageLoadRow(DayFile.Utc(r.GetInt64(0)), N<long>(r, 1), r.GetString(2), r.GetString(3)));

    public IReadOnlyList<SnapshotRow> Snapshots(DateTime fromUtc, DateTime toUtc, int limit = 1_000) =>
        Query(fromUtc, toUtc, limit, """
            SELECT taken_ms, reason, first_ms, last_ms, frames FROM snapshots
            WHERE taken_ms >= $f AND taken_ms < $t ORDER BY taken_ms LIMIT $l;
            """,
            r => new SnapshotRow(DayFile.Utc(r.GetInt64(0)), S(r, 1), r.IsDBNull(2) ? null : DayFile.Utc(r.GetInt64(2)), r.IsDBNull(3) ? null : DayFile.Utc(r.GetInt64(3)), r.GetInt32(4)));

    /// <summary>The frames of the snapshot taken at <paramref name="takenUtc"/> (millisecond precision), or empty.</summary>
    public IReadOnlyList<Srv.Core.Metrics.MetricFrame> SnapshotFrames(DateTime takenUtc)
    {
        var system = Query(takenUtc, takenUtc.AddMilliseconds(1), 100_000, """
            SELECT y.time_ms, y.cpu, y.memory_used FROM snapshot_system y JOIN snapshots s ON s.id = y.snapshot_id
            WHERE s.taken_ms >= $f AND s.taken_ms < $t ORDER BY y.time_ms LIMIT $l;
            """,
            r => (Ms: r.GetInt64(0), Cpu: r.IsDBNull(1) ? (double?)null : r.GetDouble(1), Memory: r.GetInt64(2)));
        var processes = Query(takenUtc, takenUtc.AddMilliseconds(1), 5_000_000, """
            SELECT p.time_ms, p.pid, i.text, p.cpu, p.working_set, p.private_bytes, p.read_bytes, p.write_bytes
            FROM snapshot_processes p JOIN snapshots s ON s.id = p.snapshot_id JOIN strings i ON i.id = p.image_id
            WHERE s.taken_ms >= $f AND s.taken_ms < $t LIMIT $l;
            """,
            r => (Ms: r.GetInt64(0), P: new Srv.Core.Metrics.ProcessMetric(r.GetInt32(1), r.GetString(2), (float)r.GetDouble(3), r.GetInt64(4), r.GetInt64(5), r.GetInt64(6), r.GetInt64(7))))
            .ToLookup(x => x.Ms, x => x.P);
        return system.Select(y => new Srv.Core.Metrics.MetricFrame(DayFile.Utc(y.Ms), y.Cpu, y.Memory, processes[y.Ms].ToList())).ToList();
    }

    private const string ProcessColumns = """
        SELECT e.time_ms, e.kind, e.process_key, e.parent_key, e.pid, e.ppid, i.text, c.text, u.text, e.session_id, e.integrity,
               o.text, h.text, s.text, e.sign_status, e.source, e.exit_code
        FROM process_events e
        LEFT JOIN strings i ON i.id = e.image_id LEFT JOIN strings c ON c.id = e.command_id LEFT JOIN strings u ON u.id = e.user_id
        LEFT JOIN strings o ON o.id = e.original_id LEFT JOIN strings h ON h.id = e.sha256_id LEFT JOIN strings s ON s.id = e.signer_id
        """;

    private static ProcessEventRow ProcessRow(SqliteDataReader r) =>
        new(DayFile.Utc(r.GetInt64(0)), r.GetString(1), r.GetInt64(2), N<long>(r, 3), r.GetInt32(4), N<int>(r, 5),
            S(r, 6), S(r, 7), S(r, 8), N<int>(r, 9), S(r, 10), S(r, 11), S(r, 12), S(r, 13), S(r, 14), r.GetString(15), N<int>(r, 16));

    /// <summary>Every start, stop or backfill row of the process <paramref name="key"/>, from all day files.</summary>
    public IReadOnlyList<ProcessEventRow> ProcessRows(long key, int limit = 100) =>
        QueryAll(limit, ProcessColumns + " WHERE e.process_key = $k ORDER BY e.time_ms LIMIT $l;", c => c.Parameters.AddWithValue("$k", key), ProcessRow);

    /// <summary>Starts (and backfilled rows) of the children of <paramref name="parentKey"/>, from all day files.</summary>
    public IReadOnlyList<ProcessEventRow> ChildRows(long parentKey, int limit = 1_000) =>
        QueryAll(limit, ProcessColumns + " WHERE e.parent_key = $k AND e.kind <> 'stop' ORDER BY e.time_ms LIMIT $l;", c => c.Parameters.AddWithValue("$k", parentKey), ProcessRow);

    /// <summary>Starts of programs whose path is <paramref name="image"/> (case-insensitive), newest last.</summary>
    public IReadOnlyList<ProcessEventRow> RunsOf(string image, int limit = 200) =>
        QueryAll(limit, ProcessColumns + " WHERE i.text = $p COLLATE NOCASE AND e.kind <> 'stop' ORDER BY e.time_ms LIMIT $l;", c => c.Parameters.AddWithValue("$p", image), ProcessRow);

    /// <summary>Watched file and registry changes made by the process <paramref name="key"/>.</summary>
    public IReadOnlyList<WatchEventRow> WatchEventsOf(long key, int limit = 1_000) =>
        QueryAll(limit, """
            SELECT w.time_ms, w.area, w.operation, t.text, w.process_key, i.text, d.text
            FROM watch_events w JOIN strings t ON t.id = w.target_id LEFT JOIN strings i ON i.id = w.image_id LEFT JOIN strings d ON d.id = w.detail_id
            WHERE w.process_key = $k ORDER BY w.time_ms LIMIT $l;
            """, c => c.Parameters.AddWithValue("$k", key), WatchRow);

    /// <summary>Watched changes whose target is <paramref name="target"/> (case-insensitive): who wrote a file or key.</summary>
    public IReadOnlyList<WatchEventRow> WatchEventsOn(string target, int limit = 1_000) =>
        QueryAll(limit, """
            SELECT w.time_ms, w.area, w.operation, t.text, w.process_key, i.text, d.text
            FROM watch_events w JOIN strings t ON t.id = w.target_id LEFT JOIN strings i ON i.id = w.image_id LEFT JOIN strings d ON d.id = w.detail_id
            WHERE t.text = $p COLLATE NOCASE ORDER BY w.time_ms LIMIT $l;
            """, c => c.Parameters.AddWithValue("$p", target), WatchRow);

    /// <summary>Side-load candidates seen in the process <paramref name="key"/>.</summary>
    public IReadOnlyList<ImageLoadRow> ImageLoadsOf(long key, int limit = 1_000) =>
        QueryAll(limit, """
            SELECT l.time_ms, l.process_key, i.text, d.text
            FROM image_loads l JOIN strings i ON i.id = l.image_id JOIN strings d ON d.id = l.dll_id
            WHERE l.process_key = $k ORDER BY l.time_ms LIMIT $l;
            """, c => c.Parameters.AddWithValue("$k", key), r => new ImageLoadRow(DayFile.Utc(r.GetInt64(0)), N<long>(r, 1), r.GetString(2), r.GetString(3)));

    /// <summary>Stored facts (hash, signer, original name) of the file at <paramref name="path"/>.</summary>
    public IReadOnlyList<FileFactRow> FileFactsOf(string path, int limit = 50) =>
        QueryAll(limit, """
            SELECT f.time_ms, p.text, f.size, f.modified_ms, h.text, o.text, s.text, f.sign_status
            FROM file_facts f JOIN strings p ON p.id = f.path_id LEFT JOIN strings h ON h.id = f.sha256_id
            LEFT JOIN strings o ON o.id = f.original_id LEFT JOIN strings s ON s.id = f.signer_id
            WHERE p.text = $p COLLATE NOCASE ORDER BY f.time_ms LIMIT $l;
            """, c => c.Parameters.AddWithValue("$p", path),
            r => new FileFactRow(DayFile.Utc(r.GetInt64(0)), r.GetString(1), r.GetInt64(2), DayFile.Utc(r.GetInt64(3)), S(r, 4), S(r, 5), S(r, 6), S(r, 7)));

    private static WatchEventRow WatchRow(SqliteDataReader r) =>
        new(DayFile.Utc(r.GetInt64(0)), r.GetString(1), r.GetString(2), r.GetString(3), N<long>(r, 4), S(r, 5), S(r, 6));

    /// <summary>Runs <paramref name="sql"/> on every day file, newest first, until <paramref name="limit"/> rows; the result is in time order.</summary>
    private List<T> QueryAll<T>(int limit, string sql, Action<SqliteCommand> bind, Func<SqliteDataReader, T> map)
    {
        var days = new List<List<T>>();
        var count = 0;
        foreach (var day in EventStore.DaysOnDisk(dataDir).OrderDescending())
        {
            if (count >= limit)
            {
                break;
            }

            var rows = new List<T>();
            using var c = ReadOnlyDb.Open(Path.Combine(dataDir, DayFile.FileName(day)));
            using var cmd = c.CreateCommand();
            cmd.CommandText = sql;
            bind(cmd);
            cmd.Parameters.AddWithValue("$l", limit - count);
            try
            {
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    rows.Add(map(r));
                }
            }
            catch (SqliteException e) when (e.SqliteErrorCode == 1)
            {
                // A file from before this table existed: nothing in it.
            }

            count += rows.Count;
            days.Add(rows);
        }

        days.Reverse();
        return days.SelectMany(d => d).ToList();
    }

    private List<T> Query<T>(DateTime fromUtc, DateTime toUtc, int limit, string sql, Func<SqliteDataReader, T> map)
    {
        var result = new List<T>();
        // A row's file is its local day; look one day either side so time-zone edges are covered.
        var first = DateOnly.FromDateTime(fromUtc.ToLocalTime()).AddDays(-1);
        var last = DateOnly.FromDateTime(toUtc.ToLocalTime()).AddDays(1);
        foreach (var day in EventStore.DaysOnDisk(dataDir).Where(d => d >= first && d <= last))
        {
            if (result.Count >= limit)
            {
                break;
            }

            using var c = ReadOnlyDb.Open(Path.Combine(dataDir, DayFile.FileName(day)));
            using var cmd = c.CreateCommand();
            cmd.CommandText = sql;
            cmd.Parameters.AddWithValue("$f", DayFile.Ms(fromUtc));
            cmd.Parameters.AddWithValue("$t", DayFile.Ms(toUtc));
            cmd.Parameters.AddWithValue("$l", limit - result.Count);
            try
            {
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    result.Add(map(r));
                }
            }
            catch (SqliteException e) when (e.SqliteErrorCode == 1)
            {
                // A file from before this table existed: nothing in it.
            }
        }

        return result;
    }

    private static string? S(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    private static T? N<T>(SqliteDataReader r, int i)
        where T : struct => r.IsDBNull(i) ? null : r.GetFieldValue<T>(i);
}
