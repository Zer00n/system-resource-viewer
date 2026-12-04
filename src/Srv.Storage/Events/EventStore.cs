using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Srv.Storage.Events;

/// <summary>
/// Writes the day files (<c>events-YYYY-MM-DD.db</c>): rows are queued by the collectors and committed
/// in one transaction every second or every <see cref="BatchSize"/> rows, into the file of the day
/// (local time) they belong to. Files older than the retention period are deleted whole.
/// </summary>
public sealed class EventStore : IAsyncDisposable
{
    public const int BatchSize = 500;
    public const int DefaultRetainDays = 14;
    public const string FilePrefix = "events-";

    private readonly string _dataDir;
    private readonly int _retainDays;
    private readonly Func<DateTime> _clock;
    private readonly object _gate = new();
    private readonly SemaphoreSlim _flushGate = new(1, 1);
    private readonly SemaphoreSlim _wake = new(0, int.MaxValue);
    private readonly CancellationTokenSource _stop = new();
    private readonly Dictionary<DateOnly, DayFile> _open = [];
    private List<object> _queue = [];
    private Task? _loop;
    private DateOnly? _cleanedOn;

    public EventStore(string dataDir, int retainDays = DefaultRetainDays, Func<DateTime>? clock = null)
    {
        _dataDir = dataDir;
        _retainDays = Math.Max(1, retainDays);
        _clock = clock ?? (() => DateTime.UtcNow);
    }

    /// <summary>Rows written since start, and the last write error (null when fine).</summary>
    public long Written { get; private set; }

    public string? LastError { get; private set; }

    /// <summary>Commits every second (and sooner when a batch fills) until disposed.</summary>
    public void Start() => _loop ??= Task.Run(async () =>
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                await _wake.WaitAsync(TimeSpan.FromSeconds(1), _stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            await FlushAsync().ConfigureAwait(false);
        }
    });

    public void Add(ProcessEventRow row) => Enqueue(row);

    public void Add(NetFlowRow row) => Enqueue(row);

    public void Add(DnsRow row) => Enqueue(row);

    public void Add(WatchEventRow row) => Enqueue(row);

    public void Add(MinuteMetricRow row) => Enqueue(row);

    public void Add(FileFactRow row) => Enqueue(row);

    public void Add(BeaconRow row) => Enqueue(row);

    public void Add(ImageLoadRow row) => Enqueue(row);

    private void Enqueue(object row)
    {
        int count;
        lock (_gate)
        {
            _queue.Add(row);
            count = _queue.Count;
        }

        if (count % BatchSize == 0)
        {
            try
            {
                _wake.Release();
            }
            catch (ObjectDisposedException)
            {
                // A late caller after shutdown: the row stays unwritten, nothing else to do.
            }
        }
    }

    /// <summary>Writes everything queued so far. Safe to call from any thread; a failure keeps the rows for the next try (up to a limit).</summary>
    public async Task FlushAsync()
    {
        await _flushGate.WaitAsync().ConfigureAwait(false);
        try
        {
            List<object> rows;
            lock (_gate)
            {
                rows = _queue;
                _queue = [];
            }

            CleanUpOncePerDay();
            if (rows.Count == 0)
            {
                return;
            }

            foreach (var group in rows.GroupBy(DayOf))
            {
                var file = Open(group.Key);
                try
                {
                    using var tx = file.Begin();
                    Write(file, tx, group);
                    tx.Commit();
                    Written += group.Count();
                    LastError = null;
                }
                catch (Exception e) when (e is SqliteException or IOException or UnauthorizedAccessException)
                {
                    LastError = $"写入 {file.Day:yyyy-MM-dd} 的事件失败：{e.Message}";
                    Close(group.Key);
                    lock (_gate)
                    {
                        // Keep the rows for one more try, but never let a broken disk grow memory without bound.
                        if (_queue.Count < 50_000)
                        {
                            _queue.InsertRange(0, group);
                        }
                    }
                }
            }
        }
        finally
        {
            _flushGate.Release();
        }
    }

    private static void Write(DayFile f, SqliteTransaction tx, IEnumerable<object> rows)
    {
        SqliteCommand? proc = null, net = null, dns = null, watch = null, metric = null, fact = null, beacon = null, load = null;
        try
        {
            foreach (var row in rows)
            {
                switch (row)
                {
                    case ProcessEventRow p:
                        proc ??= f.Command("""
                            INSERT INTO process_events (time_ms, kind, process_key, parent_key, pid, ppid, image_id, command_id, user_id, session_id,
                                integrity, original_id, sha256_id, signer_id, sign_status, source, exit_code)
                            VALUES ($0, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16);
                            """, tx);
                        Run(proc, DayFile.Ms(p.TimeUtc), p.Kind, p.ProcessKey, p.ParentKey, p.ProcessId, p.ParentProcessId, f.Id(p.Image), f.Id(p.CommandLine),
                            f.Id(p.User), p.SessionId, p.Integrity, f.Id(p.OriginalFileName), f.Id(p.Sha256), f.Id(p.Signer), p.SignStatus, p.Source, p.ExitCode);
                        break;
                    case NetFlowRow n:
                        net ??= f.Command("""
                            INSERT INTO net_flows (bucket_ms, image_id, remote_id, remote_port, protocol, outbound, connections, bytes_sent, bytes_recv)
                            VALUES ($0, $1, $2, $3, $4, $5, $6, $7, $8);
                            """, tx);
                        Run(net, DayFile.Ms(n.BucketUtc), f.Id(n.Image), f.Id(n.RemoteAddress), n.RemotePort, n.Protocol, n.Outbound ? 1 : 0, n.Connections, n.BytesSent, n.BytesReceived);
                        break;
                    case DnsRow d:
                        dns ??= f.Command("INSERT INTO dns_queries (bucket_ms, image_id, name_id, status, count, answers_id) VALUES ($0, $1, $2, $3, $4, $5);", tx);
                        Run(dns, DayFile.Ms(d.BucketUtc), f.Id(d.Image), f.Id(d.Name), d.Status, d.Count, f.Id(d.Answers));
                        break;
                    case WatchEventRow w:
                        watch ??= f.Command("""
                            INSERT INTO watch_events (time_ms, area, operation, target_id, process_key, image_id, detail_id)
                            VALUES ($0, $1, $2, $3, $4, $5, $6);
                            """, tx);
                        Run(watch, DayFile.Ms(w.TimeUtc), w.Area, w.Operation, f.Id(w.Target), w.ProcessKey, f.Id(w.Image), f.Id(w.Detail));
                        break;
                    case MinuteMetricRow m:
                        metric ??= f.Command("""
                            INSERT INTO minute_metrics (minute_ms, image_id, cpu_avg, cpu_max, memory_max, read_bytes, write_bytes)
                            VALUES ($0, $1, $2, $3, $4, $5, $6);
                            """, tx);
                        Run(metric, DayFile.Ms(m.MinuteUtc), f.Id(m.Image), m.CpuAvg, m.CpuMax, m.MemoryMax, m.ReadBytes, m.WriteBytes);
                        break;
                    case FileFactRow ff:
                        fact ??= f.Command("""
                            INSERT OR REPLACE INTO file_facts (time_ms, path_id, size, modified_ms, sha256_id, original_id, signer_id, sign_status)
                            VALUES ($0, $1, $2, $3, $4, $5, $6, $7);
                            """, tx);
                        Run(fact, DayFile.Ms(ff.TimeUtc), f.Id(ff.Path), ff.Size, DayFile.Ms(ff.ModifiedUtc), f.Id(ff.Sha256), f.Id(ff.OriginalFileName), f.Id(ff.Signer), ff.SignStatus);
                        break;
                    case BeaconRow b:
                        beacon ??= f.Command("""
                            INSERT INTO beacons (hour_ms, image_id, remote_id, remote_port, connections, interval_mean, interval_sd)
                            VALUES ($0, $1, $2, $3, $4, $5, $6);
                            """, tx);
                        Run(beacon, DayFile.Ms(b.HourUtc), f.Id(b.Image), f.Id(b.RemoteAddress), b.RemotePort, b.Connections, b.IntervalMeanSeconds, b.IntervalStdDevSeconds);
                        break;
                    case ImageLoadRow l:
                        load ??= f.Command("INSERT INTO image_loads (time_ms, process_key, image_id, dll_id) VALUES ($0, $1, $2, $3);", tx);
                        Run(load, DayFile.Ms(l.TimeUtc), l.ProcessKey, f.Id(l.Image), f.Id(l.Dll));
                        break;
                }
            }
        }
        finally
        {
            proc?.Dispose();
            net?.Dispose();
            dns?.Dispose();
            watch?.Dispose();
            metric?.Dispose();
            fact?.Dispose();
            beacon?.Dispose();
            load?.Dispose();
        }
    }

    private static void Run(SqliteCommand cmd, params object?[] values)
    {
        if (cmd.Parameters.Count == 0)
        {
            for (var i = 0; i < values.Length; i++)
            {
                cmd.Parameters.Add(new SqliteParameter("$" + i.ToString(CultureInfo.InvariantCulture), DBNull.Value));
            }
        }

        for (var i = 0; i < values.Length; i++)
        {
            cmd.Parameters[i].Value = values[i] ?? DBNull.Value;
        }

        cmd.ExecuteNonQuery();
    }

    /// <summary>Rows go to the file of their own local day, so a late row lands with the others of that day.</summary>
    private static DateOnly DayOf(object row) => DateOnly.FromDateTime((row switch
    {
        ProcessEventRow p => p.TimeUtc,
        NetFlowRow n => n.BucketUtc,
        DnsRow d => d.BucketUtc,
        WatchEventRow w => w.TimeUtc,
        MinuteMetricRow m => m.MinuteUtc,
        FileFactRow ff => ff.TimeUtc,
        BeaconRow b => b.HourUtc,
        ImageLoadRow l => l.TimeUtc,
        _ => throw new ArgumentException("unknown row", nameof(row)),
    }).ToLocalTime());

    private DayFile Open(DateOnly day)
    {
        if (_open.TryGetValue(day, out var f))
        {
            return f;
        }

        Directory.CreateDirectory(_dataDir);
        f = new DayFile(Path.Combine(_dataDir, DayFile.FileName(day)), day);
        _open[day] = f;

        // Keep today and yesterday open (late rows); close older ones.
        foreach (var old in _open.Keys.Where(d => d < day.AddDays(-1)).ToList())
        {
            Close(old);
        }

        return f;
    }

    private void Close(DateOnly day)
    {
        if (_open.Remove(day, out var f))
        {
            f.Dispose();
        }
    }

    private void CleanUpOncePerDay()
    {
        var today = DateOnly.FromDateTime(_clock().ToLocalTime());
        if (_cleanedOn == today)
        {
            return;
        }

        _cleanedOn = today;
        foreach (var day in DaysOnDisk(_dataDir).Where(d => d <= today.AddDays(-_retainDays)))
        {
            Close(day);
            SqliteWindowStore.DeleteFiles(Path.Combine(_dataDir, DayFile.FileName(day)));
        }
    }

    /// <summary>
    /// Writes a frozen copy of the ring buffer into the file of the day it was taken, in one transaction,
    /// besides the queue (a snapshot is tens of thousands of rows, written at once on request).
    /// </summary>
    public async Task<SnapshotRow> WriteSnapshotAsync(DateTime takenUtc, string? reason, IReadOnlyList<Srv.Core.Metrics.MetricFrame> frames)
    {
        await _flushGate.WaitAsync().ConfigureAwait(false);
        try
        {
            var row = new SnapshotRow(takenUtc, reason, frames.Count > 0 ? frames[0].TimeUtc : null, frames.Count > 0 ? frames[^1].TimeUtc : null, frames.Count);
            var day = DateOnly.FromDateTime(takenUtc.ToLocalTime());
            var file = Open(day);
            try
            {
                using var tx = file.Begin();
                using var head = file.Command("INSERT INTO snapshots (taken_ms, reason, first_ms, last_ms, frames) VALUES ($0, $1, $2, $3, $4) RETURNING id;", tx);
                for (var i = 0; i < 5; i++)
                {
                    head.Parameters.Add(new SqliteParameter("$" + i.ToString(CultureInfo.InvariantCulture), DBNull.Value));
                }

                head.Parameters[0].Value = DayFile.Ms(takenUtc);
                head.Parameters[1].Value = (object?)reason ?? DBNull.Value;
                head.Parameters[2].Value = row.FirstUtc is { } f ? DayFile.Ms(f) : DBNull.Value;
                head.Parameters[3].Value = row.LastUtc is { } l ? DayFile.Ms(l) : DBNull.Value;
                head.Parameters[4].Value = frames.Count;
                var id = Convert.ToInt64(head.ExecuteScalar(), CultureInfo.InvariantCulture);

                using var sys = file.Command("INSERT INTO snapshot_system VALUES ($0, $1, $2, $3);", tx);
                using var proc = file.Command("INSERT INTO snapshot_processes VALUES ($0, $1, $2, $3, $4, $5, $6, $7, $8);", tx);
                foreach (var frame in frames)
                {
                    var ms = DayFile.Ms(frame.TimeUtc);
                    Run(sys, id, ms, frame.CpuPercent, frame.MemoryUsedBytes);
                    foreach (var p in frame.Processes)
                    {
                        Run(proc, id, ms, p.ProcessId, file.Id(p.Image), (double)p.CpuPercent, p.WorkingSetBytes, p.PrivateBytes, p.ReadBytes, p.WriteBytes);
                    }
                }

                tx.Commit();
                return row;
            }
            catch (Exception e) when (e is SqliteException or IOException or UnauthorizedAccessException)
            {
                Close(day);
                throw new IOException($"写入快照失败：{e.Message}", e);
            }
        }
        finally
        {
            _flushGate.Release();
        }
    }

    /// <summary>The days that have a file in <paramref name="dataDir"/>.</summary>
    public static IReadOnlyList<DateOnly> DaysOnDisk(string dataDir) =>
        !Directory.Exists(dataDir) ? []
        : Directory.EnumerateFiles(dataDir, FilePrefix + "*.db")
            .Select(p => DateOnly.TryParseExact(Path.GetFileNameWithoutExtension(p)[FilePrefix.Length..], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : (DateOnly?)null)
            .OfType<DateOnly>()
            .Order()
            .ToList();

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        if (_loop is not null)
        {
            await _loop.ConfigureAwait(false);
        }

        await FlushAsync().ConfigureAwait(false);
        foreach (var day in _open.Keys.ToList())
        {
            Close(day);
        }

        _flushGate.Dispose();
        _wake.Dispose();
        _stop.Dispose();
    }
}
