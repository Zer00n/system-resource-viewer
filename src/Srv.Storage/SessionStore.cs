using System.Globalization;
using Microsoft.Data.Sqlite;
using Srv.Core.Sessions;

namespace Srv.Storage;

/// <summary>A process that was already running (or had started) before collection began, recorded afterwards.</summary>
/// <param name="Source"><c>running</c>: found among the running processes; <c>sysmon</c>: a Sysmon process-start event from before collection began.</param>
public sealed record BackfilledStart(
    DateTime TimeUtc,
    int ProcessId,
    string ProcessName,
    string? ProcessPath,
    string? CommandLine,
    string? ParentPath,
    string? UserName,
    string Source);

/// <summary>Sessions in a time range, with sign-ins and what was backfilled for them.</summary>
public sealed record SessionsReport(IReadOnlyList<Session> Sessions, IReadOnlyList<LogonSpan> Logons, IReadOnlyList<BackfilledStart> Backfilled);

/// <summary>
/// <c>sessions.db</c> at the top of the data folder: the System log's boot / shutdown / sleep / sign-in
/// events, and processes backfilled at collection start. Written by the collector (the service in
/// service mode); sessions are rebuilt from the events when read. Kept <see cref="RetainDays"/> days.
/// </summary>
public sealed class SessionStore(string dataDir)
{
    public const string FileName = "sessions.db";
    public const int RetainDays = 90;

    /// <summary>A session that started this long before the range still counts if it reaches into it.</summary>
    private static readonly TimeSpan Lookback = TimeSpan.FromDays(31);

    private const string Ddl = """
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS meta (
            key    TEXT PRIMARY KEY,
            value  TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS power_events (
            record_id   INTEGER NOT NULL,
            kind        TEXT    NOT NULL,
            time_utc    TEXT    NOT NULL,
            detail      TEXT,
            sleep_utc   TEXT,
            ts_id       INTEGER,
            PRIMARY KEY (record_id, kind)
        );
        CREATE INDEX IF NOT EXISTS ix_power_events_time ON power_events (time_utc);
        CREATE TABLE IF NOT EXISTS backfill_starts (
            time_utc      TEXT    NOT NULL,
            process_id    INTEGER NOT NULL,
            process_name  TEXT    NOT NULL,
            process_path  TEXT,
            command_line  TEXT,
            parent_path   TEXT,
            user_name     TEXT,
            source        TEXT    NOT NULL CHECK (source IN ('running', 'sysmon')),
            recorded_utc  TEXT    NOT NULL,
            PRIMARY KEY (process_id, time_utc)
        );
        CREATE INDEX IF NOT EXISTS ix_backfill_starts_time ON backfill_starts (time_utc);
        """;

    private readonly object _gate = new();

    public string FilePath => Path.Combine(dataDir, FileName);

    /// <summary>The highest System-log record already stored, to continue reading after it; 0 when none.</summary>
    public long LastRecordId()
    {
        lock (_gate)
        {
            using var c = Open(write: true);
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT value FROM meta WHERE key = 'last_record_id';";
            return long.TryParse(cmd.ExecuteScalar() as string, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id) ? id : 0;
        }
    }

    /// <summary>A stored bookmark or setting (for example the last record read from a log); null when none.</summary>
    public string? GetMeta(string key)
    {
        lock (_gate)
        {
            using var c = Open(write: true);
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT value FROM meta WHERE key = $k;";
            cmd.Parameters.AddWithValue("$k", key);
            return cmd.ExecuteScalar() as string;
        }
    }

    public void SetMeta(string key, string value)
    {
        lock (_gate)
        {
            using var c = Open(write: true);
            Exec(c, "INSERT INTO meta (key, value) VALUES ($k, $v) ON CONFLICT (key) DO UPDATE SET value = excluded.value;", ("$k", key), ("$v", value));
        }
    }

    /// <summary>Stores events (duplicates ignored), remembers the last record and drops events past retention.</summary>
    public int AddEvents(IReadOnlyCollection<PowerEvent> events, DateTime nowUtc)
    {
        lock (_gate)
        {
            using var c = Open(write: true);
            using var tx = c.BeginTransaction();
            var added = 0;
            using (var cmd = c.CreateCommand())
            {
                cmd.CommandText = """
                    INSERT OR IGNORE INTO power_events (record_id, kind, time_utc, detail, sleep_utc, ts_id)
                    VALUES ($r, $k, $t, $d, $s, $ts);
                    """;
                var p = new[] { "$r", "$k", "$t", "$d", "$s", "$ts" }.Select(n => cmd.Parameters.Add(new SqliteParameter(n, null))).ToArray();
                foreach (var e in events)
                {
                    p[0].Value = e.RecordId;
                    p[1].Value = e.Kind.ToString();
                    p[2].Value = Iso(e.TimeUtc);
                    p[3].Value = (object?)e.Detail ?? DBNull.Value;
                    p[4].Value = e.SleepUtc is { } s ? Iso(s) : DBNull.Value;
                    p[5].Value = (object?)e.TerminalSession ?? DBNull.Value;
                    added += cmd.ExecuteNonQuery();
                }
            }

            if (events.Count > 0)
            {
                Exec(c, "INSERT INTO meta (key, value) VALUES ('last_record_id', $v) ON CONFLICT (key) DO UPDATE SET value = MAX(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER));",
                    ("$v", events.Max(e => e.RecordId).ToString(CultureInfo.InvariantCulture)));
            }

            var cutoff = Iso(nowUtc - TimeSpan.FromDays(RetainDays));
            Exec(c, "DELETE FROM power_events WHERE time_utc < $c;", ("$c", cutoff));
            Exec(c, "DELETE FROM backfill_starts WHERE time_utc < $c;", ("$c", cutoff));
            tx.Commit();
            return added;
        }
    }

    public int AddBackfill(IEnumerable<BackfilledStart> starts, DateTime nowUtc)
    {
        lock (_gate)
        {
            using var c = Open(write: true);
            using var tx = c.BeginTransaction();
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                INSERT OR IGNORE INTO backfill_starts (time_utc, process_id, process_name, process_path, command_line, parent_path, user_name, source, recorded_utc)
                VALUES ($t, $pid, $n, $p, $cl, $pp, $u, $s, $now);
                """;
            var p = new[] { "$t", "$pid", "$n", "$p", "$cl", "$pp", "$u", "$s", "$now" }.Select(n => cmd.Parameters.Add(new SqliteParameter(n, null))).ToArray();
            var added = 0;
            foreach (var b in starts)
            {
                p[0].Value = Iso(b.TimeUtc);
                p[1].Value = b.ProcessId;
                p[2].Value = b.ProcessName;
                p[3].Value = (object?)b.ProcessPath ?? DBNull.Value;
                p[4].Value = (object?)b.CommandLine ?? DBNull.Value;
                p[5].Value = (object?)b.ParentPath ?? DBNull.Value;
                p[6].Value = (object?)b.UserName ?? DBNull.Value;
                p[7].Value = b.Source;
                p[8].Value = Iso(nowUtc);
                added += cmd.ExecuteNonQuery();
            }

            tx.Commit();
            return added;
        }
    }

    /// <summary>Sessions overlapping the range (rebuilt from the stored events), sign-ins in it and processes backfilled in it.</summary>
    public SessionsReport Read(DateTime fromUtc, DateTime toUtc)
    {
        if (!File.Exists(FilePath))
        {
            return new SessionsReport([], [], []);
        }

        var events = new List<PowerEvent>();
        var backfilled = new List<BackfilledStart>();
        using (var c = Open(write: false))
        {
            using (var cmd = c.CreateCommand())
            {
                cmd.CommandText = "SELECT record_id, kind, time_utc, detail, sleep_utc, ts_id FROM power_events WHERE time_utc >= $f AND time_utc < $t ORDER BY time_utc, record_id;";
                cmd.Parameters.AddWithValue("$f", Iso(fromUtc - Lookback));
                cmd.Parameters.AddWithValue("$t", Iso(toUtc));
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    if (Enum.TryParse<PowerEventKind>(r.GetString(1), out var kind))
                    {
                        events.Add(new PowerEvent(r.GetInt64(0), kind, Utc(r.GetString(2)), r.IsDBNull(3) ? null : r.GetString(3),
                            r.IsDBNull(4) ? null : Utc(r.GetString(4)), r.IsDBNull(5) ? null : r.GetInt32(5)));
                    }
                }
            }

            using (var cmd = c.CreateCommand())
            {
                cmd.CommandText = """
                    SELECT time_utc, process_id, process_name, process_path, command_line, parent_path, user_name, source
                    FROM backfill_starts WHERE time_utc >= $f AND time_utc < $t ORDER BY time_utc;
                    """;
                cmd.Parameters.AddWithValue("$f", Iso(fromUtc));
                cmd.Parameters.AddWithValue("$t", Iso(toUtc));
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
                    backfilled.Add(new BackfilledStart(Utc(r.GetString(0)), r.GetInt32(1), r.GetString(2), S(3), S(4), S(5), S(6), r.GetString(7)));
                }
            }
        }

        var sessions = SessionBuilder.Build(events);
        bool Overlaps(DateTime start, DateTime? end) => start < toUtc && (end ?? DateTime.MaxValue) > fromUtc;
        return new SessionsReport(
            sessions.Where(s => Overlaps(s.StartUtc, s.EndUtc)).ToList(),
            SessionBuilder.Logons(events, sessions).Where(l => Overlaps(l.StartUtc, l.EndUtc)).ToList(),
            backfilled);
    }

    private SqliteConnection Open(bool write)
    {
        if (!write)
        {
            return ReadOnlyDb.Open(FilePath);
        }

        Directory.CreateDirectory(dataDir);
        var c = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = FilePath,
            Mode = write ? SqliteOpenMode.ReadWriteCreate : SqliteOpenMode.ReadOnly,
            Pooling = false,
        }.ToString());
        c.Open();
        if (write)
        {
            Exec(c, Ddl);
        }

        return c;
    }

    private static void Exec(SqliteConnection c, string sql, params (string Name, object Value)[] args)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in args)
        {
            cmd.Parameters.AddWithValue(name, value);
        }

        cmd.ExecuteNonQuery();
    }

    private static string Iso(DateTime utc) =>
        utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    private static DateTime Utc(string s) =>
        DateTime.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
}
