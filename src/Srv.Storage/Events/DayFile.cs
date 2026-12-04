using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Srv.Storage.Events;

/// <summary>
/// One <c>events-YYYY-MM-DD.db</c>. Every string (path, command line, name, user, domain, address) is
/// stored once in its own <c>strings</c> table and referenced by ID, so each file can be deleted on
/// its own. Times are UTC milliseconds since 1970. Indexes only on time, process key and string IDs.
/// </summary>
internal sealed class DayFile : IDisposable
{
    public const int SchemaVersion = 1;

    private const string Ddl = """
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS strings (id INTEGER PRIMARY KEY, text TEXT NOT NULL UNIQUE);

        CREATE TABLE IF NOT EXISTS process_events (
            time_ms        INTEGER NOT NULL,
            kind           TEXT    NOT NULL CHECK (kind IN ('start', 'stop', 'running')),
            process_key    INTEGER NOT NULL,
            parent_key     INTEGER,
            pid            INTEGER NOT NULL,
            ppid           INTEGER,
            image_id       INTEGER,
            command_id     INTEGER,
            user_id        INTEGER,
            session_id     INTEGER,
            integrity      TEXT,
            original_id    INTEGER,
            sha256_id      INTEGER,
            signer_id      INTEGER,
            sign_status    TEXT,
            source         TEXT    NOT NULL,
            exit_code      INTEGER
        );
        CREATE INDEX IF NOT EXISTS ix_process_events_time ON process_events (time_ms);
        CREATE INDEX IF NOT EXISTS ix_process_events_key ON process_events (process_key);
        CREATE INDEX IF NOT EXISTS ix_process_events_image ON process_events (image_id);

        CREATE TABLE IF NOT EXISTS net_flows (
            bucket_ms    INTEGER NOT NULL,
            image_id     INTEGER,
            remote_id    INTEGER NOT NULL,
            remote_port  INTEGER NOT NULL,
            protocol     TEXT    NOT NULL,
            outbound     INTEGER NOT NULL,
            connections  INTEGER NOT NULL,
            bytes_sent   INTEGER NOT NULL,
            bytes_recv   INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_net_flows_time ON net_flows (bucket_ms);
        CREATE INDEX IF NOT EXISTS ix_net_flows_image ON net_flows (image_id);

        CREATE TABLE IF NOT EXISTS dns_queries (
            bucket_ms  INTEGER NOT NULL,
            image_id   INTEGER,
            name_id    INTEGER NOT NULL,
            status     INTEGER NOT NULL,
            count      INTEGER NOT NULL,
            answers_id INTEGER
        );
        CREATE INDEX IF NOT EXISTS ix_dns_queries_time ON dns_queries (bucket_ms);
        CREATE INDEX IF NOT EXISTS ix_dns_queries_name ON dns_queries (name_id);

        CREATE TABLE IF NOT EXISTS watch_events (
            time_ms      INTEGER NOT NULL,
            area         TEXT    NOT NULL,
            operation    TEXT    NOT NULL,
            target_id    INTEGER NOT NULL,
            process_key  INTEGER,
            image_id     INTEGER,
            detail_id    INTEGER
        );
        CREATE INDEX IF NOT EXISTS ix_watch_events_time ON watch_events (time_ms);
        CREATE INDEX IF NOT EXISTS ix_watch_events_target ON watch_events (target_id);

        CREATE TABLE IF NOT EXISTS minute_metrics (
            minute_ms    INTEGER NOT NULL,
            image_id     INTEGER NOT NULL,
            cpu_avg      REAL    NOT NULL,
            cpu_max      REAL    NOT NULL,
            memory_max   INTEGER NOT NULL,
            read_bytes   INTEGER NOT NULL,
            write_bytes  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_minute_metrics_time ON minute_metrics (minute_ms);

        CREATE TABLE IF NOT EXISTS file_facts (
            time_ms       INTEGER NOT NULL,
            path_id       INTEGER NOT NULL,
            size          INTEGER NOT NULL,
            modified_ms   INTEGER NOT NULL,
            sha256_id     INTEGER,
            original_id   INTEGER,
            signer_id     INTEGER,
            sign_status   TEXT,
            PRIMARY KEY (path_id, size, modified_ms)
        );

        CREATE TABLE IF NOT EXISTS beacons (
            hour_ms       INTEGER NOT NULL,
            image_id      INTEGER,
            remote_id     INTEGER NOT NULL,
            remote_port   INTEGER NOT NULL,
            connections   INTEGER NOT NULL,
            interval_mean REAL    NOT NULL,
            interval_sd   REAL    NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_beacons_time ON beacons (hour_ms);

        CREATE TABLE IF NOT EXISTS image_loads (
            time_ms      INTEGER NOT NULL,
            process_key  INTEGER,
            image_id     INTEGER NOT NULL,
            dll_id       INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_image_loads_time ON image_loads (time_ms);

        -- A frozen copy of the in-memory ring buffer (2-second frames, every process), taken on request.
        CREATE TABLE IF NOT EXISTS snapshots (
            id        INTEGER PRIMARY KEY,
            taken_ms  INTEGER NOT NULL,
            reason    TEXT,
            first_ms  INTEGER,
            last_ms   INTEGER,
            frames    INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_snapshots_time ON snapshots (taken_ms);
        CREATE TABLE IF NOT EXISTS snapshot_system (
            snapshot_id INTEGER NOT NULL,
            time_ms     INTEGER NOT NULL,
            cpu         REAL,
            memory_used INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_snapshot_system ON snapshot_system (snapshot_id);
        CREATE TABLE IF NOT EXISTS snapshot_processes (
            snapshot_id   INTEGER NOT NULL,
            time_ms       INTEGER NOT NULL,
            pid           INTEGER NOT NULL,
            image_id      INTEGER NOT NULL,
            cpu           REAL    NOT NULL,
            working_set   INTEGER NOT NULL,
            private_bytes INTEGER NOT NULL,
            read_bytes    INTEGER NOT NULL,
            write_bytes   INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_snapshot_processes ON snapshot_processes (snapshot_id);
        """;

    private readonly SqliteConnection _c;
    private readonly Dictionary<string, long> _ids = new(StringComparer.Ordinal);
    private readonly SqliteCommand _intern;
    private readonly SqliteParameter _internText;

    public DayFile(string path, DateOnly day)
    {
        Day = day;
        Path = path;
        _c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString());
        _c.Open();
        using (var cmd = _c.CreateCommand())
        {
            cmd.CommandText = Ddl + $"""

                INSERT INTO meta (key, value) VALUES ('schema_version', '{SchemaVersion}'), ('day', '{day:yyyy-MM-dd}')
                    ON CONFLICT (key) DO UPDATE SET value = excluded.value;
                """;
            cmd.ExecuteNonQuery();
        }

        _intern = _c.CreateCommand();
        _intern.CommandText = "INSERT INTO strings (text) VALUES ($t) ON CONFLICT (text) DO UPDATE SET text = excluded.text RETURNING id;";
        _internText = _intern.Parameters.Add(new SqliteParameter("$t", string.Empty));
    }

    public DateOnly Day { get; }

    public string Path { get; }

    /// <summary>The ID of <paramref name="text"/> in this file, adding it when new; null stays null.</summary>
    public object Id(string? text)
    {
        if (text is null)
        {
            return DBNull.Value;
        }

        if (_ids.TryGetValue(text, out var id))
        {
            return id;
        }

        _internText.Value = text;
        id = (long)_intern.ExecuteScalar()!;
        if (_ids.Count > 200_000)
        {
            _ids.Clear();
        }

        _ids[text] = id;
        return id;
    }

    public SqliteTransaction Begin()
    {
        var tx = _c.BeginTransaction();
        _intern.Transaction = tx;
        return tx;
    }

    public SqliteCommand Command(string sql, SqliteTransaction tx)
    {
        var cmd = _c.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        return cmd;
    }

    public static long Ms(DateTime utc) => new DateTimeOffset(utc.ToUniversalTime()).ToUnixTimeMilliseconds();

    public static DateTime Utc(long ms) => DateTimeOffset.FromUnixTimeMilliseconds(ms).UtcDateTime;

    public static string FileName(DateOnly day) => "events-" + day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + ".db";

    public void Dispose()
    {
        _intern.Dispose();
        _c.Dispose();
    }
}
