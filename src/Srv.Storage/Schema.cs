using Microsoft.Data.Sqlite;

namespace Srv.Storage;

/// <summary>Creates the tables of a daily database. Idempotent.</summary>
internal static class Schema
{
    /// <remarks>
    /// Times are ISO 8601 UTC text. Byte counts are integers.
    /// <c>layer</c> is 'disk' (physical disk I/O) or 'file' (logical file I/O incl. cache hits).
    /// <c>process_name</c> is the program's image name, <c>process_path</c> its full path (null for
    /// kernel pseudo-processes such as System, or when Windows refuses to tell).
    /// </remarks>
    private const string Ddl = """
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;

        CREATE TABLE IF NOT EXISTS meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS windows (
            id                  INTEGER PRIMARY KEY,
            start_utc           TEXT    NOT NULL,
            end_utc             TEXT    NOT NULL,
            user_idle_seconds   REAL,
            is_warmup           INTEGER NOT NULL DEFAULT 0,
            etw_events_lost     INTEGER NOT NULL DEFAULT 0,
            disk_read_bytes     INTEGER NOT NULL,
            disk_write_bytes    INTEGER NOT NULL,
            disk_ops            INTEGER NOT NULL,
            disk_unnamed_bytes  INTEGER NOT NULL,
            file_read_bytes     INTEGER NOT NULL,
            file_write_bytes    INTEGER NOT NULL,
            file_ops            INTEGER NOT NULL,
            file_unnamed_bytes  INTEGER NOT NULL,
            monitor_disk_bytes  INTEGER NOT NULL DEFAULT 0,
            monitor_file_bytes  INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS ix_windows_start ON windows (start_utc);

        CREATE TABLE IF NOT EXISTS process_io (
            window_id         INTEGER NOT NULL REFERENCES windows (id),
            layer             TEXT    NOT NULL CHECK (layer IN ('disk', 'file')),
            process_id        INTEGER NOT NULL,
            process_name      TEXT    NOT NULL,
            process_path      TEXT,
            label             TEXT,
            read_bytes        INTEGER NOT NULL,
            write_bytes       INTEGER NOT NULL,
            ops               INTEGER NOT NULL,
            via_kernel_bytes  INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS ix_process_io_window ON process_io (window_id, layer);
        CREATE INDEX IF NOT EXISTS ix_process_io_name ON process_io (process_name);

        CREATE TABLE IF NOT EXISTS directory_io (
            window_id    INTEGER NOT NULL REFERENCES windows (id),
            layer        TEXT    NOT NULL CHECK (layer IN ('disk', 'file')),
            process_id   INTEGER NOT NULL,
            directory    TEXT    NOT NULL,
            read_bytes   INTEGER NOT NULL,
            write_bytes  INTEGER NOT NULL,
            ops          INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_directory_io_window ON directory_io (window_id, layer, process_id);

        CREATE TABLE IF NOT EXISTS sysmon_counts (
            window_id  INTEGER NOT NULL REFERENCES windows (id),
            event_id   INTEGER NOT NULL,
            count      INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS process_starts (
            window_id     INTEGER NOT NULL REFERENCES windows (id),
            time_utc      TEXT    NOT NULL,
            process_id    INTEGER NOT NULL,
            process_name  TEXT    NOT NULL,
            process_path  TEXT    NOT NULL,
            command_line  TEXT,
            parent_path   TEXT,
            user_name     TEXT
        );

        -- Sysmon event 3, one row per program and remote end per window.
        CREATE TABLE IF NOT EXISTS network_connections (
            window_id     INTEGER NOT NULL REFERENCES windows (id),
            process_name  TEXT    NOT NULL,
            process_path  TEXT    NOT NULL,
            protocol      TEXT    NOT NULL,
            outbound      INTEGER NOT NULL,
            remote_ip     TEXT    NOT NULL,
            remote_port   INTEGER NOT NULL,
            remote_host   TEXT,
            count         INTEGER NOT NULL,
            first_utc     TEXT    NOT NULL,
            last_utc      TEXT    NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_network_connections_window ON network_connections (window_id);

        -- Sysmon event 22, one row per program and name per window. status 0 = answered.
        CREATE TABLE IF NOT EXISTS dns_queries (
            window_id     INTEGER NOT NULL REFERENCES windows (id),
            process_name  TEXT    NOT NULL,
            process_path  TEXT    NOT NULL,
            query_name    TEXT    NOT NULL,
            status        INTEGER NOT NULL,
            addresses     TEXT,
            count         INTEGER NOT NULL,
            first_utc     TEXT    NOT NULL,
            last_utc      TEXT    NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_dns_queries_window ON dns_queries (window_id);

        -- Whole-machine CPU, memory, GPU and network per window, plus this program's own footprint.
        CREATE TABLE IF NOT EXISTS system_usage (
            window_id               INTEGER PRIMARY KEY REFERENCES windows (id),
            cpu_percent             REAL,
            memory_used_bytes       INTEGER NOT NULL,
            memory_total_bytes      INTEGER NOT NULL,
            gpu_percent             REAL,
            net_sent_bytes          INTEGER NOT NULL DEFAULT 0,
            net_recv_bytes          INTEGER NOT NULL DEFAULT 0,
            self_private_bytes      INTEGER,
            self_working_set_bytes  INTEGER,
            file_names              INTEGER
        );

        -- Programs using the most CPU, memory, GPU or network in a window (processes of one program summed).
        -- cpu_percent is a share of the whole machine; working_set_bytes is the private working set.
        CREATE TABLE IF NOT EXISTS process_resources (
            window_id          INTEGER NOT NULL REFERENCES windows (id),
            process_name       TEXT    NOT NULL,
            process_path       TEXT,
            processes          INTEGER NOT NULL,
            cpu_percent        REAL    NOT NULL,
            cpu_seconds        REAL    NOT NULL,
            working_set_bytes  INTEGER NOT NULL,
            private_bytes      INTEGER NOT NULL,
            gpu_percent        REAL,
            gpu_memory_bytes   INTEGER,
            net_sent_bytes     INTEGER NOT NULL DEFAULT 0,
            net_recv_bytes     INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS ix_process_resources_window ON process_resources (window_id);
        """;

    public static void Apply(SqliteConnection connection)
    {
        using var cmd = connection.CreateCommand();
        cmd.CommandText = Ddl + $"""

            INSERT INTO meta (key, value) VALUES ('schema_version', '{SqliteWindowStore.SchemaVersion}')
                ON CONFLICT (key) DO UPDATE SET value = excluded.value;
            """;
        cmd.ExecuteNonQuery();
    }
}
