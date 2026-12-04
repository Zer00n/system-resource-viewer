using System.Globalization;
using Microsoft.Data.Sqlite;
using Srv.Core;
using Srv.Core.Apps;

namespace Srv.Storage;

/// <summary>How many items of one kind are known and since when they are watched.</summary>
public sealed record InventoryKindState(string Kind, int Count, DateTime FirstScanUtc, DateTime LastScanUtc);

/// <summary>The result of recording one snapshot.</summary>
/// <param name="BaselineKinds">Kinds seen for the first time: their items are the starting point, not changes.</param>
public sealed record InventoryScanResult(DateTime TimeUtc, IReadOnlyList<InventoryChange> Changes, IReadOnlyList<string> BaselineKinds, int Items);

/// <summary>
/// Keeps the state of installed software and every persistence point (services, drivers, scheduled
/// tasks, startup items, Winlogon, IFEO / SilentProcessExit, Defender exclusions) in
/// <c>&lt;data-dir&gt;\state.db</c>, and a log of what was added, removed or changed (task book §5.7).
/// Items are soft-deleted: a removed item keeps its row with <c>removed_utc</c>, so an uninstalled
/// program's record stays. Each change carries the boot session it happened in.
/// </summary>
/// <remarks>
/// Written by whoever collects (the service, or this program in portable mode) at the top of the data
/// folder; the page reads it. The first time, the older <c>inventory.db</c> is copied to
/// <c>backup-&lt;date&gt;</c> and imported; the scan after that is a new baseline (keys of per-user items
/// changed to HKU\&lt;SID&gt;), so it logs no changes.
/// </remarks>
public sealed class InventoryStore(string dataDir)
{
    public const string FileName = "state.db";
    public const string OldFileName = "inventory.db";
    public const int RetainDays = 365;

    private const string Ddl = """
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS kinds (
            kind            TEXT PRIMARY KEY,
            first_scan_utc  TEXT NOT NULL,
            last_scan_utc   TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS items (
            kind            TEXT NOT NULL,
            key             TEXT NOT NULL COLLATE NOCASE,
            name            TEXT NOT NULL,
            path            TEXT,
            detail          TEXT,
            publisher       TEXT,
            date_utc        TEXT,
            first_seen_utc  TEXT NOT NULL,
            last_seen_utc   TEXT,
            removed_utc     TEXT,
            enabled         INTEGER,
            target          TEXT,
            flags           TEXT,
            PRIMARY KEY (kind, key)
        );
        CREATE TABLE IF NOT EXISTS changes (
            id          INTEGER PRIMARY KEY,
            time_utc    TEXT NOT NULL,
            change      TEXT NOT NULL CHECK (change IN ('added', 'removed', 'changed')),
            kind        TEXT NOT NULL,
            key         TEXT NOT NULL,
            name        TEXT NOT NULL,
            path        TEXT,
            detail      TEXT,
            publisher   TEXT,
            date_utc    TEXT,
            old_path    TEXT,
            old_detail  TEXT,
            session     TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_changes_time ON changes (time_utc);
        CREATE TABLE IF NOT EXISTS app_facts (
            key             TEXT PRIMARY KEY COLLATE NOCASE,
            source          TEXT NOT NULL,
            install_location TEXT,
            uninstall_dir   TEXT,
            key_write_utc   TEXT,
            dir_created_utc TEXT,
            msi_event_utc   TEXT
        );
        CREATE TABLE IF NOT EXISTS runs (
            path            TEXT NOT NULL COLLATE NOCASE,
            source          TEXT NOT NULL,
            user            TEXT NOT NULL DEFAULT '',
            first_run_utc   TEXT NOT NULL,
            last_run_utc    TEXT NOT NULL,
            runs            INTEGER NOT NULL,
            PRIMARY KEY (path, source, user)
        );
        """;

    /// <summary>Runs older than this are dropped.</summary>
    public const int RunsRetainDays = 365;

    // One gate per file, so the page's scan and the collector's scan in the same process never diff at once.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, object> Gates = new(StringComparer.OrdinalIgnoreCase);

    private object Gate => Gates.GetOrAdd(Path.GetFullPath(FilePath), _ => new object());

    private string FilePath => Path.Combine(dataDir, FileName);

    /// <summary>The boot this machine is in, as "boot:yyyy-MM-ddTHH:mmZ" (minute precision so the clock and tick count may drift).</summary>
    public static string CurrentSession()
    {
        var boot = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        return "boot:" + new DateTime(boot.Ticks - (boot.Ticks % TimeSpan.TicksPerMinute), DateTimeKind.Utc).ToString("yyyy-MM-ddTHH:mm'Z'", CultureInfo.InvariantCulture);
    }

    /// <summary>Compares the snapshot with the stored state, logs the differences and stores the new state.</summary>
    public InventoryScanResult Record(InventorySnapshot snapshot)
    {
        lock (Gate)
        {
            using var c = Open(write: true);
            var kinds = ReadKinds(c);
            var all = ReadItems(c, null, includeRemoved: true);
            var before = all.Where(b => b.Removed is null).ToList();
            var rebaseline = Meta(c, "rebaseline") == "1";
            var changes = rebaseline ? [] : InventoryDiff.Compare(before.Select(b => b.Item).ToList(), kinds.Keys.ToList(), snapshot);
            // First seen survives removal and return (soft delete), and the migration's key change by name.
            var firstSeen = all.ToDictionary(i => InventoryDiff.Id(i.Item), i => i.FirstSeen, StringComparer.OrdinalIgnoreCase);
            var baseline = snapshot.ScannedKinds.Where(k => rebaseline || !kinds.ContainsKey(k)).OrderBy(k => k, StringComparer.Ordinal).ToList();
            var session = CurrentSession();

            using var tx = c.BeginTransaction();
            foreach (var ch in changes)
            {
                Exec(c, tx, """
                    INSERT INTO changes (time_utc, change, kind, key, name, path, detail, publisher, date_utc, old_path, old_detail, session)
                    VALUES ($t, $c, $k, $key, $n, $p, $d, $pub, $date, $op, $od, $s);
                    """,
                    ("$t", Iso(ch.TimeUtc)), ("$c", ch.Change), ("$k", ch.Item.Kind), ("$key", ch.Item.Key), ("$n", ch.Item.Name),
                    ("$p", ch.Item.Path), ("$d", ch.Item.Detail), ("$pub", ch.Item.Publisher), ("$date", IsoOrNull(ch.Item.DateUtc)),
                    ("$op", ch.OldPath), ("$od", ch.OldDetail), ("$s", session));
            }

            foreach (var kind in snapshot.ScannedKinds)
            {
                // Soft delete: everything of the kind is marked removed, then what is still there is written back.
                Exec(c, tx, "UPDATE items SET removed_utc = $t WHERE kind = $k AND removed_utc IS NULL;", ("$k", kind), ("$t", Iso(snapshot.TakenUtc)));
                Exec(c, tx, """
                    INSERT INTO kinds (kind, first_scan_utc, last_scan_utc) VALUES ($k, $t, $t)
                    ON CONFLICT (kind) DO UPDATE SET last_scan_utc = excluded.last_scan_utc;
                    """, ("$k", kind), ("$t", Iso(snapshot.TakenUtc)));
            }

            using (var ins = c.CreateCommand())
            {
                ins.Transaction = tx;
                ins.CommandText = """
                    INSERT OR REPLACE INTO items (kind, key, name, path, detail, publisher, date_utc, first_seen_utc, last_seen_utc, removed_utc, enabled, target, flags)
                    VALUES ($k, $key, $n, $p, $d, $pub, $date, $seen, $last, NULL, $on, $target, $flags);
                    """;
                var ps = new[] { "$k", "$key", "$n", "$p", "$d", "$pub", "$date", "$seen", "$last", "$on", "$target", "$flags" }
                    .Select(n => ins.Parameters.Add(new SqliteParameter { ParameterName = n })).ToArray();
                foreach (var i in snapshot.Items.Where(i => snapshot.ScannedKinds.Contains(i.Kind)))
                {
                    object?[] values =
                    [
                        i.Kind, i.Key, i.Name, i.Path, i.Detail, i.Publisher, IsoOrNull(i.DateUtc),
                        Iso(firstSeen.GetValueOrDefault(InventoryDiff.Id(i), snapshot.TakenUtc)),
                        Iso(snapshot.TakenUtc),
                        i.Enabled is { } on ? (on ? 1 : 0) : null,
                        i.Target,
                        i.Flags,
                    ];
                    for (var k = 0; k < ps.Length; k++)
                    {
                        ps[k].Value = values[k] ?? DBNull.Value;
                    }

                    ins.ExecuteNonQuery();
                }
            }

            if (snapshot.ScannedKinds.Contains(InventoryKind.Software) && snapshot.Apps.Count > 0)
            {
                Exec(c, tx, "DELETE FROM app_facts;");
                foreach (var a in snapshot.Apps)
                {
                    Exec(c, tx, """
                        INSERT OR REPLACE INTO app_facts (key, source, install_location, uninstall_dir, key_write_utc, dir_created_utc, msi_event_utc)
                        VALUES ($k, $s, $l, $u, $w, $d, $m);
                        """,
                        ("$k", a.Key), ("$s", a.Source), ("$l", a.InstallLocation), ("$u", a.UninstallDir),
                        ("$w", IsoOrNull(a.KeyWriteUtc)), ("$d", IsoOrNull(a.DirCreatedUtc)), ("$m", IsoOrNull(a.MsiEventUtc)));
                }
            }

            AddRuns(c, tx, snapshot.Runs);
            Exec(c, tx, "DELETE FROM runs WHERE last_run_utc < $t;", ("$t", Iso(snapshot.TakenUtc.AddDays(-RunsRetainDays))));
            Exec(c, tx, "DELETE FROM changes WHERE time_utc < $t;", ("$t", Iso(snapshot.TakenUtc.AddDays(-RetainDays))));
            if (rebaseline)
            {
                Exec(c, tx, "DELETE FROM meta WHERE key = 'rebaseline';");
            }

            tx.Commit();
            return new InventoryScanResult(snapshot.TakenUtc, changes, baseline, snapshot.Items.Count);
        }
    }

    /// <summary>Changes logged in the range, oldest first.</summary>
    public IReadOnlyList<InventoryChange> Changes(DateTime fromUtc, DateTime toUtc)
    {
        if (!File.Exists(FilePath))
        {
            return [];
        }

        lock (Gate)
        {
            using var c = Open(write: false);
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                SELECT time_utc, change, kind, key, name, path, detail, publisher, date_utc, old_detail, old_path
                FROM changes WHERE time_utc >= $from AND time_utc < $to ORDER BY time_utc, id;
                """;
            cmd.Parameters.AddWithValue("$from", Iso(fromUtc));
            cmd.Parameters.AddWithValue("$to", Iso(toUtc));
            using var r = cmd.ExecuteReader();
            var list = new List<InventoryChange>();
            while (r.Read())
            {
                list.Add(new InventoryChange(
                    Parse(r.GetString(0)),
                    r.GetString(1),
                    new InventoryItem(r.GetString(2), r.GetString(3), r.GetString(4), Str(r, 5), Str(r, 6), Str(r, 7), Str(r, 8) is { } d ? Parse(d) : null),
                    Str(r, 9),
                    Str(r, 10)));
            }

            return list;
        }
    }

    /// <summary>
    /// Known items whose install or registration date (as Windows reports it) falls in the range.
    /// This covers what was added before the first scan.
    /// </summary>
    public IReadOnlyList<InventoryItem> DatedBetween(DateTime fromUtc, DateTime toUtc)
    {
        if (!File.Exists(FilePath))
        {
            return [];
        }

        lock (Gate)
        {
            using var c = Open(write: false);
            return ReadItems(c, (fromUtc, toUtc), includeRemoved: false).Select(i => i.Item).OrderBy(i => i.DateUtc).ToList();
        }
    }

    /// <summary>Kinds watched so far, with item counts.</summary>
    public IReadOnlyList<InventoryKindState> Kinds()
    {
        if (!File.Exists(FilePath))
        {
            return [];
        }

        lock (Gate)
        {
            using var c = Open(write: false);
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                SELECT k.kind, k.first_scan_utc, k.last_scan_utc, (SELECT COUNT(*) FROM items i WHERE i.kind = k.kind AND i.removed_utc IS NULL)
                FROM kinds k;
                """;
            using var r = cmd.ExecuteReader();
            var list = new List<InventoryKindState>();
            while (r.Read())
            {
                list.Add(new InventoryKindState(r.GetString(0), r.GetInt32(3), Parse(r.GetString(1)), Parse(r.GetString(2))));
            }

            return list.OrderBy(k => InventoryKindIndex(k.Kind)).ToList();
        }
    }

    /// <summary>A stored item with its history: first and last seen, and when it was removed (null while present).</summary>
    public sealed record StoredItem(InventoryItem Item, DateTime FirstSeenUtc, DateTime? LastSeenUtc, DateTime? RemovedUtc);

    /// <summary>Known items, optionally of one kind and including removed ones (soft-deleted).</summary>
    public IReadOnlyList<StoredItem> Items(string? kind = null, bool includeRemoved = false)
    {
        if (!File.Exists(FilePath))
        {
            return [];
        }

        lock (Gate)
        {
            using var c = Open(write: false);
            return ReadItems(c, null, includeRemoved)
                .Where(i => kind is null || i.Item.Kind == kind)
                .Select(i => new StoredItem(i.Item, i.FirstSeen, i.LastSeen, i.Removed))
                .OrderBy(i => InventoryKindIndex(i.Item.Kind)).ThenBy(i => i.Item.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
    }

    /// <summary>
    /// Merges runs: first and last run widen; Prefetch keeps Windows' own count, ETW adds what it saw,
    /// BAM (last run only) counts one more each time the last run moves.
    /// </summary>
    private static void AddRuns(SqliteConnection c, SqliteTransaction tx, IEnumerable<ExecutionTrace> runs)
    {
        foreach (var r in runs)
        {
            Exec(c, tx, """
                INSERT INTO runs (path, source, user, first_run_utc, last_run_utc, runs) VALUES ($p, $s, $u, $f, $l, $n)
                ON CONFLICT (path, source, user) DO UPDATE SET
                    first_run_utc = MIN(first_run_utc, excluded.first_run_utc),
                    runs = CASE excluded.source
                        WHEN 'prefetch' THEN MAX(runs, excluded.runs)
                        WHEN 'etw' THEN runs + excluded.runs
                        ELSE runs + (excluded.last_run_utc > last_run_utc) END,
                    last_run_utc = MAX(last_run_utc, excluded.last_run_utc);
                """,
                ("$p", r.Path), ("$s", r.Source), ("$u", r.User ?? string.Empty), ("$f", Iso(r.FirstRunUtc)), ("$l", Iso(r.LastRunUtc)), ("$n", (long)r.Runs));
        }
    }

    /// <summary>Installed apps (software items) with the most trusted install time and its source.</summary>
    public IReadOnlyList<AppEntry> Apps(bool includeRemoved = false) => AppsAndDirs(includeRemoved).Apps;

    private (List<AppEntry> Apps, Dictionary<string, string?> UninstallDirs) AppsAndDirs(bool includeRemoved)
    {
        var apps = new List<AppEntry>();
        var dirs = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(FilePath))
        {
            return (apps, dirs);
        }

        lock (Gate)
        {
            using var c = Open(write: false);
            if (!HasTable(c, "app_facts"))
            {
                return (apps, dirs);
            }

            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                SELECT i.key, i.name, i.detail, i.publisher, i.date_utc, i.first_seen_utc, i.removed_utc,
                       f.source, f.install_location, f.uninstall_dir, f.key_write_utc, f.dir_created_utc, f.msi_event_utc,
                       (SELECT first_scan_utc FROM kinds WHERE kind = 'software')
                FROM items i LEFT JOIN app_facts f ON f.key = i.key
                WHERE i.kind = 'software'
                """ + (includeRemoved ? ";" : " AND i.removed_utc IS NULL;");
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                DateTime? D(int i) => Str(r, i) is { } v ? Parse(v) : null;
                var firstSeen = Parse(r.GetString(5));
                var watchedSince = D(13);

                // First seen counts only for what appeared after watching started, not the baseline.
                var installed = InstallTime.Pick(
                    watchedSince is { } w && firstSeen > w.AddMinutes(1) ? firstSeen : null,
                    D(12), D(10), D(4), D(11));
                var detail = Str(r, 2);
                apps.Add(new AppEntry(
                    r.GetString(0),
                    r.GetString(1),
                    detail?.StartsWith("版本 ", StringComparison.Ordinal) == true ? detail[3..] : null,
                    Str(r, 3),
                    Str(r, 7) ?? "uninstall",
                    Str(r, 8),
                    installed,
                    firstSeen,
                    D(6)));
                dirs[r.GetString(0)] = Str(r, 9);
            }
        }

        return (apps.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList(), dirs);
    }

    /// <summary>Runs known so far, per program, source and user.</summary>
    public IReadOnlyList<ExecutionTrace> Runs()
    {
        if (!File.Exists(FilePath))
        {
            return [];
        }

        lock (Gate)
        {
            using var c = Open(write: false);
            if (!HasTable(c, "runs"))
            {
                return [];
            }

            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT path, source, user, first_run_utc, last_run_utc, runs FROM runs ORDER BY last_run_utc DESC;";
            using var r = cmd.ExecuteReader();
            var list = new List<ExecutionTrace>();
            while (r.Read())
            {
                list.Add(new ExecutionTrace(r.GetString(0), r.GetString(1), Parse(r.GetString(3)), Parse(r.GetString(4)), r.GetInt32(5), r.GetString(2) is { Length: > 0 } u ? u : null));
            }

            return list;
        }
    }

    /// <summary>
    /// The program list (task book §5.1): installed apps' programs, persistence targets and run programs,
    /// each marked installed / system / portable / unknown.
    /// </summary>
    public IReadOnlyList<ProgramEntry> Catalog(string systemRoot = @"C:\Windows", Func<string, bool>? fileExists = null)
    {
        var (apps, dirs) = AppsAndDirs(includeRemoved: false);
        var persistence = Items().Where(i => InventoryKind.Persistence.Contains(i.Item.Kind)).Select(i => i.Item).ToList();
        return ProgramCatalog.Build(apps, dirs, persistence, Runs(), systemRoot, fileExists);
    }

    /// <summary>A value from the meta table, or null.</summary>
    public string? GetMeta(string key)
    {
        if (!File.Exists(FilePath))
        {
            return null;
        }

        lock (Gate)
        {
            using var c = Open(write: false);
            return Meta(c, key);
        }
    }

    public void SetMeta(string key, string value)
    {
        lock (Gate)
        {
            using var c = Open(write: true);
            using var cmd = c.CreateCommand();
            cmd.CommandText = "INSERT OR REPLACE INTO meta (key, value) VALUES ($k, $v);";
            cmd.Parameters.AddWithValue("$k", key);
            cmd.Parameters.AddWithValue("$v", value);
            cmd.ExecuteNonQuery();
        }
    }

    private static bool HasTable(SqliteConnection c, string name)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = $n;";
        cmd.Parameters.AddWithValue("$n", name);
        return cmd.ExecuteScalar() is not null;
    }

    private static int InventoryKindIndex(string kind)
    {
        var i = InventoryKind.All.ToList().IndexOf(kind);
        return i < 0 ? int.MaxValue : i;
    }

    private SqliteConnection Open(bool write)
    {
        if (!write)
        {
            // The page may only read (service mode): no schema statements, just open.
            var r = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = FilePath, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            r.Open();
            return r;
        }

        Directory.CreateDirectory(dataDir);
        var isNew = !File.Exists(FilePath);
        var c = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = FilePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        c.Open();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = Ddl;
            cmd.ExecuteNonQuery();
        }

        if (isNew)
        {
            ImportOld(c);
        }

        return c;
    }

    /// <summary>
    /// Copies the older inventory.db (page folder or top) to backup-&lt;date&gt;, then imports its kinds, items
    /// (with first-seen dates) and change log, and marks the next scan as a new baseline.
    /// </summary>
    private void ImportOld(SqliteConnection c)
    {
        var old = new[] { Path.Combine(DataLayout.UserDir(dataDir), OldFileName), Path.Combine(dataDir, OldFileName) }.FirstOrDefault(File.Exists);
        if (old is null)
        {
            return;
        }

        try
        {
            var backup = Path.Combine(dataDir, "backup-" + DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture));
            Directory.CreateDirectory(backup);
            foreach (var f in new[] { old, old + "-wal" }.Where(File.Exists))
            {
                File.Copy(f, Path.Combine(backup, Path.GetFileName(f)), overwrite: true);
            }

            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                ATTACH DATABASE $old AS old;
                INSERT OR IGNORE INTO kinds SELECT kind, first_scan_utc, last_scan_utc FROM old.kinds;
                INSERT OR IGNORE INTO items (kind, key, name, path, detail, publisher, date_utc, first_seen_utc, last_seen_utc)
                    SELECT kind, key, name, path, detail, publisher, date_utc, first_seen_utc, first_seen_utc FROM old.items;
                INSERT INTO changes (time_utc, change, kind, key, name, path, detail, publisher, date_utc, old_path, old_detail)
                    SELECT time_utc, change, kind, key, name, path, detail, publisher, date_utc, old_path, old_detail FROM old.changes ORDER BY id;
                INSERT OR REPLACE INTO meta (key, value) VALUES ('rebaseline', '1'), ('imported_from', $old);
                DETACH DATABASE old;
                """;
            cmd.Parameters.AddWithValue("$old", old);
            cmd.ExecuteNonQuery();
        }
        catch (Exception e) when (e is SqliteException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Importing {old} failed: {e.Message}");
        }
    }

    private static string? Meta(SqliteConnection c, string key)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT value FROM meta WHERE key = $k;";
        cmd.Parameters.AddWithValue("$k", key);
        return cmd.ExecuteScalar() as string;
    }

    private static Dictionary<string, DateTime> ReadKinds(SqliteConnection c)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT kind, first_scan_utc FROM kinds;";
        using var r = cmd.ExecuteReader();
        var d = new Dictionary<string, DateTime>(StringComparer.Ordinal);
        while (r.Read())
        {
            d[r.GetString(0)] = Parse(r.GetString(1));
        }

        return d;
    }

    private static List<(InventoryItem Item, DateTime FirstSeen, DateTime? LastSeen, DateTime? Removed)> ReadItems(SqliteConnection c, (DateTime From, DateTime To)? dated, bool includeRemoved)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT kind, key, name, path, detail, publisher, date_utc, first_seen_utc, last_seen_utc, removed_utc, enabled, target, flags FROM items WHERE 1 = 1"
            + (includeRemoved ? string.Empty : " AND removed_utc IS NULL")
            + (dated is null ? ";" : " AND date_utc >= $from AND date_utc < $to;");
        if (dated is { } d)
        {
            cmd.Parameters.AddWithValue("$from", Iso(d.From));
            cmd.Parameters.AddWithValue("$to", Iso(d.To));
        }

        using var r = cmd.ExecuteReader();
        var list = new List<(InventoryItem, DateTime, DateTime?, DateTime?)>();
        while (r.Read())
        {
            list.Add((
                new InventoryItem(r.GetString(0), r.GetString(1), r.GetString(2), Str(r, 3), Str(r, 4), Str(r, 5), Str(r, 6) is { } date ? Parse(date) : null)
                {
                    Enabled = r.IsDBNull(10) ? null : r.GetInt64(10) != 0,
                    Target = Str(r, 11),
                    Flags = Str(r, 12),
                },
                Parse(r.GetString(7)),
                Str(r, 8) is { } last ? Parse(last) : null,
                Str(r, 9) is { } removed ? Parse(removed) : null));
        }

        return list;
    }

    private static void Exec(SqliteConnection c, SqliteTransaction tx, string sql, params (string Name, object? Value)[] ps)
    {
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        foreach (var (n, v) in ps)
        {
            cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        }

        cmd.ExecuteNonQuery();
    }

    private static string? Str(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    private static string Iso(DateTime utc) =>
        utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    private static string? IsoOrNull(DateTime? utc) => utc is { } t ? Iso(t) : null;

    private static DateTime Parse(string s) =>
        DateTime.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
}
