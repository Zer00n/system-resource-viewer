using System.Globalization;
using Microsoft.Data.Sqlite;
using Srv.Core;

namespace Srv.Storage;

/// <summary>How many items of one kind are known and since when they are watched.</summary>
public sealed record InventoryKindState(string Kind, int Count, DateTime FirstScanUtc, DateTime LastScanUtc);

/// <summary>The result of recording one snapshot.</summary>
/// <param name="BaselineKinds">Kinds seen for the first time: their items are the starting point, not changes.</param>
public sealed record InventoryScanResult(DateTime TimeUtc, IReadOnlyList<InventoryChange> Changes, IReadOnlyList<string> BaselineKinds, int Items);

/// <summary>
/// Keeps the last known state of installed software, services, drivers, scheduled tasks and
/// startup items in <c>&lt;data-dir&gt;\inventory.db</c>, and a log of what was added, removed or
/// changed between scans. One file for all days: the log is small, and changes are worth keeping
/// longer than the I/O windows (<see cref="RetainDays"/>).
/// </summary>
public sealed class InventoryStore(string dataDir)
{
    public const string FileName = "inventory.db";
    public const int RetainDays = 365;

    private const string Ddl = """
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS kinds (
            kind            TEXT PRIMARY KEY,
            first_scan_utc  TEXT NOT NULL,
            last_scan_utc   TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS items (
            kind            TEXT NOT NULL,
            key             TEXT NOT NULL COLLATE NOCASE,
            name            TEXT NOT NULL,
            path            TEXT,
            detail          TEXT,
            publisher       TEXT,
            date_utc        TEXT,
            first_seen_utc  TEXT NOT NULL,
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
            old_detail  TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_changes_time ON changes (time_utc);
        """;

    private readonly object _gate = new();

    private string FilePath => Path.Combine(DataLayout.UserDir(dataDir), FileName);

    /// <summary>Compares the snapshot with the stored state, logs the differences and stores the new state.</summary>
    public InventoryScanResult Record(InventorySnapshot snapshot)
    {
        lock (_gate)
        {
            using var c = Open(write: true);
            var kinds = ReadKinds(c);
            var before = ReadItems(c, null);
            var changes = InventoryDiff.Compare(before.Select(b => b.Item).ToList(), kinds.Keys.ToList(), snapshot);
            var firstSeen = before.ToDictionary(i => InventoryDiff.Id(i.Item), i => i.FirstSeen, StringComparer.OrdinalIgnoreCase);
            var baseline = snapshot.ScannedKinds.Where(k => !kinds.ContainsKey(k)).OrderBy(k => k, StringComparer.Ordinal).ToList();

            using var tx = c.BeginTransaction();
            foreach (var ch in changes)
            {
                Exec(c, tx, """
                    INSERT INTO changes (time_utc, change, kind, key, name, path, detail, publisher, date_utc, old_path, old_detail)
                    VALUES ($t, $c, $k, $key, $n, $p, $d, $pub, $date, $op, $od);
                    """,
                    ("$t", Iso(ch.TimeUtc)), ("$c", ch.Change), ("$k", ch.Item.Kind), ("$key", ch.Item.Key), ("$n", ch.Item.Name),
                    ("$p", ch.Item.Path), ("$d", ch.Item.Detail), ("$pub", ch.Item.Publisher), ("$date", IsoOrNull(ch.Item.DateUtc)),
                    ("$op", ch.OldPath), ("$od", ch.OldDetail));
            }

            foreach (var kind in snapshot.ScannedKinds)
            {
                Exec(c, tx, "DELETE FROM items WHERE kind = $k;", ("$k", kind));
                Exec(c, tx, """
                    INSERT INTO kinds (kind, first_scan_utc, last_scan_utc) VALUES ($k, $t, $t)
                    ON CONFLICT (kind) DO UPDATE SET last_scan_utc = excluded.last_scan_utc;
                    """, ("$k", kind), ("$t", Iso(snapshot.TakenUtc)));
            }

            using (var ins = c.CreateCommand())
            {
                ins.Transaction = tx;
                ins.CommandText = """
                    INSERT OR REPLACE INTO items (kind, key, name, path, detail, publisher, date_utc, first_seen_utc)
                    VALUES ($k, $key, $n, $p, $d, $pub, $date, $seen);
                    """;
                var ps = new[] { "$k", "$key", "$n", "$p", "$d", "$pub", "$date", "$seen" }
                    .Select(n => ins.Parameters.Add(new SqliteParameter { ParameterName = n })).ToArray();
                foreach (var i in snapshot.Items.Where(i => snapshot.ScannedKinds.Contains(i.Kind)))
                {
                    object?[] values =
                    [
                        i.Kind, i.Key, i.Name, i.Path, i.Detail, i.Publisher, IsoOrNull(i.DateUtc),
                        Iso(firstSeen.GetValueOrDefault(InventoryDiff.Id(i), snapshot.TakenUtc)),
                    ];
                    for (var k = 0; k < ps.Length; k++)
                    {
                        ps[k].Value = values[k] ?? DBNull.Value;
                    }

                    ins.ExecuteNonQuery();
                }
            }

            Exec(c, tx, "DELETE FROM changes WHERE time_utc < $t;", ("$t", Iso(snapshot.TakenUtc.AddDays(-RetainDays))));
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

        lock (_gate)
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

        lock (_gate)
        {
            using var c = Open(write: false);
            return ReadItems(c, (fromUtc, toUtc)).Select(i => i.Item).OrderBy(i => i.DateUtc).ToList();
        }
    }

    /// <summary>Kinds watched so far, with item counts.</summary>
    public IReadOnlyList<InventoryKindState> Kinds()
    {
        if (!File.Exists(FilePath))
        {
            return [];
        }

        lock (_gate)
        {
            using var c = Open(write: false);
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                SELECT k.kind, k.first_scan_utc, k.last_scan_utc, (SELECT COUNT(*) FROM items i WHERE i.kind = k.kind)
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

    private static int InventoryKindIndex(string kind)
    {
        var i = InventoryKind.All.ToList().IndexOf(kind);
        return i < 0 ? int.MaxValue : i;
    }

    private SqliteConnection Open(bool write)
    {
        if (write)
        {
            Directory.CreateDirectory(dataDir);
        }

        var c = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = FilePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = Ddl;
        cmd.ExecuteNonQuery();
        return c;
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

    private static List<(InventoryItem Item, DateTime FirstSeen)> ReadItems(SqliteConnection c, (DateTime From, DateTime To)? dated)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT kind, key, name, path, detail, publisher, date_utc, first_seen_utc FROM items"
            + (dated is null ? ";" : " WHERE date_utc >= $from AND date_utc < $to;");
        if (dated is { } d)
        {
            cmd.Parameters.AddWithValue("$from", Iso(d.From));
            cmd.Parameters.AddWithValue("$to", Iso(d.To));
        }

        using var r = cmd.ExecuteReader();
        var list = new List<(InventoryItem, DateTime)>();
        while (r.Read())
        {
            list.Add((
                new InventoryItem(r.GetString(0), r.GetString(1), r.GetString(2), Str(r, 3), Str(r, 4), Str(r, 5), Str(r, 6) is { } date ? Parse(date) : null),
                Parse(r.GetString(7))));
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
