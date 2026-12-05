using System.Globalization;
using System.IO.Compression;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using Srv.Core;
using Srv.Core.Pe;

namespace Srv.Storage.Fixtures;

/// <summary>Size and times of a file as the fixture recorded them.</summary>
public sealed record FileStat(long Size, DateTime CreatedUtc, DateTime ModifiedUtc);

/// <summary>
/// What the scoring and the MCP tools learned about one file on the source PC: whether it existed,
/// its size and times, what the inspector said (signature, version info), its PE headers and its
/// Mark of the Web. Replaying a fixture answers every file question from these rows, so the
/// result does not depend on the PC it is replayed on.
/// </summary>
public sealed record FixtureFile(string Path, bool Exists, FileStat? Stat, ProgramFacts? Facts, PeInfo? Pe, MarkOfTheWeb? Motw);

/// <summary>What a fixture holds and where it came from (task book §9.1).</summary>
/// <param name="FromUtc">Start of the exported window.</param>
/// <param name="ToUtc">End of the exported window; replay uses it as "now".</param>
/// <param name="TimeZoneId">The source PC's time zone, so replayed answers carry the same offsets.</param>
/// <param name="Scenario">Free label, e.g. "ci-harmless" or "clean-baseline-day1".</param>
public sealed record FixtureManifest(
    int FormatVersion,
    DateTime FromUtc,
    DateTime ToUtc,
    DateTime CreatedUtc,
    string SystemRoot,
    string TimeZoneId,
    string? Scenario,
    string? Source,
    string? Os,
    IReadOnlyList<string> Databases,
    int Files);

/// <summary>
/// Exports a time window of a data folder into a fixture: a folder (or a .zip of it) with the same
/// database layout, trimmed to the window, plus <c>fixture.db</c> with the manifest and the file
/// facts. Settings, the page token and the model key are never copied.
/// </summary>
public static class FixtureExporter
{
    public const int FormatVersion = 1;
    public const string FixtureDb = "fixture.db";

    internal static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Writes the fixture; <paramref name="output"/> ending in .zip gives one zip file. Returns the manifest.</summary>
    public static FixtureManifest Export(
        string dataDir,
        string output,
        DateTime fromUtc,
        DateTime toUtc,
        IEnumerable<FixtureFile> files,
        string systemRoot,
        string timeZoneId,
        string? scenario = null,
        string? source = null,
        string? os = null,
        Func<DateTime>? clock = null)
    {
        if (toUtc <= fromUtc)
        {
            throw new ArgumentException("the window end must be after its start");
        }

        var zip = output.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
        var dir = zip ? Path.Combine(Path.GetTempPath(), "srv-fixture-" + Guid.NewGuid().ToString("N")) : output;
        if (Directory.Exists(dir) && Directory.EnumerateFileSystemEntries(dir).Any())
        {
            throw new IOException($"'{dir}' is not empty");
        }

        Directory.CreateDirectory(dir);
        try
        {
            var dbs = new List<string>();
            foreach (var (source1, rel) in Databases(dataDir))
            {
                var name = Path.GetFileName(rel);
                if (name.Equals(FixtureDb, StringComparison.OrdinalIgnoreCase) || !Overlaps(name, fromUtc, toUtc))
                {
                    continue;
                }

                var target = Path.Combine(dir, rel);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                Copy(source1, target);
                if (Trim(target, name, fromUtc, toUtc))
                {
                    dbs.Add(rel.Replace('\\', '/'));
                }
                else
                {
                    File.Delete(target);
                }
            }

            var list = files.GroupBy(f => f.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.Last()).OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList();
            var manifest = new FixtureManifest(FormatVersion, fromUtc, toUtc, (clock ?? (() => DateTime.UtcNow))(), systemRoot, timeZoneId, scenario, source, os, dbs, list.Count);
            WriteFixtureDb(Path.Combine(dir, FixtureDb), manifest, list);
            if (zip)
            {
                if (File.Exists(output))
                {
                    File.Delete(output);
                }

                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(output))!);
                ZipFile.CreateFromDirectory(dir, output, CompressionLevel.Optimal, includeBaseDirectory: false);
            }

            return manifest;
        }
        finally
        {
            if (zip)
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    /// <summary>Database files of the data folder and its user subfolder, with their path relative to it.</summary>
    private static IEnumerable<(string Path, string Relative)> Databases(string dataDir)
    {
        foreach (var f in Directory.EnumerateFiles(dataDir, "*.db"))
        {
            yield return (f, Path.GetFileName(f));
        }

        var user = Path.Combine(dataDir, DataLayout.UserFolder);
        if (Directory.Exists(user))
        {
            foreach (var f in Directory.EnumerateFiles(user, "*.db"))
            {
                yield return (f, Path.Combine(DataLayout.UserFolder, Path.GetFileName(f)));
            }
        }
    }

    /// <summary>Daily and monthly files outside the window are left out without opening them.</summary>
    private static bool Overlaps(string name, DateTime fromUtc, DateTime toUtc)
    {
        var stem = Path.GetFileNameWithoutExtension(name);
        foreach (var prefix in new[] { "events-", "srv-" })
        {
            if (stem.StartsWith(prefix, StringComparison.Ordinal)
                && DateOnly.TryParseExact(stem[prefix.Length..], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
            {
                // Day files may be named by local or UTC day; one day of slack either side.
                return day >= DateOnly.FromDateTime(fromUtc).AddDays(-1) && day <= DateOnly.FromDateTime(toUtc).AddDays(1);
            }
        }

        if (stem.StartsWith("metrics-", StringComparison.Ordinal)
            && DateOnly.TryParseExact(stem["metrics-".Length..] + "-01", "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var month))
        {
            return month <= DateOnly.FromDateTime(toUtc) && month.AddMonths(1) > DateOnly.FromDateTime(fromUtc).AddDays(-1);
        }

        return true;
    }

    /// <summary>A consistent copy of a live database (WAL included) without writing to it.</summary>
    private static void Copy(string from, string to)
    {
        using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = from, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString()))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "VACUUM INTO $to;";
            cmd.Parameters.AddWithValue("$to", to);
            cmd.ExecuteNonQuery();
        }

        SqliteConnection.ClearAllPools();
    }

    /// <summary>Deletes what lies outside the window. False when nothing of the window is left (the file is dropped).</summary>
    private static bool Trim(string path, string name, DateTime fromUtc, DateTime toUtc)
    {
        using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        c.Open();
        var f = Ms(fromUtc);
        var t = Ms(toUtc);
        var fi = Iso(fromUtc);
        var ti = Iso(toUtc);
        var keep = true;
        using (var tx = c.BeginTransaction())
        {
            if (name.StartsWith("events-", StringComparison.Ordinal))
            {
                Exec(c, tx, "process_events", """
                    WITH RECURSIVE k(key) AS (
                        SELECT process_key FROM process_events WHERE time_ms >= $f AND time_ms <= $t
                        UNION SELECT e.parent_key FROM process_events e JOIN k ON e.process_key = k.key WHERE e.parent_key IS NOT NULL)
                    DELETE FROM process_events WHERE time_ms > $t OR process_key NOT IN (SELECT key FROM k);
                    """, f, t);
                Exec(c, tx, "net_flows", "DELETE FROM net_flows WHERE bucket_ms > $t OR bucket_ms < $f - 300000;", f, t);
                Exec(c, tx, "dns_queries", "DELETE FROM dns_queries WHERE bucket_ms > $t OR bucket_ms < $f - 3600000;", f, t);
                Exec(c, tx, "beacons", "DELETE FROM beacons WHERE hour_ms > $t OR hour_ms < $f - 3600000;", f, t);
                Exec(c, tx, "watch_events", "DELETE FROM watch_events WHERE time_ms > $t OR time_ms < $f;", f, t);
                Exec(c, tx, "minute_metrics", "DELETE FROM minute_metrics WHERE minute_ms > $t OR minute_ms < $f - 60000;", f, t);
                Exec(c, tx, "image_loads", "DELETE FROM image_loads WHERE time_ms > $t OR time_ms < $f;", f, t);
                Exec(c, tx, "file_facts", "DELETE FROM file_facts WHERE time_ms > $t;", f, t);
                Exec(c, tx, "snapshots", "DELETE FROM snapshots WHERE taken_ms > $t OR taken_ms < $f;", f, t);
                Exec(c, tx, "snapshot_system", "DELETE FROM snapshot_system WHERE snapshot_id NOT IN (SELECT id FROM snapshots);", f, t);
                Exec(c, tx, "snapshot_processes", "DELETE FROM snapshot_processes WHERE snapshot_id NOT IN (SELECT id FROM snapshots);", f, t);
                DropUnusedStrings(c, tx, EventStringColumns);
                keep = Count(c, tx, "process_events", "net_flows", "dns_queries", "watch_events", "minute_metrics", "image_loads", "beacons") > 0;
            }
            else if (name.StartsWith("metrics-", StringComparison.Ordinal))
            {
                Exec(c, tx, "hour_metrics", "DELETE FROM hour_metrics WHERE hour_ms > $t OR hour_ms < $f - 3600000;", f, t);
                DropUnusedStrings(c, tx, [("hour_metrics", "image_id")]);
                keep = Count(c, tx, "hour_metrics") > 0;
            }
            else if (name.StartsWith("srv-", StringComparison.Ordinal))
            {
                Exec(c, tx, "windows", "DELETE FROM windows WHERE start_utc > $ti OR end_utc < $fi;", fi, ti);
                foreach (var table in Tables(c, tx).Where(x => x != "windows" && Columns(c, tx, x).Contains("window_id")))
                {
                    Exec(c, tx, table, $"DELETE FROM \"{table}\" WHERE window_id NOT IN (SELECT id FROM windows);", f, t);
                }

                keep = Count(c, tx, "windows") > 0;
            }
            else
            {
                // State, sessions and programs: keep history up to the window end, drop what came after.
                Exec(c, tx, "changes", "DELETE FROM changes WHERE time_utc > $ti;", fi, ti);
                Exec(c, tx, "items", "DELETE FROM items WHERE first_seen_utc > $ti;", fi, ti);
                Exec(c, tx, "items", "UPDATE items SET removed_utc = NULL WHERE removed_utc > $ti;", fi, ti);
                Exec(c, tx, "kinds", "DELETE FROM kinds WHERE first_scan_utc > $ti;", fi, ti);
                Exec(c, tx, "runs", "DELETE FROM runs WHERE first_run_utc > $ti;", fi, ti);
                Exec(c, tx, "power_events", "DELETE FROM power_events WHERE time_utc > $ti;", fi, ti);
                Exec(c, tx, "backfill_starts", "DELETE FROM backfill_starts WHERE time_utc > $ti;", fi, ti);
                Exec(c, tx, "alerts", "DELETE FROM alerts WHERE time_utc > $ti;", fi, ti);
                Exec(c, tx, "programs", "DELETE FROM programs WHERE first_seen_utc > $ti;", fi, ti);
            }

            tx.Commit();
        }

        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "PRAGMA journal_mode = DELETE; VACUUM;";
            cmd.ExecuteNonQuery();
        }

        return keep;
    }

    private static readonly (string Table, string Column)[] EventStringColumns =
    [
        ("process_events", "image_id"), ("process_events", "command_id"), ("process_events", "user_id"), ("process_events", "original_id"),
        ("process_events", "sha256_id"), ("process_events", "signer_id"), ("net_flows", "image_id"), ("net_flows", "remote_id"),
        ("dns_queries", "image_id"), ("dns_queries", "name_id"), ("dns_queries", "answers_id"), ("watch_events", "target_id"),
        ("watch_events", "image_id"), ("watch_events", "detail_id"), ("minute_metrics", "image_id"), ("file_facts", "path_id"),
        ("file_facts", "sha256_id"), ("file_facts", "original_id"), ("file_facts", "signer_id"), ("beacons", "image_id"),
        ("beacons", "remote_id"), ("image_loads", "image_id"), ("image_loads", "dll_id"), ("snapshot_processes", "image_id"),
    ];

    /// <summary>Strings no row refers to any more (paths and command lines from outside the window) are removed.</summary>
    private static void DropUnusedStrings(SqliteConnection c, SqliteTransaction tx, IEnumerable<(string Table, string Column)> refs)
    {
        if (!Tables(c, tx).Contains("strings"))
        {
            return;
        }

        var used = refs.Where(r => Columns(c, tx, r.Table).Contains(r.Column))
            .Select(r => $"SELECT \"{r.Column}\" FROM \"{r.Table}\" WHERE \"{r.Column}\" IS NOT NULL")
            .ToList();
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = used.Count == 0 ? "DELETE FROM strings;" : $"DELETE FROM strings WHERE id NOT IN ({string.Join(" UNION ", used)});";
        cmd.ExecuteNonQuery();
    }

    private static void Exec(SqliteConnection c, SqliteTransaction tx, string table, string sql, object from, object to)
    {
        if (!Tables(c, tx).Contains(table))
        {
            return;
        }

        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        var iso = from is string;
        cmd.Parameters.AddWithValue(iso ? "$fi" : "$f", from);
        cmd.Parameters.AddWithValue(iso ? "$ti" : "$t", to);
        cmd.ExecuteNonQuery();
    }

    private static long Count(SqliteConnection c, SqliteTransaction tx, params string[] tables)
    {
        var present = Tables(c, tx);
        long n = 0;
        foreach (var t in tables.Where(present.Contains))
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = $"SELECT COUNT(*) FROM \"{t}\";";
            n += (long)cmd.ExecuteScalar()!;
        }

        return n;
    }

    private static HashSet<string> Tables(SqliteConnection c, SqliteTransaction tx)
    {
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table';";
        using var r = cmd.ExecuteReader();
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (r.Read())
        {
            set.Add(r.GetString(0));
        }

        return set;
    }

    private static HashSet<string> Columns(SqliteConnection c, SqliteTransaction tx, string table)
    {
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = $"SELECT name FROM pragma_table_info('{table.Replace("'", "''", StringComparison.Ordinal)}');";
        using var r = cmd.ExecuteReader();
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (r.Read())
        {
            set.Add(r.GetString(0));
        }

        return set;
    }

    private static void WriteFixtureDb(string path, FixtureManifest manifest, IReadOnlyList<FixtureFile> files)
    {
        using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString());
        c.Open();
        using var tx = c.BeginTransaction();
        using (var cmd = c.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE files (
                    path          TEXT PRIMARY KEY COLLATE NOCASE,
                    present       INTEGER NOT NULL,
                    size          INTEGER,
                    created_utc   TEXT,
                    modified_utc  TEXT,
                    facts_json    TEXT,
                    pe_json       TEXT,
                    motw_json     TEXT
                );
                INSERT INTO meta (key, value) VALUES ('format_version', $v), ('manifest', $m);
                """;
            cmd.Parameters.AddWithValue("$v", FormatVersion.ToString(CultureInfo.InvariantCulture));
            cmd.Parameters.AddWithValue("$m", JsonSerializer.Serialize(manifest, Json));
            cmd.ExecuteNonQuery();
        }

        using (var ins = c.CreateCommand())
        {
            ins.Transaction = tx;
            ins.CommandText = "INSERT INTO files VALUES ($p, $e, $s, $c, $m, $f, $pe, $mo);";
            foreach (var f in files)
            {
                ins.Parameters.Clear();
                ins.Parameters.AddWithValue("$p", f.Path);
                ins.Parameters.AddWithValue("$e", f.Exists ? 1 : 0);
                ins.Parameters.AddWithValue("$s", (object?)f.Stat?.Size ?? DBNull.Value);
                ins.Parameters.AddWithValue("$c", f.Stat is { } s1 ? Iso(s1.CreatedUtc) : DBNull.Value);
                ins.Parameters.AddWithValue("$m", f.Stat is { } s2 ? Iso(s2.ModifiedUtc) : DBNull.Value);
                ins.Parameters.AddWithValue("$f", f.Facts is null ? DBNull.Value : JsonSerializer.Serialize(f.Facts, Json));
                ins.Parameters.AddWithValue("$pe", f.Pe is null ? DBNull.Value : JsonSerializer.Serialize(f.Pe, Json));
                ins.Parameters.AddWithValue("$mo", f.Motw is null ? DBNull.Value : JsonSerializer.Serialize(f.Motw, Json));
                ins.ExecuteNonQuery();
            }
        }

        tx.Commit();
    }

    internal static long Ms(DateTime utc) => new DateTimeOffset(DateTime.SpecifyKind(utc.ToUniversalTime(), DateTimeKind.Utc)).ToUnixTimeMilliseconds();

    internal static string Iso(DateTime utc) => utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
}

/// <summary>
/// A fixture opened for replay: its folder (a zip is unpacked to a temporary folder first), the
/// manifest, and the recorded file facts, offered in the shapes the scoring and the MCP tools ask for.
/// </summary>
public sealed class FixtureStore : IProgramInspector, IDisposable
{
    private readonly Dictionary<string, FixtureFile> _files;
    private readonly string? _temp;

    private FixtureStore(string dir, FixtureManifest manifest, Dictionary<string, FixtureFile> files, string? temp)
    {
        Directory = dir;
        Manifest = manifest;
        _files = files;
        _temp = temp;
    }

    /// <summary>The folder with the databases: the data folder to replay.</summary>
    public string Directory { get; }

    public FixtureManifest Manifest { get; }

    public IReadOnlyCollection<FixtureFile> Files => _files.Values;

    public static bool IsFixture(string path) =>
        path.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) ? File.Exists(path) : File.Exists(Path.Combine(path, FixtureExporter.FixtureDb));

    public static FixtureStore Open(string path)
    {
        string? temp = null;
        var dir = path;
        if (path.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            temp = Path.Combine(Path.GetTempPath(), "srv-fixture-" + Guid.NewGuid().ToString("N"));
            ZipFile.ExtractToDirectory(path, temp);
            dir = temp;
        }

        var db = Path.Combine(dir, FixtureExporter.FixtureDb);
        if (!File.Exists(db))
        {
            throw new FileNotFoundException($"'{path}' is not a fixture: {FixtureExporter.FixtureDb} is missing", db);
        }

        using var c = ReadOnlyDb.Open(db);
        FixtureManifest manifest;
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT value FROM meta WHERE key = 'manifest';";
            manifest = JsonSerializer.Deserialize<FixtureManifest>((string)cmd.ExecuteScalar()!, FixtureExporter.Json)
                ?? throw new InvalidDataException("fixture manifest is empty");
        }

        if (manifest.FormatVersion > FixtureExporter.FormatVersion)
        {
            throw new InvalidDataException($"fixture format {manifest.FormatVersion} is newer than this program understands ({FixtureExporter.FormatVersion})");
        }

        var files = new Dictionary<string, FixtureFile>(StringComparer.OrdinalIgnoreCase);
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = "SELECT path, present, size, created_utc, modified_utc, facts_json, pe_json, motw_json FROM files;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                FileStat? stat = r.IsDBNull(2) ? null : new FileStat(r.GetInt64(2), Utc(r, 3), Utc(r, 4));
                files[r.GetString(0)] = new FixtureFile(
                    r.GetString(0),
                    r.GetInt64(1) != 0,
                    stat,
                    Read<ProgramFacts>(r, 5),
                    Read<PeInfo>(r, 6),
                    Read<MarkOfTheWeb>(r, 7));
            }
        }

        return new FixtureStore(dir, manifest, files, temp);
    }

    public bool Exists(string path) => _files.TryGetValue(path, out var f) && f.Exists;

    public PeInfo? Pe(string path) => _files.TryGetValue(path, out var f) ? f.Pe : null;

    public MarkOfTheWeb? Motw(string path) => _files.TryGetValue(path, out var f) ? f.Motw : null;

    public FileStat? Stat(string path) => _files.TryGetValue(path, out var f) && f.Exists ? f.Stat : null;

    public Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<ProgramFacts>>(paths.Select(p => _files.TryGetValue(p, out var f) ? f.Facts : null).OfType<ProgramFacts>().ToList());

    /// <summary>The source PC's time zone, or UTC when this PC does not know it.</summary>
    public TimeZoneInfo Zone()
    {
        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById(Manifest.TimeZoneId);
        }
        catch (Exception e) when (e is TimeZoneNotFoundException or InvalidTimeZoneException)
        {
            return TimeZoneInfo.Utc;
        }
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (_temp is not null && System.IO.Directory.Exists(_temp))
        {
            try
            {
                System.IO.Directory.Delete(_temp, recursive: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private static DateTime Utc(SqliteDataReader r, int i) =>
        r.IsDBNull(i) ? DateTime.MinValue : DateTime.Parse(r.GetString(i), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);

    private static T? Read<T>(SqliteDataReader r, int i) where T : class =>
        r.IsDBNull(i) ? null : JsonSerializer.Deserialize<T>(r.GetString(i), FixtureExporter.Json);
}
