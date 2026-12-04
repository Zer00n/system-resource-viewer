using System.Globalization;
using Microsoft.Data.Sqlite;
using Srv.Core;

namespace Srv.Storage;

/// <summary>Signature check results.</summary>
public static class SignatureStatus
{
    /// <summary>Signed, and the signature checks out (embedded or through a Windows catalog).</summary>
    public const string Valid = "valid";

    public const string Unsigned = "unsigned";

    /// <summary>Signed, but the file was changed after signing.</summary>
    public const string Invalid = "invalid";

    /// <summary>Signed, but the certificate chain is not trusted (self-signed, unknown root).</summary>
    public const string Untrusted = "untrusted";

    /// <summary>Signed with a certificate its issuer has revoked.</summary>
    public const string Revoked = "revoked";

    /// <summary>Signed with a certificate that had expired and no timestamp shows it was valid at signing.</summary>
    public const string Expired = "expired";

    /// <summary>Could not be checked (file gone, access denied).</summary>
    public const string Unknown = "unknown";
}

/// <summary>User's marks on a program.</summary>
public static class ProgramMark
{
    public const string Known = "known";
    public const string Suspicious = "suspicious";
}

/// <summary>Details of a signature and the file's identity (task book §6.2).</summary>
/// <param name="Thumbprint">SHA-1 thumbprint of the signing certificate; the whitelist keys on it.</param>
/// <param name="SignedUtc">Timestamp of the signature, when it has one.</param>
/// <param name="CertExpired">The signing certificate's validity period has ended (harmless with a timestamp).</param>
/// <param name="Catalog">Signed through a Windows catalog rather than inside the file.</param>
/// <param name="Sha256">SHA-256 of the file, for files up to <c>MaxHashBytes</c>.</param>
/// <param name="OriginalName">OriginalFilename from the version resource; a rename shows up here.</param>
public sealed record SignatureDetail(
    string? Thumbprint,
    DateTime? SignedUtc,
    bool? CertExpired,
    bool Catalog,
    string? Sha256,
    string? OriginalName);

/// <summary>What the program file says about itself.</summary>
public sealed record ProgramFacts(
    string Path,
    string Signature,
    string? Signer,
    string? Company,
    string? Product,
    string? Description,
    string? Version,
    SignatureDetail? Detail = null);

/// <summary>A program seen on this PC.</summary>
/// <param name="Baseline">First seen during the learning period after the profile store was created; not "new".</param>
/// <param name="Mark">"known", "suspicious" or null.</param>
public sealed record ProgramProfile(
    string Path,
    string Name,
    DateTime FirstSeenUtc,
    DateTime LastSeenUtc,
    bool Baseline,
    DateTime? InspectedUtc,
    string? Signature,
    string? Signer,
    string? Company,
    string? Product,
    string? Description,
    string? Version,
    string? Mark,
    string? Note,
    bool Alerted,
    SignatureDetail? Detail = null);

/// <summary>A whitelist entry for suspect scoring: a signing certificate thumbprint or a file SHA-256, never a name.</summary>
public sealed record WhitelistEntry(string Kind, string Value, string? Note, DateTime AddedUtc);

/// <summary>An alert raised by the rules, whether or not a notification was shown.</summary>
public sealed record AlertRecord(long Id, DateTime TimeUtc, string Kind, string Key, string Title, string Body, bool Notified);

/// <summary>
/// <c>&lt;data-dir&gt;\programs.db</c>: every program seen (first and last time, signature, publisher,
/// the user's known/suspicious mark) and the alert log. Kept across days, like inventory.db.
/// </summary>
public sealed class ProgramStore(string dataDir, Func<DateTime>? clock = null)
{
    public const string FileName = "programs.db";
    public const int AlertRetainDays = 90;

    private const string Ddl = """
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS meta (
            key    TEXT PRIMARY KEY,
            value  TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS programs (
            path            TEXT PRIMARY KEY COLLATE NOCASE,
            name            TEXT NOT NULL,
            first_seen_utc  TEXT NOT NULL,
            last_seen_utc   TEXT NOT NULL,
            baseline        INTEGER NOT NULL DEFAULT 0,
            alerted         INTEGER NOT NULL DEFAULT 0,
            inspected_utc   TEXT,
            signature       TEXT,
            signer          TEXT,
            company         TEXT,
            product         TEXT,
            description     TEXT,
            version         TEXT,
            mark            TEXT CHECK (mark IN ('known', 'suspicious')),
            note            TEXT,
            mark_utc        TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_programs_last ON programs (last_seen_utc);
        CREATE TABLE IF NOT EXISTS alerts (
            id        INTEGER PRIMARY KEY,
            time_utc  TEXT NOT NULL,
            kind      TEXT NOT NULL,
            key       TEXT NOT NULL,
            title     TEXT NOT NULL,
            body      TEXT NOT NULL,
            notified  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_alerts_time ON alerts (time_utc);
        CREATE INDEX IF NOT EXISTS ix_alerts_key ON alerts (kind, key);
        CREATE TABLE IF NOT EXISTS whitelist (
            kind       TEXT NOT NULL CHECK (kind IN ('thumbprint', 'sha256')),
            value      TEXT NOT NULL COLLATE NOCASE,
            note       TEXT,
            added_utc  TEXT NOT NULL,
            PRIMARY KEY (kind, value)
        );
        """;

    private const string Columns = """
        path, name, first_seen_utc, last_seen_utc, baseline, inspected_utc, signature, signer, company, product,
        description, version, mark, note, alerted, thumbprint, signed_utc, cert_expired, catalog, sha256, original_name
        """;

    // Columns added after the first release; ALTERed in when missing.
    private static readonly (string Name, string Type)[] Added =
    [
        ("thumbprint", "TEXT"), ("signed_utc", "TEXT"), ("cert_expired", "INTEGER"), ("catalog", "INTEGER"),
        ("sha256", "TEXT"), ("original_name", "TEXT"),
    ];

    private readonly object _gate = new();
    private readonly Func<DateTime> _clock = clock ?? (() => DateTime.UtcNow);

    public string FilePath => Path.Combine(DataLayout.UserDir(dataDir), FileName);

    /// <summary>When the store was first created; the learning period counts from here.</summary>
    public DateTime CreatedUtc
    {
        get
        {
            lock (_gate)
            {
                using var c = Open();
                return GetMeta(c, "created_utc") is { } s ? Parse(s) : _clock();
            }
        }
    }

    public string? GetMeta(string key)
    {
        lock (_gate)
        {
            using var c = Open();
            return GetMeta(c, key);
        }
    }

    public void SetMeta(string key, string value)
    {
        lock (_gate)
        {
            using var c = Open();
            SetMeta(c, key, value);
        }
    }

    /// <summary>
    /// Records programs seen. Unknown paths are added; known ones get their first/last times widened.
    /// Returns the programs that were new to the store.
    /// </summary>
    /// <param name="learningUntilUtc">Programs first recorded before this time are baseline, not "new".</param>
    public IReadOnlyList<ProgramProfile> Observe(IEnumerable<SeenProgram> seen, DateTime learningUntilUtc)
    {
        var added = new List<string>();
        var now = _clock();
        lock (_gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            using var find = c.CreateCommand();
            find.Transaction = tx;
            find.CommandText = "SELECT first_seen_utc, last_seen_utc FROM programs WHERE path = $p;";
            var fp = find.Parameters.Add("$p", SqliteType.Text);
            foreach (var s in seen)
            {
                fp.Value = s.Path;
                string? first = null, last = null;
                using (var r = find.ExecuteReader())
                {
                    if (r.Read())
                    {
                        first = r.GetString(0);
                        last = r.GetString(1);
                    }
                }

                if (first is null)
                {
                    Exec(c, tx, """
                        INSERT INTO programs (path, name, first_seen_utc, last_seen_utc, baseline)
                        VALUES ($p, $n, $f, $l, $b);
                        """, ("$p", s.Path), ("$n", s.Name), ("$f", Iso(s.FirstUtc)), ("$l", Iso(s.LastUtc)), ("$b", now < learningUntilUtc ? 1 : 0));
                    added.Add(s.Path);
                }
                else
                {
                    var f = Parse(first);
                    var l = Parse(last!);
                    if (s.FirstUtc < f || s.LastUtc > l)
                    {
                        Exec(c, tx, "UPDATE programs SET first_seen_utc = $f, last_seen_utc = $l WHERE path = $p;",
                            ("$p", s.Path), ("$f", Iso(s.FirstUtc < f ? s.FirstUtc : f)), ("$l", Iso(s.LastUtc > l ? s.LastUtc : l)));
                    }
                }
            }

            tx.Commit();
            return added.Count == 0 ? [] : Get(c, added).Values.ToList();
        }
    }

    /// <summary>Programs not inspected yet (signature, publisher), most recently seen first.</summary>
    public IReadOnlyList<string> Uninspected(int limit)
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT path FROM programs WHERE inspected_utc IS NULL ORDER BY last_seen_utc DESC LIMIT $n;";
            cmd.Parameters.AddWithValue("$n", limit);
            using var r = cmd.ExecuteReader();
            var list = new List<string>();
            while (r.Read())
            {
                list.Add(r.GetString(0));
            }

            return list;
        }
    }

    public void SaveFacts(IEnumerable<ProgramFacts> facts)
    {
        var now = Iso(_clock());
        lock (_gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            foreach (var f in facts)
            {
                Exec(c, tx, """
                    UPDATE programs SET inspected_utc = $t, signature = $s, signer = $sg, company = $co, product = $pr,
                        description = $d, version = $v, thumbprint = $th, signed_utc = $su, cert_expired = $ce,
                        catalog = $ca, sha256 = $h, original_name = $on
                    WHERE path = $p;
                    """, ("$p", f.Path), ("$t", now), ("$s", f.Signature), ("$sg", f.Signer), ("$co", f.Company),
                    ("$pr", f.Product), ("$d", f.Description), ("$v", f.Version), ("$th", f.Detail?.Thumbprint),
                    ("$su", f.Detail?.SignedUtc is { } su ? Iso(su) : null),
                    ("$ce", f.Detail?.CertExpired is { } ce ? (ce ? 1 : 0) : null),
                    ("$ca", f.Detail is null ? null : (f.Detail.Catalog ? 1 : 0)), ("$h", f.Detail?.Sha256),
                    ("$on", f.Detail?.OriginalName));
            }

            tx.Commit();
        }
    }

    /// <summary>Sets or clears (null) the user's mark. Returns false when the program is unknown.</summary>
    public bool SetMark(string path, string? mark, string? note)
    {
        if (mark is not (null or ProgramMark.Known or ProgramMark.Suspicious))
        {
            throw new ArgumentException("mark must be known, suspicious or null", nameof(mark));
        }

        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE programs SET mark = $m, note = $n, mark_utc = $t WHERE path = $p;";
            cmd.Parameters.AddWithValue("$p", path);
            cmd.Parameters.AddWithValue("$m", (object?)mark ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$n", string.IsNullOrWhiteSpace(note) ? DBNull.Value : note.Trim());
            cmd.Parameters.AddWithValue("$t", Iso(_clock()));
            return cmd.ExecuteNonQuery() > 0;
        }
    }

    public void SetAlerted(string path)
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE programs SET alerted = 1 WHERE path = $p;";
            cmd.Parameters.AddWithValue("$p", path);
            cmd.ExecuteNonQuery();
        }
    }

    /// <summary>Profiles for these paths (case-insensitive); unknown paths are left out.</summary>
    public IReadOnlyDictionary<string, ProgramProfile> Get(IEnumerable<string> paths)
    {
        lock (_gate)
        {
            using var c = Open();
            return Get(c, paths);
        }
    }

    private static Dictionary<string, ProgramProfile> Get(SqliteConnection c, IEnumerable<string> paths)
    {
        var result = new Dictionary<string, ProgramProfile>(StringComparer.OrdinalIgnoreCase);
        using var cmd = c.CreateCommand();
        cmd.CommandText = $"SELECT {Columns} FROM programs WHERE path = $p;";
        var p = cmd.Parameters.Add("$p", SqliteType.Text);
        foreach (var path in paths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            p.Value = path;
            using var r = cmd.ExecuteReader();
            if (r.Read())
            {
                var profile = Read(r);
                result[profile.Path] = profile;
            }
        }

        return result;
    }

    /// <summary>
    /// Programs seen between the two times (last seen after <paramref name="fromUtc"/> and first seen before
    /// <paramref name="toUtc"/>), or every program when both are null. Most recently first seen first.
    /// </summary>
    public IReadOnlyList<ProgramProfile> List(DateTime? fromUtc = null, DateTime? toUtc = null)
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = $"SELECT {Columns} FROM programs"
                + (fromUtc is null ? string.Empty : " WHERE last_seen_utc >= $from AND first_seen_utc < $to")
                + " ORDER BY first_seen_utc DESC;";
            if (fromUtc is { } f)
            {
                cmd.Parameters.AddWithValue("$from", Iso(f));
                cmd.Parameters.AddWithValue("$to", Iso(toUtc ?? DateTime.MaxValue.AddDays(-1)));
            }

            using var r = cmd.ExecuteReader();
            var list = new List<ProgramProfile>();
            while (r.Read())
            {
                list.Add(Read(r));
            }

            return list;
        }
    }

    /// <summary>New (not baseline) programs that were not alerted yet.</summary>
    public IReadOnlyList<ProgramProfile> PendingNew()
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = $"SELECT {Columns} FROM programs WHERE baseline = 0 AND alerted = 0 ORDER BY first_seen_utc;";
            using var r = cmd.ExecuteReader();
            var list = new List<ProgramProfile>();
            while (r.Read())
            {
                list.Add(Read(r));
            }

            return list;
        }
    }

    public int Count()
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*) FROM programs;";
            return Convert.ToInt32(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
        }
    }

    public AlertRecord AddAlert(string kind, string key, string title, string body, bool notified)
    {
        var now = _clock();
        lock (_gate)
        {
            using var c = Open();
            using var tx = c.BeginTransaction();
            Exec(c, tx, "DELETE FROM alerts WHERE time_utc < $t;", ("$t", Iso(now.AddDays(-AlertRetainDays))));
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO alerts (time_utc, kind, key, title, body, notified) VALUES ($t, $k, $key, $ti, $b, $n);
                SELECT last_insert_rowid();
                """;
            cmd.Parameters.AddWithValue("$t", Iso(now));
            cmd.Parameters.AddWithValue("$k", kind);
            cmd.Parameters.AddWithValue("$key", key);
            cmd.Parameters.AddWithValue("$ti", title);
            cmd.Parameters.AddWithValue("$b", body);
            cmd.Parameters.AddWithValue("$n", notified ? 1 : 0);
            var id = (long)cmd.ExecuteScalar()!;
            tx.Commit();
            return new AlertRecord(id, now, kind, key, title, body, notified);
        }
    }

    public bool HasAlert(string kind, string key)
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT 1 FROM alerts WHERE kind = $k AND key = $key LIMIT 1;";
            cmd.Parameters.AddWithValue("$k", kind);
            cmd.Parameters.AddWithValue("$key", key);
            return cmd.ExecuteScalar() is not null;
        }
    }

    /// <summary>Notifications actually shown since <paramref name="sinceUtc"/>, for rate limiting.</summary>
    public int NotifiedSince(DateTime sinceUtc)
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*) FROM alerts WHERE notified = 1 AND time_utc >= $t;";
            cmd.Parameters.AddWithValue("$t", Iso(sinceUtc));
            return Convert.ToInt32(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
        }
    }

    /// <summary>Alerts, newest first; optionally only in a range.</summary>
    public IReadOnlyList<AlertRecord> Alerts(int limit, DateTime? fromUtc = null, DateTime? toUtc = null)
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT id, time_utc, kind, key, title, body, notified FROM alerts"
                + (fromUtc is null ? string.Empty : " WHERE time_utc >= $from AND time_utc < $to")
                + " ORDER BY id DESC LIMIT $n;";
            cmd.Parameters.AddWithValue("$n", limit);
            if (fromUtc is { } f)
            {
                cmd.Parameters.AddWithValue("$from", Iso(f));
                cmd.Parameters.AddWithValue("$to", Iso(toUtc ?? DateTime.MaxValue.AddDays(-1)));
            }

            using var r = cmd.ExecuteReader();
            var list = new List<AlertRecord>();
            while (r.Read())
            {
                list.Add(new AlertRecord(r.GetInt64(0), Parse(r.GetString(1)), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetInt64(6) != 0));
            }

            return list;
        }
    }

    public IReadOnlyList<WhitelistEntry> Whitelist()
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT kind, value, note, added_utc FROM whitelist ORDER BY added_utc;";
            using var r = cmd.ExecuteReader();
            var list = new List<WhitelistEntry>();
            while (r.Read())
            {
                list.Add(new WhitelistEntry(r.GetString(0), r.GetString(1), Str(r, 2), Parse(r.GetString(3))));
            }

            return list;
        }
    }

    /// <summary>Adds or updates an entry. <paramref name="kind"/> is "thumbprint" (40 hex) or "sha256" (64 hex).</summary>
    public WhitelistEntry AddWhitelist(string kind, string value, string? note)
    {
        var v = value.Trim().Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
        var length = kind switch { "thumbprint" => 40, "sha256" => 64, _ => throw new ArgumentException("kind must be thumbprint or sha256", nameof(kind)) };
        if (v.Length != length || !v.All(char.IsAsciiHexDigit))
        {
            throw new ArgumentException($"{kind} must be {length} hex digits", nameof(value));
        }

        var entry = new WhitelistEntry(kind, v, string.IsNullOrWhiteSpace(note) ? null : note.Trim(), _clock());
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "INSERT INTO whitelist (kind, value, note, added_utc) VALUES ($k, $v, $n, $t) ON CONFLICT (kind, value) DO UPDATE SET note = excluded.note;";
            cmd.Parameters.AddWithValue("$k", kind);
            cmd.Parameters.AddWithValue("$v", v);
            cmd.Parameters.AddWithValue("$n", (object?)entry.Note ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$t", Iso(entry.AddedUtc));
            cmd.ExecuteNonQuery();
        }

        return entry;
    }

    public bool RemoveWhitelist(string kind, string value)
    {
        lock (_gate)
        {
            using var c = Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "DELETE FROM whitelist WHERE kind = $k AND value = $v;";
            cmd.Parameters.AddWithValue("$k", kind);
            cmd.Parameters.AddWithValue("$v", value.Trim());
            return cmd.ExecuteNonQuery() > 0;
        }
    }

    private static ProgramProfile Read(SqliteDataReader r) => new(
        r.GetString(0),
        r.GetString(1),
        Parse(r.GetString(2)),
        Parse(r.GetString(3)),
        r.GetInt64(4) != 0,
        Str(r, 5) is { } t ? Parse(t) : null,
        Str(r, 6),
        Str(r, 7),
        Str(r, 8),
        Str(r, 9),
        Str(r, 10),
        Str(r, 11),
        Str(r, 12),
        Str(r, 13),
        r.GetInt64(14) != 0,
        r.IsDBNull(18) && r.IsDBNull(15) && r.IsDBNull(19)
            ? null
            : new SignatureDetail(
                Str(r, 15),
                Str(r, 16) is { } su ? Parse(su) : null,
                r.IsDBNull(17) ? null : r.GetInt64(17) != 0,
                !r.IsDBNull(18) && r.GetInt64(18) != 0,
                Str(r, 19),
                Str(r, 20)));

    /// <summary>Open the file read-only (MCP server): no schema changes, no writes; a missing file reads as empty.</summary>
    public bool ReadOnly { get; init; }

    private SqliteConnection Open()
    {
        if (ReadOnly)
        {
            if (File.Exists(FilePath))
            {
                return ReadOnlyDb.Open(FilePath);
            }

            // Nothing recorded yet: an empty in-memory copy of the schema, so reads return nothing.
            var empty = new SqliteConnection("Data Source=:memory:");
            empty.Open();
            using var ddl = empty.CreateCommand();
            ddl.CommandText = Ddl;
            ddl.ExecuteNonQuery();
            Migrate(empty);
            using var q = empty.CreateCommand();
            q.CommandText = "PRAGMA query_only = ON;";
            q.ExecuteNonQuery();
            return empty;
        }

        Directory.CreateDirectory(dataDir);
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
        Migrate(c);
        if (GetMeta(c, "created_utc") is null)
        {
            SetMeta(c, "created_utc", Iso(_clock()));
        }

        return c;
    }

    private static void Migrate(SqliteConnection c)
    {
        var have = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var info = c.CreateCommand())
        {
            info.CommandText = "PRAGMA table_info(programs);";
            using var r = info.ExecuteReader();
            while (r.Read())
            {
                have.Add(r.GetString(1));
            }
        }

        foreach (var (name, type) in Added.Where(a => !have.Contains(a.Name)))
        {
            using var alter = c.CreateCommand();
            alter.CommandText = $"ALTER TABLE programs ADD COLUMN {name} {type};";
            alter.ExecuteNonQuery();
        }
    }

    private static string? GetMeta(SqliteConnection c, string key)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT value FROM meta WHERE key = $k;";
        cmd.Parameters.AddWithValue("$k", key);
        return cmd.ExecuteScalar() as string;
    }

    private static void SetMeta(SqliteConnection c, string key, string value)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "INSERT INTO meta (key, value) VALUES ($k, $v) ON CONFLICT (key) DO UPDATE SET value = excluded.value;";
        cmd.Parameters.AddWithValue("$k", key);
        cmd.Parameters.AddWithValue("$v", value);
        cmd.ExecuteNonQuery();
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

    public static string Iso(DateTime utc) =>
        utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    public static DateTime Parse(string s) =>
        DateTime.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
}

/// <summary>Reads a program file's signature and version info; implemented by the Windows collector.</summary>
public interface IProgramInspector
{
    /// <summary>Facts for each path. A path left out of the result could not be read.</summary>
    Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct);
}
