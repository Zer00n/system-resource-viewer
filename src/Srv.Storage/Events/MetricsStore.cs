using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Srv.Storage.Events;

/// <summary>One program's use of the machine in one hour, rolled up from the minute metrics.</summary>
public sealed record HourMetricRow(DateTime HourUtc, string Image, double CpuAvg, double CpuMax, long MemoryMax, long ReadBytes, long WriteBytes, int Minutes);

/// <summary>
/// <c>metrics-YYYY-MM.db</c>: each night the minute metrics of the day files are summed per hour and
/// program into the month file, which outlives the 14-day day files (kept <see cref="DefaultRetainDays"/> days).
/// Rolling a day up again replaces its hours, so it can run any number of times.
/// </summary>
public sealed class MetricsStore(string dataDir, int retainDays = MetricsStore.DefaultRetainDays)
{
    public const int DefaultRetainDays = 90;
    public const string FilePrefix = "metrics-";

    private const string Ddl = """
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS strings (id INTEGER PRIMARY KEY, text TEXT NOT NULL UNIQUE);
        CREATE TABLE IF NOT EXISTS rolled_days (day TEXT PRIMARY KEY, rolled_utc TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS hour_metrics (
            hour_ms      INTEGER NOT NULL,
            image_id     INTEGER NOT NULL,
            cpu_avg      REAL    NOT NULL,
            cpu_max      REAL    NOT NULL,
            memory_max   INTEGER NOT NULL,
            read_bytes   INTEGER NOT NULL,
            write_bytes  INTEGER NOT NULL,
            minutes      INTEGER NOT NULL,
            PRIMARY KEY (hour_ms, image_id)
        );
        """;

    public static string FileName(int year, int month) => $"{FilePrefix}{year:D4}-{month:D2}.db";

    /// <summary>Days with a day file that are finished (before today) and not rolled up yet.</summary>
    public IReadOnlyList<DateOnly> Pending(DateOnly today) =>
        EventStore.DaysOnDisk(dataDir).Where(d => d < today && !IsRolled(d)).ToList();

    /// <summary>Rolls up every finished day not done yet, then deletes month files past retention. Returns the days rolled.</summary>
    public IReadOnlyList<DateOnly> RollUpPending(DateTime nowUtc)
    {
        var today = DateOnly.FromDateTime(nowUtc.ToLocalTime());
        var done = new List<DateOnly>();
        foreach (var day in Pending(today))
        {
            RollUp(day);
            done.Add(day);
        }

        foreach (var (year, month, path) in MonthsOnDisk())
        {
            var lastDay = new DateOnly(year, month, DateTime.DaysInMonth(year, month));
            if (lastDay < today.AddDays(-retainDays))
            {
                SqliteWindowStore.DeleteFiles(path);
            }
        }

        return done;
    }

    /// <summary>Sums one day's minute metrics per hour and program into its month file.</summary>
    public void RollUp(DateOnly day)
    {
        var start = day.ToDateTime(TimeOnly.MinValue, DateTimeKind.Local).ToUniversalTime();
        var minutes = new EventReader(dataDir).MinuteMetrics(start, start.AddDays(1), int.MaxValue);
        var hours = minutes
            .GroupBy(m => (Hour: new DateTime(m.MinuteUtc.Year, m.MinuteUtc.Month, m.MinuteUtc.Day, m.MinuteUtc.Hour, 0, 0, DateTimeKind.Utc), m.Image))
            .Select(g => new HourMetricRow(g.Key.Hour, g.Key.Image, Math.Round(g.Average(m => m.CpuAvg), 3), g.Max(m => m.CpuMax),
                g.Max(m => m.MemoryMax), g.Sum(m => m.ReadBytes), g.Sum(m => m.WriteBytes), g.Count()))
            .ToList();

        using var c = Open(day.Year, day.Month);
        using var tx = c.BeginTransaction();
        using (var del = c.CreateCommand())
        {
            del.Transaction = tx;
            del.CommandText = "DELETE FROM hour_metrics WHERE hour_ms >= $f AND hour_ms < $t;";
            del.Parameters.AddWithValue("$f", DayFile.Ms(start));
            del.Parameters.AddWithValue("$t", DayFile.Ms(start.AddDays(1)));
            del.ExecuteNonQuery();
        }

        using (var ins = c.CreateCommand())
        {
            ins.Transaction = tx;
            ins.CommandText = """
                INSERT INTO strings (text) VALUES ($i) ON CONFLICT (text) DO NOTHING;
                INSERT OR REPLACE INTO hour_metrics (hour_ms, image_id, cpu_avg, cpu_max, memory_max, read_bytes, write_bytes, minutes)
                VALUES ($h, (SELECT id FROM strings WHERE text = $i), $a, $m, $mem, $r, $w, $n);
                """;
            var p = new[] { "$i", "$h", "$a", "$m", "$mem", "$r", "$w", "$n" }.Select(n => ins.Parameters.Add(new SqliteParameter(n, DBNull.Value))).ToArray();
            foreach (var h in hours)
            {
                p[0].Value = h.Image;
                p[1].Value = DayFile.Ms(h.HourUtc);
                p[2].Value = h.CpuAvg;
                p[3].Value = h.CpuMax;
                p[4].Value = h.MemoryMax;
                p[5].Value = h.ReadBytes;
                p[6].Value = h.WriteBytes;
                p[7].Value = h.Minutes;
                ins.ExecuteNonQuery();
            }
        }

        using (var mark = c.CreateCommand())
        {
            mark.Transaction = tx;
            mark.CommandText = "INSERT OR REPLACE INTO rolled_days (day, rolled_utc) VALUES ($d, $u);";
            mark.Parameters.AddWithValue("$d", day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
            mark.Parameters.AddWithValue("$u", DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture));
            mark.ExecuteNonQuery();
        }

        tx.Commit();
    }

    public IReadOnlyList<HourMetricRow> Hours(DateTime fromUtc, DateTime toUtc)
    {
        var result = new List<HourMetricRow>();
        foreach (var (year, month, path) in MonthsOnDisk())
        {
            var monthStart = new DateTime(year, month, 1, 0, 0, 0, DateTimeKind.Local).ToUniversalTime();
            if (monthStart > toUtc || monthStart.AddMonths(1).AddDays(1) < fromUtc)
            {
                continue;
            }

            using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                SELECT h.hour_ms, s.text, h.cpu_avg, h.cpu_max, h.memory_max, h.read_bytes, h.write_bytes, h.minutes
                FROM hour_metrics h JOIN strings s ON s.id = h.image_id WHERE h.hour_ms >= $f AND h.hour_ms < $t ORDER BY h.hour_ms;
                """;
            cmd.Parameters.AddWithValue("$f", DayFile.Ms(fromUtc));
            cmd.Parameters.AddWithValue("$t", DayFile.Ms(toUtc));
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                result.Add(new HourMetricRow(DayFile.Utc(r.GetInt64(0)), r.GetString(1), r.GetDouble(2), r.GetDouble(3), r.GetInt64(4), r.GetInt64(5), r.GetInt64(6), r.GetInt32(7)));
            }
        }

        return result.OrderBy(h => h.HourUtc).ToList();
    }

    private bool IsRolled(DateOnly day)
    {
        var path = Path.Combine(dataDir, FileName(day.Year, day.Month));
        if (!File.Exists(path))
        {
            return false;
        }

        using var c = Open(day.Year, day.Month);
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM rolled_days WHERE day = $d;";
        cmd.Parameters.AddWithValue("$d", day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        return cmd.ExecuteScalar() is not null;
    }

    private SqliteConnection Open(int year, int month)
    {
        Directory.CreateDirectory(dataDir);
        var c = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(dataDir, FileName(year, month)),
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        }.ToString());
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = Ddl;
        cmd.ExecuteNonQuery();
        return c;
    }

    private IEnumerable<(int Year, int Month, string Path)> MonthsOnDisk() =>
        !Directory.Exists(dataDir) ? []
        : Directory.EnumerateFiles(dataDir, FilePrefix + "*.db")
            .Select(p => (Path: p, Name: System.IO.Path.GetFileNameWithoutExtension(p)[FilePrefix.Length..]))
            .Where(x => x.Name.Length == 7 && int.TryParse(x.Name[..4], out _) && int.TryParse(x.Name[5..], out _))
            .Select(x => (int.Parse(x.Name[..4], CultureInfo.InvariantCulture), int.Parse(x.Name[5..], CultureInfo.InvariantCulture), x.Path))
            .Where(x => x.Item2 is >= 1 and <= 12)
            .OrderBy(x => x.Item1).ThenBy(x => x.Item2);
}
