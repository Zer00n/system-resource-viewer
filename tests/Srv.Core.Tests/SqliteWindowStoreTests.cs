using Microsoft.Data.Sqlite;
using Srv.Core;
using Srv.Storage;

namespace Srv.Core.Tests;

public sealed class SqliteWindowStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-tests-" + Guid.NewGuid().ToString("N"));
    private DateTime _now = new(2026, 12, 3, 23, 59, 50, DateTimeKind.Local);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private SqliteWindowStore NewStore(int retainDays = 7) => new(_dir, retainDays, () => _now);

    private static (WindowReport Report, ReportContext Context) SampleWindow()
    {
        var resolver = new IoResolver(new FileTable());
        var filen = new ProcessRef(19704, "Filen.exe", @"C:\Program Files\Filen\Filen.exe");
        var t = DateTime.UtcNow;
        resolver.File(t, filen, 7, @"C:\Users\a\AppData\Roaming\@filen\db\x.ldb", 0, 4096);

        var agg = new WindowAggregator(new PathBucketer());
        agg.Add(resolver.Disk(t, new ProcessRef(4, "System", null), 7, null, 0, 1_000_000));
        agg.Add(new IoSample(t, IoLayer.File, 35948, "Sysmon.exe", @"C:\Windows\System32\drivers\a.sys", 500, 0));
        agg.Add(new IoSample(t, IoLayer.Disk, 4, "System", null, 0, 10));

        var sysmon = new SysmonWindow();
        sysmon.AddProcessStart(new SysmonProcessStart(t, 77, @"C:\Windows\System32\MoUsoCoreWorker.exe", "MoUsoCoreWorker.exe -Embedding", @"C:\Windows\System32\svchost.exe", @"NT AUTHORITY\SYSTEM"));
        sysmon.Count(3);

        return (agg.Flush(), new ReportContext(TimeSpan.FromSeconds(42), sysmon.Flush(), true, 0));
    }

    private static List<object?[]> Query(string file, string sql)
    {
        using var c = new SqliteConnection($"Data Source={file};Mode=ReadOnly;Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        using var r = cmd.ExecuteReader();
        var rows = new List<object?[]>();
        while (r.Read())
        {
            var row = new object?[r.FieldCount];
            for (var i = 0; i < r.FieldCount; i++)
            {
                row[i] = r.IsDBNull(i) ? null : r.GetValue(i);
            }

            rows.Add(row);
        }

        return rows;
    }

    [Fact]
    public void Writes_window_processes_with_name_and_full_path()
    {
        var (report, context) = SampleWindow();
        string file;
        using (var store = NewStore())
        {
            store.Write(report, context, isWarmup: true);
            file = store.CurrentFile!;
        }

        Assert.EndsWith("srv-2026-12-03.db", file);

        var w = Assert.Single(Query(file, "SELECT user_idle_seconds, is_warmup, disk_write_bytes, disk_unnamed_bytes, monitor_file_bytes FROM windows"));
        Assert.Equal(new object?[] { 42.0, 1L, 1_000_010L, 10L, 500L }, w);

        var p = Query(file, "SELECT layer, process_name, process_path, write_bytes, via_kernel_bytes FROM process_io ORDER BY write_bytes DESC");
        Assert.Equal(new object?[] { "disk", "Filen.exe", @"C:\Program Files\Filen\Filen.exe", 1_000_000L, 1_000_000L }, p[0]);
        Assert.Equal(new object?[] { "disk", "System", null, 10L, 0L }, p[1]);
        Assert.DoesNotContain(p, r => (string)r[1]! == "Sysmon.exe");

        var d = Assert.Single(Query(file, "SELECT directory FROM directory_io WHERE process_id = 19704"));
        Assert.Equal(@"%USERPROFILE%\AppData\Roaming\@filen", d[0]);

        var s = Assert.Single(Query(file, "SELECT process_name, process_path, command_line, parent_path FROM process_starts"));
        Assert.Equal("MoUsoCoreWorker.exe", s[0]);
        Assert.Equal(@"C:\Windows\System32\MoUsoCoreWorker.exe", s[1]);

        var counts = Query(file, "SELECT event_id, count FROM sysmon_counts ORDER BY event_id");
        Assert.Equal(new[] { 1L, 3L }, counts.Select(r => (long)r[0]!));

        Assert.Equal(SqliteWindowStore.SchemaVersion.ToString(System.Globalization.CultureInfo.InvariantCulture), Query(file, "SELECT value FROM meta WHERE key = 'schema_version'")[0][0]);
    }

    [Fact]
    public void Rolls_over_to_a_new_file_at_local_midnight()
    {
        var (report, context) = SampleWindow();
        using var store = NewStore();
        store.Write(report, context, isWarmup: false);
        var first = store.CurrentFile;

        _now = _now.AddSeconds(20); // 2026-12-04 00:00:10
        store.Write(report, context, isWarmup: false);

        Assert.NotEqual(first, store.CurrentFile);
        Assert.EndsWith("srv-2026-12-04.db", store.CurrentFile);
        Assert.Single(Query(store.CurrentFile!, "SELECT id FROM windows"));
    }

    [Fact]
    public void Deletes_files_older_than_the_retention_period()
    {
        Directory.CreateDirectory(_dir);
        foreach (var day in new[] { "2026-11-26", "2026-11-27", "2026-11-30" })
        {
            File.WriteAllText(Path.Combine(_dir, $"srv-{day}.db"), "");
        }

        File.WriteAllText(Path.Combine(_dir, "srv-2026-11-26.db-wal"), "");
        File.WriteAllText(Path.Combine(_dir, "notes.txt"), "");

        var (report, context) = SampleWindow();
        using (var store = NewStore(retainDays: 7))
        {
            store.Write(report, context, isWarmup: false); // today is 2026-12-03: keep 11-27 .. 12-03
        }

        var left = Directory.GetFiles(_dir).Select(Path.GetFileName).Order().ToArray();
        Assert.Equal(new[] { "notes.txt", "srv-2026-11-27.db", "srv-2026-11-30.db", "srv-2026-12-03.db" },
            left.Where(f => !f!.EndsWith("-wal") && !f.EndsWith("-shm")).ToArray());
        Assert.DoesNotContain("srv-2026-11-26.db-wal", left);
    }

    [Fact]
    public void Retention_must_be_at_least_one_day()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new SqliteWindowStore(_dir, 0));
    }
}
