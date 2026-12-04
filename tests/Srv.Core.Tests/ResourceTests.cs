using Microsoft.Data.Sqlite;
using Srv.Core;
using Srv.Storage;

namespace Srv.Core.Tests;

public class ResourceTrackerTests
{
    private static readonly DateTime T0 = new(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);
    private const long Sec = 10_000_000; // 100 ns units per second

    private static SystemSample Sample(int seconds, long idle, long busy, params ProcessCpuSample[] processes) =>
        new(T0.AddSeconds(seconds), idle, idle + busy, 0, 16L << 30, 6L << 30, processes, null);

    private static (string, string?) Resolve(int pid, string name) => pid switch
    {
        10 or 11 => ("chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        20 => ("Filen.exe", @"C:\Program Files\Filen\Filen.exe"),
        _ => (name, null),
    };

    [Fact]
    public void First_sample_only_primes()
    {
        var t = new ResourceTracker(4);
        Assert.Null(t.Next(Sample(0, 0, 0), Resolve));
        Assert.True(t.Primed);
    }

    [Fact]
    public void Cpu_is_a_share_of_the_whole_machine_and_processes_of_one_program_are_summed()
    {
        var t = new ResourceTracker(processorCount: 4);
        t.Prime(Sample(0, 0, 0,
            new ProcessCpuSample(10, "chrome.exe", 1, 5 * Sec, 100, 200),
            new ProcessCpuSample(11, "chrome.exe", 2, 1 * Sec, 100, 200),
            new ProcessCpuSample(20, "Filen.exe", 3, 0, 50, 60)));

        // 10 s on 4 cores = 40 CPU-seconds of capacity. chrome uses 2 + 2 = 4 s (10%), Filen 8 s (20%).
        var r = t.Next(Sample(10, 30 * Sec, 10 * Sec,
            new ProcessCpuSample(10, "chrome.exe", 1, 7 * Sec, 300, 400),
            new ProcessCpuSample(11, "chrome.exe", 2, 3 * Sec, 300, 400),
            new ProcessCpuSample(20, "Filen.exe", 3, 8 * Sec, 70, 80)), Resolve)!;

        Assert.Equal(25, r.CpuPercent); // 10 busy out of 40
        Assert.Equal(10L << 30, r.MemoryUsedBytes);
        var filen = r.Programs[0];
        Assert.Equal("Filen.exe", filen.ProcessName);
        Assert.Equal(20, filen.CpuPercent);
        var chrome = r.Programs.Single(p => p.ProcessName == "chrome.exe");
        Assert.Equal(2, chrome.Processes);
        Assert.Equal(10, chrome.CpuPercent);
        Assert.Equal(4, chrome.CpuSeconds);
        Assert.Equal(600, chrome.WorkingSetBytes);
        Assert.Equal(800, chrome.PrivateBytes);
    }

    [Fact]
    public void A_process_started_during_the_window_counts_all_its_time_and_a_reused_pid_is_a_new_process()
    {
        var t = new ResourceTracker(1);
        t.Prime(Sample(0, 0, 0, new ProcessCpuSample(30, "old.exe", 100, 9 * Sec, 1, 1)));
        // pid 30 now belongs to another process (different creation time).
        var r = t.Next(Sample(10, 0, 10 * Sec, new ProcessCpuSample(30, "new.exe", 200, 2 * Sec, 1, 1)), Resolve)!;
        var p = Assert.Single(r.Programs);
        Assert.Equal("new.exe", p.ProcessName);
        Assert.Equal(20, p.CpuPercent);
    }

    [Fact]
    public void Network_bytes_join_the_program_and_traffic_of_exited_processes_still_counts()
    {
        var t = new ResourceTracker(1);
        t.Prime(Sample(0, 0, 0, new ProcessCpuSample(20, "Filen.exe", 3, 0, 1, 1)));
        var net = new Dictionary<int, (long, long)> { [20] = (1000, 5000), [99] = (10, 20) };
        var r = t.Next(Sample(10, 0, Sec, new ProcessCpuSample(20, "Filen.exe", 3, 0, 1, 1)), Resolve, net)!;
        Assert.Equal(1010, r.NetSentBytes);
        Assert.Equal(5020, r.NetRecvBytes);
        var filen = r.Programs.Single(p => p.ProcessName == "Filen.exe");
        Assert.Equal(1000, filen.NetSentBytes);
        Assert.Equal(5000, filen.NetRecvBytes);
        Assert.Contains(r.Programs, p => p.ProcessName == "[exited]" && p.NetSentBytes == 10);
    }

    [Fact]
    public void Keeps_only_the_top_programs_of_each_metric()
    {
        var t = new ResourceTracker(1, topPerMetric: 2);
        var procs = Enumerable.Range(100, 10).Select(pid => new ProcessCpuSample(pid, $"p{pid}.exe", pid, 0, 0, 0)).ToArray();
        t.Prime(Sample(0, 0, 0, procs));
        // CPU grows with pid, memory shrinks with pid: top CPU = 109, 108; top memory = 100, 101.
        var later = procs.Select(p => p with { CpuTime100ns = (p.ProcessId - 99) * Sec / 10, WorkingSetBytes = 1000 - p.ProcessId }).ToArray();
        var r = t.Next(Sample(10, 0, 10 * Sec, later), Resolve)!;
        Assert.Equal(new[] { "p100.exe", "p101.exe", "p108.exe", "p109.exe" }, r.Programs.Select(p => p.ProcessName).Order());
    }

    [Fact]
    public void Gpu_counter_names_are_parsed_and_summed_like_task_manager()
    {
        var e = GpuCounters.ParseEngine("pid_1234_luid_0x00000000_0x0000D1F0_phys_0_eng_3_engtype_VideoDecode");
        Assert.Equal((1234, "0x00000000_0x0000D1F0_0", "VideoDecode"), e);
        Assert.Null(GpuCounters.ParseEngine("_Total"));

        var (perPid, total) = GpuCounters.Utilization(
        [
            ("pid_1_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 20),
            ("pid_1_luid_0x0_0x1_phys_0_eng_1_engtype_3D", 15), // same engine type: summed (35)
            ("pid_1_luid_0x0_0x1_phys_0_eng_2_engtype_Copy", 5),
            ("pid_2_luid_0x0_0x1_phys_0_eng_0_engtype_3D", 30),
        ]);
        Assert.Equal(35, perPid[1]);
        Assert.Equal(30, perPid[2]);
        Assert.Equal(65, total); // busiest engine type over all processes
        Assert.Null(GpuCounters.Utilization([]).Total);

        var mem = GpuCounters.Memory([("pid_1_luid_0x0_0x1_phys_0", 100), ("pid_1_luid_0x0_0x2_phys_0", 50), ("pid_2_luid_0x0_0x1_phys_0", 0)]);
        Assert.Equal(150, mem[1]);
        Assert.False(mem.ContainsKey(2));
    }

    [Fact]
    public void Net_counter_flushes_per_window()
    {
        var n = new NetCounter();
        n.Add(1, 100, 0);
        n.Add(1, 0, 50);
        n.Add(2, 0, 0);
        var first = n.Flush();
        Assert.Equal((100L, 50L), first[1]);
        Assert.False(first.ContainsKey(2));
        Assert.Empty(n.Flush());
    }

    [Fact]
    public void File_table_drop_old_keeps_the_current_generation()
    {
        var t = new FileTable();
        t.SetName(1, "a");
        t.Rotate();
        t.SetName(2, "b");
        Assert.Equal(2, t.NameCount);
        t.DropOld();
        Assert.Equal(1, t.NameCount);
        Assert.Null(t.GetName(1));
        Assert.Equal("b", t.GetName(2));
    }
}

public sealed class ResourceStorageTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-res-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    /// <summary>12 windows of 10 s; Filen uses 10% CPU and 300 MB, a game uses GPU in the second half.</summary>
    internal static void Seed(string dir, DateTime t0, int windows = 12, double idleFrom = 1e9)
    {
        var clock = t0;
        using var store = new SqliteWindowStore(dir, 7, () => clock.ToLocalTime());
        for (var i = 0; i < windows; i++)
        {
            var start = t0.AddSeconds(i * 10);
            clock = start.AddSeconds(10);
            var agg = new WindowAggregator(new PathBucketer(), clock: () => start);
            agg.Add(new IoSample(start, IoLayer.Disk, 20, "Filen.exe", @"C:\Users\a\AppData\Roaming\@filen\x", 0, 50 << 20) { ProcessPath = @"C:\Program Files\Filen\Filen.exe" });
            var report = agg.Flush() with { StartUtc = start, EndUtc = clock };
            var programs = new List<ProgramResource>
            {
                new("Filen.exe", @"C:\Program Files\Filen\Filen.exe", 3, 10, 4, 300L << 20, 400L << 20, null, null, 1 << 20, 2 << 20),
            };
            if (i >= windows / 2)
            {
                programs.Add(new("game.exe", @"D:\Games\game.exe", 1, 30, 12, 2L << 30, 2L << 30, 80, 3L << 30, 0, 0));
            }

            var res = new ResourceReport(start, clock, 20 + i, 8L << 30, 16L << 30, i >= windows / 2 ? 85 : null, 1 << 20, 2 << 20, programs)
            {
                SelfPrivateBytes = (100 + i) << 20,
                SelfWorkingSetBytes = 90 << 20,
                FileNames = 1000 * (i + 1),
            };
            var idle = i * 10.0 >= idleFrom ? (i + 1) * 10.0 - idleFrom : 1;
            store.Write(report, new ReportContext(TimeSpan.FromSeconds(idle), SysmonSummary.Empty, true, 0) { Resources = res }, isWarmup: false);
        }
    }

    [Fact]
    public void Resource_series_and_program_ranking_come_back_from_the_database()
    {
        Seed(_dir, T0);
        var reports = new AwayReportBuilder(_dir);
        var points = reports.ResourceSeries(T0, T0.AddMinutes(2), 60);
        Assert.Equal(2, points.Count);
        Assert.Equal(22.5, points[0].CpuAvg); // windows 0..5: 20..25
        Assert.Equal(25, points[0].CpuMax);
        Assert.Null(points[0].GpuAvg);
        Assert.Equal(85, points[1].GpuAvg);
        Assert.Equal(6L * (3 << 20), points[0].NetSentBytes + points[0].NetRecvBytes);
        Assert.Equal(105L << 20, points[0].SelfPrivateMax);
        Assert.Equal(6000, points[0].FileNamesMax);

        var s = reports.Resources(T0, T0.AddMinutes(2));
        Assert.True(s.Recorded);
        Assert.Equal(12, s.Windows);
        Assert.Equal(25.5, s.AvgCpuPercent);
        Assert.Equal("game.exe", s.Programs[0].ProcessName); // 6 x 12 s > 12 x 4 s CPU time
        Assert.Equal(15, s.Programs[0].AvgCpuPercent); // 30% for half the time
        Assert.Equal(80, s.Programs[0].PeakGpuPercent);
        var filen = s.Programs[1];
        Assert.Equal(10, filen.AvgCpuPercent);
        Assert.Equal(12L << 20, filen.NetSentBytes);
        Assert.Equal(300L << 20, filen.PeakWorkingSetBytes);

        Assert.Equal("game.exe", reports.Resources(T0, T0.AddMinutes(2), sort: "memory").Programs[0].ProcessName);
        Assert.Equal("Filen.exe", Assert.Single(reports.Resources(T0, T0.AddMinutes(2), sort: "net").Programs).ProcessName);
    }

    [Fact]
    public void Old_databases_without_resource_tables_read_as_not_recorded()
    {
        Directory.CreateDirectory(_dir);
        var reports = new AwayReportBuilder(_dir);
        Assert.False(reports.Resources(T0, T0.AddHours(1)).Recorded);
        Assert.Empty(reports.ResourceSeries(T0, T0.AddHours(1), 60));
    }

    [Fact]
    public void Activity_and_programs_seen_cover_every_source()
    {
        Seed(_dir, T0);
        var reports = new AwayReportBuilder(_dir);
        var activity = reports.Activity(T0, T0.AddMinutes(2));
        Assert.Equal(12, activity.Count);
        Assert.Equal(50L << 20, activity[0].DiskWriteBytes);
        Assert.Equal(1L << 20, activity[0].NetSentBytes);

        var seen = reports.ProgramsSeen(T0, T0.AddMinutes(2));
        Assert.Equal(new[] { @"C:\Program Files\Filen\Filen.exe", @"D:\Games\game.exe" }, seen.Select(s => s.Path).Order());
        var game = seen.Single(s => s.Name == "game.exe");
        Assert.Equal(T0.AddSeconds(70), game.FirstUtc);
    }

    [Fact]
    public void Daily_files_are_listed_and_deleted_with_their_logs()
    {
        Directory.CreateDirectory(_dir);
        foreach (var d in new[] { "2026-12-01", "2026-12-02" })
        {
            File.WriteAllText(Path.Combine(_dir, $"srv-{d}.db"), "x");
            File.WriteAllText(Path.Combine(_dir, $"srv-{d}.db-wal"), "x");
        }

        var files = SqliteWindowStore.DailyFiles(_dir);
        Assert.Equal(new DateOnly(2026, 12, 1), files[0].Day);
        Assert.True(SqliteWindowStore.DeleteFiles(files[0].Path));
        Assert.False(File.Exists(Path.Combine(_dir, "srv-2026-12-01.db-wal")));
        Assert.Single(SqliteWindowStore.DailyFiles(_dir));
    }
}
