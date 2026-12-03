using Srv.Core;

namespace Srv.Core.Tests;

public class WindowAggregatorTests
{
    private static readonly DateTime T0 = new(2026, 12, 3, 14, 0, 0, DateTimeKind.Utc);

    private sealed class FakeClock
    {
        public DateTime Now = T0;
        public DateTime Get() => Now;
    }

    private static IoSample Disk(int pid, string name, string path, long read = 0, long write = 0) =>
        new(T0, IoLayer.Disk, pid, name, path, read, write);

    private static IoSample File(int pid, string name, string path, long read = 0, long write = 0) =>
        new(T0, IoLayer.File, pid, name, path, read, write);

    [Fact]
    public void Ranks_processes_by_total_bytes_per_layer()
    {
        var clock = new FakeClock();
        var agg = new WindowAggregator(new PathBucketer(), topProcesses: 2, clock: clock.Get);

        agg.Add(Disk(10, "SearchIndexer.exe", @"C:\ProgramData\Microsoft\Search\Data\x.edb", read: 100));
        agg.Add(Disk(20, "MsMpEng.exe", @"C:\Users\a\Downloads\big.iso", read: 5_000));
        agg.Add(Disk(30, "OneDrive.exe", @"C:\Users\a\OneDrive\f.txt", write: 1_000));
        agg.Add(File(10, "SearchIndexer.exe", @"C:\Users\a\Documents\a.txt", read: 9_999));

        clock.Now = T0.AddSeconds(10);
        var report = agg.Flush();

        Assert.Equal(T0, report.StartUtc);
        Assert.Equal(T0.AddSeconds(10), report.EndUtc);
        Assert.Equal(new IoTotals(5_100, 1_000, 3), report.DiskTotals);
        Assert.Equal(new IoTotals(9_999, 0, 1), report.FileTotals);

        Assert.Equal(new[] { 20, 30 }, report.TopDiskProcesses.Select(p => p.ProcessId));
        Assert.Single(report.TopFileProcesses);
        Assert.Equal(10, report.TopFileProcesses[0].ProcessId);
    }

    [Fact]
    public void Groups_files_into_directories_and_keeps_top_n()
    {
        var agg = new WindowAggregator(new PathBucketer(depth: 2), topDirectories: 2);

        for (var i = 0; i < 100; i++)
        {
            agg.Add(Disk(4, "System", $@"C:\Windows\Temp\f{i}.tmp", write: 10));
        }

        agg.Add(Disk(4, "System", @"C:\$Mft", write: 5_000));
        agg.Add(Disk(4, "System", @"D:\Small\one.bin", read: 1));

        var p = Assert.Single(agg.Flush().TopDiskProcesses);
        Assert.Equal(102, p.Totals.Operations);
        Assert.Equal(2, p.TopDirectories.Count);
        Assert.Equal(PathBucketer.NtfsMetadataBucket, p.TopDirectories[0].Directory);
        Assert.Equal(@"C:\Windows\Temp", p.TopDirectories[1].Directory);
        Assert.Equal(1_000, p.TopDirectories[1].Totals.WriteBytes);
        Assert.Equal(100, p.TopDirectories[1].Totals.Operations);
    }

    [Fact]
    public void Flush_starts_a_new_empty_window()
    {
        var clock = new FakeClock();
        var agg = new WindowAggregator(new PathBucketer(), clock: clock.Get);
        agg.Add(Disk(1, "a.exe", @"C:\x\y.z", read: 1));

        clock.Now = T0.AddSeconds(10);
        agg.Flush();
        clock.Now = T0.AddSeconds(20);
        var second = agg.Flush();

        Assert.Equal(T0.AddSeconds(10), second.StartUtc);
        Assert.Empty(second.TopDiskProcesses);
        Assert.Equal(new IoTotals(0, 0, 0), second.DiskTotals);
    }

    [Fact]
    public void Ignores_zero_byte_samples()
    {
        var agg = new WindowAggregator(new PathBucketer());
        agg.Add(Disk(1, "a.exe", @"C:\x\y.z"));
        Assert.Empty(agg.Flush().TopDiskProcesses);
    }

    [Fact]
    public void Fills_in_a_process_name_learned_later()
    {
        var agg = new WindowAggregator(new PathBucketer());
        agg.Add(Disk(7, "", @"C:\x\y.z", read: 1));
        agg.Add(Disk(7, "late.exe", @"C:\x\y.z", read: 1));
        Assert.Equal("late.exe", agg.Flush().TopDiskProcesses[0].ProcessName);
    }

    [Fact]
    public void Applies_labels_from_the_labeler()
    {
        var agg = new WindowAggregator(new PathBucketer());
        agg.Add(Disk(900, "svchost.exe", @"C:\Windows\x.dat", write: 1));
        var report = agg.Flush(new FixedLabeler(900, "wuauserv"));
        Assert.Equal("wuauserv", report.TopDiskProcesses[0].Label);
    }

    [Fact]
    public void Is_safe_under_concurrent_adds()
    {
        var agg = new WindowAggregator(new PathBucketer());
        Parallel.For(0, 10_000, i => agg.Add(Disk(i % 7, "p.exe", $@"C:\d{i % 3}\f.bin", read: 1)));
        var report = agg.Flush();
        Assert.Equal(10_000, report.DiskTotals.ReadBytes);
        Assert.Equal(10_000, report.DiskTotals.Operations);
    }

    private sealed class FixedLabeler(int pid, string label) : IProcessLabeler
    {
        public string? Label(int processId, string processName) => processId == pid ? label : null;
    }
}

public class MonitorNoiseTests
{
    private static IoSample S(IoLayer layer, int pid, string name, long read) =>
        new(DateTime.UtcNow, layer, pid, name, @"C:\Windows\System32\drivers\x.sys", read, 0);

    [Fact]
    public void Monitoring_tools_are_counted_separately_and_not_ranked()
    {
        var agg = new WindowAggregator(new PathBucketer());
        agg.Add(S(IoLayer.File, 35948, "Sysmon.exe", 5000));
        agg.Add(S(IoLayer.Disk, 35948, "sysmon64.exe", 300));
        agg.Add(S(IoLayer.File, 100, "firefox.exe", 10));

        var r = agg.Flush();
        Assert.Equal(new[] { "firefox.exe" }, r.TopFileProcesses.Select(p => p.ProcessName));
        Assert.Empty(r.TopDiskProcesses);
        Assert.Equal(10, r.FileTotals.ReadBytes);
        Assert.Equal(0, r.DiskTotals.ReadBytes);
        Assert.Equal(new IoTotals(5000, 0, 1), r.MonitorFileTotals);
        Assert.Equal(new IoTotals(300, 0, 1), r.MonitorDiskTotals);

        var next = agg.Flush();
        Assert.Equal(0, next.MonitorFileTotals.TotalBytes);

        var text = ConsoleReportFormatter.Format(r, new ReportContext(null, SysmonSummary.Empty, false, 0));
        Assert.Contains("Monitoring tools (not ranked): disk 300 B, file 4.9 KB", text);
    }

    [Fact]
    public void Empty_monitor_list_ranks_everything()
    {
        var agg = new WindowAggregator(new PathBucketer(), monitorProcesses: []);
        agg.Add(S(IoLayer.File, 35948, "Sysmon.exe", 5000));
        var r = agg.Flush();
        Assert.Equal("Sysmon.exe", Assert.Single(r.TopFileProcesses).ProcessName);
        Assert.Equal(0, r.MonitorFileTotals.TotalBytes);
    }
}
