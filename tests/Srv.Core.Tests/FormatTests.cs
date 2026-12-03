using Srv.Core;

namespace Srv.Core.Tests;

public class FormatTests
{
    [Theory]
    [InlineData(0, "0 B")]
    [InlineData(1023, "1023 B")]
    [InlineData(1536, "1.5 KB")]
    [InlineData(3L * 1024 * 1024 * 1024, "3.0 GB")]
    [InlineData(150L * 1024 * 1024, "150 MB")]
    public void Human_bytes(long bytes, string expected)
    {
        Assert.Equal(expected, ByteFormat.Human(bytes));
    }

    [Fact]
    public void Report_shows_processes_directories_idle_and_sysmon()
    {
        var agg = new WindowAggregator(new PathBucketer());
        agg.Add(new IoSample(DateTime.UtcNow, IoLayer.Disk, 20, "MsMpEng.exe", @"C:\Users\a\Downloads\big.iso", 2L * 1024 * 1024, 0));
        var report = agg.Flush();

        var sysmon = new SysmonWindow();
        sysmon.AddProcessStart(new SysmonProcessStart(DateTime.UtcNow, 77, @"C:\Windows\System32\TiWorker.exe", null, @"C:\Windows\System32\svchost.exe", null));
        var text = ConsoleReportFormatter.Format(
            report,
            new ReportContext(TimeSpan.FromSeconds(754), sysmon.Flush(), SysmonAvailable: true, EtwEventsLost: 3));

        Assert.Contains("user idle 12m34s", text);
        Assert.Contains("ETW events lost: 3", text);
        Assert.Contains("MsMpEng.exe (pid 20)", text);
        Assert.Contains("R 2.0 MB", text);
        Assert.Contains(@"%USERPROFILE%\Downloads", text);
        Assert.Contains("process start 1", text);
        Assert.Contains("started TiWorker.exe (pid 77)  <- svchost.exe", text);
        Assert.Contains("(no activity)", text); // file layer is empty
        Assert.DoesNotContain("flushed by System", text);
    }

    [Fact]
    public void Report_shows_bytes_flushed_by_system()
    {
        var agg = new WindowAggregator(new PathBucketer());
        agg.Add(new IoSample(DateTime.UtcNow, IoLayer.Disk, 9, "firefox.exe", @"C:\x\y.db", 0, 3L * 1024 * 1024) { ViaKernel = true });
        var text = ConsoleReportFormatter.Format(agg.Flush(), new ReportContext(null, SysmonSummary.Empty, false, 0));
        Assert.Contains("(3.0 MB flushed by System)", text);
    }

    [Fact]
    public void Report_says_when_sysmon_is_missing()
    {
        var report = new WindowAggregator(new PathBucketer()).Flush();
        var text = ConsoleReportFormatter.Format(report, new ReportContext(null, SysmonSummary.Empty, false, 0));
        Assert.Contains("Sysmon: not available", text);
        Assert.Contains("user idle: n/a", text);
    }
}
