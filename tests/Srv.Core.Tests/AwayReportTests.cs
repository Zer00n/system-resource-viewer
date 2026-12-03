using Microsoft.Data.Sqlite;
using Srv.Core;
using Srv.Storage;

namespace Srv.Core.Tests;

public class AwayDetectorTests
{
    private static readonly DateTime T0 = new(2026, 12, 3, 14, 0, 0, DateTimeKind.Utc);
    private static readonly TimeSpan Five = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan Gap = TimeSpan.FromSeconds(30);

    private static WindowIdle W(int startSec, double? idle) =>
        new(T0.AddSeconds(startSec), T0.AddSeconds(startSec + 10), idle);

    [Fact]
    public void Period_starts_at_last_input_and_ends_at_last_idle_window()
    {
        // User leaves at T0+0s. Idle reaches 300 s in the window ending at T0+300.
        var windows = Enumerable.Range(0, 60).Select(i => W(i * 10, i * 10 + 10.0)).ToList();
        windows.Add(W(600, 2)); // back at the keyboard

        var p = Assert.Single(AwayDetector.Find(windows, Five, Gap));
        Assert.Equal(T0, p.StartUtc);
        Assert.Equal(T0.AddSeconds(600), p.EndUtc);
        Assert.Equal(TimeSpan.FromMinutes(10), p.Duration);
    }

    [Fact]
    public void Short_breaks_are_not_away()
    {
        var windows = Enumerable.Range(0, 20).Select(i => W(i * 10, 60)).ToList();
        Assert.Empty(AwayDetector.Find(windows, Five, Gap));
    }

    [Fact]
    public void Gap_in_windows_splits_a_period()
    {
        var windows = new List<WindowIdle> { W(0, 400), W(10, 410), W(500, 900), W(510, 910) };
        var periods = AwayDetector.Find(windows, Five, Gap);
        Assert.Equal(2, periods.Count);
        Assert.Equal(T0.AddSeconds(20), periods[0].EndUtc);
    }

    [Fact]
    public void Missing_idle_is_not_away_and_open_period_is_closed_at_the_end()
    {
        var windows = new List<WindowIdle> { W(0, null), W(10, 400), W(20, 410) };
        var p = Assert.Single(AwayDetector.Find(windows, Five, Gap));
        Assert.Equal(T0.AddSeconds(30), p.EndUtc);
    }
}

public sealed class AwayReportBuilderTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-away-" + Guid.NewGuid().ToString("N"));
    private static readonly DateTime T0 = new(2026, 12, 3, 14, 0, 0, DateTimeKind.Utc);
    private static readonly ProcessRef Filen = new(19704, "Filen.exe", @"C:\Program Files\Filen\Filen.exe");
    private static readonly ProcessRef Firefox = new(40300, "firefox.exe", @"C:\Program Files\Mozilla Firefox\firefox.exe");

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    /// <summary>Writes 10-second windows: present until 14:01, away 14:01-14:08, back after.</summary>
    private void Seed(bool firstIsWarmup = false)
    {
        var clockUtc = T0;
        using var store = new SqliteWindowStore(_dir, 7, () => clockUtc.ToLocalTime());
        var leftAt = T0.AddMinutes(1);
        var backAt = T0.AddMinutes(8);
        for (var i = 0; i < 60; i++)
        {
            var start = T0.AddSeconds(i * 10);
            var end = start.AddSeconds(10);
            clockUtc = end;
            var agg = new WindowAggregator(new PathBucketer(), clock: () => start);
            var resolver = new IoResolver(new FileTable());

            resolver.File(start, Filen, 1, @"C:\Users\a\AppData\Roaming\@filen\db\x.ldb", 0, 4096);
            agg.Add(resolver.Disk(start, new ProcessRef(4, "System", null), 1, null, 0, 1_000_000));
            agg.Add(new IoSample(start, IoLayer.Disk, Firefox.ProcessId, Firefox.Name, @"C:\Users\a\AppData\Roaming\Mozilla\p.sqlite", 0, 100_000) { ProcessPath = Firefox.Path });

            var report = agg.Flush();
            report = report with { StartUtc = start, EndUtc = end };

            var sysmon = new SysmonWindow();
            if (i == 30)
            {
                sysmon.AddProcessStart(new SysmonProcessStart(start.AddSeconds(3), 900, @"C:\Windows\System32\MoUsoCoreWorker.exe", null, @"C:\Windows\System32\svchost.exe", null));
                sysmon.Count(3);
                sysmon.Count(22);
            }

            double idle = end <= leftAt ? 1 : end <= backAt ? (end - leftAt).TotalSeconds : 1;
            store.Write(report, new ReportContext(TimeSpan.FromSeconds(idle), sysmon.Flush(), true, 0), isWarmup: firstIsWarmup && i == 0);
        }
    }

    [Fact]
    public void Builds_one_report_for_the_away_period()
    {
        Seed();
        var reports = new AwayReportBuilder(_dir).Build(T0.AddHours(-1), T0.AddHours(1), TimeSpan.FromMinutes(5));

        var r = Assert.Single(reports);
        Assert.Equal(T0.AddMinutes(1), r.StartUtc);
        Assert.Equal(T0.AddMinutes(8), r.EndUtc);
        Assert.Equal(42, r.Windows);

        var top = r.DiskPrograms[0];
        Assert.Equal("Filen.exe", top.ProcessName);
        Assert.Equal(@"C:\Program Files\Filen\Filen.exe", top.ProcessPath);
        Assert.Equal(42_000_000, top.WriteBytes);
        Assert.Equal(42_000_000, top.ViaKernelBytes);
        Assert.Equal(@"%USERPROFILE%\AppData\Roaming\@filen", top.TopDirectories[0].Directory);
        Assert.Equal("firefox.exe", r.DiskPrograms[1].ProcessName);

        var start = Assert.Single(r.ProcessStarts);
        Assert.Equal("MoUsoCoreWorker.exe", start.ProcessName);
        Assert.Equal(1, r.SysmonCounts[3]);

        var text = AwayReportFormatter.Text(r, t => t);
        Assert.Contains("离开期间报告：2026-12-03 14:01 – 14:08（7 分钟）", text);
        Assert.Contains("硬盘活动主要来自 Filen.exe，占 91%", text);
        Assert.Contains(@"C:\Program Files\Filen\Filen.exe", text);
        Assert.Contains("由系统延迟写入", text);
        Assert.Contains("MoUsoCoreWorker.exe，由 svchost.exe 启动", text);
        Assert.Contains("网络：1 次连接，1 次 DNS 查询", text);
    }

    [Fact]
    public void Threshold_longer_than_the_absence_gives_no_report()
    {
        Seed();
        Assert.Empty(new AwayReportBuilder(_dir).Build(T0.AddHours(-1), T0.AddHours(1), TimeSpan.FromMinutes(10)));
    }

    [Fact]
    public void Missing_data_dir_gives_no_report()
    {
        Assert.Empty(new AwayReportBuilder(Path.Combine(_dir, "nope")).Build(T0, T0.AddHours(1), TimeSpan.FromMinutes(5)));
    }
}

public class AwayReportFormatterTests
{
    private static readonly DateTime T0 = new(2026, 12, 3, 16, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Repeated_starts_are_one_line_and_single_starts_come_first()
    {
        const string chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        var starts = Enumerable.Range(0, 100)
            .Select(i => new AwayProcessStart(T0.AddSeconds(i), "chrome.exe", chrome, null, chrome))
            .Append(new AwayProcessStart(T0.AddMinutes(8), "Defrag.exe", @"C:\Windows\System32\Defrag.exe", null, @"C:\Windows\System32\svchost.exe"))
            .ToList();
        var r = new AwayReport(T0, T0.AddMinutes(10), 60, 0, new IoTotals(0, 0, 0), 0, new IoTotals(0, 0, 0), [], [], starts, new Dictionary<int, long>());

        var text = AwayReportFormatter.Text(r, t => t);
        Assert.Contains("期间启动的程序（101 次，2 种）", text);
        Assert.Contains("chrome.exe ×100，由 chrome.exe 启动", text);
        Assert.True(text.IndexOf("Defrag.exe", StringComparison.Ordinal) < text.IndexOf("chrome.exe ×100", StringComparison.Ordinal));
    }
}
