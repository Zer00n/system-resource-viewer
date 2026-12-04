using Microsoft.Data.Sqlite;
using Srv.Core;
using Srv.Storage;
using Srv.Web;

namespace Srv.Core.Tests;

public class HealthPolicyTests
{
    private const long Mb = 1024 * 1024;
    private static readonly DateOnly Today = new(2026, 12, 7);
    private static readonly HealthSettings S = new() { MaxMemoryMb = 500, MaxFileNames = 100_000, MaxDataDirMb = 1000, MinRetainDays = 3 };

    private static List<DayFile> Days(params long[] mb) =>
        mb.Select((m, i) => new DayFile(Today.AddDays(i - mb.Length + 1), m * Mb)).ToList();

    [Fact]
    public void Below_the_limits_nothing_happens()
    {
        var p = HealthPolicy.Decide(S, 100 * Mb, 50_000, Days(100, 100), 200 * Mb, Today, manual: false);
        Assert.True(p.IsEmpty);
        Assert.Empty(p.Reasons);
    }

    [Fact]
    public void Too_many_file_names_drops_the_older_half_and_far_too_many_drops_all()
    {
        Assert.Equal(1, HealthPolicy.Decide(S, 0, 120_000, [], 0, Today, false).TrimFileNames);
        var all = HealthPolicy.Decide(S, 0, 160_000, [], 0, Today, false);
        Assert.Equal(2, all.TrimFileNames);
        Assert.Contains(all.Reasons, r => r.Contains("文件名缓存"));
    }

    [Fact]
    public void Too_much_memory_collects_garbage_and_trims_a_large_cache()
    {
        var p = HealthPolicy.Decide(S, 600 * Mb, 40_000, [], 0, Today, false);
        Assert.True(p.CollectGarbage);
        Assert.Equal(1, p.TrimFileNames);
        Assert.Equal(0, HealthPolicy.Decide(S, 600 * Mb, 10_000, [], 0, Today, false).TrimFileNames);
    }

    [Fact]
    public void A_full_data_folder_deletes_oldest_days_but_keeps_the_last_three()
    {
        // 7 days of 300 MB = 2100 MB, limit 1000: delete the oldest until under, never the last 3.
        var days = Days(300, 300, 300, 300, 300, 300, 300);
        var p = HealthPolicy.Decide(S, 0, null, days, 2100 * Mb, Today, false);
        Assert.Equal(new[] { Today.AddDays(-6), Today.AddDays(-5), Today.AddDays(-4), Today.AddDays(-3) }, p.DeleteDays);
        Assert.DoesNotContain(p.Reasons, r => r.Contains("仍超过"));

        var big = Days(100, 900, 900, 900);
        var q = HealthPolicy.Decide(S, 0, null, big, 2800 * Mb, Today, false);
        Assert.Equal(new[] { Today.AddDays(-3) }, q.DeleteDays);
        Assert.Contains(q.Reasons, r => r.Contains("仍超过"));
    }

    [Fact]
    public void Manual_cleanup_always_tidies_memory()
    {
        var p = HealthPolicy.Decide(S, 10 * Mb, 1000, [], 0, Today, manual: true);
        Assert.True(p.CollectGarbage);
        Assert.Equal(1, p.TrimFileNames);
        Assert.Equal("手动清理", p.Reasons[0]);
    }

    [Theory]
    [InlineData("srv-2026-12-04.db", "2026-12-04")]
    [InlineData("srv-2026-12-04.db-wal", "2026-12-04")]
    [InlineData("inventory.db", null)]
    [InlineData("srv-x.db", null)]
    public void Day_of_a_data_file(string name, string? day) =>
        Assert.Equal(day is null ? null : DateOnly.Parse(day, System.Globalization.CultureInfo.InvariantCulture), HealthMonitor.DayOf(name));

    [Fact]
    public void Settings_validation_names_the_problem()
    {
        Assert.Null(new AppSettings().Validate());
        Assert.Contains("内存", new AppSettings { Health = new() { MaxMemoryMb = 10 } }.Validate());
        Assert.Contains("通知", new AppSettings { Alerts = new() { MaxPerHour = 0 } }.Validate());
    }
}

public sealed class ProgramAndAlertTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-prog-" + Guid.NewGuid().ToString("N"));
    private DateTime _now = T0;

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private ProgramStore Store() => new(_dir, () => _now);

    [Fact]
    public void Programs_seen_in_the_learning_period_are_baseline_and_later_ones_are_new()
    {
        var store = Store();
        var learning = store.CreatedUtc.AddHours(24);
        var a = store.Observe([new SeenProgram(@"C:\a.exe", "a.exe", T0, T0)], learning);
        Assert.True(Assert.Single(a).Baseline);

        _now = T0.AddDays(2);
        var b = store.Observe([new SeenProgram(@"C:\b.exe", "b.exe", _now, _now), new SeenProgram(@"c:\A.EXE", "a.exe", T0.AddHours(-1), _now)], learning);
        Assert.False(Assert.Single(b).Baseline);
        var known = store.Get([@"C:\a.exe"])[@"C:\a.exe"];
        Assert.Equal(T0.AddHours(-1), known.FirstSeenUtc);
        Assert.Equal(_now, known.LastSeenUtc);
        Assert.Equal(new[] { @"C:\b.exe" }, store.PendingNew().Select(p => p.Path));
        Assert.Equal(2, store.Uninspected(10).Count);

        store.SaveFacts([new ProgramFacts(@"C:\b.exe", SignatureStatus.Unsigned, null, "Acme", null, "Acme tool", "1.0")]);
        Assert.Single(store.Uninspected(10));
        Assert.True(store.SetMark(@"C:\B.exe", ProgramMark.Suspicious, "  unexpected  "));
        var p = store.Get([@"C:\b.exe"]).Values.Single();
        Assert.Equal((ProgramMark.Suspicious, "unexpected", "Acme"), (p.Mark, p.Note, p.Company));
        Assert.False(store.SetMark(@"C:\nope.exe", ProgramMark.Known, null));
        Assert.Equal(2, store.List(T0.AddDays(1), T0.AddDays(3)).Count);
        Assert.Single(store.List(T0.AddDays(1).AddHours(23), T0.AddDays(3)), x => x.Name == "b.exe");
    }

    private sealed class FakeNotifier : INotifier
    {
        public List<(string Title, string Text)> Shown { get; } = [];

        public bool Available => true;

        public void Show(string title, string text) => Shown.Add((title, text));
    }

    private sealed class FakeInspector : IProgramInspector
    {
        public Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<ProgramFacts>>(paths.Where(p => !p.Contains("gone"))
                .Select(p => new ProgramFacts(p, p.Contains("Filen") ? SignatureStatus.Valid : SignatureStatus.Unsigned, "Filen Cloud", "Filen", null, null, "1.0")).ToList());
    }

    [Fact]
    public async Task Away_writes_over_the_limit_raise_one_alert_per_period()
    {
        // Idle from the 2nd window: away for most of 12 windows, 50 MB written per window.
        ResourceStorageTests.Seed(Path.Combine(_dir, "db"), T0, idleFrom: 10);
        _now = T0.AddSeconds(125);
        var settings = new AppSettingsStore(_dir);
        settings.Save(new AppSettings { Alerts = new() { AwayMinutes = 1, AwayWriteMb = 200, AwayNetMb = 10, NewPrograms = false, SystemChanges = false } });
        var notifier = new FakeNotifier();
        var programs = Store();
        var monitor = new AlertMonitor(new AwayReportBuilder(Path.Combine(_dir, "db")), programs, new InventoryStore(_dir), settings, notifier, () => _now);

        var raised = await monitor.CheckAsync();
        Assert.Equal(new[] { AlertKind.AwayWrite, AlertKind.AwayNet }, raised.Select(r => r.Kind));
        Assert.Contains("Filen.exe", raised[0].Body);
        Assert.Contains("Filen.exe", raised[1].Body);
        Assert.Equal(2, notifier.Shown.Count);

        Assert.Empty(await monitor.CheckAsync()); // same period: not again
        Assert.Equal(2, programs.Alerts(10).Count);
    }

    [Fact]
    public async Task New_programs_are_alerted_after_inspection_unless_known_or_signed_when_asked()
    {
        var db = Path.Combine(_dir, "db");
        ResourceStorageTests.Seed(db, T0);
        var settings = new AppSettingsStore(_dir);
        settings.Save(new AppSettings { Alerts = new() { LearningHours = 0, SystemChanges = false } });
        var programs = Store();
        var reports = new AwayReportBuilder(db);
        var profiler = new ProgramProfiler(reports, programs, new FakeInspector(), settings, () => _now);
        var notifier = new FakeNotifier();
        var monitor = new AlertMonitor(reports, programs, new InventoryStore(_dir), settings, notifier, () => _now);

        _now = T0.AddMinutes(3);
        var added = await profiler.RunOnceAsync(CancellationToken.None);
        Assert.Equal(2, added.Count);
        Assert.Equal(SignatureStatus.Valid, programs.Get([@"C:\Program Files\Filen\Filen.exe"]).Values.Single().Signature);

        programs.SetMark(@"D:\Games\game.exe", ProgramMark.Known, null);
        var raised = await monitor.CheckAsync();
        var alert = Assert.Single(raised);
        Assert.Equal("新程序：Filen.exe", alert.Title);
        Assert.Contains("已签名（Filen Cloud）", alert.Body);
        Assert.Empty(await monitor.CheckAsync());
        Assert.Single(notifier.Shown);
    }

    [Fact]
    public async Task System_changes_after_the_first_check_raise_one_summary_alert()
    {
        var settings = new AppSettingsStore(_dir);
        settings.Save(new AppSettings { Alerts = new() { NewPrograms = false } });
        var inventory = new InventoryStore(_dir);
        var programs = Store();
        var notifier = new FakeNotifier();
        var monitor = new AlertMonitor(new AwayReportBuilder(_dir), programs, inventory, settings, notifier, () => _now);
        InventoryItem Item(string kind, string key) => new(kind, key, key, @"C:\x.exe", null, null, null);
        inventory.Record(new InventorySnapshot(T0, [Item(InventoryKind.Service, "old")], InventoryKind.All));
        Assert.Empty(await monitor.CheckAsync()); // sets the starting point

        _now = T0.AddMinutes(10);
        inventory.Record(new InventorySnapshot(T0.AddMinutes(5), [Item(InventoryKind.Service, "old"), Item(InventoryKind.Service, "evil"), Item(InventoryKind.Startup, "HKCU\\Run\\x")], InventoryKind.All));
        var alert = Assert.Single(await monitor.CheckAsync());
        Assert.Equal("系统新增了 1 个服务、1 个启动项", alert.Title);
        Assert.Contains("新增服务：evil", alert.Body);
        Assert.Empty(await monitor.CheckAsync());
    }

    [Fact]
    public async Task Notifications_are_rate_limited_but_still_logged()
    {
        var settings = new AppSettingsStore(_dir);
        settings.Save(new AppSettings { Alerts = new() { NewPrograms = false, MaxPerHour = 1 } });
        var inventory = new InventoryStore(_dir);
        var programs = Store();
        var notifier = new FakeNotifier();
        var monitor = new AlertMonitor(new AwayReportBuilder(_dir), programs, inventory, settings, notifier, () => _now);
        inventory.Record(new InventorySnapshot(T0, [], [InventoryKind.Task])); // baseline
        await monitor.CheckAsync();
        var items = new List<InventoryItem>();
        for (var i = 1; i <= 2; i++)
        {
            _now = T0.AddMinutes(i * 10);
            items.Add(new InventoryItem(InventoryKind.Task, $"\\t{i}", $"t{i}", null, null, null, null));
            inventory.Record(new InventorySnapshot(_now.AddMinutes(-1), items.ToList(), [InventoryKind.Task]));
            await monitor.CheckAsync();
        }

        Assert.Single(notifier.Shown);
        var log = programs.Alerts(10);
        Assert.Equal(2, log.Count);
        Assert.False(log[0].Notified);
    }

    [Fact]
    public void Test_notification_is_shown_and_logged()
    {
        var notifier = new FakeNotifier();
        var monitor = new AlertMonitor(new AwayReportBuilder(_dir), Store(), new InventoryStore(_dir), new AppSettingsStore(_dir), notifier, () => _now);
        var a = monitor.Test();
        Assert.True(a.Notified);
        Assert.Single(notifier.Shown);
        Assert.False(new AlertMonitor(new AwayReportBuilder(_dir), Store(), new InventoryStore(_dir), new AppSettingsStore(_dir), null).Test().Notified);
    }

    [Fact]
    public async Task Health_monitor_reports_the_data_folder_and_deletes_old_days_when_full()
    {
        Directory.CreateDirectory(_dir);
        var today = DateOnly.FromDateTime(DateTime.Now);
        for (var i = 0; i < 6; i++)
        {
            await File.WriteAllBytesAsync(Path.Combine(_dir, SqliteWindowStore.FileNameFor(today.AddDays(-i))), new byte[60 << 20]);
        }

        var settings = new AppSettingsStore(_dir);
        settings.Save(new AppSettings { Health = new() { MaxDataDirMb = 200, MinRetainDays = 2, MaxMemoryMb = 16384 } });
        var health = new HealthMonitor(_dir, settings, null);
        var before = health.Read();
        Assert.Equal(6, before.Data.Days.Count);
        Assert.Contains(before.Over, o => o.Contains("数据目录"));
        Assert.True(before.Self.PrivateBytes > 0);

        var record = await health.CheckAsync(manual: false);
        Assert.NotNull(record);
        Assert.Equal(3, record.Actions.Count(a => a.StartsWith("删除")));
        var after = health.Read();
        Assert.Equal(3, after.Data.Days.Count);
        Assert.Equal(today.AddDays(-2), after.Data.Days[0].Day);
        Assert.Single(after.History);
    }
}

public class LlmPromptResourceTests
{
    [Fact]
    public void Prompt_includes_cpu_users_and_program_marks()
    {
        var t0 = new DateTime(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);
        var summary = new AwayReport(t0, t0.AddHours(1), 360, 0, new IoTotals(0, 100, 1), 0, new IoTotals(0, 0, 0),
            [new AwayProgram("evil.exe", @"C:\Users\bob\evil.exe", null, 0, 100, 0, [])], [],
            [new AwayProcessStart(t0, "known.exe", @"C:\k\known.exe", null, null)], new Dictionary<int, long>());
        var resources = new ResourceSummary(t0, t0.AddHours(1), true, 360, 3600, 12.5, 80, 8L << 30, 16L << 30, null, null, 1 << 20, 2 << 20,
            [new ResourceProgram("game.exe", @"D:\Games\game.exe", 30, 95, 1000, 2L << 30, 3L << 30, 70, 90, null, 0, 0, 1, 360)]);
        var profiles = new Dictionary<string, ProgramProfile>(StringComparer.OrdinalIgnoreCase)
        {
            [@"C:\Users\bob\evil.exe"] = new(@"C:\Users\bob\evil.exe", "evil.exe", t0.AddMinutes(5), t0.AddMinutes(9), false, t0, SignatureStatus.Unsigned, null, null, null, null, null, ProgramMark.Suspicious, "不认识", true),
            [@"C:\k\known.exe"] = new(@"C:\k\known.exe", "known.exe", t0.AddDays(-3), t0, true, t0, SignatureStatus.Valid, "K", null, null, null, null, ProgramMark.Known, null, false),
        };

        var text = LlmPrompt.Build(summary, [], [], toLocal: t => t, resources: resources, profiles: profiles);
        Assert.Contains("evil.exe（未签名，本时段首次出现，用户标记为可疑：不认识）", text);
        Assert.Contains("CPU 平均 12.5%", text);
        Assert.Contains("game.exe，D:\\Games\\game.exe，平均 CPU 30%", text);
        Assert.Contains("用户标记为已知的程序，不再逐条列出：known.exe", text);
        Assert.DoesNotContain("bob", text);
    }
}
