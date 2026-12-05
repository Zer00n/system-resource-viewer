using System.Text.Json;
using Microsoft.Data.Sqlite;
using Srv.Core.Pe;
using Srv.Core.Scoring;
using Srv.Core.Sessions;
using Srv.Mcp;
using Srv.Mcp.Eval;
using Srv.Storage;
using Srv.Storage.Events;
using Srv.Storage.Fixtures;

namespace Srv.Core.Tests;

/// <summary>M6: fixture export and replay, the scenario evaluator and the capacity report.</summary>
public sealed class FixtureEvalTests : IDisposable
{
    private const string Evil = @"C:\Users\Public\evil.exe";
    private const string SvcExe = @"C:\Program Files\Acme\acmesvc.exe";
    private const string Self = @"C:\Program Files\SystemResourceViewer\SystemResourceViewer.exe";
    private const string OldSecret = "old-command --token outside-the-window";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "srv-fix-" + Guid.NewGuid().ToString("N"));
    private readonly string _dir;
    private readonly DateTime _t0 = new DateTime(DateTime.UtcNow.Ticks / TimeSpan.TicksPerSecond * TimeSpan.TicksPerSecond, DateTimeKind.Utc).AddHours(-3);

    public FixtureEvalTests()
    {
        _dir = Path.Combine(_root, "data");
        Directory.CreateDirectory(_dir);
    }

    private DateTime From => _t0.AddMinutes(-10);

    private DateTime To => _t0.AddHours(2);

    private async Task Seed(bool later = false)
    {
        var t = _t0;
        new SessionStore(_dir).AddEvents([new PowerEvent(1, PowerEventKind.Boot, t), new PowerEvent(2, PowerEventKind.BootType, t.AddSeconds(5), "cold")], t);
        var inventory = new InventoryStore(_dir);
        string[] kinds = [InventoryKind.Service, InventoryKind.Startup];
        var svc = new InventoryItem(InventoryKind.Service, "AcmeSvc", "Acme Service", "\"" + SvcExe + "\"", "auto", "Acme", null) { Target = SvcExe, Enabled = true };
        inventory.Record(new InventorySnapshot(t.AddDays(-1), [svc], kinds));
        var run = new InventoryItem(InventoryKind.Startup, @"HKU\S-1-5-21-1\Run\Updater", "Updater", Evil, null, null, null) { Target = Evil, Enabled = true };
        inventory.Record(new InventorySnapshot(t.AddMinutes(5), [svc, run], kinds));
        // Added after the window: must not be in the fixture.
        if (later)
        {
            var item = new InventoryItem(InventoryKind.Startup, @"HKU\S-1-5-21-1\Run\Later", "Later", @"C:\Users\Public\later.exe", null, null, null) { Target = @"C:\Users\Public\later.exe", Enabled = true };
            inventory.Record(new InventorySnapshot(To.AddMinutes(30), [svc, run, item], kinds));
        }

        new ProgramStore(_dir).Observe([new SeenProgram(Evil, "evil.exe", t.AddMinutes(1), t.AddMinutes(2))], t.AddDays(-2));
        File.WriteAllText(Path.Combine(_dir, "web-token.txt"), "secret-token");
        File.WriteAllText(Path.Combine(_dir, "llm.json"), "{\"key\":\"sk-secret\"}");

        await using var events = new EventStore(_dir);
        var evilKey = ProcessKey.Of(1200, t.AddMinutes(2));
        events.Add(Row(t.AddDays(-1), "start", ProcessKey.Of(50, t.AddDays(-1)), 50, @"C:\Old\old.exe", OldSecret));
        events.Add(Row(t.AddMinutes(2), "start", evilKey, 1200, Evil, Evil + " --quiet"));
        events.Add(new NetFlowRow(t.AddMinutes(5), Evil, "203.0.113.9", 443, "tcp", true, 7, 1000, 2000));
        events.Add(new MinuteMetricRow(t.AddMinutes(5), Evil, 12.5, 40, 50_000_000, 1000, 2000));
        events.Add(new MinuteMetricRow(t.AddMinutes(5), Self, 0.5, 1.5, 80_000_000, 0, 0));
        events.Add(new MinuteMetricRow(t.AddMinutes(6), Self, 0.3, 0.9, 70_000_000, 0, 0));
        await events.FlushAsync();
        SqliteConnection.ClearAllPools();
    }

    private static ProcessEventRow Row(DateTime t, string kind, long key, int pid, string image, string? cmd) =>
        new(t, kind, key, null, pid, null, image, cmd, @"PC\bob", 1, "medium", Path.GetFileName(image), null, null, null, "etw");

    private sealed class FakeInspector : IProgramInspector
    {
        public int Calls { get; private set; }

        public Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct)
        {
            Calls++;
            var list = new List<ProgramFacts>();
            foreach (var p in paths)
            {
                if (p.Equals(Evil, StringComparison.OrdinalIgnoreCase))
                {
                    list.Add(new ProgramFacts(Evil, SignatureStatus.Unsigned, null, "Microsoft Corporation", "Windows", "Host", "1.0",
                        new SignatureDetail(null, null, null, false, new string('a', 64), "svchost.exe")));
                }
                else if (p.Equals(SvcExe, StringComparison.OrdinalIgnoreCase))
                {
                    list.Add(new ProgramFacts(SvcExe, SignatureStatus.Valid, "Acme Ltd", "Acme", "Acme", "Service", "2.0",
                        new SignatureDetail("AB", null, false, false, new string('b', 64), "acmesvc.exe")));
                }
            }

            return Task.FromResult<IReadOnlyList<ProgramFacts>>(list);
        }
    }

    private static readonly PeInfo EvilPe = new("x64", true, false, false, 2, false, 0, false, new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc), 0x1000, ".text",
        [new PeSection("UPX0", 4096, 4096, 7.9, true, false)], ["KERNEL32.dll"], 3, false, 0, null, new PeVersionInfo("Microsoft Corporation", "Host", "1.0", null, null, "svchost.exe", "Windows", "1.0"), []);

    private FixtureRecorder.LiveFiles Live(FakeInspector inspector) => new(
        p => p.Equals(Evil, StringComparison.OrdinalIgnoreCase) || p.Equals(SvcExe, StringComparison.OrdinalIgnoreCase),
        p => new FileStat(1234, _t0.AddDays(-1), _t0.AddMinutes(1)),
        p => p.Equals(Evil, StringComparison.OrdinalIgnoreCase) ? EvilPe : null,
        p => p.Equals(Evil, StringComparison.OrdinalIgnoreCase) ? new MarkOfTheWeb(3, "https://dl.example/evil.exe", null, null) : null,
        inspector);

    private McpContext LiveContext(FakeInspector inspector)
    {
        var live = Live(inspector);
        return new McpContext(_dir, new Redactor(), TimeZoneInfo.Utc, () => To, @"C:\Windows", live.Exists, null, live.Motw, live.Pe, inspector, live.Stat);
    }

    private async Task<FixtureRecorder.Result> Export(string output) =>
        await FixtureRecorder.ExportAsync(_dir, output, From, To, Live(new FakeInspector()), @"C:\Windows", TimeZoneInfo.Utc, "unit", "test", "linux", CancellationToken.None);

    private static async Task<(string Suspects, string Pack, string Provenance)> Answers(McpContext ctx)
    {
        var tools = new SrvTools(ctx);
        var suspects = await tools.ListSuspects(refresh: true);
        var id = JsonDocument.Parse(suspects).RootElement.GetProperty("items").EnumerateArray()
            .First(i => i.GetProperty("path_untrusted").GetString() == Evil).GetProperty("item_id").GetString()!;
        return (suspects, await tools.GetEvidencePack(id), tools.FileProvenance(Evil));
    }

    [Fact]
    public async Task A_replayed_fixture_answers_like_the_live_folder()
    {
        await Seed();
        var live = await Answers(LiveContext(new FakeInspector()));
        var output = Path.Combine(_root, "fixture");
        var result = await Export(output);
        Assert.True(result.Suspects > 0);
        Assert.True(result.EvidencePacks > 0);

        using var fixture = FixtureStore.Open(output);
        var replay = await Answers(McpContext.FromFixture(fixture));
        Assert.Equal(live.Suspects, replay.Suspects);
        Assert.Equal(live.Pack, replay.Pack);
        Assert.Equal(live.Provenance, replay.Provenance);
        Assert.Contains("PE_PACKED", replay.Suspects, StringComparison.Ordinal);
        Assert.Contains("dl.example", replay.Provenance, StringComparison.Ordinal);
        Assert.Equal("unit", fixture.Manifest.Scenario);
        Assert.Equal(To, fixture.Manifest.ToUtc);
    }

    [Fact]
    public async Task Export_trims_to_the_window_and_leaves_secrets_out()
    {
        await Seed(later: true);
        var output = Path.Combine(_root, "fixture");
        var result = await Export(output);

        Assert.False(File.Exists(Path.Combine(output, "web-token.txt")));
        Assert.False(File.Exists(Path.Combine(output, "llm.json")));
        Assert.Contains(result.Manifest.Databases, d => d.StartsWith("events-", StringComparison.Ordinal));
        Assert.Contains("state.db", result.Manifest.Databases);

        var all = string.Join("\n", Directory.EnumerateFiles(output, "events-*.db").Select(f =>
        {
            using var c = ReadOnlyDb.Open(f);
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT group_concat(text, '|') FROM strings;";
            return cmd.ExecuteScalar() as string ?? string.Empty;
        }));
        Assert.DoesNotContain(OldSecret, all, StringComparison.Ordinal);
        Assert.Contains(Evil, all, StringComparison.Ordinal);

        SqliteConnection.ClearAllPools();
        var state = new InventoryStore(output);
        Assert.DoesNotContain(state.Items(), i => i.Item.Key.EndsWith("Later", StringComparison.Ordinal));
        Assert.Contains(state.Items(), i => i.Item.Key.EndsWith("Updater", StringComparison.Ordinal));
        SqliteConnection.ClearAllPools();
    }

    [Fact]
    public async Task A_zip_fixture_round_trips_and_the_source_is_not_changed()
    {
        await Seed();
        string Hash() => string.Join(",", Directory.EnumerateFiles(_dir, "*.db").Order().Select(f => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(f)))));
        var before = Hash();
        var zip = Path.Combine(_root, "f.zip");
        await Export(zip);
        Assert.Equal(before, Hash());
        Assert.True(FixtureStore.IsFixture(zip));

        string dir;
        using (var fixture = FixtureStore.Open(zip))
        {
            dir = fixture.Directory;
            var s = await new SrvTools(McpContext.FromFixture(fixture)).ListSuspects();
            Assert.Contains("evil.exe", s, StringComparison.Ordinal);
            Assert.True(Directory.Exists(dir));
        }

        Assert.False(Directory.Exists(dir));
    }

    [Fact]
    public async Task Evaluator_counts_recall_per_rule_and_the_background()
    {
        await Seed();
        var report = await LiveContext(new FakeInspector()).Suspects.RunAsync(CancellationToken.None);
        var scenario = new Scenario("unit", null, "evil", [
            new Expectation(@"*\Users\Public\evil.exe*", ["PE_ORIGNAME_MISMATCH", "PE_PACKED", "MASQ_RTLO"], "suspect"),
            new Expectation("*nothing-here*", ["SIG_INVALID"], Optional: true),
        ]);
        var r = Evaluator.Run(scenario, report.Suspects, "test", "now", report.Files);

        Assert.Equal(3, r.ExpectedPairs);
        Assert.Equal(2, r.HitPairs);
        Assert.False(r.AllHit);
        Assert.True(r.Expectations[1].Ok);
        Assert.Equal(0, r.Expectations[1].Items);
        var rtlo = r.Rules.Single(x => x.Rule == "MASQ_RTLO");
        Assert.Equal((1, 0, 0.0), (rtlo.Expected, rtlo.Hit, rtlo.Recall!.Value));
        Assert.Null(r.Rules.Single(x => x.Rule == "SIG_INVALID").Recall);
        Assert.Equal(SuspectRules.All.Count, r.Rules.Count);
        Assert.All(r.Items.Where(i => i.Path == Evil), i => Assert.True(i.Planted));
        Assert.Contains("MASQ_RTLO", Evaluator.Markdown(r), StringComparison.Ordinal);

        // What-if: without the original-name rule the planted file scores lower.
        var evil = report.Suspects.Single(s => s.Path == Evil);
        var lower = Evaluator.Rescore(evil, new Dictionary<string, int> { ["PE_ORIGNAME_MISMATCH"] = 0 });
        Assert.Equal(evil.Score - evil.Hits.Single(h => h.Rule == "PE_ORIGNAME_MISMATCH").Weight, lower);
        var w = Evaluator.Run(scenario, report.Suspects, "test", "now", report.Files, new Dictionary<string, int> { ["PE_ORIGNAME_MISMATCH"] = 0 });
        Assert.Contains(w.Items, i => i.Path == Evil && i.Score == lower);
    }

    [Fact]
    public void Rescore_keeps_the_unreducible_floor_and_scales_variable_weights()
    {
        var s = new Suspect("file:x", "file", "x", @"C:\x.exe", 60, SuspectLevel.Suspect,
            [new RuleHit(SuspectRules.MasqRtlo, 60, false, []), new RuleHit(SuspectRules.LocPersistUserWritable, 30, true, [])],
            [new Reduction(SuspectEngine.TrustedCommon, 25, ""), new Reduction(SuspectEngine.ProtectedDir, 15, "")], [], null, null, null, null);
        Assert.Equal(60, Evaluator.Rescore(s, new Dictionary<string, int>()));
        // LOC base 15 → 30 doubles the 30-point hit to 60: 60 + 60 - 40 = 80.
        Assert.Equal(80, Evaluator.Rescore(s, new Dictionary<string, int> { [SuspectRules.LocPersistUserWritable] = 30 }));
        Assert.Equal(0, Evaluator.Rescore(s with { Whitelisted = "sha256" }, new Dictionary<string, int>()));
    }

    [Fact]
    public async Task An_unknown_file_time_is_not_a_compile_time_conflict()
    {
        // M5 scored with a placeholder modified time (0001-01-01) when only existence was known, so every
        // program with a compile time looked compiled "after its file time" (found by the M6 CI run).
        await Seed();
        var old = EvilPe with { CompileTimeUtc = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc) };
        var ctx = new McpContext(_dir, new Redactor(), TimeZoneInfo.Utc, () => To, @"C:\Windows", _ => true, null, _ => null, _ => old, new FakeInspector());
        var report = await ctx.Suspects.RunAsync(CancellationToken.None);
        var evil = report.Suspects.Single(x => x.Path == Evil);
        Assert.DoesNotContain(evil.Hits, h => h.Rule == SuspectRules.PeTimestampAnomaly);
        Assert.Contains(evil.Hits, h => h.Rule == SuspectRules.PePacked);
    }

    [Fact]
    public void Scenario_files_name_real_rules()
    {
        var dir = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(dir, "SystemResourceViewer.slnx")))
        {
            dir = Path.GetDirectoryName(dir)!;
        }

        var files = Directory.GetFiles(Path.Combine(dir, "eval", "scenarios"), "*.json");
        Assert.NotEmpty(files);
        var ids = SuspectRules.All.Select(r => r.Id).ToHashSet();
        foreach (var f in files)
        {
            var sc = Scenario.Load(f);
            Assert.False(string.IsNullOrEmpty(sc.Name));
            Assert.NotEmpty(sc.Expect);
            Assert.All(sc.Expect.SelectMany(e => e.Rules), r => Assert.Contains(r, ids));
            Assert.All(sc.Expect, e => Assert.True(e.MinLevel is null or "hint" or "suspect" or "high", e.MinLevel));
        }

        var ci = Scenario.Load(Path.Combine(dir, "eval", "scenarios", "ci-harmless.json"));
        Assert.Contains(ci.Expect, e => e.Match.Contains('\u202E') && e.Rules.Contains(SuspectRules.MasqRtlo));
        Assert.Contains(ci.Expect, e => e.Optional && e.Rules.Contains(SuspectRules.PersistDefenderExclusion));
    }

    [Fact]
    public void Evaluation_ignores_the_users_whitelist()
    {
        var s = new Suspect("file:C:\\Users\\Public\\srvci.exe", "file", "srvci.exe", @"C:\Users\Public\srvci.exe", 0, SuspectLevel.None,
            [new RuleHit(SuspectRules.MasqSysprocPath, 60, true, []), new RuleHit(SuspectRules.LocPersistUserWritable, 30, true, [])], [], [], null, null, null, "sha256");
        var r = Evaluator.Run(new Scenario("w", null, "srvci", [new Expectation("*srvci.exe*", [SuspectRules.MasqSysprocPath], "high")]), [s], "t", "now", 1);
        Assert.True(r.AllHit);
        Assert.Equal(90, r.Items.Single().Score);
        Assert.True(r.Items.Single().Whitelisted);
    }

    [Fact]
    public async Task Capacity_report_measures_days_and_own_overhead()
    {
        await Seed();
        var report = CapacityReport.Build(_dir);
        var day = report.Days.Single(d => d.Day == DateOnly.FromDateTime(_t0.AddMinutes(5)));
        Assert.True(day.EventsBytes > 0);
        Assert.Equal(2, day.Minutes);
        Assert.Equal(0.4, day.SelfCpuAvg!.Value, 3);
        Assert.Equal(80_000_000, day.SelfMemoryMax);
        Assert.True(report.TotalBytes >= day.EventsBytes);
        Assert.Contains("还没有采集满 20 小时", report.Markdown(), StringComparison.Ordinal);
        SqliteConnection.ClearAllPools();
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(_root, true);
        }
        catch (IOException)
        {
        }
    }
}
