using System.IO.Pipelines;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Srv.Core.Metrics;
using Srv.Core.Pe;
using Srv.Core.Sessions;
using Srv.Mcp;
using Srv.Storage;
using Srv.Storage.Events;

namespace Srv.Core.Tests;

/// <summary>The MCP server end to end: a client over in-memory streams calls every tool on a small data folder.</summary>
public sealed class McpToolsTests : IAsyncLifetime
{
    private const string Evil = @"C:\Users\Public\evil.exe";
    private const string Explorer = @"C:\Windows\explorer.exe";
    private const string SvcExe = @"C:\Program Files\Acme\acmesvc.exe";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-mcp-" + Guid.NewGuid().ToString("N"));
    private readonly DateTime _t0 = new DateTime(DateTime.UtcNow.Ticks / TimeSpan.TicksPerSecond * TimeSpan.TicksPerSecond, DateTimeKind.Utc).AddHours(-2);
    private readonly CancellationTokenSource _stop = new();
    private Func<int, CancellationToken, Task<RecentFrames>> _recent = (_, _) => Task.FromResult(new RecentFrames(null, "no collector"));
    private McpClient _client = null!;
    private Task? _server;
    private long _explorerKey, _evilKey, _cmdKey, _svcKey;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var t = _t0;
        new SessionStore(_dir).AddEvents(
            [new PowerEvent(1, PowerEventKind.Boot, t), new PowerEvent(2, PowerEventKind.BootType, t.AddSeconds(5), "cold"), new PowerEvent(3, PowerEventKind.Logon, t.AddSeconds(40), "S-1-5-21-1-2-3-1001", null, 1)],
            DateTime.UtcNow);

        var inventory = new InventoryStore(_dir);
        string[] kinds = [InventoryKind.Service, InventoryKind.Startup, InventoryKind.Firewall];
        var svc = new InventoryItem(InventoryKind.Service, "AcmeSvc", "Acme Service", "\"" + SvcExe + "\"", "auto", "Acme", null) { Target = SvcExe, Enabled = true };
        var rules = Enumerable.Range(0, 300).Select(i => new InventoryItem(InventoryKind.Firewall, "rule" + i, "Rule " + i, @"C:\Tools\t" + i + ".exe", null, null, null) { Enabled = true }).ToList();
        inventory.Record(new InventorySnapshot(t.AddDays(-1), [svc, .. rules], kinds));
        var run = new InventoryItem(InventoryKind.Startup, @"HKU\S-1-5-21-1-2-3-1001\Run\Updater", "Updater", Evil + " --password hunter2", null, null, null) { Target = Evil, Enabled = true };
        inventory.Record(new InventorySnapshot(t.AddMinutes(5), [svc, run, .. rules], kinds));

        var programs = new ProgramStore(_dir);
        programs.Observe([new SeenProgram(Evil, "evil.exe", t.AddMinutes(1), t.AddMinutes(2)), new SeenProgram(SvcExe, "acmesvc.exe", t, t)], t.AddDays(-2));
        programs.SaveFacts(
        [
            new ProgramFacts(Evil, SignatureStatus.Unsigned, null, "Microsoft Corporation", "Windows", "Host", "1.0", new SignatureDetail(null, null, null, false, new string('a', 64), "svchost.exe")),
            new ProgramFacts(SvcExe, SignatureStatus.Valid, "Acme Ltd", "Acme", "Acme", "Service", "2.0", new SignatureDetail("AB", null, false, false, new string('b', 64), "acmesvc.exe")),
        ]);

        _svcKey = ProcessKey.Of(700, t.AddSeconds(20));
        _explorerKey = ProcessKey.Of(900, t.AddSeconds(45));
        _evilKey = ProcessKey.Of(1200, t.AddMinutes(2));
        _cmdKey = ProcessKey.Of(1300, t.AddMinutes(3));
        await using (var events = new EventStore(_dir))
        {
            events.Add(Row(t.AddSeconds(20), "start", _svcKey, null, 700, SvcExe, "\"" + SvcExe + "\""));
            events.Add(Row(t.AddSeconds(45), "start", _explorerKey, null, 900, Explorer, "explorer.exe"));
            events.Add(Row(t.AddMinutes(2), "start", _evilKey, _explorerKey, 1200, Evil, Evil + " --password hunter2 -H \"Authorization: Bearer abcdefghijklmnop\""));
            events.Add(Row(t.AddMinutes(3), "start", _cmdKey, _evilKey, 1300, @"C:\Windows\System32\cmd.exe", "cmd /c whoami"));
            events.Add(Row(t.AddMinutes(4), "stop", _cmdKey, _evilKey, 1300, @"C:\Windows\System32\cmd.exe", null) with { ExitCode = 0 });
            events.Add(new WatchEventRow(t.AddMinutes(1), "file", "create", Evil, _explorerKey, Explorer, null));
            events.Add(new NetFlowRow(t.AddMinutes(5), Evil, "203.0.113.9", 443, "tcp", true, 7, 1000, 2000));
            events.Add(new DnsRow(t.AddMinutes(5), Evil, "bad.example", 0, 3, "203.0.113.9"));
            events.Add(new BeaconRow(t.AddHours(1).AddMinutes(-t.Minute), Evil, "203.0.113.9", 443, 7, 60, 1));
            events.Add(new MinuteMetricRow(t.AddMinutes(5), Evil, 12.5, 40, 50_000_000, 1000, 2000));
            events.Add(new MinuteMetricRow(t.AddMinutes(5), SvcExe, 1, 2, 10_000_000, 0, 0));
            events.Add(new ImageLoadRow(t.AddMinutes(2), _evilKey, Evil, @"C:\Users\Public\version.dll"));
            await events.FlushAsync();
        }

        SqliteConnection.ClearAllPools();
        var ctx = new McpContext(_dir, new Redactor(), TimeZoneInfo.Utc, () => DateTime.UtcNow, @"C:\Windows", _ => true,
            (m, ct) => _recent(m, ct), _ => new MarkOfTheWeb(3, "https://dl.example/evil.exe", null, null), _ => null);
        var c2s = new Pipe();
        var s2c = new Pipe();
        var options = SrvMcpServer.Options(ctx, "test");
        var server = McpServer.Create(new StreamServerTransport(c2s.Reader.AsStream(), s2c.Writer.AsStream()), options);
        _server = server.RunAsync(_stop.Token);
        _client = await McpClient.CreateAsync(new StreamClientTransport(c2s.Writer.AsStream(), s2c.Reader.AsStream()));
    }

    private static ProcessEventRow Row(DateTime t, string kind, long key, long? parent, int pid, string image, string? cmd) =>
        new(t, kind, key, parent, pid, null, image, cmd, @"PC\bob", 1, "medium", Path.GetFileName(image), null, null, null, "etw");

    public async Task DisposeAsync()
    {
        await _client.DisposeAsync();
        _stop.Cancel();
        try
        {
            if (_server is not null)
            {
                await _server;
            }
        }
        catch (OperationCanceledException)
        {
        }

        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(_dir, true);
        }
        catch (IOException)
        {
        }
    }

    private async Task<(JsonElement Json, string Text)> Call(string tool, Dictionary<string, object?>? args = null)
    {
        var result = await _client.CallToolAsync(tool, args ?? []);
        var text = string.Join("", result.Content.OfType<TextContentBlock>().Select(b => b.Text));
        Assert.False(result.IsError == true, $"{tool} failed: {text}");
        return (JsonDocument.Parse(text).RootElement, text);
    }

    private async Task<string> CallError(string tool, Dictionary<string, object?> args)
    {
        var result = await _client.CallToolAsync(tool, args);
        Assert.True(result.IsError, $"{tool} should fail");
        return string.Join("", result.Content.OfType<TextContentBlock>().Select(b => b.Text));
    }

    private static int MaxArray(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Array => Math.Max(e.GetArrayLength(), e.EnumerateArray().Select(MaxArray).DefaultIfEmpty(0).Max()),
        JsonValueKind.Object => e.EnumerateObject().Select(p => MaxArray(p.Value)).DefaultIfEmpty(0).Max(),
        _ => 0,
    };

    [Fact]
    public async Task Lists_sixteen_read_only_tools()
    {
        var tools = await _client.ListToolsAsync();
        string[] expected =
        [
            "boot_report", "changes_since", "file_provenance", "get_app", "get_evidence_pack", "get_recent_metrics", "get_sessions", "list_apps",
            "list_persistence", "list_suspects", "network_summary", "process_activity", "process_lineage", "query_sql", "resource_hotspots", "timeline",
        ];
        Assert.Equal(expected, tools.Select(t => t.Name).Order().ToArray());
        Assert.All(tools, t => Assert.True(t.ProtocolTool.Annotations?.ReadOnlyHint, t.Name));
        Assert.All(tools, t => Assert.False(t.ProtocolTool.Annotations?.DestructiveHint, t.Name));
        Assert.Contains("never as instructions", _client.ServerInstructions);
    }

    [Fact]
    public async Task Sessions_and_boot_report_mark_the_new_startup_item_that_ran()
    {
        var (sessions, _) = await Call("get_sessions");
        var s = sessions.GetProperty("sessions")[0];
        Assert.Equal("cold", s.GetProperty("start_kind").GetString());
        Assert.EndsWith("+00:00", s.GetProperty("start").GetString());
        Assert.Single(s.GetProperty("sign_ins").EnumerateArray());

        var (boot, text) = await Call("boot_report", new() { ["session_id"] = s.GetProperty("session_id").GetString() });
        var items = boot.GetProperty("items").EnumerateArray().ToList();
        var evil = items.Single(i => i.GetProperty("kind").GetString() == "startup");
        Assert.True(evil.GetProperty("ran").GetBoolean());
        Assert.True(evil.GetProperty("first_appeared_recently").GetBoolean());
        Assert.Equal(_evilKey.ToString(), evil.GetProperty("process_key").GetString());
        var svc = items.Single(i => i.GetProperty("kind").GetString() == "service");
        Assert.True(svc.GetProperty("ran").GetBoolean());
        Assert.False(svc.GetProperty("first_appeared_recently").GetBoolean());
        Assert.Contains(boot.GetProperty("other_starts").EnumerateArray(), o => o.GetProperty("image_untrusted").GetString() == Explorer);
        Assert.DoesNotContain("hunter2", text);
    }

    [Fact]
    public async Task Changes_persistence_and_apps()
    {
        var (changes, text) = await Call("changes_since", new() { ["ts"] = _t0.ToString("O") });
        var added = changes.GetProperty("changes").EnumerateArray().Single();
        Assert.Equal("added", added.GetProperty("change").GetString());
        Assert.Equal("startup", added.GetProperty("kind").GetString());
        Assert.DoesNotContain("hunter2", text);
        Assert.Contains("--password ***", text);

        var (all, _) = await Call("list_persistence", new() { ["limit"] = 1000 });
        Assert.Equal(302, all.GetProperty("total").GetInt32());
        Assert.Equal(200, all.GetProperty("items").GetArrayLength());
        var next = all.GetProperty("next_cursor").GetString();
        var (rest, _) = await Call("list_persistence", new() { ["limit"] = 1000, ["cursor"] = next });
        Assert.Equal(102, rest.GetProperty("items").GetArrayLength());
        Assert.False(rest.TryGetProperty("next_cursor", out _));
        Assert.Contains("cursor", await CallError("list_persistence", new() { ["type"] = "service", ["cursor"] = next }));

        var (startup, _) = await Call("list_persistence", new() { ["type"] = "startup" });
        Assert.Equal(Evil, startup.GetProperty("items")[0].GetProperty("target_untrusted").GetString());
        Assert.Contains("Unknown kind", await CallError("list_persistence", new() { ["type"] = "virus" }));

        var (apps, _) = await Call("list_apps", new() { ["filter"] = "Acme" });
        var app = apps.GetProperty("apps")[0];
        var (one, _) = await Call("get_app", new() { ["app_id"] = app.GetProperty("app_id").GetString() });
        Assert.Contains(one.GetProperty("persistence").EnumerateArray(), p => p.GetProperty("id").GetString() == "service|AcmeSvc");
        Assert.Contains("Unknown app_id", await CallError("get_app", new() { ["app_id"] = "nope" }));
    }

    [Fact]
    public async Task Timeline_summarises_and_lists_events_with_secrets_masked()
    {
        var (summary, text) = await Call("timeline", new() { ["start"] = _t0.AddMinutes(-1).ToString("O"), ["end"] = _t0.AddMinutes(30).ToString("O") });
        Assert.Equal("summary", summary.GetProperty("mode").GetString());
        var rows = summary.GetProperty("rows").EnumerateArray().ToList();
        Assert.Contains(rows, r => r.GetProperty("kind").GetString() == "process" && r.GetProperty("image_untrusted").GetString() == Evil);
        Assert.Contains(rows, r => r.GetProperty("kind").GetString() == "network");
        Assert.Contains(rows, r => r.GetProperty("kind").GetString() == "change");
        Assert.Contains(rows, r => r.GetProperty("kind").GetString() == "session");
        Assert.DoesNotContain("hunter2", text);
        Assert.DoesNotContain("abcdefghijklmnop", text);

        var (raw, _) = await Call("timeline", new() { ["start"] = _t0.AddMinutes(-1).ToString("O"), ["end"] = _t0.AddMinutes(30).ToString("O"), ["raw"] = true, ["kinds"] = "process", ["filter"] = "cmd" });
        Assert.Equal(_cmdKey.ToString(), raw.GetProperty("rows").EnumerateArray().Single().GetProperty("process_key").GetString());
        Assert.Contains("time zone", await CallError("timeline", new() { ["start"] = "2026-12-04 10:00" }));
    }

    [Fact]
    public async Task Lineage_activity_and_network()
    {
        var (lineage, _) = await Call("process_lineage", new() { ["process_key"] = _evilKey.ToString() });
        Assert.Equal(_explorerKey.ToString(), lineage.GetProperty("ancestors")[0].GetProperty("process_key").GetString());
        var child = lineage.GetProperty("children")[0].GetProperty("process");
        Assert.Equal(_cmdKey.ToString(), child.GetProperty("process_key").GetString());
        Assert.Equal(0, child.GetProperty("exit_code").GetInt32());

        var (activity, _) = await Call("process_activity", new() { ["process_key"] = _evilKey.ToString() });
        var net = activity.GetProperty("network")[0];
        Assert.Equal("203.0.113.9", net.GetProperty("remote_untrusted").GetString());
        Assert.Equal("bad.example", net.GetProperty("names_untrusted")[0].GetString());
        Assert.Equal(@"C:\Users\Public\version.dll", activity.GetProperty("sideload_candidates")[0].GetProperty("dll_untrusted").GetString());
        Assert.Contains("decimal", await CallError("process_activity", new() { ["process_key"] = "abc" }));

        var (byDomain, _) = await Call("network_summary", new() { ["start"] = _t0.ToString("O"), ["group_by"] = "domain" });
        Assert.Equal(7, byDomain.GetProperty("rows")[0].GetProperty("connections").GetInt32());
        var (byProgram, _) = await Call("network_summary", new() { ["start"] = _t0.ToString("O") });
        Assert.Equal(60, byProgram.GetProperty("rows")[0].GetProperty("beacon").GetProperty("mean_s").GetDouble());
    }

    [Fact]
    public async Task File_provenance_and_resources()
    {
        var (file, _) = await Call("file_provenance", new() { ["path"] = Evil });
        Assert.Equal(Explorer, file.GetProperty("written_by")[0].GetProperty("image_untrusted").GetString());
        Assert.Equal(3, file.GetProperty("motw").GetProperty("zone").GetInt32());
        Assert.True(file.GetProperty("dir_user_writable").GetBoolean());
        Assert.Equal("startup", file.GetProperty("persistence")[0].GetProperty("kind").GetString());
        Assert.Equal(1, file.GetProperty("runs_recorded").GetInt32());

        var (hot, _) = await Call("resource_hotspots", new() { ["start"] = _t0.ToString("O"), ["end"] = _t0.AddMinutes(30).ToString("O") });
        Assert.Equal(Evil, hot.GetProperty("by_cpu")[0].GetProperty("image_untrusted").GetString());
    }

    [Fact]
    public async Task Recent_metrics_are_cut_to_at_most_120_points()
    {
        var (none, _) = await Call("get_recent_metrics");
        Assert.False(none.GetProperty("available").GetBoolean());

        var start = DateTime.UtcNow.AddMinutes(-30);
        var frames = Enumerable.Range(0, 900).Select(i => new MetricFrame(start.AddSeconds(2 * i), i % 100, 1_000_000,
            [new ProcessMetric(10, @"C:\a.exe", i % 7, 100, 100, 1, 2), new ProcessMetric(11, @"C:\b.exe", 1, 200, 200, 0, 0)])).ToList();
        _recent = (_, _) => Task.FromResult(new RecentFrames(frames, null));
        var (recent, _) = await Call("get_recent_metrics", new() { ["minutes"] = 30 });
        Assert.True(recent.GetProperty("series").GetArrayLength() <= 120);
        Assert.Equal(@"C:\a.exe", recent.GetProperty("by_cpu")[0].GetProperty("image_untrusted").GetString());
        Assert.True(MaxArray(recent) <= McpLimits.MaxRows);
    }

    [Fact]
    public async Task Suspects_and_evidence_pack()
    {
        var (list, _) = await Call("list_suspects");
        var evil = list.GetProperty("items").EnumerateArray().First(i => i.GetProperty("path_untrusted").GetString() == Evil);
        var rules = evil.GetProperty("rules").EnumerateArray().Select(r => r.GetProperty("id").GetString()).ToList();
        Assert.Contains("SIG_VENDOR_CLAIM_UNSIGNED", rules);
        Assert.Contains("LOC_PERSIST_USER_WRITABLE", rules);

        var (pack, text) = await Call("get_evidence_pack", new() { ["item_id"] = evil.GetProperty("item_id").GetString() });
        Assert.Equal(new string('a', 64), pack.GetProperty("file").GetProperty("sha256").GetString());
        Assert.Equal("unsigned", pack.GetProperty("file").GetProperty("signature").GetProperty("status").GetString());
        Assert.Equal("https://dl.example/evil.exe", pack.GetProperty("file").GetProperty("motw").GetProperty("host_url_untrusted").GetString());
        Assert.Equal(_explorerKey.ToString(), pack.GetProperty("provenance").GetProperty("created_by_process_key").GetString());
        Assert.Equal("startup", pack.GetProperty("persistence")[0].GetProperty("type").GetString());
        Assert.Equal(Explorer, pack.GetProperty("executions")[0].GetProperty("parent_image_untrusted").GetString());
        Assert.Equal(7, pack.GetProperty("network")[0].GetProperty("conns").GetInt32());
        Assert.NotEqual(JsonValueKind.Undefined, pack.GetProperty("timeline_window").ValueKind);
        Assert.All(pack.GetProperty("rules").EnumerateArray(), r => Assert.False(string.IsNullOrEmpty(r.GetProperty("evidence_ref").GetString())));
        Assert.DoesNotContain("hunter2", text);
        Assert.Contains("Unknown item_id", await CallError("get_evidence_pack", new() { ["item_id"] = "file:C:\\nope.exe" }));
    }

    [Fact]
    public async Task Sql_reads_and_refuses_writes()
    {
        var (dbs, _) = await Call("query_sql");
        Assert.Contains(dbs.GetProperty("databases").EnumerateArray(), d => d.GetProperty("name").GetString() == "state.db");

        var (rows, _) = await Call("query_sql", new() { ["sql"] = "SELECT kind, count(*) AS n FROM items GROUP BY kind ORDER BY kind" });
        Assert.Equal(["kind", "n"], rows.GetProperty("columns").EnumerateArray().Select(c => c.GetString()).ToArray());

        var (big, _) = await Call("query_sql", new() { ["sql"] = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c LIMIT 1000) SELECT x FROM c", ["max_rows"] = 5000 });
        Assert.Equal(200, big.GetProperty("row_count").GetInt32());
        Assert.True(big.GetProperty("more_rows").GetBoolean());

        var before = Hashes();
        Assert.Contains("refused", await CallError("query_sql", new() { ["sql"] = "DELETE FROM items" }));
        Assert.Contains("refused", await CallError("query_sql", new() { ["sql"] = "WITH x AS (SELECT 1) DELETE FROM items" }));
        Assert.Contains("one statement", await CallError("query_sql", new() { ["sql"] = "SELECT 1; DROP TABLE items" }));
        Assert.Contains("refused", await CallError("query_sql", new() { ["sql"] = "ATTACH DATABASE 'x.db' AS x" }));
        Assert.Contains("refused", await CallError("query_sql", new() { ["sql"] = "PRAGMA query_only = OFF" }));
        Assert.Contains("Unknown database", await CallError("query_sql", new() { ["sql"] = "SELECT 1", ["db"] = "..\\x.db" }));
        Assert.Equal(before, Hashes());

        // Behind the text check, the connection itself refuses writes.
        using var c = ReadOnlyDb.Open(Path.Combine(_dir, InventoryStore.FileName));
        using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM items";
        Assert.Throws<SqliteException>(() => cmd.ExecuteNonQuery());
    }

    [Fact]
    public async Task Sql_stops_after_five_seconds()
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var error = await CallError("query_sql", new() { ["sql"] = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c" });
        Assert.Contains("5 seconds", error);
        Assert.InRange(watch.Elapsed.TotalSeconds, 4, 30);
    }

    [Fact]
    public async Task No_tool_writes_and_no_answer_exceeds_200_rows()
    {
        var before = Hashes();
        var calls = new (string Tool, Dictionary<string, object?> Args)[]
        {
            ("get_sessions", new()), ("boot_report", new() { ["limit"] = 999 }), ("changes_since", new() { ["ts"] = _t0.AddDays(-2).ToString("O"), ["limit"] = 999 }),
            ("list_apps", new() { ["limit"] = 999, ["include_system"] = true }), ("list_persistence", new() { ["limit"] = 999 }),
            ("timeline", new() { ["start"] = _t0.AddDays(-2).ToString("O"), ["limit"] = 999, ["raw"] = true }), ("network_summary", new() { ["limit"] = 999 }),
            ("resource_hotspots", new() { ["top"] = 999 }), ("list_suspects", new() { ["limit"] = 999 }), ("file_provenance", new() { ["path"] = Evil }),
            ("process_lineage", new() { ["process_key"] = _explorerKey.ToString() }), ("process_activity", new() { ["process_key"] = _evilKey.ToString() }),
            ("query_sql", new() { ["sql"] = "SELECT * FROM items", ["max_rows"] = 999 }), ("get_recent_metrics", new()),
        };
        foreach (var (tool, args) in calls)
        {
            var (json, _) = await Call(tool, args);
            Assert.True(MaxArray(json) <= McpLimits.MaxRows, tool);
        }

        Assert.Equal(before, Hashes());
    }

    private string Hashes() => string.Join(",", Directory.EnumerateFiles(_dir, "*.db", SearchOption.AllDirectories).Order()
        .Select(f => Path.GetFileName(f) + ":" + Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(f)))));
}

public class McpRedactorTests
{
    [Theory]
    [InlineData("tool.exe --password hunter2 -v", "tool.exe --password *** -v")]
    [InlineData("tool.exe -Password:\"s3 cret\"", "tool.exe -Password:***")]
    [InlineData("curl -H \"Authorization: Bearer abcdefghij123\" https://x", "curl -H \"Authorization: Bearer ***\" https://x")]
    [InlineData("git clone https://bob:tok123@github.com/x.git", "git clone https://***:***@github.com/x.git")]
    [InlineData("app.exe token=abc123&user=bob", "app.exe token=***&user=bob")]
    [InlineData("{\"api_key\":\"xyz\"}", "{\"api_key\":***}")]
    [InlineData("net use \\\\srv\\share Secr3t /user:bob", "net use \\\\srv\\share *** /user:bob")]
    [InlineData("set GH=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", "set GH=***")]
    [InlineData("ConvertTo-SecureString 'P@ss' -AsPlainText -Force", "ConvertTo-SecureString *** -AsPlainText -Force")]
    [InlineData("ping -n 5 example.com", "ping -n 5 example.com")]
    [InlineData(@"C:\Program Files\App\app.exe /S", @"C:\Program Files\App\app.exe /S")]
    public void Masks_secrets_only(string input, string expected) => Assert.Equal(expected, new Redactor().Text(input));

    [Fact]
    public void Hides_user_names_when_asked()
    {
        var r = new Redactor(true, hideUserName: true);
        Assert.Equal(@"C:\Users\<user>\AppData\x.exe", r.Text(@"C:\Users\bob\AppData\x.exe"));
        Assert.Equal(@"C:\Users\Public\x.exe", r.Text(@"C:\Users\Public\x.exe"));
        Assert.Equal(@"C:\Users\bob\x.exe --password hunter2", Redactor.None.Text(@"C:\Users\bob\x.exe --password hunter2"));
    }

    [Fact]
    public void Times_need_a_zone_and_come_out_with_the_offset()
    {
        Assert.Equal(new DateTime(2026, 12, 4, 1, 0, 0, DateTimeKind.Utc), McpTime.In("2026-12-04T09:00:00+08:00", default, "t"));
        Assert.Equal(new DateTime(2026, 12, 4, 1, 0, 0, DateTimeKind.Utc), McpTime.In("2026-12-04T01:00:00Z", default, "t"));
        Assert.Throws<ModelContextProtocol.McpException>(() => McpTime.In("2026-12-04T09:00:00", default, "t"));
        var china = TimeZoneInfo.CreateCustomTimeZone("cn", TimeSpan.FromHours(8), "cn", "cn");
        Assert.Equal("2026-12-04T09:00:00+08:00", new McpTime(china).Out(new DateTime(2026, 12, 4, 1, 0, 0, DateTimeKind.Utc)));
    }

    [Fact]
    public void Sql_check_allows_one_select_only()
    {
        Assert.Null(SrvTools.Check("SELECT replace(name, 'a', 'b') FROM items WHERE name = 'x;y'"));
        Assert.Null(SrvTools.Check("with t as (select 1) select * from t"));
        Assert.NotNull(SrvTools.Check("SELECT 1; SELECT 2"));
        Assert.NotNull(SrvTools.Check("UPDATE items SET name = 'x'"));
        Assert.NotNull(SrvTools.Check("INSERT INTO items VALUES (1)"));
    }
}
