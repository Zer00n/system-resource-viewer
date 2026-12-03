using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Srv.Storage;
using Srv.Web;

namespace Srv.Core.Tests;

public sealed class InventoryTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 3, 14, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-inv-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static InventoryItem Sw(string key, string name, string version, DateTime? date = null) =>
        new(InventoryKind.Software, key, name, @"C:\Program Files\" + name, "版本 " + version, "Acme", date);

    private static InventoryItem Svc(string key, string start) =>
        new(InventoryKind.Service, key, key, @"C:\Windows\System32\svchost.exe -k netsvcs", start, null, null);

    private static InventorySnapshot Snap(DateTime t, IEnumerable<string> kinds, params InventoryItem[] items) => new(t, items, kinds.ToList());

    private static readonly string[] Both = [InventoryKind.Software, InventoryKind.Service];

    [Fact]
    public void Diff_finds_added_removed_and_changed()
    {
        var before = new[] { Sw("a", "A", "1"), Sw("b", "B", "1"), Svc("s", "自动") };
        var after = Snap(T0, Both, Sw("a", "A", "2"), Sw("c", "C", "1"), Svc("S", "自动"));

        var changes = InventoryDiff.Compare(before, Both, after);

        Assert.Equal(3, changes.Count);
        Assert.Contains(changes, c => c.Change == InventoryDiff.Changed && c.Item.Key == "a" && c.OldDetail == "版本 1");
        Assert.Contains(changes, c => c.Change == InventoryDiff.Added && c.Item.Key == "c");
        Assert.Contains(changes, c => c.Change == InventoryDiff.Removed && c.Item.Key == "b");
    }

    [Fact]
    public void Diff_ignores_kinds_not_read_both_times()
    {
        var before = new[] { Sw("a", "A", "1"), Svc("s", "自动") };

        // Services not read this time (e.g. no rights): they must not show up as removed.
        Assert.Empty(InventoryDiff.Compare(before, Both, Snap(T0, [InventoryKind.Software], Sw("a", "A", "1"))));

        // Tasks read for the first time: that is a starting point, not 200 additions.
        var withTask = Snap(T0, [.. Both, InventoryKind.Task], Sw("a", "A", "1"), Svc("s", "自动"),
            new InventoryItem(InventoryKind.Task, @"\T", "T", null, "已启用", null, null));
        Assert.Empty(InventoryDiff.Compare(before, Both, withTask));
    }

    [Fact]
    public void Store_takes_a_baseline_then_logs_changes()
    {
        var store = new InventoryStore(_dir);
        var first = store.Record(Snap(T0, Both, Sw("a", "A", "1", T0.AddDays(-30)), Svc("s", "手动")));
        Assert.Empty(first.Changes);
        Assert.Equal(Both.Order(), first.BaselineKinds);

        var second = store.Record(Snap(T0.AddMinutes(30), Both, Sw("a", "A", "1", T0.AddDays(-30)), Sw("n", "New", "3", T0.Date), Svc("s", "自动")));
        Assert.Equal(2, second.Changes.Count);
        Assert.Empty(second.BaselineKinds);

        var third = store.Record(Snap(T0.AddMinutes(60), Both, Sw("a", "A", "1", T0.AddDays(-30)), Svc("s", "自动")));
        Assert.Equal(InventoryDiff.Removed, Assert.Single(third.Changes).Change);

        var log = store.Changes(T0, T0.AddHours(2));
        Assert.Equal(3, log.Count);
        Assert.Equal(["added n", "changed s", "removed n"], log.Select(c => $"{c.Change} {c.Item.Key}").Order().ToList());
        var changed = log.Single(c => c.Change == InventoryDiff.Changed);
        Assert.Equal("手动", changed.OldDetail);
        Assert.Equal("自动", changed.Item.Detail);
        Assert.Empty(store.Changes(T0.AddHours(2), T0.AddHours(3)));

        var kinds = store.Kinds();
        Assert.Equal([InventoryKind.Software, InventoryKind.Service], kinds.Select(k => k.Kind));
        Assert.Equal(1, kinds[0].Count);
        Assert.Equal(T0, kinds[0].FirstScanUtc);
        Assert.Equal(T0.AddMinutes(60), kinds[0].LastScanUtc);

        var dated = store.DatedBetween(T0.AddDays(-31), T0.AddDays(-29));
        Assert.Equal("A", Assert.Single(dated).Name);
    }

    [Fact]
    public void Store_without_a_file_is_empty()
    {
        var store = new InventoryStore(Path.Combine(_dir, "none"));
        Assert.Empty(store.Changes(T0, T0.AddDays(1)));
        Assert.Empty(store.Kinds());
        Assert.Empty(store.DatedBetween(T0, T0.AddDays(1)));
        Assert.False(Directory.Exists(Path.Combine(_dir, "none")));
    }

    [Fact]
    public void Parses_a_scheduled_task()
    {
        const string xml = """
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo><Date>2026-12-01T09:30:00</Date><Author>Acme Corp</Author></RegistrationInfo>
              <Settings><Enabled>false</Enabled></Settings>
              <Actions Context="Author">
                <Exec><Command>"C:\Program Files\Acme\updater.exe"</Command><Arguments>/silent</Arguments></Exec>
                <ComHandler><ClassId>{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}</ClassId></ComHandler>
              </Actions>
            </Task>
            """;
        var t = InventoryParsing.Task(@"\Acme\Update", xml.Replace("UTF-16", "UTF-8"), null);
        Assert.NotNull(t);
        Assert.Equal(@"Acme\Update", t!.Name);
        Assert.Equal("\"C:\\Program Files\\Acme\\updater.exe\" /silent ; COM {0F87369F-A4E5-4CFC-BD3E-73E6154572DD}", t.Path);
        Assert.Equal("已禁用", t.Detail);
        Assert.Equal("Acme Corp", t.Publisher);
        Assert.Equal(new DateTime(2026, 12, 1, 9, 30, 0, DateTimeKind.Local).ToUniversalTime(), t.DateUtc);

        Assert.Null(InventoryParsing.Task(@"\x", "<not xml", null));
        var created = T0;
        Assert.Equal(created, InventoryParsing.Task(@"\x", "<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><RegistrationInfo><Author>$(@%SystemRoot%\\x.dll,-1)</Author></RegistrationInfo></Task>", created)!.DateUtc);
    }

    [Theory]
    [InlineData("20261203", true)]
    [InlineData(" 20261203 ", true)]
    [InlineData("2026-12-03", false)]
    [InlineData(null, false)]
    public void Install_date(string? value, bool ok) => Assert.Equal(ok, InventoryParsing.InstallDate(value) is not null);

    [Fact]
    public void Sysmon_reverse_lookups_are_not_counted_as_dns_queries()
    {
        var w = new SysmonWindow();
        w.AddDnsQuery(new SysmonDnsQuery(T0, @"C:\Windows\Sysmon.exe", "16.129.63.168.in-addr.arpa", 0, []));
        w.AddDnsQuery(new SysmonDnsQuery(T0, @"C:\Windows\System32\svchost.exe", "github.com", 0, ["140.82.112.3"]));
        var s = w.Flush();
        Assert.Equal("github.com", Assert.Single(s.DnsQueries).QueryName);
        Assert.Equal(1, s.CountsByEventId[22]);
    }

    [Fact]
    public void Prompt_lists_system_changes()
    {
        var change = new InventoryChange(T0, InventoryDiff.Changed, Svc("wuauserv", "自动"), "禁用", Svc("wuauserv", "自动").Path);
        var added = new InventoryChange(T0, InventoryDiff.Added,
            new InventoryItem(InventoryKind.Startup, "HKCU\\Run\\x", "x", @"C:\Users\bob\AppData\Roaming\x\x.exe", "HKCU\\…\\Run", null, null), null, null);
        var empty = new AwayReportBuilder(_dir).Summarize(T0, T0.AddHours(1));
        var text = LlmPrompt.Build(empty, [], [], t => t, systemChanges: [change, added]);

        Assert.Contains("变更服务：wuauserv", text);
        Assert.Contains("禁用 → 自动", text);
        Assert.Contains(@"新增启动项：x，%USERPROFILE%\AppData\Roaming\x\x.exe", text);
        Assert.DoesNotContain("bob", text);
    }

    private sealed class FakeInventory : IInventorySource
    {
        public List<InventoryItem> Items { get; } = [Sw("a", "A", "1")];

        public DateTime Now { get; set; } = T0;

        public Task<InventorySnapshot> ReadAsync(CancellationToken ct) =>
            Task.FromResult(new InventorySnapshot(Now, Items.ToList(), [InventoryKind.Software]));
    }

    [Fact]
    public async Task Api_scans_and_lists_changes()
    {
        var fake = new FakeInventory();
        Directory.CreateDirectory(Path.Combine(_dir, "www"));
        await using var app = WebServer.Build(new WebOptions(_dir, 0, "test-token-0123456789", Path.Combine(_dir, "www"), Inventory: fake), b => b.WebHost.UseTestServer());
        await app.StartAsync();
        var client = app.GetTestClient();
        client.BaseAddress = new Uri("http://127.0.0.1/");
        client.DefaultRequestHeaders.Add(WebServer.HeaderName, "test-token-0123456789");

        var first = await client.PostAsync("/api/inventory/scan", null);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Contains("\"baselineKinds\":[\"software\"]", await first.Content.ReadAsStringAsync());

        fake.Items.Add(Sw("new", "New App", "2"));
        fake.Now = T0.AddMinutes(30);
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/api/inventory/scan", null)).StatusCode);

        using var json = JsonDocument.Parse(await client.GetStringAsync("/api/inventory?from=2026-12-03T13:00:00Z&to=2026-12-03T15:00:00Z"));
        var change = Assert.Single(json.RootElement.GetProperty("changes").EnumerateArray());
        Assert.Equal("added", change.GetProperty("change").GetString());
        Assert.Equal("New App", change.GetProperty("item").GetProperty("name").GetString());
        Assert.Equal(2, json.RootElement.GetProperty("kinds")[0].GetProperty("count").GetInt32());
        Assert.True(json.RootElement.GetProperty("status").GetProperty("available").GetBoolean());
    }

    [Fact]
    public async Task Scan_without_a_source_is_refused()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "www"));
        await using var app = WebServer.Build(new WebOptions(_dir, 0, "test-token-0123456789", Path.Combine(_dir, "www")), b => b.WebHost.UseTestServer());
        await app.StartAsync();
        var client = app.GetTestClient();
        client.BaseAddress = new Uri("http://127.0.0.1/");
        client.DefaultRequestHeaders.Add(WebServer.HeaderName, "test-token-0123456789");
        Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsync("/api/inventory/scan", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/inventory?from=2026-12-03T13:00:00Z&to=2026-12-03T15:00:00Z")).StatusCode);
    }
}
