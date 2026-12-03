using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Srv.Storage;
using Srv.Web;

namespace Srv.Core.Tests;

public sealed class NetworkTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 3, 14, 0, 0, DateTimeKind.Utc);
    private const string Edge = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
    private const string Svchost = @"C:\Windows\System32\svchost.exe";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-net-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static string EventXml(int id, params (string Name, string Value)[] data) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><EventID>{id}</EventID><TimeCreated SystemTime="2026-12-03T14:00:05.000Z" /></System>
          <EventData>{string.Concat(data.Select(d => $"<Data Name=\"{d.Name}\">{System.Security.SecurityElement.Escape(d.Value)}</Data>"))}</EventData>
        </Event>
        """;

    [Fact]
    public void Parses_an_outbound_connection()
    {
        var c = SysmonEventParser.Parse(EventXml(3,
            ("Image", Edge), ("Protocol", "tcp"), ("Initiated", "true"),
            ("SourceIp", "192.168.1.20"), ("SourcePort", "51234"),
            ("DestinationIp", "::ffff:20.42.65.92"), ("DestinationHostname", "-"), ("DestinationPort", "443")))!.AsConnection();

        Assert.NotNull(c);
        Assert.True(c!.Outbound);
        Assert.Equal("20.42.65.92", c.RemoteIp);
        Assert.Equal(443, c.Port);
        Assert.Null(c.RemoteHost);
        Assert.Equal("tcp", c.Protocol);
    }

    [Fact]
    public void Inbound_connection_keeps_the_source_as_remote_and_the_local_port()
    {
        var c = SysmonEventParser.Parse(EventXml(3,
            ("Image", Svchost), ("Protocol", "tcp"), ("Initiated", "false"),
            ("SourceIp", "192.168.1.30"), ("SourceHostname", "nas.lan"), ("SourcePort", "60000"),
            ("DestinationIp", "192.168.1.20"), ("DestinationPort", "445")))!.AsConnection();

        Assert.False(c!.Outbound);
        Assert.Equal("192.168.1.30", c.RemoteIp);
        Assert.Equal("nas.lan", c.RemoteHost);
        Assert.Equal(445, c.Port);
    }

    [Fact]
    public void Parses_a_dns_query_and_its_addresses()
    {
        var q = SysmonEventParser.Parse(EventXml(22,
            ("Image", Edge), ("QueryName", "www.bing.com."), ("QueryStatus", "0"),
            ("QueryResults", "type:  5 www-bing-com.a-0001.a-msedge.net;::ffff:13.107.21.200;2620:1ec:c11::200;")))!.AsDnsQuery();

        Assert.NotNull(q);
        Assert.Equal("www.bing.com", q!.QueryName);
        Assert.Equal(["13.107.21.200", "2620:1ec:c11::200"], q.Addresses);
        Assert.Null(SysmonEventParser.Parse(EventXml(22, ("Image", Edge)))!.AsDnsQuery());
    }

    [Fact]
    public void Window_merges_repeats_and_names_ips_from_dns_answers()
    {
        var w = new SysmonWindow();
        w.AddDnsQuery(new SysmonDnsQuery(T0, Edge, "www.bing.com", 0, ["13.107.21.200"]));
        for (var i = 0; i < 3; i++)
        {
            w.AddConnection(new SysmonConnection(T0.AddSeconds(i), Edge, "tcp", true, "13.107.21.200", 443, "a-0001.deploy.example"));
        }

        w.AddConnection(new SysmonConnection(T0, Edge, "udp", true, "1.1.1.1", 53, null));

        var s = w.Flush();
        Assert.Equal(4, s.CountsByEventId[3]);
        Assert.Equal(1, s.CountsByEventId[22]);
        var bing = Assert.Single(s.Connections, f => f.RemoteIp == "13.107.21.200");
        Assert.Equal(3, bing.Count);
        Assert.Equal("www.bing.com", bing.RemoteHost);
        Assert.Equal(T0.AddSeconds(2), bing.LastUtc);
        Assert.Null(Assert.Single(s.Connections, f => f.RemoteIp == "1.1.1.1").RemoteHost);

        // The DNS answer is remembered for the next window.
        w.AddConnection(new SysmonConnection(T0.AddMinutes(1), Edge, "tcp", true, "13.107.21.200", 443, null));
        Assert.Equal("www.bing.com", Assert.Single(w.Flush().Connections).RemoteHost);
    }

    [Fact]
    public void Window_caps_distinct_flows_but_keeps_counting()
    {
        var w = new SysmonWindow(maxFlows: 2);
        for (var i = 0; i < 5; i++)
        {
            w.AddConnection(new SysmonConnection(T0, Edge, "tcp", true, $"8.8.8.{i}", 443, null));
        }

        var s = w.Flush();
        Assert.Equal(2, s.Connections.Count);
        Assert.Equal(5, s.CountsByEventId[3]);
    }

    private string Seed()
    {
        var db = Path.Combine(_dir, "db");
        var clock = T0;
        using var store = new SqliteWindowStore(db, 7, () => clock.ToLocalTime());
        for (var i = 0; i < 3; i++)
        {
            var start = T0.AddSeconds(i * 10);
            clock = start.AddSeconds(10);
            var sysmon = new SysmonWindow();
            sysmon.AddDnsQuery(new SysmonDnsQuery(start, Edge, "www.bing.com", 0, ["13.107.21.200"]));
            sysmon.AddConnection(new SysmonConnection(start, Edge, "tcp", true, "13.107.21.200", 443, null));
            sysmon.AddConnection(new SysmonConnection(start, Edge, "tcp", true, "13.107.21.200", 443, null));
            sysmon.AddDnsQuery(new SysmonDnsQuery(start, Edge, "nope.invalid", 9003, []));
            sysmon.AddConnection(new SysmonConnection(start, Svchost, "tcp", false, "192.168.1.30", 445, null));
            var report = new WindowAggregator(new PathBucketer(), clock: () => start).Flush() with { StartUtc = start, EndUtc = clock };
            store.Write(report, new ReportContext(null, sysmon.Flush(), true, 0), isWarmup: i == 0);
        }

        return db;
    }

    [Fact]
    public void Report_sums_programs_and_destinations()
    {
        var r = new AwayReportBuilder(Seed()).Network(T0.AddMinutes(-1), T0.AddMinutes(1));

        Assert.True(r.Recorded);
        Assert.Equal(9, r.Connections);
        Assert.Equal(6, r.Lookups);
        Assert.Equal(2, r.ProgramCount);

        var edge = r.Programs[0];
        Assert.Equal("msedge.exe", edge.ProcessName);
        Assert.Equal(6, edge.Connections);
        Assert.Equal(2, edge.DestinationCount);
        var bing = edge.Destinations[0];
        Assert.Equal("www.bing.com", bing.Name);
        Assert.Equal(6, bing.Connections);
        Assert.Equal(3, bing.Lookups);
        Assert.Equal([443], bing.Ports);
        Assert.Equal(["13.107.21.200"], bing.Addresses);
        Assert.False(bing.Unresolved);
        Assert.True(edge.Destinations.Single(d => d.Name == "nope.invalid").Unresolved);

        var lan = r.Destinations.Single(d => d.Name == "192.168.1.30");
        Assert.True(lan.Inbound);
        Assert.Equal([445], lan.Ports);
        Assert.Equal(["svchost.exe"], lan.Programs);
    }

    [Fact]
    public void Database_without_network_tables_is_reported_as_not_recorded()
    {
        var db = Seed();
        foreach (var f in Directory.GetFiles(db, "*.db"))
        {
            using var c = new SqliteConnection($"Data Source={f};Pooling=False");
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "DROP TABLE network_connections; DROP TABLE dns_queries;";
            cmd.ExecuteNonQuery();
        }

        var r = new AwayReportBuilder(db).Network(T0.AddMinutes(-1), T0.AddMinutes(1));
        Assert.False(r.Recorded);
        Assert.Empty(r.Programs);
    }

    [Fact]
    public void Prompt_lists_hosts_and_hides_lan_addresses()
    {
        var b = new AwayReportBuilder(Seed());
        var from = T0.AddMinutes(-1);
        var to = T0.AddMinutes(1);
        var text = LlmPrompt.Build(b.Summarize(from, to), [], [], network: b.Network(from, to));

        Assert.Contains("www.bing.com 端口 443", text);
        Assert.Contains("没有解析到地址", text);
        Assert.Contains("（局域网地址） 端口 445", text);
        Assert.DoesNotContain("192.168.1.30", text);
    }

    [Theory]
    [InlineData("10.1.2.3", "（局域网地址）")]
    [InlineData("172.20.0.1", "（局域网地址）")]
    [InlineData("fe80::1", "（局域网地址）")]
    [InlineData("172.32.0.1", "172.32.0.1")]
    [InlineData("8.8.8.8", "8.8.8.8")]
    [InlineData("example.com", "example.com")]
    public void Mask_address(string input, string expected) => Assert.Equal(expected, LlmPrompt.MaskAddress(input));

    [Fact]
    public async Task Api_returns_the_network_report()
    {
        var db = Seed();
        Directory.CreateDirectory(Path.Combine(_dir, "www"));
        await using var app = WebServer.Build(new WebOptions(db, 0, "test-token-0123456789", Path.Combine(_dir, "www")), b => b.WebHost.UseTestServer());
        await app.StartAsync();
        var client = app.GetTestClient();
        client.BaseAddress = new Uri("http://127.0.0.1/");
        client.DefaultRequestHeaders.Add(WebServer.HeaderName, "test-token-0123456789");

        var res = await client.GetAsync("/api/network?from=2026-12-03T13:59:00Z&to=2026-12-03T14:01:00Z&top=1&dest=1");
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        using var json = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
        Assert.True(json.RootElement.GetProperty("recorded").GetBoolean());
        Assert.Equal(1, json.RootElement.GetProperty("programs").GetArrayLength());
        Assert.Equal("www.bing.com", json.RootElement.GetProperty("programs")[0].GetProperty("destinations")[0].GetProperty("name").GetString());
        Assert.Equal(2, json.RootElement.GetProperty("programCount").GetInt32());
    }
}
