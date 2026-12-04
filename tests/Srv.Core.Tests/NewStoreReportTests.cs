using Srv.Storage;
using Srv.Storage.Events;

namespace Srv.Core.Tests;

/// <summary>M2-6: the page's network and start lists, the away report and the export read the day files.</summary>
public sealed class NewStoreReportTests : IDisposable
{
    private const string App = @"C:\Program Files\App\app.exe";
    private const string Shell = @"C:\Windows\explorer.exe";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-newstore-" + Guid.NewGuid().ToString("N"));
    private readonly DateTime _t0 = DateTime.UtcNow.AddHours(-1);

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private async Task Seed()
    {
        await using var store = new EventStore(_dir);
        var shellKey = ProcessKey.Of(500, _t0.AddHours(-3));
        store.Add(new ProcessEventRow(_t0.AddHours(-3), "running", shellKey, null, 500, null, Shell, null, null, null, null, null, null, null, null, "backfill"));
        store.Add(new ProcessEventRow(_t0.AddMinutes(1), "start", ProcessKey.Of(600, _t0.AddMinutes(1)), shellKey, 600, 500, App, "\"" + App + "\" --sync", null, 1, null, null, null, null, null, "etw"));
        store.Add(new NetFlowRow(_t0, App, "203.0.113.7", 443, "tcp", true, 2, 100, 5000));
        store.Add(new NetFlowRow(_t0.AddMinutes(5), App, "203.0.113.7", 443, "tcp", true, 1, 10, 50));
        store.Add(new NetFlowRow(_t0, App, "198.51.100.9", 5353, "udp", false, 0, 0, 80));
        store.Add(new DnsRow(_t0, App, "sync.example.com", 0, 4));
        store.Add(new WatchEventRow(_t0.AddMinutes(2), "registry", "add", @"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\App", null, null, App));
    }

    [Fact]
    public async Task Network_report_uses_etw_flows_and_dns()
    {
        await Seed();
        var r = new AwayReportBuilder(_dir).Network(_t0.AddMinutes(-1), _t0.AddMinutes(30));

        Assert.True(r.Recorded);
        var p = Assert.Single(r.Programs);
        Assert.Equal(("app.exe", App), (p.ProcessName, p.ProcessPath));
        Assert.Equal(4, p.Connections); // 2 + 1 connections, plus one bucket of UDP packets
        Assert.Equal(4, p.Lookups);
        var https = p.Destinations.Single(d => d.Name == "203.0.113.7");
        Assert.Equal([443], https.Ports);
        Assert.Equal((3L, false), (https.Connections, https.Inbound));
        Assert.True(p.Destinations.Single(d => d.Name == "198.51.100.9").Inbound);
        Assert.False(p.Destinations.Single(d => d.Name == "sync.example.com").Unresolved);
    }

    [Fact]
    public async Task Summary_takes_starts_from_etw_with_the_parent_program()
    {
        await Seed();
        var s = new AwayReportBuilder(_dir).Summarize(_t0, _t0.AddMinutes(30));

        var start = Assert.Single(s.ProcessStarts);
        Assert.Equal(("app.exe", App, Shell), (start.ProcessName, start.ProcessPath, start.ParentPath));
        Assert.Contains("--sync", start.CommandLine);

        var change = Assert.Single(s.SystemChanges);
        Assert.EndsWith(@"\Run\App", change.Target);
        Assert.Contains(@"registry/add", AwayReportFormatter.Text(s));
    }

    [Fact]
    public void Without_day_files_nothing_changes()
    {
        var b = new AwayReportBuilder(_dir);
        Assert.False(b.Network(_t0, _t0.AddHours(1)).Recorded);
        var s = b.Summarize(_t0, _t0.AddHours(1));
        Assert.Empty(s.ProcessStarts);
        Assert.Empty(s.SystemChanges);
    }
}
