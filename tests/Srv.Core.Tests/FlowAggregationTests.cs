using Srv.Core.Network;

namespace Srv.Core.Tests;

public sealed class FlowAggregationTests
{
    private static readonly DateTime T0 = new(2026, 12, 4, 6, 0, 0, DateTimeKind.Utc);
    private const string App = @"C:\Program Files\App\app.exe";

    [Fact]
    public void Packets_are_summed_per_five_minutes_and_remote_end()
    {
        var flows = FlowAggregator.FiveMinutes();
        flows.Add(new NetEvent(T0.AddSeconds(1), App, "tcp", "203.0.113.7", 443, 0, 0, Connect: true));
        flows.Add(new NetEvent(T0.AddSeconds(2), App, "tcp", "203.0.113.7", 443, 100, 0));
        flows.Add(new NetEvent(T0.AddSeconds(3), App, "tcp", "203.0.113.7", 443, 0, 5000));
        flows.Add(new NetEvent(T0.AddMinutes(4), App, "tcp", "203.0.113.7", 443, 50, 0));
        flows.Add(new NetEvent(T0.AddMinutes(6), App, "tcp", "203.0.113.7", 443, 1, 0)); // next bucket
        flows.Add(new NetEvent(T0.AddSeconds(5), App, "udp", "198.51.100.1", 53, 40, 80));

        Assert.Empty(flows.TakeFinished(T0.AddMinutes(4)));
        var done = flows.TakeFinished(T0.AddMinutes(5));
        Assert.Equal(2, done.Count);
        var tcp = done.Single(f => f.Protocol == "tcp");
        Assert.Equal((T0, true, 1, 150L, 5000L), (tcp.BucketUtc, tcp.Outbound, tcp.Connections, tcp.Sent, tcp.Received));
        Assert.False(done.Single(f => f.Protocol == "udp").Outbound);
        Assert.Single(flows.TakeFinished(T0, all: true));
        Assert.Empty(flows.TakeFinished(T0, all: true));
    }

    [Fact]
    public void Dns_lookups_are_counted_per_hour_and_name()
    {
        var dns = DnsAggregator.OneHour();
        dns.Add(T0.AddMinutes(1), App, "Example.com.", 0);
        dns.Add(T0.AddMinutes(50), App, "example.com", 0);
        dns.Add(T0.AddMinutes(51), App, "nope.invalid", 9003);
        dns.Add(T0.AddMinutes(70), App, "example.com", 0);
        var done = dns.TakeFinished(T0.AddHours(1));
        Assert.Equal(2, done.Count);
        Assert.Equal(2, done.Single(d => d.Name == "example.com").Count);
        Assert.Equal(9003, done.Single(d => d.Name == "nope.invalid").Status);
        Assert.Single(dns.TakeFinished(T0.AddHours(2)));
    }

    [Fact]
    public void Regular_connections_show_a_small_deviation()
    {
        var beacons = new BeaconTracker();
        for (var i = 0; i < 12; i++)
        {
            beacons.Connected(T0.AddMinutes(i * 5), App, "203.0.113.7", 443);
        }

        foreach (var s in new[] { 1, 2, 30, 31, 59 })
        {
            beacons.Connected(T0.AddMinutes(s), @"C:\other.exe", "198.51.100.9", 80);
        }

        beacons.Connected(T0.AddMinutes(1), @"C:\rare.exe", "192.0.2.1", 80); // fewer than 3: no statistic
        var stats = beacons.TakeFinished(T0.AddHours(1));
        Assert.Equal(2, stats.Count);
        var regular = stats.Single(s => s.Image == App);
        Assert.Equal((12, 300.0, 0.0), (regular.Connections, regular.IntervalMeanSeconds, regular.IntervalStdDevSeconds));
        Assert.True(stats.Single(s => s.Image == @"C:\other.exe").IntervalStdDevSeconds > 500);
    }
}
