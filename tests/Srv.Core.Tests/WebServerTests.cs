using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Srv.Core;
using Srv.Storage;
using Srv.Web;

namespace Srv.Core.Tests;

public sealed class WebServerTests : IAsyncLifetime
{
    private const string Token = "test-token-0123456789";
    private static readonly DateTime T0 = new(2026, 12, 3, 14, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-web-" + Guid.NewGuid().ToString("N"));
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "www"));
        await File.WriteAllTextAsync(Path.Combine(_dir, "www", "index.html"), "<!doctype html><title>srv</title>");
        Seed();

        _app = WebServer.Build(new WebOptions(Path.Combine(_dir, "db"), 0, Token, Path.Combine(_dir, "www")), b => b.WebHost.UseTestServer());
        await _app.StartAsync();
        _client = _app.GetTestClient();
        _client.BaseAddress = new Uri("http://127.0.0.1/");
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    /// <summary>30 windows of 10 s; idle from the 5th window on, 1 MB written per window by Filen.</summary>
    private void Seed()
    {
        var clock = T0;
        using var store = new SqliteWindowStore(Path.Combine(_dir, "db"), 7, () => clock.ToLocalTime());
        var filen = new ProcessRef(19704, "Filen.exe", @"C:\Program Files\Filen\Filen.exe");
        for (var i = 0; i < 30; i++)
        {
            var start = T0.AddSeconds(i * 10);
            clock = start.AddSeconds(10);
            var agg = new WindowAggregator(new PathBucketer(), clock: () => start);
            agg.Add(new IoSample(start, IoLayer.Disk, filen.ProcessId, filen.Name, @"C:\Users\a\AppData\Roaming\@filen\x", 0, 1_048_576) { ProcessPath = filen.Path });
            var report = agg.Flush() with { StartUtc = start, EndUtc = clock };
            var idle = i < 5 ? 1 : (i - 4) * 10.0;
            store.Write(report, new ReportContext(TimeSpan.FromSeconds(idle), SysmonSummary.Empty, true, 0), isWarmup: false);
        }
    }

    private Task<HttpResponseMessage> Get(string url, string? token = Token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        if (token is not null)
        {
            req.Headers.Add(WebServer.HeaderName, token);
        }

        return _client.SendAsync(req);
    }

    private const string Range = "from=2026-12-03T13:59:00Z&to=2026-12-03T14:06:00Z";

    [Theory]
    [InlineData("/")]
    [InlineData("/api/series")]
    [InlineData("/api/summary")]
    public async Task Requests_without_the_token_are_refused(string url)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get(url, token: null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get(url, token: "wrong")).StatusCode);
    }

    [Fact]
    public async Task Token_in_the_address_sets_a_cookie_and_redirects()
    {
        var res = await Get("/?token=" + Token, token: null);
        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        Assert.Equal("/", res.Headers.Location?.ToString());
        var cookie = Assert.Single(res.Headers.GetValues("Set-Cookie"));
        Assert.StartsWith(WebServer.CookieName + "=" + Token, cookie);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", cookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Other_host_names_are_refused()
    {
        var req = new HttpRequestMessage(HttpMethod.Get, "/api/info");
        req.Headers.Add(WebServer.HeaderName, Token);
        req.Headers.Host = "evil.example";
        Assert.Equal(HttpStatusCode.BadRequest, (await _client.SendAsync(req)).StatusCode);
    }

    [Fact]
    public async Task Serves_the_page()
    {
        var res = await Get("/");
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Contains("<title>srv</title>", await res.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Series_sums_windows_into_buckets()
    {
        using var doc = JsonDocument.Parse(await (await Get($"/api/series?{Range}&bucket=60")).Content.ReadAsStringAsync());
        var points = doc.RootElement.EnumerateArray().ToList();
        Assert.Equal(5, points.Count);
        Assert.Equal(6, points[0].GetProperty("windows").GetInt32());
        Assert.Equal(6 * 1_048_576, points[0].GetProperty("diskWriteBytes").GetInt64());
        Assert.Equal(60, points[0].GetProperty("coveredSeconds").GetDouble());
    }

    [Fact]
    public async Task Summary_ranks_programs_for_the_range()
    {
        using var doc = JsonDocument.Parse(await (await Get($"/api/summary?{Range}")).Content.ReadAsStringAsync());
        var top = doc.RootElement.GetProperty("diskPrograms")[0];
        Assert.Equal("Filen.exe", top.GetProperty("processName").GetString());
        Assert.Equal(@"C:\Program Files\Filen\Filen.exe", top.GetProperty("processPath").GetString());
        Assert.Equal(30 * 1_048_576, top.GetProperty("writeBytes").GetInt64());
    }

    [Fact]
    public async Task Away_lists_periods_with_a_summary_sentence()
    {
        using var doc = JsonDocument.Parse(await (await Get($"/api/away?{Range}&minutes=3")).Content.ReadAsStringAsync());
        var a = Assert.Single(doc.RootElement.EnumerateArray());
        Assert.Contains("Filen.exe", a.GetProperty("summary").GetString());
    }

    [Theory]
    [InlineData("/api/series?hours=-1")]
    [InlineData("/api/series?from=yesterday")]
    [InlineData("/api/series?from=2026-12-03T15:00:00Z&to=2026-12-03T14:00:00Z")]
    public async Task Bad_ranges_are_rejected(string url) =>
        Assert.Equal(HttpStatusCode.BadRequest, (await Get(url)).StatusCode);

    [Fact]
    public void Token_is_kept_between_runs()
    {
        var dir = Path.Combine(_dir, "tok");
        var first = WebServer.LoadOrCreateToken(dir);
        Assert.Equal(32, first.Length);
        Assert.Equal(first, WebServer.LoadOrCreateToken(dir));
    }
}
