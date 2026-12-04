using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.FileProviders;
using Srv.Storage;
using Srv.Web;

namespace Srv.Core.Tests;

/// <summary>The endpoints behind the resource, self-usage, profile, alert and export features.</summary>
public sealed class FeatureApiTests : IAsyncLifetime
{
    private const string Token = "feature-token-0123456789";
    // Recent, because the profiler looks back from the real clock.
    private static readonly DateTime T0 = DateTime.UtcNow.Date.AddHours(DateTime.UtcNow.Hour).AddHours(-2);
    private static readonly string Range = $"from={T0.AddMinutes(-1):yyyy-MM-ddTHH:mm:ssZ}&to={T0.AddMinutes(3):yyyy-MM-ddTHH:mm:ssZ}";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-feat-" + Guid.NewGuid().ToString("N"));
    private readonly Notifier _notifier = new();
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    private sealed class Notifier : INotifier
    {
        public int Count;

        public bool Available => true;

        public void Show(string title, string text) => Count++;
    }

    private sealed class Inspector : IProgramInspector
    {
        public Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<ProgramFacts>>(paths.Select(p => new ProgramFacts(p, SignatureStatus.Unsigned, null, "Acme", null, null, null)).ToList());
    }

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "www"));
        await File.WriteAllTextAsync(Path.Combine(_dir, "www", "index.html"), "<!doctype html><title>srv</title>");
        ResourceStorageTests.Seed(Path.Combine(_dir, "db"), T0);
        _app = WebServer.Build(
            new WebOptions(Path.Combine(_dir, "db"), 0, Token, Path.Combine(_dir, "www"), Notifier: _notifier, Inspector: new Inspector()),
            b => b.WebHost.UseTestServer());
        await _app.StartAsync();
        _client = _app.GetTestClient();
        _client.BaseAddress = new Uri("http://127.0.0.1/");
        _client.DefaultRequestHeaders.Add(WebServer.HeaderName, Token);
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private async Task<JsonElement> Json(string url) =>
        JsonDocument.Parse(await (await _client.GetAsync(url)).Content.ReadAsStringAsync()).RootElement;

    [Fact]
    public async Task Resources_endpoints_return_series_and_ranking()
    {
        var series = await Json($"api/resources/series?{Range}&bucket=60");
        Assert.Equal(2, series.GetArrayLength());
        Assert.Equal(22.5, series[0].GetProperty("cpuAvg").GetDouble());

        var top = await Json($"api/resources?{Range}&sort=memory");
        Assert.True(top.GetProperty("recorded").GetBoolean());
        Assert.Equal("game.exe", top.GetProperty("programs")[0].GetProperty("processName").GetString());
    }

    [Fact]
    public async Task Health_shows_self_and_data_folder_and_settings_round_trip()
    {
        var h = await Json("api/health");
        Assert.True(h.GetProperty("self").GetProperty("privateBytes").GetInt64() > 0);
        Assert.Equal(1, h.GetProperty("data").GetProperty("days").GetArrayLength());
        Assert.Equal(600, h.GetProperty("settings").GetProperty("maxMemoryMb").GetInt32());

        var bad = await _client.PutAsJsonAsync("api/health/settings", new { health = new { maxMemoryMb = 5 }, alerts = new { } });
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        var ok = await _client.PutAsJsonAsync("api/health/settings", new
        {
            health = new { autoCleanup = false, maxMemoryMb = 800, maxFileNames = 300000, maxDataDirMb = 2048, minRetainDays = 4 },
            alerts = new { enabled = true, awayMinutes = 10, awayWriteMb = 300, awayNetMb = 200, newPrograms = true, newProgramsUnsignedOnly = true, learningHours = 12, systemChanges = false, maxPerHour = 3 },
        });
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        var s = await Json("api/health/settings");
        Assert.Equal(800, s.GetProperty("health").GetProperty("maxMemoryMb").GetInt32());
        Assert.True(s.GetProperty("alerts").GetProperty("newProgramsUnsignedOnly").GetBoolean());

        var clean = await _client.PostAsync("api/health/cleanup", null);
        var body = JsonDocument.Parse(await clean.Content.ReadAsStringAsync()).RootElement;
        Assert.True(body.GetProperty("cleanup").GetProperty("manual").GetBoolean());
        Assert.Equal(1, body.GetProperty("health").GetProperty("history").GetArrayLength());
    }

    [Fact]
    public async Task Programs_are_profiled_and_can_be_marked()
    {
        var refresh = await _client.PostAsync("api/programs/refresh", null);
        Assert.Equal(2, JsonDocument.Parse(await refresh.Content.ReadAsStringAsync()).RootElement.GetProperty("added").GetInt32());

        var list = await Json($"api/programs?{Range}");
        var programs = list.GetProperty("programs").EnumerateArray().ToList();
        Assert.Equal(2, programs.Count);
        Assert.All(programs, p => Assert.Equal("unsigned", p.GetProperty("signature").GetString()));
        Assert.True(list.GetProperty("status").GetProperty("canInspect").GetBoolean());

        var marked = await _client.PutAsJsonAsync("api/programs/mark", new { path = @"d:\games\GAME.exe", mark = "suspicious" });
        Assert.Equal(HttpStatusCode.OK, marked.StatusCode);
        var one = await Json("api/programs?paths=" + Uri.EscapeDataString(@"D:\Games\game.exe"));
        Assert.Equal("suspicious", one.GetProperty("programs")[0].GetProperty("mark").GetString());

        Assert.Equal(HttpStatusCode.BadRequest, (await _client.PutAsJsonAsync("api/programs/mark", new { path = @"D:\Games\game.exe", mark = "evil" })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _client.PutAsJsonAsync("api/programs/mark", new { path = @"C:\none.exe", mark = "known" })).StatusCode);
    }

    [Fact]
    public async Task Test_alert_is_shown_and_listed()
    {
        var a = await _client.PostAsync("api/alerts/test", null);
        Assert.True(JsonDocument.Parse(await a.Content.ReadAsStringAsync()).RootElement.GetProperty("notified").GetBoolean());
        Assert.Equal(1, _notifier.Count);
        var list = await Json("api/alerts");
        Assert.True(list.GetProperty("canNotify").GetBoolean());
        Assert.Equal("test", list.GetProperty("alerts")[0].GetProperty("kind").GetString());
    }

    [Fact]
    public async Task Export_writes_html_and_markdown_with_marks()
    {
        await _client.PostAsync("api/programs/refresh", null);
        await _client.PutAsJsonAsync("api/programs/mark", new { path = @"D:\Games\game.exe", mark = "suspicious" });

        var html = await _client.GetAsync($"api/export?{Range}&format=html&title=" + Uri.EscapeDataString("测试时段"));
        Assert.Equal(HttpStatusCode.OK, html.StatusCode);
        Assert.Equal("text/html", html.Content.Headers.ContentType?.MediaType);
        Assert.StartsWith("srv-report-", html.Content.Headers.ContentDisposition?.FileNameStar ?? html.Content.Headers.ContentDisposition?.FileName);
        var page = await html.Content.ReadAsStringAsync();
        Assert.Contains("系统活动报告：测试时段", page);
        Assert.Contains("<svg", page);
        Assert.Contains("Filen.exe", page);
        // Seen in the learning period, so not tagged as new.
        Assert.Contains("<tr class=\"suspicious\"><td>game.exe [可疑] [未签名]</td>", page);
        Assert.Contains("%USERPROFILE%", page);
        Assert.DoesNotContain(@"C:\Users\a\", page);

        var md = await (await _client.GetAsync($"api/export?{Range}&format=md&mask=0")).Content.ReadAsStringAsync();
        Assert.StartsWith("# 系统活动报告：", md);
        Assert.Contains("| **game.exe [可疑] [未签名]** |", md);

        // AI requested without a configured model: the report still comes, with the reason.
        var ai = await _client.GetAsync($"api/export?{Range}&ai=1");
        Assert.True(ai.Headers.Contains("X-Srv-Ai-Error"));
        Assert.Contains("没有生成", await ai.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Info_reports_the_version()
    {
        var info = await Json("api/info");
        Assert.False(string.IsNullOrEmpty(info.GetProperty("version").GetString()));
    }

    [Fact]
    public void The_page_and_the_sysmon_config_are_embedded_for_single_file_builds()
    {
        var files = new ManifestEmbeddedFileProvider(typeof(WebServer).Assembly, "wwwroot");
        foreach (var f in new[] { "index.html", "ui.js", "style.css", "app.js", "resources.js", "programs.js", "health.js", "alerts.js", "export.js", "lib/echarts-5.6.0.min.js" })
        {
            Assert.True(files.GetFileInfo(f).Exists, f);
        }

        Assert.Contains("<Sysmon", WebServer.RecommendedSysmonConfigText());
    }
}
