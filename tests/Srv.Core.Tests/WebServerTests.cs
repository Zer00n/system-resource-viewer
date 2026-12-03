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
    private readonly FakeLlm _llm = new();
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "www"));
        await File.WriteAllTextAsync(Path.Combine(_dir, "www", "index.html"), "<!doctype html><title>srv</title>");
        Seed();

        _app = WebServer.Build(new WebOptions(Path.Combine(_dir, "db"), 0, Token, Path.Combine(_dir, "www"), _llm), b => b.WebHost.UseTestServer());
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
            agg.Add(new IoSample(start, IoLayer.Disk, 555, "Code.exe", @"C:\Users\alice smith\AppData\Roaming\Code\x", 0, 1024) { ProcessPath = @"C:\Users\alice smith\AppData\Local\Programs\Microsoft VS Code\Code.exe" });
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
        Assert.Equal(6 * (1_048_576 + 1024), points[0].GetProperty("diskWriteBytes").GetInt64());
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

    private Task<HttpResponseMessage> Send(HttpMethod method, string url, object? body)
    {
        var req = new HttpRequestMessage(method, url);
        req.Headers.Add(WebServer.HeaderName, Token);
        if (body is not null)
        {
            req.Content = System.Net.Http.Json.JsonContent.Create(body);
        }

        return _client.SendAsync(req);
    }

    private static object Settings(string baseUrl = "https://llm.example/v1", double? temperature = 0.2) => new
    {
        baseUrl,
        model = "test-model",
        temperature,
        topP = (double?)null,
        maxTokens = 800,
        timeoutSeconds = 30,
        systemPrompt = (string?)null,
    };

    private static readonly object RangeBody = new { from = "2026-12-03T13:59:00Z", to = "2026-12-03T14:06:00Z" };

    [Fact]
    public async Task Llm_config_starts_empty_and_rejects_bad_values()
    {
        using var doc = JsonDocument.Parse(await (await Get("/api/llm/config")).Content.ReadAsStringAsync());
        Assert.False(doc.RootElement.GetProperty("hasKey").GetBoolean());
        Assert.Contains("硬盘", doc.RootElement.GetProperty("defaultSystemPrompt").GetString());

        var bad = await Send(HttpMethod.Put, "/api/llm/config", new { settings = Settings("ftp://x"), apiKey = "", clearKey = false });
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Contains("http", await bad.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Llm_key_is_kept_masked_and_can_be_cleared()
    {
        const string key = "sk-test-0123456789abcdef";
        await Send(HttpMethod.Put, "/api/llm/config", new { settings = Settings(), apiKey = key, clearKey = false });

        var text = await (await Get("/api/llm/config")).Content.ReadAsStringAsync();
        Assert.DoesNotContain(key, text);
        Assert.Contains("sk-…cdef", text);
        Assert.DoesNotContain(key, await File.ReadAllTextAsync(Path.Combine(_dir, "db", LlmSettingsStore.FileName)));

        // An empty key field keeps the stored key.
        await Send(HttpMethod.Put, "/api/llm/config", new { settings = Settings(temperature: 0.5), apiKey = "", clearKey = false });
        using (var doc = JsonDocument.Parse(await (await Get("/api/llm/config")).Content.ReadAsStringAsync()))
        {
            Assert.True(doc.RootElement.GetProperty("hasKey").GetBoolean());
            Assert.Equal(0.5, doc.RootElement.GetProperty("settings").GetProperty("temperature").GetDouble());
        }

        await Send(HttpMethod.Put, "/api/llm/config", new { settings = Settings(), apiKey = "", clearKey = true });
        using (var doc = JsonDocument.Parse(await (await Get("/api/llm/config")).Content.ReadAsStringAsync()))
        {
            Assert.False(doc.RootElement.GetProperty("hasKey").GetBoolean());
        }
    }

    [Fact]
    public async Task Explain_sends_a_masked_summary_to_chat_completions()
    {
        await Send(HttpMethod.Put, "/api/llm/config", new { settings = Settings(), apiKey = "sk-abc123456789", clearKey = false });
        _llm.Reply = (HttpStatusCode.OK, """{"model":"test-model-2026","choices":[{"message":{"role":"assistant","content":"硬盘主要被 Filen 同步占用。"}}],"usage":{"prompt_tokens":900,"completion_tokens":20}}""");

        var res = await Send(HttpMethod.Post, "/api/llm/explain", RangeBody);
        var text = await res.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Contains("Filen 同步", text);
        Assert.Contains("\"promptTokens\":900", text);

        var req = Assert.Single(_llm.Requests);
        Assert.Equal("https://llm.example/v1/chat/completions", req.Url);
        Assert.Equal("Bearer sk-abc123456789", req.Authorization);
        using var body = JsonDocument.Parse(req.Body);
        Assert.Equal("test-model", body.RootElement.GetProperty("model").GetString());
        Assert.Equal(0.2, body.RootElement.GetProperty("temperature").GetDouble());
        Assert.False(body.RootElement.TryGetProperty("top_p", out _));
        var user = body.RootElement.GetProperty("messages")[1].GetProperty("content").GetString()!;
        Assert.Contains("Filen.exe", user);
        Assert.Contains(@"%USERPROFILE%\AppData\Local\Programs\Microsoft VS Code\Code.exe", user);
        Assert.DoesNotContain("alice", user);
    }

    [Fact]
    public async Task Preview_shows_the_same_text_without_calling_the_model()
    {
        var res = await Send(HttpMethod.Post, "/api/llm/preview", RangeBody);
        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
        Assert.Contains("Filen.exe", doc.RootElement.GetProperty("user").GetString());
        Assert.Empty(_llm.Requests);
    }

    [Fact]
    public async Task Upstream_errors_come_back_as_a_readable_message()
    {
        await Send(HttpMethod.Put, "/api/llm/config", new { settings = Settings(), apiKey = "sk-bad", clearKey = false });
        _llm.Reply = (HttpStatusCode.Unauthorized, """{"error":{"message":"Incorrect API key provided"}}""");

        var res = await Send(HttpMethod.Post, "/api/llm/explain", RangeBody);
        Assert.Equal(HttpStatusCode.BadGateway, res.StatusCode);
        var text = await res.Content.ReadAsStringAsync();
        Assert.Contains("401", text);
        Assert.Contains("Incorrect API key", text);
    }

    [Fact]
    public async Task Explain_without_settings_says_what_to_do()
    {
        var res = await Send(HttpMethod.Post, "/api/llm/explain", RangeBody);
        Assert.Equal(HttpStatusCode.BadGateway, res.StatusCode);
        Assert.Contains("大模型设置", await res.Content.ReadAsStringAsync());
    }

    private sealed class FakeLlm : HttpMessageHandler
    {
        public List<(string Url, string? Authorization, string Body)> Requests { get; } = [];

        public (HttpStatusCode Status, string Body) Reply { get; set; } = (HttpStatusCode.OK, "{}");

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add((request.RequestUri!.ToString(), request.Headers.Authorization?.ToString(), await request.Content!.ReadAsStringAsync(ct)));
            return new HttpResponseMessage(Reply.Status) { Content = new StringContent(Reply.Body, System.Text.Encoding.UTF8, "application/json") };
        }
    }
}

public class LlmPromptTests
{
    [Theory]
    [InlineData(@"C:\Users\alice\AppData\x.exe", @"%USERPROFILE%\AppData\x.exe")]
    [InlineData(@"D:\Users\Bob Lee\Tools\y.exe", @"%USERPROFILE%\Tools\y.exe")]
    [InlineData(@"C:\Users\Public\Desktop\z.lnk", @"C:\Users\Public\Desktop\z.lnk")]
    [InlineData(@"C:\Program Files\Filen\Filen.exe", @"C:\Program Files\Filen\Filen.exe")]
    public void Mask_hides_the_account_name(string path, string expected) =>
        Assert.Equal(expected, LlmPrompt.Mask(path));
}
