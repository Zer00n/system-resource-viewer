using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Srv.Web;

namespace Srv.Core.Tests;

public sealed class CollectorApiTests : IAsyncDisposable
{
    private const string Token = "collector-token-0123456789";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-col-" + Guid.NewGuid().ToString("N"));
    private readonly List<WebApplication> _apps = [];

    public async ValueTask DisposeAsync()
    {
        foreach (var app in _apps)
        {
            await app.DisposeAsync();
        }

        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private async Task<HttpClient> Client(ICollectorControl? control, IServiceControl? service = null)
    {
        Directory.CreateDirectory(_dir);
        var app = WebServer.Build(new WebOptions(_dir, 0, Token, _dir, Collector: control, Service: service), b => b.WebHost.UseTestServer());
        await app.StartAsync();
        _apps.Add(app);
        var client = app.GetTestClient();
        client.BaseAddress = new Uri("http://127.0.0.1/");
        client.DefaultRequestHeaders.Add(WebServer.HeaderName, Token);
        return client;
    }

    private static async Task<JsonElement> Json(HttpResponseMessage r) =>
        JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement;

    [Fact]
    public async Task Starts_in_browse_mode_and_starts_and_stops_on_request()
    {
        var fake = new FakeControl(isAdmin: true);
        var c = await Client(fake);

        var s = await Json(await c.GetAsync("api/collector"));
        Assert.False(s.GetProperty("running").GetBoolean());
        Assert.True(s.GetProperty("canControl").GetBoolean());

        var started = await c.PostAsync("api/collector/start", null);
        Assert.Equal(HttpStatusCode.OK, started.StatusCode);
        Assert.True((await Json(started)).GetProperty("running").GetBoolean());

        var stopped = await Json(await c.PostAsync("api/collector/stop", null));
        Assert.False(stopped.GetProperty("running").GetBoolean());
        Assert.Equal(1, fake.Starts);
    }

    [Fact]
    public async Task Without_admin_rights_start_asks_for_elevation()
    {
        var fake = new FakeControl(isAdmin: false);
        var c = await Client(fake);

        var r = await c.PostAsync("api/collector/start", null);
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        Assert.True((await Json(r)).GetProperty("needAdmin").GetBoolean());
        Assert.Equal(0, fake.Starts);

        var e = await c.PostAsync("api/collector/elevate", null);
        Assert.Equal(HttpStatusCode.OK, e.StatusCode);
        Assert.Equal(1, fake.Relaunches);
    }

    [Fact]
    public async Task A_cancelled_elevation_comes_back_as_a_message()
    {
        var c = await Client(new FakeControl(isAdmin: false) { RelaunchError = "已取消：没有同意管理员权限。" });
        var r = await c.PostAsync("api/collector/elevate", null);
        Assert.Equal(HttpStatusCode.Conflict, r.StatusCode);
        Assert.Contains("已取消", (await Json(r)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Without_a_control_the_page_is_read_only()
    {
        var c = await Client(null);
        var s = await Json(await c.GetAsync("api/collector"));
        Assert.False(s.GetProperty("canControl").GetBoolean());
        Assert.Equal(HttpStatusCode.Conflict, (await c.PostAsync("api/collector/start", null)).StatusCode);
    }

    [Fact]
    public async Task Collector_control_needs_the_token()
    {
        var c = await Client(new FakeControl(isAdmin: true));
        c.DefaultRequestHeaders.Remove(WebServer.HeaderName);
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.PostAsync("api/collector/start", null)).StatusCode);
    }

    [Fact]
    public async Task In_service_mode_the_page_does_not_start_a_second_collector()
    {
        var fake = new FakeControl(isAdmin: true) { Mode = "service" };
        var c = await Client(fake);
        Assert.Equal("service", (await Json(await c.GetAsync("api/collector"))).GetProperty("mode").GetString());
        var r = await c.PostAsync("api/collector/start", null);
        Assert.Equal(HttpStatusCode.Conflict, r.StatusCode);
        Assert.Contains("服务", (await Json(r)).GetProperty("error").GetString());
        Assert.Equal(0, fake.Starts);
    }

    [Fact]
    public async Task Service_can_be_installed_and_removed_from_the_page()
    {
        var service = new FakeService();
        var c = await Client(new FakeControl(isAdmin: false), service);

        var s = await Json(await c.GetAsync("api/service"));
        Assert.True(s.GetProperty("supported").GetBoolean());
        Assert.False(s.GetProperty("installed").GetBoolean());

        var installed = await c.PostAsync("api/service/install", null);
        Assert.Equal(HttpStatusCode.OK, installed.StatusCode);
        Assert.True((await Json(installed)).GetProperty("running").GetBoolean());

        service.Error = "已取消：没有同意管理员权限。";
        var refused = await c.PostAsync("api/service/uninstall", null);
        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        Assert.Contains("已取消", (await Json(refused)).GetProperty("error").GetString());

        service.Error = null;
        var removed = await Json(await c.PostAsync("api/service/uninstall", null));
        Assert.False(removed.GetProperty("installed").GetBoolean());
    }

    [Fact]
    public async Task Without_service_support_the_page_says_so()
    {
        var c = await Client(null);
        Assert.False((await Json(await c.GetAsync("api/service"))).GetProperty("supported").GetBoolean());
        Assert.Equal(HttpStatusCode.Conflict, (await c.PostAsync("api/service/install", null)).StatusCode);
    }

    [Fact]
    public async Task Service_control_needs_the_token()
    {
        var c = await Client(null, new FakeService());
        c.DefaultRequestHeaders.Remove(WebServer.HeaderName);
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.PostAsync("api/service/install", null)).StatusCode);
    }

    private sealed class FakeService : IServiceControl
    {
        private bool _installed;

        public string? Error { get; set; }

        public ServiceState State() => new(true, _installed, _installed, _installed ? @"C:\Program Files\SystemResourceViewer\SystemResourceViewer.exe" : null, null, false);

        public Task<string?> InstallAsync(CancellationToken ct)
        {
            _installed |= Error is null;
            return Task.FromResult(Error);
        }

        public Task<string?> UninstallAsync(CancellationToken ct)
        {
            _installed &= Error is not null;
            return Task.FromResult(Error);
        }
    }

    private sealed class FakeControl(bool isAdmin) : ICollectorControl
    {
        public string Mode { get; init; } = "app";

        private bool _running;

        public int Starts { get; private set; }

        public int Relaunches { get; private set; }

        public string? RelaunchError { get; init; }

        public CollectorStatus Status => CollectorStatus.Idle(isAdmin) with { Running = _running, Windows = _running ? 3 : 0, Mode = Mode };

        public Task<string?> StartAsync()
        {
            Starts++;
            _running = true;
            return Task.FromResult<string?>(null);
        }

        public Task StopAsync()
        {
            _running = false;
            return Task.CompletedTask;
        }

        public Task<string?> RelaunchElevatedAsync()
        {
            Relaunches++;
            return Task.FromResult(RelaunchError);
        }
    }
}
