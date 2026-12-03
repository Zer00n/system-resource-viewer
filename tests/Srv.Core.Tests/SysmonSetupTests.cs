using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Srv.Web;

namespace Srv.Core.Tests;

public class SysmonSetupTests
{
    private static readonly SysmonService BuiltIn = new("Sysmon", @"C:\Windows\System32\sysmon.exe", "Running", BuiltIn: true);
    private static readonly SysmonService Standalone = new("Sysmon64", @"C:\Windows\Sysmon64.exe", "Running", BuiltIn: false);

    private static SysmonFacts Facts(bool admin = true, string? feature = "Disabled", string channel = "missing", string? exe = null, params SysmonService[] services) =>
        new(admin, feature, services, channel, null, exe);

    [Fact]
    public void Standalone_is_left_alone_even_beside_a_built_in_service()
    {
        var p = SysmonSetup.Plan(Facts(services: [BuiltIn, Standalone], channel: "ok"));
        Assert.Equal(SysmonStage.Standalone, p.Stage);
        Assert.False(p.CanApply);
        Assert.Contains("不会改动", p.Summary);
    }

    [Fact]
    public void Installed_built_in_with_a_readable_log_is_ready_and_not_touched()
    {
        var p = SysmonSetup.Plan(Facts(feature: "Enabled", channel: "ok", services: [BuiltIn]));
        Assert.Equal(SysmonStage.Ready, p.Stage);
        Assert.False(p.CanApply);
    }

    [Theory]
    [InlineData("denied", "管理员")]
    [InlineData("disabled", "禁用")]
    public void Installed_but_unreadable_log_says_why(string channel, string expected)
    {
        var p = SysmonSetup.Plan(Facts(channel: channel, services: [BuiltIn]));
        Assert.Equal(SysmonStage.LogProblem, p.Stage);
        Assert.Contains(expected, p.Summary);
        Assert.False(p.CanApply);
    }

    [Fact]
    public void Feature_off_plans_enable_then_install()
    {
        var p = SysmonSetup.Plan(Facts(feature: "Disabled"));
        Assert.Equal(SysmonStage.FeatureOff, p.Stage);
        Assert.True(p.CanApply);
        Assert.Equal(2, p.Steps.Count);
        Assert.Contains("Enable-WindowsOptionalFeature", p.Steps[0]);
        Assert.Contains("-i", p.Steps[1]);
    }

    [Fact]
    public void Feature_on_without_service_plans_install_only()
    {
        var p = SysmonSetup.Plan(Facts(feature: "Enabled", exe: @"C:\Windows\System32\sysmon.exe"));
        Assert.Equal(SysmonStage.NotInstalled, p.Stage);
        Assert.True(p.CanApply);
        Assert.Single(p.Steps);
    }

    [Fact]
    public void Without_admin_nothing_can_be_applied()
    {
        Assert.Equal(SysmonStage.NeedsAdmin, SysmonSetup.Plan(Facts(admin: false, feature: null)).Stage);
        var p = SysmonSetup.Plan(Facts(admin: false, feature: null, exe: @"C:\Windows\System32\sysmon.exe"));
        Assert.Equal(SysmonStage.NeedsAdmin, p.Stage);
        Assert.False(p.CanApply);
    }

    [Fact]
    public void Windows_without_the_feature_is_unsupported()
    {
        var p = SysmonSetup.Plan(Facts(feature: "NotPresent"));
        Assert.Equal(SysmonStage.Unsupported, p.Stage);
        Assert.False(p.CanApply);
    }
}

public sealed class SysmonApiTests : IAsyncDisposable
{
    private const string Token = "sysmon-token-0123456789";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-sm-" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private async Task<HttpClient> Client(ISysmonControl? control)
    {
        Directory.CreateDirectory(_dir);
        _app = WebServer.Build(new WebOptions(_dir, 0, Token, _dir, Sysmon: control), b => b.WebHost.UseTestServer());
        await _app.StartAsync();
        var c = _app.GetTestClient();
        c.BaseAddress = new Uri("http://127.0.0.1/");
        c.DefaultRequestHeaders.Add(WebServer.HeaderName, Token);
        return c;
    }

    private static async Task<JsonElement> Json(HttpResponseMessage r) => JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement;

    [Fact]
    public async Task Apply_runs_the_plan_and_returns_the_new_state()
    {
        var fake = new FakeSysmon(new SysmonFacts(true, "Disabled", [], "missing", null, null));
        var c = await Client(fake);

        var before = await Json(await c.GetAsync("api/sysmon"));
        Assert.Equal("FeatureOff", before.GetProperty("plan").GetProperty("stage").GetString());

        var r = await c.PostAsync("api/sysmon/apply", null);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal("Ready", (await Json(r)).GetProperty("plan").GetProperty("stage").GetString());
        Assert.Equal(1, fake.Applies);
    }

    [Fact]
    public async Task Apply_refuses_when_sysmon_is_already_set_up()
    {
        var fake = new FakeSysmon(new SysmonFacts(true, "Enabled", [new("Sysmon64", @"C:\Windows\Sysmon64.exe", "Running", false)], "ok", "rules", null));
        var c = await Client(fake);

        var r = await c.PostAsync("api/sysmon/apply", null);
        Assert.Equal(HttpStatusCode.Conflict, r.StatusCode);
        Assert.Equal(0, fake.Applies);
    }

    [Fact]
    public async Task A_failed_apply_comes_back_as_a_message()
    {
        var fake = new FakeSysmon(new SysmonFacts(true, "Disabled", [], "missing", null, null)) { Error = "开启 Windows 功能 Sysmon 失败" };
        var c = await Client(fake);
        var r = await c.PostAsync("api/sysmon/apply", null);
        Assert.Equal(HttpStatusCode.BadGateway, r.StatusCode);
        Assert.Contains("失败", (await Json(r)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Without_a_control_sysmon_is_not_available()
    {
        var c = await Client(null);
        Assert.False((await Json(await c.GetAsync("api/sysmon"))).GetProperty("available").GetBoolean());
        Assert.Equal(HttpStatusCode.Conflict, (await c.PostAsync("api/sysmon/apply", null)).StatusCode);
    }

    [Fact]
    public async Task Serves_the_recommended_config()
    {
        var c = await Client(null);
        var text = await (await c.GetAsync("api/sysmon/recommended")).Content.ReadAsStringAsync();
        Assert.Contains("<Sysmon schemaversion", text);
    }

    private sealed class FakeSysmon(SysmonFacts facts) : ISysmonControl
    {
        private SysmonFacts _facts = facts;

        public int Applies { get; private set; }

        public string? Error { get; init; }

        public Task<SysmonFacts> ReadAsync(CancellationToken ct) => Task.FromResult(_facts);

        public Task<string?> ApplyRecommendedAsync(SysmonPlan plan, CancellationToken ct)
        {
            Applies++;
            if (Error is null)
            {
                _facts = _facts with
                {
                    FeatureState = "Enabled",
                    Services = [new SysmonService("Sysmon", @"C:\Windows\System32\sysmon.exe", "Running", true)],
                    ChannelState = "ok",
                };
            }

            return Task.FromResult(Error);
        }
    }
}
