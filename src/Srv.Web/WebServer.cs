using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.AspNetCore.HostFiltering;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging;
using Srv.Core;
using Srv.Storage;

namespace Srv.Web;

/// <summary>Settings for the local web UI.</summary>
/// <param name="DataDir">Folder with the daily SQLite files.</param>
/// <param name="Port">TCP port on 127.0.0.1.</param>
/// <param name="Token">Access token. Every request needs it (cookie, header or the first URL).</param>
/// <param name="WebRoot">Folder with index.html and friends; defaults to wwwroot next to the program.</param>
/// <param name="LlmHandler">Replaces the HTTP stack for model calls; for tests.</param>
/// <param name="Collector">Start/stop control for the page; null serves data only.</param>
public sealed record WebOptions(
    string DataDir,
    int Port,
    string Token,
    string? WebRoot = null,
    HttpMessageHandler? LlmHandler = null,
    ICollectorControl? Collector = null,
    ISysmonControl? Sysmon = null,
    IInventorySource? Inventory = null,
    TimeSpan? InventoryEvery = null)
{
    public const int DefaultPort = 5280;

    /// <summary>The address to open in a browser; it logs the browser in with the token.</summary>
    public string LoginUrl => $"http://127.0.0.1:{Port}/?token={Uri.EscapeDataString(Token)}";
}

/// <summary>
/// The local web UI: static page plus a small JSON API over the daily databases.
/// Listens on 127.0.0.1 only and requires a token, because the data shows what the user runs.
/// </summary>
public static class WebServer
{
    public const string CookieName = "srv_token";
    public const string HeaderName = "X-Srv-Token";
    private const string TokenFile = "web-token.txt";

    /// <summary>
    /// Reads the token kept in the data folder, or creates one. Keeping it means a bookmarked
    /// address still works after a restart; delete the file to issue a new one.
    /// </summary>
    public static string LoadOrCreateToken(string dataDir)
    {
        Directory.CreateDirectory(dataDir);
        var path = Path.Combine(dataDir, TokenFile);
        if (File.Exists(path))
        {
            var existing = File.ReadAllText(path).Trim();
            if (existing.Length >= 16)
            {
                return existing;
            }
        }

        var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        File.WriteAllText(path, token);
        return token;
    }

    /// <summary>Builds the app without starting it. <paramref name="configure"/> lets tests swap the server.</summary>
    public static WebApplication Build(WebOptions options, Action<WebApplicationBuilder>? configure = null)
    {
        var webRoot = options.WebRoot ?? Path.Combine(AppContext.BaseDirectory, "wwwroot");
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            ContentRootPath = AppContext.BaseDirectory,
            WebRootPath = webRoot,
        });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, options.Port));
        builder.Services.Configure<JsonOptions>(j => j.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase);

        // A page from another site must not reach the API by pointing its own host name at 127.0.0.1.
        builder.Services.Configure<HostFilteringOptions>(h =>
            h.AllowedHosts = ["127.0.0.1", "localhost", "[::1]"]);
        configure?.Invoke(builder);

        var app = builder.Build();
        app.UseHostFiltering();
        app.Use(TokenGate(options.Token));
        app.UseDefaultFiles();
        app.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = new PhysicalFileProvider(webRoot),
            OnPrepareResponse = c => c.Context.Response.Headers.CacheControl = "no-cache",
        });

        var reports = new AwayReportBuilder(options.DataDir);
        var api = app.MapGroup("/api");

        api.MapGet("/series", (HttpRequest r) =>
            Range(r, out var from, out var to, out var problem)
                ? Results.Ok(reports.Series(from, to, Bucket(r, from, to)))
                : problem);

        api.MapGet("/summary", (HttpRequest r) =>
            Range(r, out var from, out var to, out var problem)
                ? Results.Ok(reports.Summarize(from, to, Int(r, "top", 10, 1, 50)))
                : problem);

        api.MapGet("/away", (HttpRequest r) =>
            Range(r, out var from, out var to, out var problem)
                ? Results.Ok(reports.Build(from, to, TimeSpan.FromMinutes(Int(r, "minutes", 5, 1, 1440)), Int(r, "top", 5, 1, 50))
                    .Select(a => new { report = a, summary = AwayReportFormatter.Summary(a) }))
                : problem);

        api.MapGet("/network", (HttpRequest r) =>
            Range(r, out var from, out var to, out var problem)
                ? Results.Ok(reports.Network(from, to, Int(r, "top", 20, 1, 100), Int(r, "dest", 8, 1, 50)))
                : problem);

        var inventory = new InventoryScanner(new InventoryStore(options.DataDir), options.Inventory);
        MapInventory(api.MapGroup("/inventory"), inventory);
        if (options.Inventory is not null && options.InventoryEvery is { } every)
        {
            app.Lifetime.ApplicationStarted.Register(() => _ = inventory.RunPeriodicAsync(every, app.Lifetime.ApplicationStopping));
        }

        MapLlm(api.MapGroup("/llm"), options, reports, inventory.Store);
        MapCollector(api.MapGroup("/collector"), options.Collector);
        MapSysmon(api.MapGroup("/sysmon"), options.Sysmon);

        api.MapGet("/info", () => Results.Ok(new { dataDir = Path.GetFullPath(options.DataDir), nowUtc = DateTime.UtcNow }));
        return app;
    }

    private static void MapCollector(RouteGroupBuilder g, ICollectorControl? control)
    {
        g.MapGet("/", () => Results.Ok(control?.Status ?? CollectorStatus.ReadOnly));

        g.MapPost("/start", async () =>
        {
            if (control is null)
            {
                return Results.Json(new { error = "这个窗口只用来查看数据，不能采集。" }, statusCode: StatusCodes.Status409Conflict);
            }

            if (!control.Status.IsAdmin)
            {
                return Results.Json(new { error = "采集需要管理员权限。", needAdmin = true }, statusCode: StatusCodes.Status403Forbidden);
            }

            return await control.StartAsync() is { } error
                ? Results.Json(new { error }, statusCode: StatusCodes.Status409Conflict)
                : Results.Ok(control.Status);
        });

        g.MapPost("/stop", async () =>
        {
            if (control is not null)
            {
                await control.StopAsync();
            }

            return Results.Ok(control?.Status ?? CollectorStatus.ReadOnly);
        });

        g.MapPost("/elevate", async () =>
        {
            if (control is null)
            {
                return Results.Json(new { error = "这个窗口只用来查看数据，不能采集。" }, statusCode: StatusCodes.Status409Conflict);
            }

            return await control.RelaunchElevatedAsync() is { } error
                ? Results.Json(new { error }, statusCode: StatusCodes.Status409Conflict)
                : Results.Ok(new { restarting = true });
        });
    }

    /// <summary>The recommended Sysmon config shipped next to the program.</summary>
    public static string RecommendedSysmonConfig => Path.Combine(AppContext.BaseDirectory, "config", "sysmon-recommended.xml");

    private static readonly SemaphoreSlim SysmonGate = new(1, 1);

    private static void MapInventory(RouteGroupBuilder g, InventoryScanner scanner)
    {
        g.MapGet("/", (HttpRequest r) =>
        {
            if (!Range(r, out var from, out var to, out var problem))
            {
                return problem;
            }

            var changes = scanner.Store.Changes(from, to);
            var changed = changes.Select(c => InventoryDiff.Id(c.Item)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var dated = scanner.Store.DatedBetween(from, to)
                .Where(i => !changed.Contains(InventoryDiff.Id(i)))
                .TakeLast(200)
                .ToList();
            return Results.Ok(new { status = scanner.Status, kinds = scanner.Store.Kinds(), changes, dated });
        });

        g.MapPost("/scan", async (CancellationToken ct) =>
        {
            if (!scanner.Status.Available)
            {
                return Results.Json(new { error = "这个窗口不能检查系统变化。" }, statusCode: StatusCodes.Status409Conflict);
            }

            var result = await scanner.ScanAsync(ct);
            if (result is null)
            {
                var status = scanner.Status;
                return status.LastError is { } error && !status.Scanning
                    ? Results.Json(new { error, status }, statusCode: StatusCodes.Status500InternalServerError)
                    : Results.Json(new { error = "正在检查，请稍候。", status }, statusCode: StatusCodes.Status409Conflict);
            }

            return Results.Ok(new { status = scanner.Status, changes = result.Changes.Count, baselineKinds = result.BaselineKinds, items = result.Items });
        });
    }

    private static void MapSysmon(RouteGroupBuilder g, ISysmonControl? control)
    {
        g.MapGet("/", async (CancellationToken ct) =>
            control is null
                ? Results.Ok(new { available = false })
                : Results.Ok(new { available = true, plan = SysmonSetup.Plan(await control.ReadAsync(ct)) }));

        g.MapGet("/recommended", () =>
            File.Exists(RecommendedSysmonConfig)
                ? Results.File(RecommendedSysmonConfig, "text/plain; charset=utf-8")
                : Results.NotFound());

        g.MapPost("/apply", async (CancellationToken ct) =>
        {
            if (control is null)
            {
                return Results.Json(new { error = "这个窗口不能修改 Sysmon。" }, statusCode: StatusCodes.Status409Conflict);
            }

            // One change at a time: a double click must not run two installs.
            if (!await SysmonGate.WaitAsync(0, ct))
            {
                return Results.Json(new { error = "正在处理上一次请求，请稍候。" }, statusCode: StatusCodes.Status409Conflict);
            }

            try
            {
                var plan = SysmonSetup.Plan(await control.ReadAsync(ct));
                if (!plan.CanApply)
                {
                    return Results.Json(new { error = plan.Summary, plan }, statusCode: StatusCodes.Status409Conflict);
                }

                if (await control.ApplyRecommendedAsync(plan, ct) is { } error)
                {
                    return Results.Json(new { error, plan = SysmonSetup.Plan(await control.ReadAsync(ct)) }, statusCode: StatusCodes.Status502BadGateway);
                }

                return Results.Ok(new { available = true, plan = SysmonSetup.Plan(await control.ReadAsync(ct)) });
            }
            finally
            {
                SysmonGate.Release();
            }
        });
    }

    /// <summary>Range for a model request, from the page.</summary>
    public sealed record RangeBody(DateTime From, DateTime To);

    /// <summary>New settings from the page. An empty <see cref="ApiKey"/> keeps the stored key.</summary>
    public sealed record LlmConfigUpdate(LlmSettings Settings, string? ApiKey, bool ClearKey);

    private static void MapLlm(RouteGroupBuilder llm, WebOptions options, AwayReportBuilder reports, InventoryStore inventory)
    {
        var store = new LlmSettingsStore(options.DataDir);
        var client = new LlmClient(options.LlmHandler);

        object View()
        {
            var (settings, key) = store.Load();
            return new
            {
                settings,
                hasKey = key is not null,
                keyHint = LlmSettingsStore.Hint(key),
                keyProtection = LlmSettingsStore.KeyProtection,
                defaultSystemPrompt = LlmPrompt.DefaultSystemPrompt,
            };
        }

        (string System, string User)? Prompt(RangeBody b, out IResult problem)
        {
            problem = Results.Empty;
            var from = b.From.ToUniversalTime();
            var to = b.To.ToUniversalTime();
            if (to <= from || to - from > TimeSpan.FromDays(31))
            {
                problem = Results.BadRequest(new { error = "时段无效：结束要晚于开始，且不超过 31 天" });
                return null;
            }

            var bucket = (int)Math.Max(10, Math.Ceiling((to - from).TotalSeconds / 200 / 10) * 10);
            var user = LlmPrompt.Build(
                reports.Summarize(from, to, 10),
                reports.Build(from, to, TimeSpan.FromMinutes(5), 3),
                reports.Series(from, to, bucket),
                network: reports.Network(from, to, 12, 5),
                systemChanges: inventory.Changes(from, to));
            var system = store.Load().Settings.SystemPrompt is { Length: > 0 } custom ? custom : LlmPrompt.DefaultSystemPrompt;
            return (system, user);
        }

        llm.MapGet("/config", () => Results.Ok(View()));

        llm.MapPut("/config", (LlmConfigUpdate u) =>
        {
            if (u.Settings.Validate() is { } error)
            {
                return Results.BadRequest(new { error });
            }

            var settings = u.Settings with
            {
                BaseUrl = u.Settings.BaseUrl.Trim(),
                Model = u.Settings.Model.Trim(),
                SystemPrompt = string.IsNullOrWhiteSpace(u.Settings.SystemPrompt) ? null : u.Settings.SystemPrompt,
            };
            store.Save(settings, string.IsNullOrWhiteSpace(u.ApiKey) ? null : u.ApiKey.Trim(), u.ClearKey);
            return Results.Ok(View());
        });

        // What would be sent, so the user can check it before anything leaves the machine.
        llm.MapPost("/preview", (RangeBody b) =>
            Prompt(b, out var problem) is { } p ? Results.Ok(new { system = p.System, user = p.User }) : problem);

        llm.MapPost("/explain", async (RangeBody b, CancellationToken ct) =>
        {
            if (Prompt(b, out var problem) is not { } p)
            {
                return problem;
            }

            var (settings, key) = store.Load();
            try
            {
                return Results.Ok(await client.CompleteAsync(settings, key, p.System, p.User, ct));
            }
            catch (LlmException e)
            {
                return Results.Json(new { error = e.Message }, statusCode: StatusCodes.Status502BadGateway);
            }
        });

        llm.MapPost("/test", async (CancellationToken ct) =>
        {
            var (settings, key) = store.Load();
            try
            {
                var a = await client.CompleteAsync(settings with { MaxTokens = Math.Max(settings.MaxTokens, 64) }, key, "这是一次连通性测试。", "请只回复两个字：收到", ct);
                return Results.Ok(a);
            }
            catch (LlmException e)
            {
                return Results.Json(new { error = e.Message }, statusCode: StatusCodes.Status502BadGateway);
            }
        });
    }

    /// <summary>
    /// Lets a request through when it carries the token. A browser opening <c>/?token=…</c> gets a
    /// cookie and is sent to <c>/</c>, so the token does not stay in the address bar or history.
    /// </summary>
    private static Func<HttpContext, Func<Task>, Task> TokenGate(string token)
    {
        var expected = Encoding.UTF8.GetBytes(token);
        bool Matches(string? candidate) =>
            candidate is not null
            && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(candidate), expected);

        return async (ctx, next) =>
        {
            var query = ctx.Request.Query["token"].ToString();
            if (query.Length > 0 && Matches(query))
            {
                ctx.Response.Cookies.Append(CookieName, token, new CookieOptions
                {
                    HttpOnly = true,
                    SameSite = SameSiteMode.Strict,
                    IsEssential = true,
                    MaxAge = TimeSpan.FromDays(365),
                });
                ctx.Response.Redirect(ctx.Request.Path);
                return;
            }

            if (Matches(ctx.Request.Cookies[CookieName]) || Matches(ctx.Request.Headers[HeaderName].ToString()))
            {
                await next();
                return;
            }

            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
            ctx.Response.ContentType = "text/plain; charset=utf-8";
            await ctx.Response.WriteAsync("需要访问令牌：请使用采集器启动时打印的地址打开，令牌也保存在数据目录的 web-token.txt 里。");
        };
    }

    /// <summary>Reads from/to (ISO 8601) or hours (back from now). Default: the last 24 hours.</summary>
    private static bool Range(HttpRequest r, out DateTime fromUtc, out DateTime toUtc, out IResult problem)
    {
        problem = Results.Empty;
        var now = DateTime.UtcNow;
        toUtc = now;
        fromUtc = now.AddHours(-24);
        if (r.Query.TryGetValue("hours", out var h))
        {
            if (!double.TryParse(h, NumberStyles.Float, CultureInfo.InvariantCulture, out var hours) || hours <= 0 || hours > 24 * 31)
            {
                problem = Results.BadRequest("hours must be between 0 and 744");
                return false;
            }

            fromUtc = now.AddHours(-hours);
        }

        if (r.Query.TryGetValue("from", out var f) && !TryUtc(f, out fromUtc)
            || r.Query.TryGetValue("to", out var t) && !TryUtc(t, out toUtc))
        {
            problem = Results.BadRequest("from/to must be ISO 8601 times");
            return false;
        }

        if (toUtc <= fromUtc)
        {
            problem = Results.BadRequest("to must be after from");
            return false;
        }

        return true;
    }

    private static bool TryUtc(string? s, out DateTime utc) =>
        DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out utc);

    /// <summary>Bucket length: the caller's choice, else about 1500 points over the range, at least 10 s.</summary>
    private static int Bucket(HttpRequest r, DateTime from, DateTime to)
    {
        var auto = (int)Math.Max(10, Math.Ceiling((to - from).TotalSeconds / 1500 / 10) * 10);
        return Int(r, "bucket", auto, 1, 86400);
    }

    private static int Int(HttpRequest r, string name, int fallback, int min, int max) =>
        int.TryParse(r.Query[name], NumberStyles.Integer, CultureInfo.InvariantCulture, out var v)
            ? Math.Clamp(v, min, max)
            : fallback;
}
