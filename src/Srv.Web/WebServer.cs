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
/// <param name="Notifier">Shows Windows notifications for alerts; null logs alerts on the page only.</param>
/// <param name="Inspector">Reads signatures and version info of program files; null leaves them empty.</param>
/// <param name="MonitorEvery">How often the self-check, program profiles and alert rules run; null runs them only on request (tests).</param>
/// <param name="Service">Installs and removes the Windows service; null where that is not possible.</param>
public sealed record WebOptions(
    string DataDir,
    int Port,
    string Token,
    string? WebRoot = null,
    HttpMessageHandler? LlmHandler = null,
    ICollectorControl? Collector = null,
    ISysmonControl? Sysmon = null,
    IInventorySource? Inventory = null,
    TimeSpan? InventoryEvery = null,
    INotifier? Notifier = null,
    IProgramInspector? Inspector = null,
    TimeSpan? MonitorEvery = null,
    IServiceControl? Service = null)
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
    public const string TokenFile = "web-token.txt";

    /// <summary>
    /// Reads the token kept in the data folder (its <see cref="DataLayout.UserFolder"/> in service mode), or creates one. Keeping it means a bookmarked
    /// address still works after a restart; delete the file to issue a new one.
    /// </summary>
    public static string LoadOrCreateToken(string dataDir)
    {
        Directory.CreateDirectory(dataDir);
        var path = Path.Combine(DataLayout.UserDir(dataDir), TokenFile);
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
            WebRootPath = Directory.Exists(webRoot) ? webRoot : null,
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
        var files = PageFiles(options.WebRoot);
        app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = files });
        app.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = files,
            OnPrepareResponse = c => c.Context.Response.Headers.CacheControl = "no-cache",
        });

        var reports = new AwayReportBuilder(options.DataDir);
        var settings = new AppSettingsStore(options.DataDir);
        var programs = new ProgramStore(options.DataDir);
        var inventoryStore = new InventoryStore(options.DataDir);
        var health = new HealthMonitor(options.DataDir, settings, options.Collector);
        var profiler = new ProgramProfiler(reports, programs, options.Inspector, settings);
        var alerts = new AlertMonitor(reports, programs, inventoryStore, settings, options.Notifier);
        var llm = new LlmService(options.DataDir, reports, inventoryStore, programs, options.LlmHandler);
        var exporter = new ReportExporter(reports, inventoryStore, programs, llm);
        if (options.MonitorEvery is { } monitorEvery)
        {
            app.Lifetime.ApplicationStarted.Register(() =>
            {
                var stop = app.Lifetime.ApplicationStopping;
                _ = health.RunPeriodicAsync(monitorEvery, stop);
                _ = Task.Run(async () =>
                {
                    // Profiles first, so a new program's alert can say whether it is signed.
                    await profiler.RunOnceAsync(stop);
                    _ = profiler.RunPeriodicAsync(monitorEvery, stop);
                    _ = alerts.RunPeriodicAsync(TimeSpan.FromSeconds(Math.Max(10, monitorEvery.TotalSeconds / 2)), stop);
                }, stop);
            });
        }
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

        // Machine sessions (boot / sleep / shutdown), sign-ins and processes backfilled at collection start.
        var sessions = new SessionStore(options.DataDir);
        api.MapGet("/sessions", (HttpRequest r) =>
            Range(r, out var from, out var to, out var problem) ? Results.Ok(sessions.Read(from, to)) : problem);

        // The new day files: process starts and stops with their keys (more kinds follow in M2).
        var events = new Srv.Storage.Events.EventReader(options.DataDir);
        api.MapGet("/events/processes", (HttpRequest r) =>
        {
            if (!Range(r, out var from, out var to, out var problem))
            {
                return problem;
            }

            var image = r.Query["image"].ToString();
            var rows = events.ProcessEvents(from, to, Int(r, "limit", 2000, 1, 10_000));
            return Results.Ok(image.Length == 0 ? rows : rows.Where(e => e.Image?.Contains(image, StringComparison.OrdinalIgnoreCase) == true).ToList());
        });

        api.MapGet("/events/network", (HttpRequest r) => Range(r, out var from, out var to, out var problem)
            ? Results.Ok(Filter(events.NetFlows(from, to, Int(r, "limit", 5000, 1, 10_000)), r, f => f.Image, f => f.RemoteAddress))
            : problem);
        api.MapGet("/events/dns", (HttpRequest r) => Range(r, out var from, out var to, out var problem)
            ? Results.Ok(Filter(events.Dns(from, to, Int(r, "limit", 5000, 1, 10_000)), r, d => d.Image, d => d.Name))
            : problem);
        api.MapGet("/events/beacons", (HttpRequest r) => Range(r, out var from, out var to, out var problem)
            ? Results.Ok(Filter(events.Beacons(from, to, Int(r, "limit", 5000, 1, 10_000)), r, b => b.Image, b => b.RemoteAddress))
            : problem);

        api.MapGet("/events/watch", (HttpRequest r) => Range(r, out var from, out var to, out var problem)
            ? Results.Ok(Filter(events.WatchEvents(from, to, Int(r, "limit", 5000, 1, 10_000)), r, w => w.Image, w => w.Target + " " + w.Detail)
                .Where(w => r.Query["area"].ToString() is not { Length: > 0 } area || w.Area.Equals(area, StringComparison.OrdinalIgnoreCase)).ToList())
            : problem);
        api.MapGet("/events/minutes", (HttpRequest r) => Range(r, out var from, out var to, out var problem)
            ? Results.Ok(Filter(events.MinuteMetrics(from, to, Int(r, "limit", 20_000, 1, 100_000)), r, m => m.Image, m => m.Image))
            : problem);
        api.MapGet("/events/snapshots", (HttpRequest r) => Range(r, out var from, out var to, out var problem)
            ? Results.Ok(events.Snapshots(from, to))
            : problem);
        api.MapGet("/events/snapshot", (HttpRequest r) =>
            DateTime.TryParse(r.Query["taken"], System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var taken)
                ? Results.Ok(Srv.Core.Metrics.MetricFrames.Top(events.SnapshotFrames(taken), Int(r, "top", 10, 1, 1000)))
                : Results.BadRequest(new { error = "taken 需要快照时间（UTC，ISO 8601）" }));

        // The collector's 30-minute ring buffer (2 s, every process), and freezing it into today's event file.
        var metricsApi = api.MapGroup("/metrics");
        metricsApi.MapGet("/recent", async (HttpRequest r) =>
            Results.Ok(options.Collector is { } c ? await c.RecentAsync(Int(r, "minutes", 5, 1, 30), Int(r, "top", 10, 1, 50)) : []));
        metricsApi.MapPost("/freeze", async (HttpRequest r) =>
        {
            if (options.Collector is not { } c)
            {
                return Results.Json(new { error = "这个窗口只用来查看数据，没有采集。" }, statusCode: StatusCodes.Status409Conflict);
            }

            var result = await c.FreezeAsync(r.Query["reason"].FirstOrDefault() ?? "页面冻结");
            return result.Error is null ? Results.Ok(result) : Results.Json(result, statusCode: StatusCodes.Status409Conflict);
        });

        // With the service installed only it writes state.db; a running collector rescans every 15 minutes by itself.
        var inventory = new InventoryScanner(
            inventoryStore,
            options.Service?.State().Installed == true ? null : options.Inventory,
            () => options.Collector?.Status.Running == true);
        MapInventory(api.MapGroup("/inventory"), inventory, programs);
        if (options.Inventory is not null && options.InventoryEvery is { } every)
        {
            app.Lifetime.ApplicationStarted.Register(() => _ = inventory.RunPeriodicAsync(every, app.Lifetime.ApplicationStopping));
        }

        MapLlm(api.MapGroup("/llm"), llm);
        MapCollector(api.MapGroup("/collector"), options.Collector);
        MapService(api.MapGroup("/service"), options.Service);
        MapSysmon(api.MapGroup("/sysmon"), options.Sysmon);
        MapResources(api.MapGroup("/resources"), reports);
        MapHealth(api.MapGroup("/health"), health, settings);
        MapPrograms(api.MapGroup("/programs"), profiler);
        MapSuspects(api.MapGroup("/suspects"), new SuspectService(inventoryStore, programs, options.Inspector, events: events));
        MapAlerts(api.MapGroup("/alerts"), alerts, programs);
        MapExport(api, exporter);

        api.MapGet("/info", () => Results.Ok(new
        {
            dataDir = Path.GetFullPath(options.DataDir),
            nowUtc = DateTime.UtcNow,
            version = HealthMonitor.Version,
        }));
        return app;
    }

    /// <summary>
    /// The page: <paramref name="webRoot"/> when given (tests), else a wwwroot folder next to the program
    /// (development builds), else the copy embedded in the program (single-file release).
    /// </summary>
    public static IFileProvider PageFiles(string? webRoot = null)
    {
        if (webRoot is not null)
        {
            return new PhysicalFileProvider(Path.GetFullPath(webRoot));
        }

        var beside = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        return Directory.Exists(beside)
            ? new PhysicalFileProvider(beside)
            : new ManifestEmbeddedFileProvider(typeof(WebServer).Assembly, "wwwroot");
    }

    private static void MapResources(RouteGroupBuilder g, AwayReportBuilder reports)
    {
        g.MapGet("/series", (HttpRequest r) =>
            Range(r, out var from, out var to, out var problem)
                ? Results.Ok(reports.ResourceSeries(from, to, Bucket(r, from, to)))
                : problem);

        g.MapGet("/", (HttpRequest r) =>
            Range(r, out var from, out var to, out var problem)
                ? Results.Ok(reports.Resources(from, to, Int(r, "top", 15, 1, 100), r.Query["sort"].ToString() is { Length: > 0 } sort ? sort : "cpu"))
                : problem);
    }

    private static void MapHealth(RouteGroupBuilder g, HealthMonitor health, AppSettingsStore settings)
    {
        g.MapGet("/", () => Results.Ok(health.Read()));

        g.MapPost("/cleanup", async () => Results.Ok(new { cleanup = await health.CheckAsync(manual: true), health = health.Read() }));

        g.MapGet("/settings", () => Results.Ok(settings.Load()));

        g.MapPut("/settings", (AppSettings s) =>
        {
            s = s with { Health = s.Health ?? new(), Alerts = s.Alerts ?? new(), Mcp = s.Mcp ?? new() };
            if (s.Validate() is { } error)
            {
                return Results.BadRequest(new { error });
            }

            settings.Save(s);
            return Results.Ok(s);
        });
    }

    /// <summary>A user's mark from the page.</summary>
    public sealed record MarkBody(string Path, string? Mark, string? Note);

    public sealed record WhitelistBody(string Kind, string Value, string? Note);

    // Suspect scoring (task book §6): rules with evidence, context reductions, levels; whitelist by thumbprint or hash.
    private static void MapSuspects(RouteGroupBuilder g, SuspectService suspects)
    {
        // ?level=hint|suspect|high (the lowest level listed; default hint), ?all=true also lists scores below 20 and whitelisted ones.
        // The first call starts a run; ?wait=true waits for it.
        g.MapGet("/", async (HttpRequest r) =>
        {
            if (suspects.Last is null || r.Query["refresh"] == "true")
            {
                var run = suspects.Refresh();
                if (r.Query["wait"] == "true")
                {
                    try
                    {
                        await run.WaitAsync(TimeSpan.FromMinutes(10));
                    }
                    catch (Exception e) when (e is TimeoutException or IOException or UnauthorizedAccessException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException)
                    {
                    }
                }
            }

            var all = r.Query["all"] == "true";
            var min = r.Query["level"].ToString() switch
            {
                Srv.Core.Scoring.SuspectLevel.High => Srv.Core.Scoring.SuspectLevel.HighAt,
                Srv.Core.Scoring.SuspectLevel.Suspect => Srv.Core.Scoring.SuspectLevel.SuspectAt,
                _ => Srv.Core.Scoring.SuspectLevel.HintAt,
            };
            var list = suspects.Last?.Suspects ?? [];
            var counts = list.GroupBy(s => s.Level).ToDictionary(x => x.Key, x => x.Count());
            return Results.Ok(new
            {
                status = suspects.Status,
                counts,
                rules = Srv.Core.Scoring.SuspectRules.All,
                suspects = list.Where(s => all || s.Score >= min).Take(Int(r, "top", 500, 1, 5000)),
            });
        });

        g.MapPost("/refresh", () =>
        {
            _ = suspects.Refresh();
            return Results.Ok(suspects.Status);
        });

        g.MapGet("/whitelist", () => Results.Ok(suspects.Programs.Whitelist()));

        g.MapPut("/whitelist", (WhitelistBody b) =>
        {
            try
            {
                var entry = suspects.Programs.AddWhitelist(b.Kind, b.Value, b.Note);
                _ = suspects.Refresh();
                return Results.Ok(entry);
            }
            catch (ArgumentException e)
            {
                return Results.BadRequest(new { error = e.Message });
            }
        });

        g.MapDelete("/whitelist", (HttpRequest r) =>
        {
            var removed = suspects.Programs.RemoveWhitelist(r.Query["kind"].ToString(), r.Query["value"].ToString());
            if (removed)
            {
                _ = suspects.Refresh();
            }

            return removed ? Results.Ok(new { removed }) : Results.NotFound(new { error = "白名单里没有这一项" });
        });
    }

    private static void MapPrograms(RouteGroupBuilder g, ProgramProfiler profiler)
    {
        // ?from&to: programs seen in the range. ?paths=a|b: these programs. Neither: all.
        g.MapGet("/", (HttpRequest r) =>
        {
            IEnumerable<ProgramProfile> list;
            if (r.Query["paths"].ToString() is { Length: > 0 } paths)
            {
                list = profiler.Store.Get(paths.Split('|', StringSplitOptions.RemoveEmptyEntries)).Values;
            }
            else if (r.Query.ContainsKey("from") || r.Query.ContainsKey("hours"))
            {
                if (!Range(r, out var from, out var to, out var problem))
                {
                    return problem;
                }

                list = profiler.Store.List(from, to);
            }
            else
            {
                list = profiler.Store.List();
            }

            return Results.Ok(new { status = profiler.Status, programs = list.Take(Int(r, "top", 2000, 1, 20000)) });
        });

        g.MapPut("/mark", (MarkBody b) =>
        {
            if (b.Mark is not (null or "" or ProgramMark.Known or ProgramMark.Suspicious))
            {
                return Results.BadRequest(new { error = "标记只能是 known、suspicious 或空" });
            }

            return profiler.Store.SetMark(b.Path, string.IsNullOrEmpty(b.Mark) ? null : b.Mark, b.Note)
                ? Results.Ok(profiler.Store.Get([b.Path]).Values.First())
                : Results.NotFound(new { error = "没有这个程序的记录" });
        });

        g.MapPost("/refresh", async (CancellationToken ct) =>
        {
            var added = await profiler.RunOnceAsync(ct);
            return Results.Ok(new { added = added.Count, status = profiler.Status });
        });
    }

    private static void MapAlerts(RouteGroupBuilder g, AlertMonitor alerts, ProgramStore programs)
    {
        g.MapGet("/", (HttpRequest r) => Results.Ok(new
        {
            canNotify = alerts.CanNotify,
            alerts = programs.Alerts(Int(r, "limit", 50, 1, 500)),
        }));

        g.MapPost("/test", () => Results.Ok(alerts.Test()));

        g.MapPost("/check", async () => Results.Ok(await alerts.CheckAsync()));
    }

    private static void MapExport(RouteGroupBuilder api, ReportExporter exporter)
    {
        // GET so the browser can download it with a plain link.
        api.MapGet("/export", async (HttpRequest r, CancellationToken ct) =>
        {
            if (!Range(r, out var from, out var to, out var problem))
            {
                return problem;
            }

            if (to - from > TimeSpan.FromDays(31))
            {
                return Results.BadRequest(new { error = "导出的时段不能超过 31 天" });
            }

            var format = r.Query["format"].ToString() == "md" ? "md" : "html";
            var result = await exporter.ExportAsync(
                new ExportRequest(from, to, format, Ai: r.Query["ai"] == "1", Mask: r.Query["mask"] != "0", Title: r.Query["title"].ToString() is { Length: > 0 } t ? t : null),
                ct);
            if (result.AiError is not null)
            {
                r.HttpContext.Response.Headers["X-Srv-Ai-Error"] = Uri.EscapeDataString(result.AiError);
            }

            return Results.File(Encoding.UTF8.GetBytes(result.Content), result.ContentType, result.FileName);
        });
    }

    private static void MapService(RouteGroupBuilder g, IServiceControl? service)
    {
        g.MapGet("/", () => Results.Ok(service?.State() ?? ServiceState.Unsupported));

        g.MapPost("/install", async (CancellationToken ct) =>
        {
            if (service is null)
            {
                return Results.Json(new { error = "这里不能安装服务。" }, statusCode: StatusCodes.Status409Conflict);
            }

            return await service.InstallAsync(ct) is { } error
                ? Results.Json(new { error }, statusCode: StatusCodes.Status409Conflict)
                : Results.Ok(service.State());
        });

        g.MapPost("/uninstall", async (CancellationToken ct) =>
        {
            if (service is null)
            {
                return Results.Json(new { error = "这里不能卸载服务。" }, statusCode: StatusCodes.Status409Conflict);
            }

            return await service.UninstallAsync(ct) is { } error
                ? Results.Json(new { error }, statusCode: StatusCodes.Status409Conflict)
                : Results.Ok(service.State());
        });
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

            if (control.Status.Mode == "service")
            {
                return Results.Json(new { error = "已安装为服务，由服务一直采集。要改回手动采集，请在设置里卸载服务。" }, statusCode: StatusCodes.Status409Conflict);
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

    /// <summary>
    /// A file holding the recommended Sysmon config: the copy next to the program, else the embedded copy
    /// written to a temporary file (single-file release).
    /// </summary>
    public static string RecommendedSysmonConfig
    {
        get
        {
            var beside = Path.Combine(AppContext.BaseDirectory, "config", "sysmon-recommended.xml");
            if (File.Exists(beside))
            {
                return beside;
            }

            var temp = Path.Combine(Path.GetTempPath(), "srv-sysmon-recommended.xml");
            if (RecommendedSysmonConfigText() is { } text)
            {
                File.WriteAllText(temp, text);
            }

            return temp;
        }
    }

    /// <summary>The recommended Sysmon config's text, or null when it is missing from the build.</summary>
    public static string? RecommendedSysmonConfigText()
    {
        var beside = Path.Combine(AppContext.BaseDirectory, "config", "sysmon-recommended.xml");
        if (File.Exists(beside))
        {
            return File.ReadAllText(beside);
        }

        var file = new ManifestEmbeddedFileProvider(typeof(WebServer).Assembly, "config").GetFileInfo("sysmon-recommended.xml");
        if (!file.Exists)
        {
            return null;
        }

        using var reader = new StreamReader(file.CreateReadStream());
        return reader.ReadToEnd();
    }

    private static readonly SemaphoreSlim SysmonGate = new(1, 1);

    private static void MapInventory(RouteGroupBuilder g, InventoryScanner scanner, ProgramStore programs)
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

        // Persistence points with the resolved target and the on/off state (MCP list_persistence later reads the same).
        g.MapGet("/persistence", (HttpRequest r) =>
        {
            var kind = r.Query["kind"].ToString();
            var enabledOnly = r.Query["enabledOnly"] == "true";
            var removed = r.Query["removed"] == "true";
            var items = scanner.Store.Items(kind.Length == 0 ? null : kind, includeRemoved: removed)
                .Where(i => kind.Length > 0 || InventoryKind.Persistence.Contains(i.Item.Kind))
                .Where(i => !enabledOnly || i.Item.Enabled != false)
                .Select(i => new
                {
                    i.Item.Kind, i.Item.Key, i.Item.Name, i.Item.Path, i.Item.Target, i.Item.Enabled, i.Item.Flags, i.Item.Detail, i.Item.Publisher,
                    i.FirstSeenUtc, i.LastSeenUtc, i.RemovedUtc,
                })
                .ToList();
            return Results.Ok(items);
        });

        // Installed apps with the install time, its source and how far it can be trusted (task book §5.2).
        g.MapGet("/apps", (HttpRequest r) => Results.Ok(scanner.Store.Apps(includeRemoved: r.Query["removed"] == "true").Select(a => new
        {
            a.Key, a.Name, a.Version, a.Publisher, a.Source, a.InstallLocation,
            installedUtc = a.Installed?.Utc, installTimeSource = a.Installed?.Source, installTimeConfidence = a.Installed?.Confidence,
            a.FirstSeenUtc, a.RemovedUtc,
        })));

        // The program list: installed, persistence targets and run programs (task book §5.1).
        g.MapGet("/programs", (HttpRequest r) =>
        {
            var origin = r.Query["origin"].ToString();
            var windows = OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : @"C:\Windows";
            var list = scanner.Store.Catalog(windows, OperatingSystem.IsWindows() ? File.Exists : null)
                .Where(p => origin.Length == 0 || p.Origin == origin)
                .ToList();
            return Results.Ok(list);
        });

        // Programs grouped into applications with their services and startup items, and orphaned persistence points (§5.6).
        g.MapGet("/clusters", () =>
        {
            var windows = OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : @"C:\Windows";
            Func<string, bool>? exists = OperatingSystem.IsWindows() ? File.Exists : null;
            var catalog = scanner.Store.Catalog(windows, exists);
            var identities = new Dictionary<string, Srv.Core.Apps.FileIdentity>(StringComparer.OrdinalIgnoreCase);
            foreach (var (path, p) in programs.Get(catalog.Select(p => p.Path)))
            {
                identities.TryAdd(path, new Srv.Core.Apps.FileIdentity(p.Company, p.Product, p.Signer));
            }

            var persistence = scanner.Store.Items().Where(i => InventoryKind.Persistence.Contains(i.Item.Kind)).Select(i => i.Item).ToList();
            var (apps, orphans) = Srv.Core.Apps.AppClustering.Build(catalog, scanner.Store.Apps(), persistence, identities, windows, exists);
            return Results.Ok(new
            {
                apps = apps.Select(a => new
                {
                    a.Id, a.Name, a.Origin, a.Root, a.UserWritable, a.AppKey, a.Publisher, a.Version,
                    installedUtc = a.Installed?.Utc, installTimeSource = a.Installed?.Source, installTimeConfidence = a.Installed?.Confidence,
                    a.Programs, a.Persistence, a.Runs, a.LastRunUtc,
                }),
                orphans,
            });
        });

        g.MapPost("/scan", async (CancellationToken ct) =>
        {
            if (!scanner.Status.Available)
            {
                return Results.Json(new { error = "这个窗口不能检查系统变化（装了服务时由服务每 15 分钟检查一次）。" }, statusCode: StatusCodes.Status409Conflict);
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
            RecommendedSysmonConfigText() is { } text
                ? Results.Text(text, "text/plain; charset=utf-8")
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

    private static void MapLlm(RouteGroupBuilder llm, LlmService service)
    {
        var store = service.Store;
        var client = service.Client;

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
            if (LlmService.CheckRange(from, to) is { } error)
            {
                problem = Results.BadRequest(new { error });
                return null;
            }

            return service.Build(from, to);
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

    /// <summary>Keeps rows whose program contains <c>?image=</c> and whose remote end / name contains <c>?q=</c> (case-insensitive).</summary>
    private static List<T> Filter<T>(IEnumerable<T> rows, HttpRequest r, Func<T, string?> image, Func<T, string?> target)
    {
        var i = r.Query["image"].ToString();
        var q = r.Query["q"].ToString();
        return rows.Where(x => (i.Length == 0 || image(x)?.Contains(i, StringComparison.OrdinalIgnoreCase) == true)
            && (q.Length == 0 || target(x)?.Contains(q, StringComparison.OrdinalIgnoreCase) == true)).ToList();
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
