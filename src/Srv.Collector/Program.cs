using Srv.Collector;
using Srv.Engine;
using Srv.Web;

ReportCommand.UseUtf8();

// srv-collector                -> the page, browse mode; "采集" on the page starts collecting
// srv-collector collect ...    -> collect in the console (the M1 behaviour)
// srv-collector report ...     -> away reports as text
// srv-collector sigcheck ...   -> native signature check on files or folders (diagnostic, CI)
// srv-collector mcp ...        -> read-only MCP server over stdio for AI agents
// srv-collector fixture ...    -> export a time window as a replayable fixture (M6)
// srv-collector eval ...       -> rule recall and false positives on a fixture or the data folder (M6)
// srv-collector capacity ...   -> data volume and own overhead per day (M6)
var command = args.Length > 0 && !args[0].StartsWith('-') && args[0] != "/?" ? args[0] : null;
var rest = command is null ? args : args[1..];
switch (command)
{
    case null or "app" or "web":
        // Old command lines passed collector flags directly; keep them working.
        if (command is null && args.Length > 0 && Options.LooksLikeCollectFlags(args))
        {
            return await CollectAsync(args);
        }

        return await AppCommand.RunAsync(rest);
    case "collect":
        return await CollectAsync(rest);
    case "report":
        return ReportCommand.Run(rest);
    case "service":
        return await ServiceCommand.RunAsync(rest);
    case "sigcheck":
        return SigCheckCommand.Run(rest);
    case "mcp":
        return await McpCommand.RunAsync(rest);
    case "fixture":
        return await EvalCommands.FixtureAsync(rest);
    case "eval":
        return await EvalCommands.EvalAsync(rest);
    case "capacity":
        return EvalCommands.Capacity(rest);
    default:
        Console.Error.WriteLine($"error: unknown command '{command}'");
        Console.Error.WriteLine();
        Console.Error.WriteLine(AppCommand.Usage);
        return 2;
}

static async Task<int> CollectAsync(string[] args)
{
    var (options, error) = Options.Parse(args);
    if (options is null)
    {
        if (error is not null)
        {
            Console.Error.WriteLine("error: " + error);
            Console.Error.WriteLine();
        }

        Console.Error.WriteLine(Options.Usage);
        return error is null ? 0 : 2;
    }

    if (!OperatingSystem.IsWindows())
    {
        Console.Error.WriteLine("srv-collector only runs on Windows.");
        return 1;
    }

    if (!CollectorSession.IsAdministrator())
    {
        Console.Error.WriteLine("Collecting needs administrator rights (kernel ETW). Run it from an elevated terminal, or start srv-collector without arguments and use the page.");
        return 1;
    }

    if (WindowsServiceManager.Query().Running)
    {
        Console.Error.WriteLine("The service is collecting already (service mode); a second collector would take over its ETW session. Stop it with 'srv-collector service uninstall' first.");
        return 1;
    }

    using var cts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        cts.Cancel();
    };
    if (options.DurationSeconds is { } duration)
    {
        cts.CancelAfter(TimeSpan.FromSeconds(duration));
    }

    // Optional read-only page next to the console collector.
    Microsoft.AspNetCore.Builder.WebApplication? web = null;
    if (options.WebPort is { } port && options.DataDir is not null)
    {
        var webOptions = new WebOptions(options.DataDir, port, WebServer.LoadOrCreateToken(options.DataDir));
        web = WebServer.Build(webOptions);
        await web.StartAsync();
        Console.WriteLine($"Page (read-only): {webOptions.LoginUrl}");
    }

    Console.WriteLine("Press Ctrl+C to stop.");
    await new CollectorSession(options, echoWindows: true).RunAsync(cts.Token);
    if (web is not null)
    {
        await web.DisposeAsync();
    }

    return 0;
}
