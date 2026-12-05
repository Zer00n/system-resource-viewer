using System.Reflection;
using Srv.Core;
using Srv.Engine;
using Srv.Ipc;
using Srv.Mcp;
using Srv.Web;

namespace Srv.Collector;

/// <summary>
/// <c>SystemResourceViewer mcp</c>: the read-only MCP server an agent (Claude Code, Antigravity…) starts over
/// stdio (task book §8). It opens the data folder's databases read-only and asks the service over its
/// pipe for the ring buffer. Nothing is written to stdout but MCP messages.
/// </summary>
internal static class McpCommand
{
    public const string Usage = """
        Usage: SystemResourceViewer mcp [options]

        Serves the data folder to an AI agent over MCP (stdio). Read-only.

          --data-dir <path>   Folder with the databases (default: the service's folder when installed,
                              else D:\SystemResourceViewer\data)
          --no-redact         Do not mask passwords and tokens in command lines (settings: mcp.redact)
          --hide-user         Replace the user name in C:\Users\<name> paths (settings: mcp.hideUserName)
          --fixture <path>    Replay a fixture (folder or .zip from 'SystemResourceViewer fixture export') instead of
                              the data folder: its window end is "now" and file facts come from the fixture

        Claude Code:  claude mcp add srv -- "C:\Program Files\SystemResourceViewer\SystemResourceViewer.exe" mcp
        """;

    public static async Task<int> RunAsync(string[] args)
    {
        string? dataDirArg = null, fixtureArg = null;
        bool? redact = null, hideUser = null;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--data-dir" when i + 1 < args.Length:
                    dataDirArg = args[++i];
                    break;
                case "--fixture" when i + 1 < args.Length:
                    fixtureArg = args[++i];
                    break;
                case "--no-redact":
                    redact = false;
                    break;
                case "--hide-user":
                    hideUser = true;
                    break;
                case "-h" or "--help" or "/?":
                    Console.Error.WriteLine(Usage);
                    return 0;
                default:
                    Console.Error.WriteLine($"error: unknown option '{args[i]}'");
                    Console.Error.WriteLine(Usage);
                    return 2;
            }
        }

        var version = typeof(McpCommand).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "dev";
        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stop.Cancel();
        };

        if (fixtureArg is not null)
        {
            if (!Srv.Storage.Fixtures.FixtureStore.IsFixture(fixtureArg))
            {
                Console.Error.WriteLine($"error: '{fixtureArg}' is not a fixture (no fixture.db).");
                return 1;
            }

            using var fixture = Srv.Storage.Fixtures.FixtureStore.Open(fixtureArg);
            var fctx = McpContext.FromFixture(fixture, new Redactor(redact ?? true, hideUser ?? false));
            Console.Error.WriteLine($"srv mcp: replaying fixture {fixtureArg} ({fixture.Manifest.Scenario ?? "no label"}, {fixture.Manifest.FromUtc:O} to {fixture.Manifest.ToUtc:O}) read-only.");
            await SrvMcpServer.RunStdioAsync(fctx, version, stop.Token);
            return 0;
        }

        var dataDir = dataDirArg
            ?? (OperatingSystem.IsWindows() && WindowsServiceManager.Query() is { Installed: true, DataDir: { } serviceDir } ? serviceDir : null)
            ?? Options.DefaultDataDir();
        if (!Directory.Exists(dataDir))
        {
            Console.Error.WriteLine($"error: data folder '{dataDir}' does not exist. Start the program once, or pass --data-dir.");
            return 1;
        }

        var settings = new AppSettingsStore(dataDir).Load().Mcp;
        var redactor = new Redactor(redact ?? settings.Redact, hideUser ?? settings.HideUserName);
        var ctx = new McpContext(
            dataDir,
            redactor,
            recent: RecentAsync,
            inspector: OperatingSystem.IsWindows() ? new WindowsProgramInspector() : null);
        Console.Error.WriteLine($"srv mcp: serving {dataDir} read-only (redact {(redactor.Redacts ? "on" : "off")}, user names {(redactor.HidesUserName ? "hidden" : "shown")}).");
        await SrvMcpServer.RunStdioAsync(ctx, version, stop.Token);
        return 0;
    }

    /// <summary>The service's ring buffer over its pipe; the page's own collector has no pipe.</summary>
    private static async Task<RecentFrames> RecentAsync(int minutes, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows() || !WindowsServiceManager.Query().Running)
        {
            return new RecentFrames(null, "The ring buffer is read from the service over its pipe, and the service is not running. Install the service (设置 → 安装为服务), or look at 最近 30 分钟 on the page while the page collects.");
        }

        try
        {
            await using var client = await IpcClient.ConnectAsync(PipeNames.Service, TimeSpan.FromSeconds(3), ct);
            var frames = await client.CallAsync<List<Srv.Core.Metrics.MetricFrame>>(ServiceMethods.Recent, new RecentRequest(minutes, 30), ct);
            return new RecentFrames(frames ?? [], null);
        }
        catch (Exception e) when (e is IOException or TimeoutException or IpcException or UnauthorizedAccessException or InvalidDataException)
        {
            return new RecentFrames(null, "The service did not answer on its pipe: " + e.Message);
        }
    }
}
