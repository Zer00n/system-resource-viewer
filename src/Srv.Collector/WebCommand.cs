using System.Globalization;
using Srv.Web;

namespace Srv.Collector;

/// <summary>
/// <c>srv-collector web</c>: serves the web UI over the existing databases without collecting.
/// Needs no administrator rights. The collector also serves the same UI while it runs.
/// </summary>
internal static class WebCommand
{
    public const string Usage = """
        srv-collector web - open the charts without collecting (no administrator rights needed).

        Usage: srv-collector web [options]

          --data-dir <path>       Folder with the daily SQLite files (same default as the collector)
          --port <n>              Port on 127.0.0.1 (default 5280)
          -h, --help              Show this help
        """;

    public static async Task<int> RunAsync(string[] args)
    {
        var dataDir = Options.DefaultDataDir();
        var port = WebOptions.DefaultPort;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--data-dir" when i + 1 < args.Length:
                    dataDir = args[++i];
                    break;
                case "--port" when i + 1 < args.Length
                    && int.TryParse(args[i + 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) && p is > 0 and < 65536:
                    port = p;
                    i++;
                    break;
                case "-h" or "--help" or "/?":
                    Console.Error.WriteLine(Usage);
                    return 0;
                default:
                    Console.Error.WriteLine($"error: bad option '{args[i]}'");
                    Console.Error.WriteLine();
                    Console.Error.WriteLine(Usage);
                    return 2;
            }
        }

        var options = new WebOptions(dataDir, port, WebServer.LoadOrCreateToken(dataDir));
        await using var app = WebServer.Build(options);
        await app.StartAsync();
        Console.WriteLine($"Web UI: {options.LoginUrl}");
        Console.WriteLine("Press Ctrl+C to stop.");

        using var done = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            done.Cancel();
        };
        try
        {
            await Task.Delay(Timeout.Infinite, done.Token);
        }
        catch (OperationCanceledException)
        {
        }

        await app.StopAsync();
        return 0;
    }

    /// <summary>Starts the UI next to the collector. Returns null (and says why) if the port is taken.</summary>
    public static async Task<IAsyncDisposable?> StartBesideCollectorAsync(string dataDir, int port)
    {
        try
        {
            var options = new WebOptions(dataDir, port, WebServer.LoadOrCreateToken(dataDir));
            var app = WebServer.Build(options);
            await app.StartAsync();
            Console.WriteLine($"Web UI: {options.LoginUrl}");
            return app;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Console.Error.WriteLine($"Web UI not started: {e.Message}");
            return null;
        }
    }
}
