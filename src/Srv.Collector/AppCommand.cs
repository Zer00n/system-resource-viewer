using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using Srv.Core;
using Srv.Engine;
using Srv.Web;

namespace Srv.Collector;

/// <summary>
/// The default mode: serve the web page and open it in the browser. Nothing is collected until the
/// user presses "采集" on the page; until then the page only shows what is already stored.
/// </summary>
internal static class AppCommand
{
    public const string Usage = """
        SystemResourceViewer - shows which programs keep the disk busy. Opens the page in your browser.

        Usage: SystemResourceViewer [app] [options]

          --data-dir <path>       Folder with the daily SQLite files (default D:\SystemResourceViewer\data
                                  when D: exists, else %ProgramData%\SystemResourceViewer\data)
          --port <n>              Port on 127.0.0.1 (default 5280)
          --collect               Start collecting right away (needs administrator rights)
          --no-browser            Do not open the browser
          -h, --help              Show this help

        Other commands:
          SystemResourceViewer collect [options]   Collect in this console without the page (see collect --help)
          SystemResourceViewer report [options]    Print away reports from the database (see report --help)
          SystemResourceViewer service <command>   Service mode: install, uninstall, status (see service --help)
          SystemResourceViewer mcp [options]       Read-only MCP server for AI agents over stdio (see mcp --help)
          SystemResourceViewer fixture <command>   Export a time window as a replayable fixture (see fixture --help)
          SystemResourceViewer eval [options]      Check rule recall and false positives on a fixture (see eval --help)
          SystemResourceViewer capacity [options]  Data volume and own CPU / memory per day (see capacity --help)
        """;

    public static async Task<int> RunAsync(string[] args)
    {
        string? dataDirArg = null;
        var port = WebOptions.DefaultPort;
        var collect = false;
        var browser = true;
        int? waitPid = null;
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i];
            string? value = i + 1 < args.Length ? args[i + 1] : null;
            int? number = int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;
            switch (a)
            {
                case "--data-dir" when value is not null:
                    dataDirArg = value;
                    i++;
                    break;
                case "--port" when number is > 0 and < 65536:
                    port = number.Value;
                    i++;
                    break;
                case "--wait-pid" when number is > 0:
                    waitPid = number;
                    i++;
                    break;
                case "--collect":
                    collect = true;
                    break;
                case "--no-browser":
                    browser = false;
                    break;
                case "-h" or "--help" or "/?":
                    Console.Error.WriteLine(Usage);
                    return 0;
                default:
                    Console.Error.WriteLine($"error: bad option '{a}'");
                    Console.Error.WriteLine();
                    Console.Error.WriteLine(Usage);
                    return 2;
            }
        }

        if (waitPid is { } old)
        {
            // Started by "以管理员身份重新打开": let the old instance release the port first.
            try
            {
                using var p = Process.GetProcessById(old);
                p.WaitForExit(TimeSpan.FromSeconds(15));
            }
            catch (ArgumentException)
            {
                // Already gone.
            }
        }

        using var quit = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            quit.Cancel();
        };

        // With the service installed, show what it collects unless another folder was asked for.
        var dataDir = dataDirArg
            ?? (OperatingSystem.IsWindows() && WindowsServiceManager.Query() is { Installed: true, DataDir: { } serviceDir } ? serviceDir : null)
            ?? Options.DefaultDataDir();

        var host = new CollectorHost(Options.ForApp(dataDir), dataDir, port, quit);
        await using var link = OperatingSystem.IsWindows() ? new ServiceLink(host, dataDir) : null;
        link?.StartIdleReports();
        ICollectorControl control = (ICollectorControl?)link ?? host;
        var token = Srv.Web.WebServer.LoadOrCreateToken(dataDir);
        var loginUrl = new WebOptions(dataDir, port, token).LoginUrl;

        // Tray icon: its notifications carry the alerts, its icon the state; "退出" in its menu quits like Ctrl+C.
        using var tray = OperatingSystem.IsWindows() ? new TrayNotifier(loginUrl, () => quit.Cancel(), () => control.Status) : null;
        tray?.Start();

        var options = new WebOptions(
            dataDir,
            port,
            token,
            Collector: control,
            Sysmon: OperatingSystem.IsWindows() ? new WindowsSysmonControl(SysmonWatcher.DefaultChannel, () => Srv.Web.WebServer.RecommendedSysmonConfig) : null,
            Inventory: OperatingSystem.IsWindows() ? new WindowsInventory() : null,
            InventoryEvery: TimeSpan.FromMinutes(30),
            Notifier: tray,
            Inspector: OperatingSystem.IsWindows() ? new WindowsProgramInspector() : null,
            MonitorEvery: TimeSpan.FromMinutes(1),
            Service: link);
        await using var app = Srv.Web.WebServer.Build(options);
        try
        {
            await app.StartAsync();
        }
        catch (IOException e)
        {
            Console.Error.WriteLine($"Port {port} is in use ({e.Message}). Is the program already open? Use --port to pick another.");
            return 1;
        }

        Console.WriteLine($"Page: {options.LoginUrl}");
        Console.WriteLine(control.Status.Mode == "service"
            ? "Service mode: the service collects all the time; this window only shows the data."
            : host.Status.IsAdmin
                ? "Running as administrator: press 采集 on the page to start collecting."
                : "Browse mode (not administrator). The page can restart the program as administrator to collect.");
        Console.WriteLine(tray?.Available == true
            ? "Close this window, press Ctrl+C or use 退出 in the tray icon's menu to quit."
            : "Close this window or press Ctrl+C to quit.");
        Console.WriteLine();

        if (browser)
        {
            OpenBrowser(options.LoginUrl);
        }

        if (collect && host.Status.IsAdmin && await control.StartAsync() is { } error)
        {
            Console.Error.WriteLine(error);
        }

        try
        {
            await Task.Delay(Timeout.Infinite, quit.Token);
        }
        catch (OperationCanceledException)
        {
        }

        await host.StopAsync();
        await app.StopAsync();
        return 0;
    }

    private static void OpenBrowser(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })?.Dispose();
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or PlatformNotSupportedException)
        {
            Console.WriteLine("Open the address above in your browser.");
        }
    }

    /// <summary>Runs <see cref="CollectorSession"/>s on request from the page.</summary>
    private sealed class CollectorHost(Options collectOptions, string dataDir, int port, CancellationTokenSource quit) : ICollectorControl
    {
        private readonly SemaphoreSlim _gate = new(1, 1);
        private CollectorSession _session = new(collectOptions, echoWindows: false);
        private CancellationTokenSource? _stop;
        private Task? _run;
        private string? _lastError;

        public CollectorStatus Status => _session.Status with { LastError = _session.Status.LastError ?? _lastError };

        public async Task<string?> StartAsync()
        {
            await _gate.WaitAsync();
            try
            {
                if (_run is { IsCompleted: false })
                {
                    return null;
                }

                _lastError = null;
                _session = new CollectorSession(collectOptions, echoWindows: false);
                _stop = new CancellationTokenSource();
                var session = _session;
                var token = _stop.Token;
                var started = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
                _run = Task.Run(async () =>
                {
                    try
                    {
                        var run = session.RunAsync(token);
                        _ = WatchStart(session, started, run);
                        await run;
                    }
                    catch (Exception e)
                    {
                        _lastError = "采集启动失败：" + e.Message;
                        Console.Error.WriteLine(_lastError);
                        started.TrySetResult(_lastError);
                    }
                });

                // Wait until the session reports running (ETW and rundown up) or fails.
                var done = await Task.WhenAny(started.Task, Task.Delay(TimeSpan.FromSeconds(30)));
                return done == started.Task ? started.Task.Result : null;
            }
            finally
            {
                _gate.Release();
            }
        }

        private static async Task WatchStart(CollectorSession session, TaskCompletionSource<string?> started, Task run)
        {
            while (!session.Status.Running && !run.IsCompleted)
            {
                await Task.Delay(100);
            }

            started.TrySetResult(null);
        }

        public async Task StopAsync()
        {
            await _gate.WaitAsync();
            try
            {
                _stop?.Cancel();
                if (_run is not null)
                {
                    await _run;
                }
            }
            finally
            {
                _gate.Release();
            }
        }

        public Task TrimAsync(int level)
        {
            _session.Trim(level);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<Srv.Core.Metrics.MetricFrame>> RecentAsync(int minutes, int top) => Task.FromResult(_session.Recent(minutes, top));

        public Task<FreezeResult> FreezeAsync(string? reason) => _session.FreezeAsync(reason);

        public Task<string?> RelaunchElevatedAsync()
        {
            var exe = Environment.ProcessPath;
            if (exe is null)
            {
                return Task.FromResult<string?>("找不到程序路径，请手动右键“以管理员身份运行”。");
            }

            try
            {
                var psi = new ProcessStartInfo(exe)
                {
                    UseShellExecute = true,
                    Verb = "runas",
                };
                foreach (var a in new[] { "app", "--collect", "--no-browser", "--data-dir", dataDir, "--port", port.ToString(CultureInfo.InvariantCulture), "--wait-pid", Environment.ProcessId.ToString(CultureInfo.InvariantCulture) })
                {
                    psi.ArgumentList.Add(a);
                }

                Process.Start(psi)?.Dispose();
            }
            catch (Win32Exception e) when (e.NativeErrorCode == 1223)
            {
                return Task.FromResult<string?>("已取消：没有同意管理员权限。");
            }
            catch (Win32Exception e)
            {
                return Task.FromResult<string?>("无法以管理员身份启动：" + e.Message);
            }

            // Answer the page first, then leave so the new instance can take the port.
            _ = Task.Delay(500).ContinueWith(_ => quit.Cancel(), TaskScheduler.Default);
            return Task.FromResult<string?>(null);
        }
    }
}
