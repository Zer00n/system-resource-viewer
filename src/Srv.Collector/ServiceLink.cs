using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Principal;
using Srv.Core;
using Srv.Engine;
using Srv.Ipc;

namespace Srv.Collector;

/// <summary>
/// The page's view of collection in either mode. Without the service it is the in-process collector
/// (the 采集 button); with the service running it shows the service's status over the pipe, reports
/// the user's idle time to it, and refuses to start a second collector (both would use the same ETW
/// session). Also installs and removes the service for the page's 设置.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class ServiceLink(ICollectorControl local, string dataDir) : ICollectorControl, IServiceControl, IAsyncDisposable
{
    private static readonly TimeSpan QueryEvery = TimeSpan.FromSeconds(3);
    private readonly SemaphoreSlim _pipeGate = new(1, 1);
    private readonly CancellationTokenSource _stop = new();
    private (DateTime At, bool Installed, bool Running, string? Program, string? DataDir) _query;
    private (DateTime At, CollectorStatus Status)? _remote;
    private IpcClient? _client;
    private Task? _idleLoop;

    private (bool Installed, bool Running, string? Program, string? DataDir) Query(bool fresh = false)
    {
        if (fresh || DateTime.UtcNow - _query.At > QueryEvery)
        {
            var (installed, running, program, dir) = WindowsServiceManager.Query();
            _query = (DateTime.UtcNow, installed, running, program, dir);
        }

        return (_query.Installed, _query.Running, _query.Program, _query.DataDir);
    }

    private bool ServiceRunning => Query().Running;

    public void StartIdleReports()
    {
        _idleLoop ??= Task.Run(async () =>
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));
            do
            {
                try
                {
                    if (ServiceRunning)
                    {
                        var idle = IdleDetector.UserIdle();
                        await CallAsync<object>(ServiceMethods.Idle, new IdleReport(idle?.TotalSeconds));
                    }
                }
                catch (Exception e) when (e is IOException or TimeoutException or InvalidDataException or IpcException or UnauthorizedAccessException or InvalidOperationException)
                {
                    // Service restarting or not reachable: try again on the next tick.
                }
            }
            while (await timer.WaitForNextTickAsync(_stop.Token).ConfigureAwait(false));
        });
    }

    private async Task<T?> CallAsync<T>(string method, object? body)
    {
        await _pipeGate.WaitAsync().ConfigureAwait(false);
        try
        {
            for (var attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    _client ??= await IpcClient.ConnectAsync(PipeNames.Service, TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                    return await _client.CallAsync<T>(method, body).ConfigureAwait(false);
                }
                catch (Exception e) when (e is IOException or TimeoutException or InvalidDataException or UnauthorizedAccessException or ObjectDisposedException)
                {
                    if (_client is not null)
                    {
                        await _client.DisposeAsync();
                        _client = null;
                    }

                    if (attempt == 1)
                    {
                        throw;
                    }
                }
            }

            return default;
        }
        finally
        {
            _pipeGate.Release();
        }
    }

    // ---- ICollectorControl ----------------------------------------------------------------

    public CollectorStatus Status
    {
        get
        {
            if (!ServiceRunning)
            {
                return local.Status;
            }

            if (_remote is { } r && DateTime.UtcNow - r.At < TimeSpan.FromSeconds(2))
            {
                return r.Status;
            }

            CollectorStatus status;
            try
            {
                status = CallAsync<CollectorStatus>(ServiceMethods.Status, null).GetAwaiter().GetResult()
                    ?? CollectorStatus.ReadOnly with { Mode = "service" };
            }
            catch (Exception e) when (e is IOException or TimeoutException or InvalidDataException or UnauthorizedAccessException or IpcException or ObjectDisposedException)
            {
                status = CollectorStatus.ReadOnly with { Mode = "service", LastError = "服务在运行，但连不上它：" + e.Message };
            }

            status = status with { CanControl = false, Mode = "service" };
            _remote = (DateTime.UtcNow, status);
            return status;
        }
    }

    public Task<string?> StartAsync() =>
        ServiceRunning ? Task.FromResult<string?>("已安装为服务，由服务一直采集。") : local.StartAsync();

    public Task StopAsync() => local.StopAsync();

    public Task<string?> RelaunchElevatedAsync() => local.RelaunchElevatedAsync();

    public async Task TrimAsync(int level)
    {
        if (ServiceRunning)
        {
            try
            {
                await CallAsync<object>(ServiceMethods.Trim, new TrimRequest(level));
            }
            catch (Exception e) when (e is IOException or TimeoutException or IpcException or UnauthorizedAccessException)
            {
            }
        }
        else
        {
            await local.TrimAsync(level);
        }
    }

    public async Task<IReadOnlyList<Srv.Core.Metrics.MetricFrame>> RecentAsync(int minutes, int top)
    {
        if (!ServiceRunning)
        {
            return await local.RecentAsync(minutes, top);
        }

        try
        {
            return await CallAsync<List<Srv.Core.Metrics.MetricFrame>>(ServiceMethods.Recent, new RecentRequest(minutes, top)) ?? [];
        }
        catch (Exception e) when (e is IOException or TimeoutException or IpcException or UnauthorizedAccessException or InvalidDataException)
        {
            return [];
        }
    }

    public async Task<FreezeResult> FreezeAsync(string? reason)
    {
        if (!ServiceRunning)
        {
            return await local.FreezeAsync(reason);
        }

        try
        {
            return await CallAsync<FreezeResult>(ServiceMethods.Freeze, new FreezeRequest(reason)) ?? new FreezeResult(null, 0, "服务没有回应。");
        }
        catch (Exception e) when (e is IOException or TimeoutException or IpcException or UnauthorizedAccessException or InvalidDataException)
        {
            return new FreezeResult(null, 0, "连不上服务：" + e.Message);
        }
    }

    // ---- IServiceControl --------------------------------------------------------------------

    public ServiceState State()
    {
        var (installed, running, program, dir) = Query();
        return new ServiceState(true, installed, running, program, dir, CollectorSession.IsAdministrator());
    }

    public async Task<string?> InstallAsync(CancellationToken ct)
    {
        // The service would fail to start its ETW session while this process holds it.
        await local.StopAsync();
        // The registered user is whoever runs this page, also when Windows asks someone else for the
        // administrator password.
        using var me = WindowsIdentity.GetCurrent();
        var user = me.User;
        var error = CollectorSession.IsAdministrator()
            ? await Task.Run(() => Run(() => WindowsServiceManager.Install(Path.GetFullPath(dataDir), user)), ct)
            : await ElevatedAsync(["service", "install", "--data-dir", Path.GetFullPath(dataDir), .. user is null ? Array.Empty<string>() : ["--user", user.Value]], ct);
        Query(fresh: true);
        return error;
    }

    public async Task<string?> UninstallAsync(CancellationToken ct)
    {
        var error = CollectorSession.IsAdministrator()
            ? await Task.Run(() => Run(() => WindowsServiceManager.Uninstall()), ct)
            : await ElevatedAsync(["service", "uninstall"], ct);
        Query(fresh: true);
        _remote = null;
        return error;
    }

    private static string? Run(Action action)
    {
        try
        {
            action();
            return null;
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException or System.ServiceProcess.TimeoutException)
        {
            return "失败：" + e.Message;
        }
    }

    /// <summary>Runs this program with administrator rights (Windows asks) for one service command and waits for it.</summary>
    private static async Task<string?> ElevatedAsync(string[] args, CancellationToken ct)
    {
        var exe = Environment.ProcessPath;
        if (exe is null)
        {
            return "找不到程序路径。";
        }

        try
        {
            var psi = new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden };
            foreach (var a in args)
            {
                psi.ArgumentList.Add(a);
            }

            using var p = Process.Start(psi);
            if (p is null)
            {
                return "没能启动。";
            }

            await p.WaitForExitAsync(ct);
            return p.ExitCode == 0 ? null : $"失败（代码 {p.ExitCode}），详情见数据目录里的 service.log 或以管理员身份运行“SystemResourceViewer service {args[1]}”查看。";
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            return "已取消：没有同意管理员权限。";
        }
        catch (Win32Exception e)
        {
            return "无法以管理员身份运行：" + e.Message;
        }
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        if (_idleLoop is not null)
        {
            try
            {
                await _idleLoop;
            }
            catch (Exception e) when (e is OperationCanceledException or IOException or TimeoutException or IpcException or UnauthorizedAccessException)
            {
            }
        }

        if (_client is not null)
        {
            await _client.DisposeAsync();
        }

        _pipeGate.Dispose();
        _stop.Dispose();
    }
}
