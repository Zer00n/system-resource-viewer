using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using Srv.Core;
using Srv.Ipc;

namespace Srv.Engine;

/// <summary>
/// What the Windows service does: collect without pause from boot on, restart collection if it
/// fails, and answer the tray app over the service pipe (status, the user's idle time, trimming).
/// Only this program may use the pipe (<see cref="PipeCallerCheck"/>).
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class ServiceRunner(string dataDir)
{
    private static readonly TimeSpan IdleReportMaxAge = TimeSpan.FromSeconds(60);
    private readonly object _gate = new();
    private CollectorSession? _session;
    private (double Seconds, DateTime AtUtc)? _idle;

    public CollectorStatus Status
    {
        get
        {
            lock (_gate)
            {
                var s = _session?.Status ?? CollectorStatus.Idle(true);
                return s with { CanControl = false, Mode = "service" };
            }
        }
    }

    /// <summary>The idle time last reported by the tray app, aged by the time since; null when nobody reported lately.</summary>
    public TimeSpan? UserIdle()
    {
        lock (_gate)
        {
            if (_idle is not { } i)
            {
                return null;
            }

            var age = DateTime.UtcNow - i.AtUtc;
            return age > IdleReportMaxAge ? null : TimeSpan.FromSeconds(i.Seconds) + age;
        }
    }

    public async Task RunAsync(CancellationToken ct)
    {
        var callers = new PipeCallerCheck(Environment.ProcessPath ?? throw new InvalidOperationException("program path unknown"));
        await using var pipe = new IpcServer(PipeNames.Service, HandleAsync, CreatePipe, callers.Refuse);
        pipe.Start();
        Console.WriteLine($"Service pipe: {PipeNames.Service}");

        var delay = TimeSpan.FromSeconds(15);
        while (!ct.IsCancellationRequested)
        {
            var session = new CollectorSession(Options.ForApp(dataDir), echoWindows: false, UserIdle, mode: "service");
            lock (_gate)
            {
                _session = session;
            }

            try
            {
                await session.RunAsync(ct);
                delay = TimeSpan.FromSeconds(15);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                Console.Error.WriteLine($"{DateTime.Now:yyyy-MM-dd HH:mm:ss} Collection failed, retrying in {delay.TotalSeconds:0}s: {e.Message}");
            }

            if (ct.IsCancellationRequested)
            {
                break;
            }

            try
            {
                await Task.Delay(delay, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            delay = TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, 300));
        }
    }

    private Task<object?> HandleAsync(IpcCall call, CancellationToken ct)
    {
        switch (call.Method)
        {
            case ServiceMethods.Status:
                return Task.FromResult<object?>(Status);
            case ServiceMethods.Idle:
                var report = call.Get<IdleReport>();
                lock (_gate)
                {
                    _idle = report?.Seconds is { } s and >= 0 ? (s, DateTime.UtcNow) : null;
                }

                return Task.FromResult<object?>(null);
            case ServiceMethods.Trim:
                var level = call.Get<TrimRequest>()?.Level ?? 1;
                lock (_gate)
                {
                    _session?.Trim(Math.Clamp(level, 1, 2));
                }

                return Task.FromResult<object?>(null);
            case ServiceMethods.Recent:
            {
                // Cut so the answer fits one pipe message: at most 15 processes per frame.
                var r = call.Get<RecentRequest>() ?? new RecentRequest(5, 10);
                CollectorSession? session;
                lock (_gate)
                {
                    session = _session;
                }

                return Task.FromResult<object?>(session?.Recent(r.Minutes, Math.Min(r.Top, 15)) ?? []);
            }

            case ServiceMethods.Freeze:
            {
                CollectorSession? session;
                lock (_gate)
                {
                    session = _session;
                }

                return session is null
                    ? Task.FromResult<object?>(new FreezeResult(null, 0, "服务没有在采集。"))
                    : FreezeAsync(session, call.Get<FreezeRequest>()?.Reason);
            }

            default:
                throw new IpcException($"unknown method '{call.Method}'");
        }
    }

    private static async Task<object?> FreezeAsync(CollectorSession session, string? reason) => await session.FreezeAsync(reason);

    /// <summary>
    /// SYSTEM and administrators: full control. Users signed in at the console or over Remote Desktop
    /// (the interactive group): read and write, so their tray app can talk to the service. Network
    /// logons, other services and anonymous callers cannot connect.
    /// </summary>
    internal static NamedPipeServerStream CreatePipe(string name)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 8, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
    }
}

/// <summary>Hosts <see cref="ServiceRunner"/> under the service control manager.</summary>
[SupportedOSPlatform("windows")]
internal sealed class CollectorWindowsService : ServiceBase
{
    private readonly ServiceRunner _runner;
    private CancellationTokenSource? _stop;
    private Task? _run;

    public CollectorWindowsService(string dataDir)
    {
        ServiceName = WindowsServiceManager.ServiceName;
        CanStop = true;
        CanShutdown = true;
        _runner = new ServiceRunner(dataDir);
    }

    protected override void OnStart(string[] args)
    {
        _stop = new CancellationTokenSource();
        _run = Task.Run(() => _runner.RunAsync(_stop.Token));
    }

    protected override void OnStop() => StopRunner();

    protected override void OnShutdown() => StopRunner();

    private void StopRunner()
    {
        _stop?.Cancel();
        try
        {
            _run?.Wait(TimeSpan.FromSeconds(20));
        }
        catch (AggregateException e)
        {
            Console.Error.WriteLine($"Service stopped with an error: {e.InnerException?.Message}");
        }
    }
}
