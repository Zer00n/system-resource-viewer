namespace Srv.Core;

/// <summary>
/// Whether collection runs in the Windows service (service mode) or in the program the user opened
/// (portable mode, the default).
/// </summary>
/// <param name="Supported">The system can run the service (Windows).</param>
/// <param name="Installed">The service is registered.</param>
/// <param name="Running">The service is running.</param>
/// <param name="ProgramPath">Where the service's copy of the program is.</param>
/// <param name="DataDir">Data folder the service writes to.</param>
/// <param name="IsAdmin">This process may install or remove the service without asking Windows.</param>
public sealed record ServiceState(bool Supported, bool Installed, bool Running, string? ProgramPath, string? DataDir, bool IsAdmin)
{
    public static readonly ServiceState Unsupported = new(false, false, false, null, null, false);
}

/// <summary>Installs and removes the service; implemented by the Windows app.</summary>
public interface IServiceControl
{
    ServiceState State();

    /// <summary>Installs and starts the service. Returns null, or a message for the user.</summary>
    Task<string?> InstallAsync(CancellationToken ct);

    /// <summary>Stops and removes the service (data stays). Returns null, or a message for the user.</summary>
    Task<string?> UninstallAsync(CancellationToken ct);
}

/// <summary>Methods served by the service on <c>Srv.Ipc.PipeNames.Service</c>.</summary>
public static class ServiceMethods
{
    /// <summary>→ <see cref="CollectorStatus"/>.</summary>
    public const string Status = "status";

    /// <summary>{ seconds: number|null } — the signed-in user's idle time, reported by the tray app.</summary>
    public const string Idle = "idle";

    /// <summary>{ level: 1|2 } — shrink the file-name table.</summary>
    public const string Trim = "trim";

    /// <summary>{ minutes, top } → recent ring-buffer frames, cut to fit one message.</summary>
    public const string Recent = "recent";

    /// <summary>{ reason } → <see cref="FreezeResult"/>.</summary>
    public const string Freeze = "freeze";
}

/// <summary>Body of <see cref="ServiceMethods.Recent"/>.</summary>
public sealed record RecentRequest(int Minutes, int Top);

/// <summary>Body of <see cref="ServiceMethods.Freeze"/>.</summary>
public sealed record FreezeRequest(string? Reason);

/// <summary>Body of <see cref="ServiceMethods.Idle"/>.</summary>
public sealed record IdleReport(double? Seconds);

/// <summary>Body of <see cref="ServiceMethods.Trim"/>.</summary>
public sealed record TrimRequest(int Level);
