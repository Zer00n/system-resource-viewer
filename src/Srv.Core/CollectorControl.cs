namespace Srv.Core;

/// <summary>What the page shows about collection.</summary>
/// <param name="Running">Collecting now.</param>
/// <param name="IsAdmin">The program runs elevated, so collecting can start.</param>
/// <param name="CanControl">The page may start and stop collection (false for a read-only host).</param>
/// <param name="Sysmon">"reading", or why Sysmon is not read.</param>
public sealed record CollectorStatus(
    bool Running,
    bool IsAdmin,
    bool CanControl,
    DateTime? StartedUtc,
    int Windows,
    DateTime? LastWindowEndUtc,
    string? Sysmon,
    long EtwEventsLost,
    int? FileNamesKnown,
    string? LastError)
{
    /// <summary>Processes in the collector's pid table.</summary>
    public int? ProcessesKnown { get; init; }

    /// <summary>"app" when this program collects, "service" when the Windows service does.</summary>
    public string Mode { get; init; } = "app";

    public static CollectorStatus Idle(bool isAdmin) =>
        new(false, isAdmin, true, null, 0, null, null, 0, null, null);

    public static readonly CollectorStatus ReadOnly =
        new(false, false, false, null, 0, null, null, 0, null, null);
}

/// <summary>Lets the page start and stop collection in the process that serves it.</summary>
public interface ICollectorControl
{
    CollectorStatus Status { get; }

    /// <summary>Starts collecting. Returns null, or a message for the user.</summary>
    Task<string?> StartAsync();

    Task StopAsync();

    /// <summary>
    /// Starts this program again with administrator rights (UAC prompt) and collecting on, then
    /// ends this process. Returns null when the new process was started, else a message.
    /// </summary>
    Task<string?> RelaunchElevatedAsync();

    /// <summary>
    /// Shrinks the collector's file-name table: 1 drops the older generation, 2 drops everything and
    /// re-learns the names of open files. Does nothing when not collecting.
    /// </summary>
    Task TrimAsync(int level) => Task.CompletedTask;
}
