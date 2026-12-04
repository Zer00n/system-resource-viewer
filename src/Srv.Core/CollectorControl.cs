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

    /// <summary>When the collector last compared software and persistence points (state.db).</summary>
    public DateTime? InventoryUtc { get; init; }

    /// <summary>Items known at that comparison.</summary>
    public int? InventoryItems { get; init; }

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

    /// <summary>
    /// Ring-buffer frames (2 s) of the last <paramref name="minutes"/> minutes, each cut to its
    /// <paramref name="top"/> busiest processes plus those doing disk I/O. Empty when not collecting.
    /// </summary>
    Task<IReadOnlyList<Metrics.MetricFrame>> RecentAsync(int minutes, int top) =>
        Task.FromResult<IReadOnlyList<Metrics.MetricFrame>>([]);

    /// <summary>Writes the whole ring buffer (every process) into today's event file.</summary>
    Task<FreezeResult> FreezeAsync(string? reason) =>
        Task.FromResult(new FreezeResult(null, 0, "没有在采集，内存里没有可冻结的数据。"));
}

/// <summary>Outcome of <see cref="ICollectorControl.FreezeAsync"/>: when it was taken and how many 2-second frames it holds, or why not.</summary>
public sealed record FreezeResult(DateTime? TakenUtc, int Frames, string? Error);
