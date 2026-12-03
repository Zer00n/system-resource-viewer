namespace Srv.Core;

/// <summary>A process start seen by Sysmon (event ID 1).</summary>
public sealed record SysmonProcessStart(
    DateTime TimestampUtc,
    int ProcessId,
    string Image,
    string? CommandLine,
    string? ParentImage,
    string? User);

/// <summary>What Sysmon reported during one window.</summary>
public sealed record SysmonSummary(
    IReadOnlyDictionary<int, int> CountsByEventId,
    IReadOnlyList<SysmonProcessStart> ProcessStarts)
{
    public static SysmonSummary Empty { get; } =
        new(new Dictionary<int, int>(), Array.Empty<SysmonProcessStart>());

    /// <summary>Short names for the event IDs this project subscribes to.</summary>
    public static string EventName(int id) => id switch
    {
        1 => "process start",
        3 => "network connect",
        5 => "process exit",
        11 => "file create",
        22 => "DNS query",
        23 => "file delete (archived)",
        26 => "file delete",
        _ => "event " + id,
    };
}

/// <summary>
/// Collects Sysmon events between flushes. Thread-safe.
/// Keeps at most <c>maxProcessStarts</c> process starts per window so memory stays bounded.
/// </summary>
public sealed class SysmonWindow(int maxProcessStarts = 20)
{
    private readonly object _gate = new();
    private Dictionary<int, int> _counts = new();
    private List<SysmonProcessStart> _starts = new();

    public void Count(int eventId)
    {
        lock (_gate)
        {
            _counts[eventId] = _counts.GetValueOrDefault(eventId) + 1;
        }
    }

    public void AddProcessStart(SysmonProcessStart start)
    {
        lock (_gate)
        {
            _counts[1] = _counts.GetValueOrDefault(1) + 1;
            if (_starts.Count < maxProcessStarts)
            {
                _starts.Add(start);
            }
        }
    }

    public SysmonSummary Flush()
    {
        lock (_gate)
        {
            var summary = new SysmonSummary(_counts, _starts);
            _counts = new Dictionary<int, int>();
            _starts = new List<SysmonProcessStart>();
            return summary;
        }
    }
}
