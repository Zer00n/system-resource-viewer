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

    /// <summary>Network connections, one entry per program and remote end.</summary>
    public IReadOnlyList<NetworkFlow> Connections { get; init; } = [];

    /// <summary>DNS queries, one entry per program and name.</summary>
    public IReadOnlyList<DnsLookup> DnsQueries { get; init; } = [];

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
/// Keeps at most <c>maxProcessStarts</c> process starts and <c>maxFlows</c> distinct connections
/// and DNS names per window, so memory stays bounded; the counts still include everything.
/// </summary>
/// <remarks>
/// DNS answers are remembered across windows (up to <see cref="MaxAddresses"/>) so a connection to
/// a bare IP can be shown with the name the program looked up.
/// </remarks>
public sealed class SysmonWindow(int maxProcessStarts = 20, int maxFlows = 1000)
{
    public const int MaxAddresses = 20_000;

    private readonly object _gate = new();
    private readonly Dictionary<string, string> _names = new(StringComparer.Ordinal);
    private Dictionary<int, int> _counts = new();
    private List<SysmonProcessStart> _starts = new();
    private Dictionary<(string, string, bool, string, int), NetworkFlow> _flows = new();
    private Dictionary<(string, string), DnsLookup> _lookups = new();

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

    public void AddConnection(SysmonConnection c)
    {
        lock (_gate)
        {
            _counts[3] = _counts.GetValueOrDefault(3) + 1;
            var key = (c.Image.ToUpperInvariant(), c.Protocol, c.Outbound, c.RemoteIp, c.Port);
            if (_flows.TryGetValue(key, out var f))
            {
                _flows[key] = f with
                {
                    Count = f.Count + 1,
                    FirstUtc = c.TimestampUtc < f.FirstUtc ? c.TimestampUtc : f.FirstUtc,
                    LastUtc = c.TimestampUtc > f.LastUtc ? c.TimestampUtc : f.LastUtc,
                    RemoteHost = f.RemoteHost ?? c.RemoteHost,
                };
            }
            else if (_flows.Count < maxFlows)
            {
                // The name the program looked up beats Sysmon's reverse-lookup name (often a CDN node).
                var host = _names.GetValueOrDefault(c.RemoteIp) ?? c.RemoteHost;
                _flows[key] = new NetworkFlow(c.Image, c.Protocol, c.Outbound, c.RemoteIp, c.Port, host, 1, c.TimestampUtc, c.TimestampUtc);
            }
        }
    }

    public void AddDnsQuery(SysmonDnsQuery q)
    {
        // Sysmon resolves every connection's address back to a name (x.x.x.x.in-addr.arpa); those
        // are its own bookkeeping, not something the PC chose to do.
        if (IsSysmon(q.Image) && (q.QueryName.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        lock (_gate)
        {
            _counts[22] = _counts.GetValueOrDefault(22) + 1;
            if (q.Addresses.Count > 0 && _names.Count + q.Addresses.Count > MaxAddresses)
            {
                _names.Clear();
            }

            foreach (var ip in q.Addresses)
            {
                _names[ip] = q.QueryName;
            }

            var key = (q.Image.ToUpperInvariant(), q.QueryName.ToLowerInvariant());
            var addresses = q.Addresses.Count == 0 ? null : string.Join(";", q.Addresses.Take(4));
            if (_lookups.TryGetValue(key, out var l))
            {
                _lookups[key] = l with
                {
                    Count = l.Count + 1,
                    Status = q.Status == 0 ? 0 : l.Status,
                    Addresses = addresses ?? l.Addresses,
                    FirstUtc = q.TimestampUtc < l.FirstUtc ? q.TimestampUtc : l.FirstUtc,
                    LastUtc = q.TimestampUtc > l.LastUtc ? q.TimestampUtc : l.LastUtc,
                };
            }
            else if (_lookups.Count < maxFlows)
            {
                _lookups[key] = new DnsLookup(q.Image, q.QueryName, q.Status, addresses, 1, q.TimestampUtc, q.TimestampUtc);
            }
        }
    }

    private static bool IsSysmon(string image)
    {
        var name = image[(image.LastIndexOfAny(['\\', '/']) + 1)..];
        return name.Equals("sysmon.exe", StringComparison.OrdinalIgnoreCase) || name.Equals("sysmon64.exe", StringComparison.OrdinalIgnoreCase);
    }

    public SysmonSummary Flush()
    {
        lock (_gate)
        {
            var summary = new SysmonSummary(_counts, _starts)
            {
                Connections = _flows.Values.ToList(),
                DnsQueries = _lookups.Values.ToList(),
            };
            _counts = new Dictionary<int, int>();
            _starts = new List<SysmonProcessStart>();
            _flows = new();
            _lookups = new();
            return summary;
        }
    }
}
