namespace Srv.Core.Network;

/// <summary>One kernel TCP/UDP event as the aggregators need it. <see cref="Connect"/>: an outbound (true) or accepted (false) connection; null for data.</summary>
public sealed record NetEvent(DateTime TimeUtc, string? Image, string Protocol, string RemoteAddress, int RemotePort, long Sent, long Received, bool? Connect = null);

/// <summary>Connections and bytes of one program to one remote end in one bucket.</summary>
public sealed record FlowBucket(DateTime BucketUtc, string? Image, string RemoteAddress, int RemotePort, string Protocol, bool Outbound, int Connections, long Sent, long Received);

/// <summary>DNS lookups of one name by one program in one bucket.</summary>
/// <param name="Answers">IP addresses in the answers (at most 8), so connections to them can be named.</param>
public sealed record DnsBucket(DateTime BucketUtc, string? Image, string Name, int Status, int Count, IReadOnlyList<string>? Answers = null);

/// <summary>How regularly a program contacted one remote end: the basis of the beaconing rule.</summary>
public sealed record BeaconStat(DateTime HourUtc, string? Image, string RemoteAddress, int RemotePort, int Connections, double IntervalMeanSeconds, double IntervalStdDevSeconds);

/// <summary>
/// Sums network events per bucket (task book: 5 minutes) × (program, remote address, port, protocol)
/// before anything is written. Thread-safe; <see cref="TakeFinished"/> returns buckets whose time is over.
/// </summary>
public sealed class FlowAggregator(TimeSpan bucket)
{
    private readonly object _gate = new();
    private readonly Dictionary<(DateTime Bucket, string? Image, string Remote, int Port, string Protocol), (bool Outbound, int Connections, long Sent, long Received)> _open = [];

    public static FlowAggregator FiveMinutes() => new(TimeSpan.FromMinutes(5));

    public void Add(NetEvent e)
    {
        if (e.Sent <= 0 && e.Received <= 0 && e.Connect is null)
        {
            return;
        }

        var key = (Floor(e.TimeUtc, bucket), e.Image, e.RemoteAddress, e.RemotePort, e.Protocol);
        lock (_gate)
        {
            var v = _open.GetValueOrDefault(key);
            _open[key] = (v.Outbound || e.Connect == true, v.Connections + (e.Connect is null ? 0 : 1), v.Sent + Math.Max(0, e.Sent), v.Received + Math.Max(0, e.Received));
        }
    }

    /// <summary>Buckets that ended at or before <paramref name="nowUtc"/> (all of them with <paramref name="all"/>), removed from memory.</summary>
    public IReadOnlyList<FlowBucket> TakeFinished(DateTime nowUtc, bool all = false)
    {
        lock (_gate)
        {
            var done = _open.Where(kv => all || kv.Key.Bucket + bucket <= nowUtc).ToList();
            foreach (var kv in done)
            {
                _open.Remove(kv.Key);
            }

            return done
                .Select(kv => new FlowBucket(kv.Key.Bucket, kv.Key.Image, kv.Key.Remote, kv.Key.Port, kv.Key.Protocol, kv.Value.Outbound, kv.Value.Connections, kv.Value.Sent, kv.Value.Received))
                .OrderBy(f => f.BucketUtc)
                .ToList();
        }
    }

    public static DateTime Floor(DateTime utc, TimeSpan size) => new(utc.Ticks - (utc.Ticks % size.Ticks), DateTimeKind.Utc);
}

/// <summary>Counts DNS lookups per bucket (task book: 1 hour) × (program, name, status).</summary>
public sealed class DnsAggregator(TimeSpan bucket)
{
    private readonly object _gate = new();
    private readonly Dictionary<(DateTime Bucket, string? Image, string Name, int Status), (int Count, List<string> Answers)> _open = [];

    public static DnsAggregator OneHour() => new(TimeSpan.FromHours(1));

    public void Add(DateTime timeUtc, string? image, string name, int status, IReadOnlyList<string>? answers = null)
    {
        var clean = name.Trim().TrimEnd('.').ToLowerInvariant();
        if (clean.Length == 0)
        {
            return;
        }

        lock (_gate)
        {
            var key = (FlowAggregator.Floor(timeUtc, bucket), image, clean, status);
            if (!_open.TryGetValue(key, out var v))
            {
                v = (0, []);
            }

            foreach (var a in answers ?? [])
            {
                if (v.Answers.Count < 8 && !v.Answers.Contains(a))
                {
                    v.Answers.Add(a);
                }
            }

            _open[key] = (v.Count + 1, v.Answers);
        }
    }

    public IReadOnlyList<DnsBucket> TakeFinished(DateTime nowUtc, bool all = false)
    {
        lock (_gate)
        {
            var done = _open.Where(kv => all || kv.Key.Bucket + bucket <= nowUtc).ToList();
            foreach (var kv in done)
            {
                _open.Remove(kv.Key);
            }

            return done.Select(kv => new DnsBucket(kv.Key.Bucket, kv.Key.Image, kv.Key.Name, kv.Key.Status, kv.Value.Count, kv.Value.Answers)).OrderBy(d => d.BucketUtc).ToList();
        }
    }
}

/// <summary>
/// Per (program, remote end), the spacing of new connections within each hour: count, mean and standard
/// deviation of the gaps. Malware calling home tends to connect at near-constant intervals (low deviation).
/// Connection times are kept only for the current hour.
/// </summary>
public sealed class BeaconTracker
{
    private readonly object _gate = new();
    private readonly Dictionary<(DateTime Hour, string? Image, string Remote, int Port), List<DateTime>> _times = [];

    public void Connected(DateTime timeUtc, string? image, string remote, int port)
    {
        lock (_gate)
        {
            var key = (FlowAggregator.Floor(timeUtc, TimeSpan.FromHours(1)), image, remote, port);
            if (!_times.TryGetValue(key, out var list))
            {
                _times[key] = list = [];
            }

            if (list.Count < 10_000)
            {
                list.Add(timeUtc);
            }
        }
    }

    /// <summary>Statistics of hours that are over (all with <paramref name="all"/>); only ends contacted at least 3 times.</summary>
    public IReadOnlyList<BeaconStat> TakeFinished(DateTime nowUtc, bool all = false)
    {
        lock (_gate)
        {
            var done = _times.Where(kv => all || kv.Key.Hour.AddHours(1) <= nowUtc).ToList();
            var result = new List<BeaconStat>();
            foreach (var kv in done)
            {
                _times.Remove(kv.Key);
                if (kv.Value.Count < 3)
                {
                    continue;
                }

                var sorted = kv.Value.Order().ToList();
                var gaps = sorted.Zip(sorted.Skip(1), (a, b) => (b - a).TotalSeconds).ToList();
                var mean = gaps.Average();
                var sd = Math.Sqrt(gaps.Sum(g => (g - mean) * (g - mean)) / gaps.Count);
                result.Add(new BeaconStat(kv.Key.Hour, kv.Key.Image, kv.Key.Remote, kv.Key.Port, sorted.Count, Math.Round(mean, 3), Math.Round(sd, 3)));
            }

            return result;
        }
    }
}
