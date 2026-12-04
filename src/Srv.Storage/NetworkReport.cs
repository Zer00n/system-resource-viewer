using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Srv.Storage;

/// <summary>
/// One remote end a program talked to or looked up: a host name when known, else an IP address.
/// </summary>
/// <param name="Ports">Service ports (remote port when outbound, local port when inbound), most used first.</param>
/// <param name="Lookups">DNS queries for this name.</param>
/// <param name="Inbound">At least one connection came from the other end.</param>
/// <param name="Unresolved">Only DNS queries, none answered, no connection.</param>
/// <param name="Programs">For the overall list: the programs involved, most active first. Empty per program.</param>
public sealed record NetworkDestination(
    string Name,
    IReadOnlyList<string> Addresses,
    IReadOnlyList<int> Ports,
    long Connections,
    long Lookups,
    bool Inbound,
    bool Unresolved,
    DateTime FirstUtc,
    DateTime LastUtc,
    IReadOnlyList<string> Programs);

/// <summary>A program's network activity over a time range.</summary>
public sealed record NetworkProgram(
    string ProcessName,
    string ProcessPath,
    long Connections,
    long Lookups,
    int DestinationCount,
    IReadOnlyList<NetworkDestination> Destinations);

/// <summary>Who talked to whom over a time range: kernel ETW flows and DNS-Client lookups, or Sysmon events 3 and 22 for older data.</summary>
/// <param name="Recorded">False when no database in the range has network tables (data from before this version).</param>
public sealed record NetworkReport(
    DateTime FromUtc,
    DateTime ToUtc,
    bool Recorded,
    long Connections,
    long Lookups,
    int ProgramCount,
    int DestinationCount,
    IReadOnlyList<NetworkProgram> Programs,
    IReadOnlyList<NetworkDestination> Destinations);

public sealed partial class AwayReportBuilder
{
    /// <summary>Sums network connections and DNS queries per program and per destination.</summary>
    /// <param name="topPrograms">Programs returned, most active first.</param>
    /// <param name="topDestinations">Destinations returned per program and overall.</param>
    /// <remarks>
    /// Kernel ETW flows and DNS-Client lookups from the day files (M2-3) are used when the range has any;
    /// otherwise Sysmon events 3 and 22 from the window databases (data from before, or without the new store).
    /// </remarks>
    public NetworkReport Network(DateTime fromUtc, DateTime toUtc, int topPrograms = 20, int topDestinations = 10)
    {
        var dest = new Dictionary<(string Path, string Name), DestSum>();
        var recorded = FromEvents(fromUtc, toUtc, dest) || FromSysmon(fromUtc, toUtc, dest);
        return Finish(fromUtc, toUtc, recorded, dest, topPrograms, topDestinations);
    }

    private bool FromEvents(DateTime fromUtc, DateTime toUtc, Dictionary<(string, string), DestSum> dest)
    {
        var events = new Events.EventReader(dataDir);
        // Buckets are 5 minutes (flows) and 1 hour (DNS) and are stamped with their start: take every bucket
        // that overlaps the range, or a range of a few minutes would miss the hour its lookups are in.
        var flows = events.NetFlows(fromUtc.AddMinutes(-5).AddTicks(1), toUtc, 200_000);
        var lookups = events.Dns(fromUtc.AddHours(-1).AddTicks(1), toUtc, 100_000);
        if (flows.Count == 0 && lookups.Count == 0)
        {
            return false;
        }

        // Name connections by the DNS answers seen for their address (the day before counts: names are cached).
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var l in events.Dns(fromUtc.AddDays(-1), toUtc, 200_000).Where(l => l.Answers is not null))
        {
            foreach (var ip in l.Answers!.Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                names[ip] = l.Name;
            }
        }

        foreach (var (ip, name) in SysmonAnswers(fromUtc.AddDays(-1), toUtc))
        {
            names.TryAdd(ip, name);
        }

        foreach (var f in flows)
        {
            var path = f.Image ?? "System";
            var d = Get(dest, WinFileName(path), path, names.GetValueOrDefault(f.RemoteAddress) ?? f.RemoteAddress);
            d.AddAddress(f.RemoteAddress);
            var n = Math.Max(1, f.Connections);
            d.Ports[f.RemotePort] = d.Ports.GetValueOrDefault(f.RemotePort) + n;
            d.Inbound |= !f.Outbound;
            d.Connections += n;
            d.Seen(f.BucketUtc, f.BucketUtc.AddMinutes(5));
        }

        foreach (var l in lookups)
        {
            var path = l.Image ?? "System";
            var d = Get(dest, WinFileName(path), path, l.Name);
            d.Answered |= l.Status == 0;
            d.Lookups += l.Count;
            d.Seen(l.BucketUtc, l.BucketUtc.AddHours(1));
        }

        return true;
    }

    /// <summary>IP → name from Sysmon DNS events (22) in the window databases, for naming ETW connections.</summary>
    private IEnumerable<(string Ip, string Name)> SysmonAnswers(DateTime fromUtc, DateTime toUtc)
    {
        var windows = ReadWindows(fromUtc, toUtc).Where(w => w.EndUtc > fromUtc && w.EndUtc <= toUtc).ToList();
        foreach (var group in windows.GroupBy(w => w.File))
        {
            using var c = Open(group.Key);
            if (!HasTable(c, "dns_queries"))
            {
                continue;
            }

            var ids = string.Join(",", group.Select(w => w.Id.ToString(CultureInfo.InvariantCulture)));
            using var cmd = c.CreateCommand();
            cmd.CommandText = $"SELECT DISTINCT query_name, addresses FROM dns_queries WHERE window_id IN ({ids}) AND addresses IS NOT NULL;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                foreach (var ip in r.GetString(1).Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    yield return (ip, r.GetString(0));
                }
            }
        }
    }

    private bool FromSysmon(DateTime fromUtc, DateTime toUtc, Dictionary<(string, string), DestSum> dest)
    {
        var windows = ReadWindows(fromUtc, toUtc).Where(w => w.EndUtc > fromUtc && w.EndUtc <= toUtc).ToList();
        var recorded = false;

        foreach (var group in windows.GroupBy(w => w.File))
        {
            using var c = Open(group.Key);
            if (!HasTable(c, "network_connections"))
            {
                continue;
            }

            recorded = true;
            var ids = string.Join(",", group.Select(w => w.Id.ToString(CultureInfo.InvariantCulture)));
            using (var cmd = c.CreateCommand())
            {
                cmd.CommandText = $"""
                    SELECT process_name, process_path, COALESCE(remote_host, remote_ip), remote_ip, remote_port, outbound,
                           SUM(count), MIN(first_utc), MAX(last_utc)
                    FROM network_connections WHERE window_id IN ({ids})
                    GROUP BY process_path, COALESCE(remote_host, remote_ip), remote_ip, remote_port, outbound;
                    """;
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    var d = Get(dest, r.GetString(0), r.GetString(1), r.GetString(2));
                    d.AddAddress(r.GetString(3));
                    d.Ports[r.GetInt32(4)] = d.Ports.GetValueOrDefault(r.GetInt32(4)) + r.GetInt64(6);
                    d.Inbound |= r.GetInt64(5) == 0;
                    d.Connections += r.GetInt64(6);
                    d.Seen(ParseUtc(r.GetString(7)), ParseUtc(r.GetString(8)));
                }
            }

            using (var cmd = c.CreateCommand())
            {
                cmd.CommandText = $"""
                    SELECT process_name, process_path, query_name, MIN(status), MAX(addresses),
                           SUM(count), MIN(first_utc), MAX(last_utc)
                    FROM dns_queries WHERE window_id IN ({ids})
                    GROUP BY process_path, query_name;
                    """;
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    var d = Get(dest, r.GetString(0), r.GetString(1), r.GetString(2));
                    d.Answered |= r.GetInt32(3) == 0;
                    if (!r.IsDBNull(4))
                    {
                        foreach (var a in r.GetString(4).Split(';', StringSplitOptions.RemoveEmptyEntries))
                        {
                            d.AddAddress(a);
                        }
                    }

                    d.Lookups += r.GetInt64(5);
                    d.Seen(ParseUtc(r.GetString(6)), ParseUtc(r.GetString(7)));
                }
            }
        }

        return recorded;
    }

    private static NetworkReport Finish(DateTime fromUtc, DateTime toUtc, bool recorded, Dictionary<(string, string), DestSum> dest, int topPrograms, int topDestinations)
    {
        var programs = dest.Values
            .GroupBy(d => d.Path, StringComparer.OrdinalIgnoreCase)
            .Select(g => new
            {
                g.First().ProcessName,
                Path = g.Key,
                Connections = g.Sum(d => d.Connections),
                Lookups = g.Sum(d => d.Lookups),
                Items = g.ToList(),
            })
            .OrderByDescending(p => p.Connections + p.Lookups)
            .ThenBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var overall = dest.Values
            .GroupBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var merged = new DestSum(g.First().ProcessName, "", g.Key);
                foreach (var d in g)
                {
                    merged.Merge(d);
                }

                var names = g.OrderByDescending(d => d.Connections + d.Lookups).Select(d => d.ProcessName)
                    .Distinct(StringComparer.OrdinalIgnoreCase).Take(3).ToList();
                return merged.ToDestination(names);
            })
            .OrderByDescending(d => d.Connections + d.Lookups)
            .ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new NetworkReport(
            fromUtc,
            toUtc,
            recorded,
            programs.Sum(p => p.Connections),
            programs.Sum(p => p.Lookups),
            programs.Count,
            overall.Count,
            programs.Take(topPrograms).Select(p => new NetworkProgram(
                p.ProcessName,
                p.Path,
                p.Connections,
                p.Lookups,
                p.Items.Count,
                p.Items.OrderByDescending(d => d.Connections + d.Lookups)
                    .ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
                    .Take(topDestinations)
                    .Select(d => d.ToDestination([]))
                    .ToList()))
                .ToList(),
            overall.Take(topDestinations).ToList());
    }

    private static DestSum Get(Dictionary<(string, string), DestSum> all, string name, string path, string destination)
    {
        var key = (path.ToUpperInvariant(), destination.ToLowerInvariant());
        if (!all.TryGetValue(key, out var d))
        {
            d = new DestSum(name, path, destination.ToLowerInvariant());
            all[key] = d;
        }

        return d;
    }

    private static bool HasTable(SqliteConnection c, string table)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = $t;";
        cmd.Parameters.AddWithValue("$t", table);
        return cmd.ExecuteScalar() is not null;
    }

    private sealed class DestSum(string processName, string path, string name)
    {
        public string ProcessName { get; } = processName;

        public string Path { get; } = path;

        public string Name { get; } = name;

        public readonly List<string> Addresses = [];
        public readonly Dictionary<int, long> Ports = [];
        public long Connections;
        public long Lookups;
        public bool Inbound;
        public bool Answered;
        public DateTime First = DateTime.MaxValue;
        public DateTime Last = DateTime.MinValue;

        public void AddAddress(string ip)
        {
            if (Addresses.Count < 8 && !Addresses.Contains(ip, StringComparer.OrdinalIgnoreCase))
            {
                Addresses.Add(ip);
            }
        }

        public void Seen(DateTime first, DateTime last)
        {
            if (first < First)
            {
                First = first;
            }

            if (last > Last)
            {
                Last = last;
            }
        }

        public void Merge(DestSum d)
        {
            foreach (var a in d.Addresses)
            {
                AddAddress(a);
            }

            foreach (var (port, n) in d.Ports)
            {
                Ports[port] = Ports.GetValueOrDefault(port) + n;
            }

            Connections += d.Connections;
            Lookups += d.Lookups;
            Inbound |= d.Inbound;
            Answered |= d.Answered;
            Seen(d.First, d.Last);
        }

        public NetworkDestination ToDestination(IReadOnlyList<string> programs) => new(
            Name,
            Addresses.Take(4).ToList(),
            Ports.OrderByDescending(p => p.Value).ThenBy(p => p.Key).Take(4).Select(p => p.Key).ToList(),
            Connections,
            Lookups,
            Inbound,
            Connections == 0 && !Answered,
            First,
            Last,
            programs);
    }
}
