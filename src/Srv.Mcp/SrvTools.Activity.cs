using System.ComponentModel;
using System.Globalization;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using Srv.Core;
using Srv.Storage.Events;

namespace Srv.Mcp;

public sealed partial class SrvTools
{
    private static readonly string[] TimelineKinds = ["session", "process", "network", "dns", "file", "registry", "change", "alert"];

    private static string Key(long key) => key.ToString(CultureInfo.InvariantCulture);

    private static long ParseKey(string? processKey) =>
        long.TryParse(processKey?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var k) && k > 0
            ? k
            : throw new McpException($"process_key must be the decimal key returned by another tool (got '{processKey}').");

    private (DateTime From, DateTime To) Range(string? start, string? end, TimeSpan fallback)
    {
        var to = McpTime.In(end, Now, "end");
        var from = McpTime.In(start, to - fallback, "start");
        if (from >= to)
        {
            throw new McpException("start must be before end.");
        }

        if (to - from > TimeSpan.FromDays(31))
        {
            throw new McpException("The range can be at most 31 days.");
        }

        return (from, to);
    }

    // ---------------------------------------------------------------- timeline

    [McpServerTool(Name = "timeline", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("What happened between two times. By default a summary per kind: sessions, programs started (grouped by program), network and DNS (grouped by program), watched file and registry changes, inventory changes, alerts. With raw=true, the individual events in time order (paged).")]
    public string Timeline(
        [Description("ISO 8601 with time zone. Default: 2 hours before end.")] string? start = null,
        [Description("ISO 8601 with time zone. Default: now.")] string? end = null,
        [Description("Comma-separated subset of: session, process, network, dns, file, registry, change, alert. Default all.")] string? kinds = null,
        [Description("Text to match in program paths, targets, names or domains.")] string? filter = null,
        [Description("Individual events instead of the summary. Default false.")] bool raw = false,
        [Description("Rows per page, at most 200. Default 100.")] int? limit = null,
        [Description("next_cursor from the previous page.")] string? cursor = null)
    {
        var (from, to) = Range(start, end, TimeSpan.FromHours(2));
        var want = string.IsNullOrWhiteSpace(kinds)
            ? TimelineKinds.ToHashSet()
            : kinds.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(k => k.ToLowerInvariant()).ToHashSet();
        var bad = want.Where(k => !TimelineKinds.Contains(k)).ToList();
        if (bad.Count > 0)
        {
            throw new McpException($"Unknown kind(s): {string.Join(", ", bad)}. Valid: {string.Join(", ", TimelineKinds)}.");
        }

        bool F(params string?[] v) => string.IsNullOrWhiteSpace(filter) || Matches(filter, v);
        var rows = new List<(DateTime Time, object Row)>();
        var totals = new Dictionary<string, int>();

        if (want.Contains("session"))
        {
            var s = ctx.Sessions.Read(from, to);
            foreach (var x in s.Sessions)
            {
                rows.Add((x.StartUtc, new { kind = "session", time = T(x.StartUtc), session_id = SessionId(x), start_kind = x.StartKind, end = T(x.EndUtc), end_kind = x.EndKind }));
            }

            totals["session"] = s.Sessions.Count;
        }

        if (want.Contains("process"))
        {
            var p = ctx.Events.ProcessEvents(from, to, 100_000).Where(e => e.Kind == "start" && F(e.Image, e.CommandLine)).ToList();
            totals["process"] = p.Count;
            if (raw)
            {
                rows.AddRange(p.Select(e => (e.TimeUtc, (object)new
                {
                    kind = "process", time = T(e.TimeUtc), process_key = Key(e.ProcessKey), parent_key = e.ParentKey is { } pk ? Key(pk) : null,
                    image_untrusted = ctx.U(e.Image), command_line_untrusted = ctx.U(e.CommandLine), user_untrusted = ctx.U(e.User),
                })));
            }
            else
            {
                rows.AddRange(p.GroupBy(e => e.Image ?? "?", StringComparer.OrdinalIgnoreCase).Select(g => (g.Min(e => e.TimeUtc), (object)new
                {
                    kind = "process", time = T(g.Min(e => e.TimeUtc)), last = T(g.Max(e => e.TimeUtc)), starts = g.Count(),
                    image_untrusted = ctx.U(g.Key), sample_process_key = Key(g.First().ProcessKey), sample_command_line_untrusted = ctx.U(g.First().CommandLine),
                })));
            }
        }

        if (want.Contains("network"))
        {
            var n = ctx.Events.NetFlows(from, to, 100_000).Where(f => F(f.Image, f.RemoteAddress)).ToList();
            totals["network"] = n.Count;
            rows.AddRange((raw
                ? n.GroupBy(f => (f.BucketUtc, f.Image, f.RemoteAddress, f.RemotePort))
                    .Select(g => (g.Key.BucketUtc, (object)new
                    {
                        kind = "network", time = T(g.Key.BucketUtc), image_untrusted = ctx.U(g.Key.Image), remote_untrusted = g.Key.RemoteAddress, port = g.Key.RemotePort,
                        outbound = g.First().Outbound, connections = g.Sum(f => f.Connections), bytes_sent = g.Sum(f => f.BytesSent), bytes_received = g.Sum(f => f.BytesReceived),
                    }))
                : n.GroupBy(f => f.Image ?? "?", StringComparer.OrdinalIgnoreCase).Select(g => (g.Min(f => f.BucketUtc), (object)new
                {
                    kind = "network", time = T(g.Min(f => f.BucketUtc)), last = T(g.Max(f => f.BucketUtc)), image_untrusted = ctx.U(g.Key),
                    connections = g.Sum(f => f.Connections), bytes_sent = g.Sum(f => f.BytesSent), bytes_received = g.Sum(f => f.BytesReceived),
                    remotes = g.Select(f => f.RemoteAddress).Distinct().Count(),
                    top_remotes_untrusted = g.GroupBy(f => $"{f.RemoteAddress}:{f.RemotePort}").OrderByDescending(x => x.Sum(f => f.Connections)).Take(3).Select(x => x.Key).ToList(),
                }))).ToList());
        }

        if (want.Contains("dns"))
        {
            var d = ctx.Events.Dns(from, to, 100_000).Where(x => F(x.Image, x.Name)).ToList();
            totals["dns"] = d.Count;
            rows.AddRange((raw
                ? d.Select(x => (x.BucketUtc, (object)new { kind = "dns", time = T(x.BucketUtc), image_untrusted = ctx.U(x.Image), name_untrusted = ctx.U(x.Name), status = x.Status, count = x.Count, answers_untrusted = ctx.U(x.Answers) }))
                : d.GroupBy(x => x.Image ?? "?", StringComparer.OrdinalIgnoreCase).Select(g => (g.Min(x => x.BucketUtc), (object)new
                {
                    kind = "dns", time = T(g.Min(x => x.BucketUtc)), image_untrusted = ctx.U(g.Key), lookups = g.Sum(x => x.Count),
                    names = g.Select(x => x.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                    top_names_untrusted = g.GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase).OrderByDescending(x => x.Sum(y => y.Count)).Take(5).Select(x => ctx.U(x.Key)).ToList(),
                }))).ToList());
        }

        if (want.Contains("file") || want.Contains("registry"))
        {
            var w = ctx.Events.WatchEvents(from, to, 100_000)
                .Where(e => (want.Contains("registry") && e.Area.Equals("registry", StringComparison.OrdinalIgnoreCase)) || (want.Contains("file") && !e.Area.Equals("registry", StringComparison.OrdinalIgnoreCase)))
                .Where(e => F(e.Image, e.Target, e.Detail))
                .ToList();
            totals["watch"] = w.Count;
            rows.AddRange((raw
                ? w.Select(e => (e.TimeUtc, (object)new
                {
                    kind = e.Area.Equals("registry", StringComparison.OrdinalIgnoreCase) ? "registry" : "file", area = e.Area, time = T(e.TimeUtc), operation = e.Operation,
                    target_untrusted = ctx.U(e.Target), process_key = e.ProcessKey is { } k ? Key(k) : null, image_untrusted = ctx.U(e.Image), detail_untrusted = ctx.U(e.Detail),
                }))
                : w.GroupBy(e => (e.Area, e.Operation, Image: e.Image ?? "?")).Select(g => (g.Min(e => e.TimeUtc), (object)new
                {
                    kind = g.Key.Area.Equals("registry", StringComparison.OrdinalIgnoreCase) ? "registry" : "file", area = g.Key.Area, operation = g.Key.Operation,
                    time = T(g.Min(e => e.TimeUtc)), last = T(g.Max(e => e.TimeUtc)), events = g.Count(), image_untrusted = ctx.U(g.Key.Image),
                    sample_targets_untrusted = g.Select(e => e.Target).Distinct(StringComparer.OrdinalIgnoreCase).Take(5).Select(ctx.U).ToList(),
                }))).ToList());
        }

        if (want.Contains("change"))
        {
            var c = ctx.Inventory.Changes(from, to).Where(x => F(x.Item.Name, x.Item.Path, x.Item.Target)).ToList();
            totals["change"] = c.Count;
            rows.AddRange(c.Select(x => (x.TimeUtc, (object)new
            {
                kind = "change", time = T(x.TimeUtc), change = x.Change, item_kind = x.Item.Kind, id = x.Item.Kind + "|" + x.Item.Key,
                name_untrusted = ctx.U(x.Item.Name), command_untrusted = ctx.U(x.Item.Path),
            })));
        }

        if (want.Contains("alert"))
        {
            var a = ctx.Programs.Alerts(500, from, to).Where(x => F(x.Title, x.Body, x.Key)).ToList();
            totals["alert"] = a.Count;
            rows.AddRange(a.Select(x => (x.TimeUtc, (object)new { kind = "alert", time = T(x.TimeUtc), alert_kind = x.Kind, title_untrusted = ctx.U(x.Title), body_untrusted = ctx.U(x.Body) })));
        }

        var ordered = rows.OrderBy(r => r.Time).Select(r => r.Row).ToList();
        var page = Paging.Of(ordered, cursor, limit, $"timeline|{from:O}|{to:O}|{string.Join(',', want.Order())}|{filter}|{raw}", 100);
        return Json(new
        {
            from = T(from),
            to = T(to),
            mode = raw ? "events" : "summary",
            event_totals = totals,
            page.Total,
            rows = page.Items,
            next_cursor = page.NextCursor,
            note = UntrustedNote,
        });
    }

    // ---------------------------------------------------------------- processes

    private object Node(ProcessEventRow start, ProcessEventRow? stop) => new
    {
        process_key = Key(start.ProcessKey),
        parent_key = start.ParentKey is { } p ? Key(p) : null,
        pid = start.ProcessId,
        image_untrusted = ctx.U(start.Image),
        command_line_untrusted = ctx.U(start.CommandLine),
        user_untrusted = ctx.U(start.User),
        integrity = start.Integrity,
        signer_untrusted = ctx.U(start.Signer),
        sign_status = start.SignStatus,
        original_file_name_untrusted = ctx.U(start.OriginalFileName),
        sha256 = start.Sha256,
        started = T(start.TimeUtc),
        start_source = start.Kind == "running" ? "already running when collection began" : start.Source,
        ended = T(stop?.TimeUtc),
        exit_code = stop?.ExitCode,
    };

    private (ProcessEventRow Start, ProcessEventRow? Stop)? Process(long key)
    {
        var rows = ctx.Events.ProcessRows(key);
        var start = rows.FirstOrDefault(r => r.Kind is "start" or "running");
        return start is null ? null : (start, rows.LastOrDefault(r => r.Kind == "stop"));
    }

    [McpServerTool(Name = "process_lineage", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The ancestors of one process run (parent, grandparent… up to 20) and its child tree (up to 3 levels, at most 150 processes), with command lines, users, signatures and exit codes.")]
    public string ProcessLineage([Description("process_key from another tool (decimal string).")] string process_key)
    {
        var key = ParseKey(process_key);
        var self = Process(key) ?? throw new McpException($"No process with key {key} in the event files (kept 14 days).");
        var ancestors = new List<object>();
        var seen = new HashSet<long> { key };
        var parent = self.Start.ParentKey;
        string? gap = null;
        while (parent is { } pk && ancestors.Count < 20 && seen.Add(pk))
        {
            if (Process(pk) is not { } p)
            {
                gap = $"The parent (key {pk}, pid {self.Start.ParentProcessId}) was not recorded: it started before collection began or its row has expired.";
                break;
            }

            ancestors.Add(Node(p.Start, p.Stop));
            parent = p.Start.ParentKey;
        }

        var children = new List<object>();
        var budget = 150;
        object Tree(long k, int depth)
        {
            var kids = depth >= 3 || budget <= 0 ? [] : ctx.Events.ChildRows(k, budget).Where(r => seen.Add(r.ProcessKey)).ToList();
            budget -= kids.Count;
            return kids.Select(c =>
            {
                var stop = ctx.Events.ProcessRows(c.ProcessKey).LastOrDefault(r => r.Kind == "stop");
                return new { process = Node(c, stop), children = Tree(c.ProcessKey, depth + 1) };
            }).ToList();
        }

        return Json(new
        {
            process = Node(self.Start, self.Stop),
            ancestors,
            ancestors_note = gap,
            children = Tree(key, 0),
            truncated = budget <= 0,
            note = UntrustedNote,
        });
    }

    [McpServerTool(Name = "process_activity", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("What one process run did: watched file and registry changes it made, side-load DLL candidates it loaded, and its program's network, DNS, CPU, memory and disk use while it ran (network and resources are recorded per program, so other runs of the same program at the same time are included).")]
    public string ProcessActivity([Description("process_key from another tool (decimal string).")] string process_key)
    {
        var key = ParseKey(process_key);
        var p = Process(key) ?? throw new McpException($"No process with key {key} in the event files (kept 14 days).");
        var from = p.Start.TimeUtc;
        var to = p.Stop?.TimeUtc ?? Now;
        var image = p.Start.Image;
        var watch = ctx.Events.WatchEventsOf(key, 500);
        var loads = ctx.Events.ImageLoadsOf(key, 100);
        var flows = image is null ? [] : ctx.Events.NetFlows(from.AddMinutes(-5), to.AddMinutes(5), 100_000).Where(f => image.Equals(f.Image, StringComparison.OrdinalIgnoreCase)).ToList();
        var dns = image is null ? [] : ctx.Events.Dns(from.AddHours(-1), to.AddHours(1), 100_000).Where(d => image.Equals(d.Image, StringComparison.OrdinalIgnoreCase)).ToList();
        var minutes = image is null ? [] : ctx.Events.MinuteMetrics(from.AddMinutes(-1), to.AddMinutes(1), 100_000).Where(m => image.Equals(m.Image, StringComparison.OrdinalIgnoreCase)).ToList();
        return Json(new
        {
            process = Node(p.Start, p.Stop),
            watched_changes_total = watch.Count,
            watched_changes = watch.GroupBy(w => (w.Area, w.Operation)).Select(g => new
            {
                area = g.Key.Area, operation = g.Key.Operation, events = g.Count(), first = T(g.Min(w => w.TimeUtc)), last = T(g.Max(w => w.TimeUtc)),
                targets_untrusted = g.Select(w => w.Target).Distinct(StringComparer.OrdinalIgnoreCase).Take(20).Select(ctx.U).ToList(),
            }).ToList(),
            sideload_candidates = loads.Select(l => new { time = T(l.TimeUtc), dll_untrusted = ctx.U(l.Dll) }).ToList(),
            network = flows.GroupBy(f => (f.RemoteAddress, f.RemotePort, f.Protocol, f.Outbound)).OrderByDescending(g => g.Sum(f => f.Connections)).Take(50).Select(g => new
            {
                remote_untrusted = g.Key.RemoteAddress, port = g.Key.RemotePort, protocol = g.Key.Protocol, outbound = g.Key.Outbound,
                connections = g.Sum(f => f.Connections), bytes_sent = g.Sum(f => f.BytesSent), bytes_received = g.Sum(f => f.BytesReceived),
                names_untrusted = dns.Where(d => d.Answers?.Split(';').Contains(g.Key.RemoteAddress) == true).Select(d => d.Name).Distinct(StringComparer.OrdinalIgnoreCase).Take(3).Select(ctx.U).ToList(),
            }).ToList(),
            dns = dns.GroupBy(d => d.Name, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Sum(d => d.Count)).Take(50)
                .Select(g => new { name_untrusted = ctx.U(g.Key), lookups = g.Sum(d => d.Count), answers_untrusted = ctx.U(g.Select(d => d.Answers).FirstOrDefault(a => a is not null)) }).ToList(),
            resources = minutes.Count == 0 ? null : new
            {
                minutes = minutes.Count,
                cpu_avg_percent = Math.Round(minutes.Average(m => m.CpuAvg), 2),
                cpu_max_percent = Math.Round(minutes.Max(m => m.CpuMax), 2),
                memory_max_bytes = minutes.Max(m => m.MemoryMax),
                disk_read_bytes = minutes.Sum(m => m.ReadBytes),
                disk_write_bytes = minutes.Sum(m => m.WriteBytes),
            },
            note = "Watched changes cover the folders and registry keys the collector watches (persistence keys, startup folders, services, tasks, new executables), not every file. " + UntrustedNote,
        });
    }

    // ---------------------------------------------------------------- network

    [McpServerTool(Name = "network_summary", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Network connections and DNS lookups between two times, grouped by program, remote address, domain or port, with bytes, the names that resolved to each address, and beaconing statistics (connections at near-constant intervals).")]
    public string NetworkSummary(
        [Description("ISO 8601 with time zone. Default: 24 hours before end.")] string? start = null,
        [Description("ISO 8601 with time zone. Default: now.")] string? end = null,
        [Description("program (default), remote, domain or port.")] string? group_by = null,
        [Description("Text to match in program paths, addresses or domains.")] string? filter = null,
        [Description("Rows per page, at most 200. Default 50.")] int? limit = null,
        [Description("next_cursor from the previous page.")] string? cursor = null)
    {
        var (from, to) = Range(start, end, TimeSpan.FromDays(1));
        var by = (group_by ?? "program").Trim().ToLowerInvariant();
        if (by is not ("program" or "remote" or "domain" or "port"))
        {
            throw new McpException("group_by must be program, remote, domain or port.");
        }

        var flows = ctx.Events.NetFlows(from, to, 200_000);
        var dns = ctx.Events.Dns(from, to, 200_000);
        var beacons = ctx.Events.Beacons(from, to, 50_000);
        var names = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in dns)
        {
            foreach (var a in (d.Answers ?? string.Empty).Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                (names.TryGetValue(a, out var set) ? set : names[a] = new HashSet<string>(StringComparer.OrdinalIgnoreCase)).Add(d.Name);
            }
        }

        string Name(string address) => names.TryGetValue(address, out var s) ? s.First() : string.Empty;
        bool F(params string?[] v) => string.IsNullOrWhiteSpace(filter) || Matches(filter, v);
        object? Beacon(Func<BeaconRow, bool> match) => beacons.Where(match).Where(b => b.Connections >= 6 && b.IntervalMeanSeconds > 0)
            .OrderBy(b => b.IntervalStdDevSeconds / b.IntervalMeanSeconds).Select(b => new
            {
                hour = T(b.HourUtc), remote_untrusted = b.RemoteAddress, port = b.RemotePort, connections = b.Connections,
                mean_s = Math.Round(b.IntervalMeanSeconds, 1), std_s = Math.Round(b.IntervalStdDevSeconds, 1),
            }).FirstOrDefault();

        List<(long Sort, object Row)> rows = by switch
        {
            "program" => flows.Where(f => F(f.Image, f.RemoteAddress, Name(f.RemoteAddress))).GroupBy(f => f.Image ?? "?", StringComparer.OrdinalIgnoreCase).Select(g => ((long)g.Sum(f => f.Connections), (object)new
            {
                image_untrusted = ctx.U(g.Key), connections = g.Sum(f => f.Connections), bytes_sent = g.Sum(f => f.BytesSent), bytes_received = g.Sum(f => f.BytesReceived),
                inbound_connections = g.Where(f => !f.Outbound).Sum(f => f.Connections),
                remotes = g.Select(f => f.RemoteAddress).Distinct().Count(),
                top_remotes_untrusted = g.GroupBy(f => (f.RemoteAddress, f.RemotePort)).OrderByDescending(x => x.Sum(f => f.Connections)).Take(5)
                    .Select(x => $"{x.Key.RemoteAddress}:{x.Key.RemotePort}{(Name(x.Key.RemoteAddress) is { Length: > 0 } n ? " (" + n + ")" : string.Empty)}").ToList(),
                lookups = dns.Where(d => g.Key.Equals(d.Image, StringComparison.OrdinalIgnoreCase)).Sum(d => d.Count),
                beacon = Beacon(b => g.Key.Equals(b.Image, StringComparison.OrdinalIgnoreCase)),
            })).ToList(),
            "remote" => flows.Where(f => F(f.Image, f.RemoteAddress, Name(f.RemoteAddress))).GroupBy(f => (f.RemoteAddress, f.RemotePort)).Select(g => ((long)g.Sum(f => f.Connections), (object)new
            {
                remote_untrusted = g.Key.RemoteAddress, port = g.Key.RemotePort,
                names_untrusted = names.TryGetValue(g.Key.RemoteAddress, out var s) ? s.Take(5).Select(ctx.U).ToList() : [],
                connections = g.Sum(f => f.Connections), bytes_sent = g.Sum(f => f.BytesSent), bytes_received = g.Sum(f => f.BytesReceived),
                programs_untrusted = g.Select(f => f.Image ?? "?").Distinct(StringComparer.OrdinalIgnoreCase).Take(5).Select(ctx.U).ToList(),
                beacon = Beacon(b => b.RemoteAddress == g.Key.RemoteAddress && b.RemotePort == g.Key.RemotePort),
            })).ToList(),
            "port" => flows.Where(f => F(f.Image, f.RemoteAddress)).GroupBy(f => (f.RemotePort, f.Protocol, f.Outbound)).Select(g => ((long)g.Sum(f => f.Connections), (object)new
            {
                port = g.Key.RemotePort, protocol = g.Key.Protocol, outbound = g.Key.Outbound, connections = g.Sum(f => f.Connections),
                bytes_sent = g.Sum(f => f.BytesSent), bytes_received = g.Sum(f => f.BytesReceived),
                programs_untrusted = g.Select(f => f.Image ?? "?").Distinct(StringComparer.OrdinalIgnoreCase).Take(5).Select(ctx.U).ToList(),
            })).ToList(),
            _ => dns.Where(d => F(d.Image, d.Name)).GroupBy(d => d.Name, StringComparer.OrdinalIgnoreCase).Select(g => ((long)g.Sum(d => d.Count), (object)new
            {
                domain_untrusted = ctx.U(g.Key), lookups = g.Sum(d => d.Count), failed = g.Where(d => d.Status != 0).Sum(d => d.Count),
                answers_untrusted = g.SelectMany(d => (d.Answers ?? string.Empty).Split(';', StringSplitOptions.RemoveEmptyEntries)).Distinct().Take(5).ToList(),
                programs_untrusted = g.Select(d => d.Image ?? "?").Distinct(StringComparer.OrdinalIgnoreCase).Take(5).Select(ctx.U).ToList(),
                connections = flows.Where(f => g.SelectMany(d => (d.Answers ?? string.Empty).Split(';')).Contains(f.RemoteAddress)).Sum(f => f.Connections),
            })).ToList(),
        };
        var ordered = rows.OrderByDescending(r => r.Sort).Select(r => r.Row).ToList();
        var page = Paging.Of(ordered, cursor, limit, $"net|{from:O}|{to:O}|{by}|{filter}");
        return Json(new
        {
            from = T(from),
            to = T(to),
            group_by = by,
            totals = new { connections = flows.Sum(f => f.Connections), bytes_sent = flows.Sum(f => f.BytesSent), bytes_received = flows.Sum(f => f.BytesReceived), lookups = dns.Sum(d => d.Count), programs = flows.Select(f => f.Image).Distinct(StringComparer.OrdinalIgnoreCase).Count() },
            page.Total,
            rows = page.Items,
            next_cursor = page.NextCursor,
            beacon_note = "beacon: the hour with the most regular spacing (lowest std_s / mean_s) for that group, among hours with 6 or more connections. Regular spacing alone is common for updaters and sync clients.",
            note = UntrustedNote,
        });
    }

    // ---------------------------------------------------------------- resources

    [McpServerTool(Name = "resource_hotspots", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The programs that used the most CPU, memory and disk between two times, from per-minute records; plus whole-machine averages.")]
    public string ResourceHotspots(
        [Description("ISO 8601 with time zone. Default: 1 hour before end.")] string? start = null,
        [Description("ISO 8601 with time zone. Default: now.")] string? end = null,
        [Description("Programs per list, at most 50. Default 10.")] int? top = null)
    {
        var (from, to) = Range(start, end, TimeSpan.FromHours(1));
        var n = Math.Clamp(top ?? 10, 1, 50);
        var minutes = ctx.Events.MinuteMetrics(from, to, 500_000);
        var span = Math.Max(1, (to - from).TotalMinutes);
        var programs = minutes.GroupBy(m => m.Image, StringComparer.OrdinalIgnoreCase).Select(g => new
        {
            image_untrusted = ctx.U(g.Key),
            minutes = g.Count(),
            cpu_avg_percent = Math.Round(g.Sum(m => m.CpuAvg) / span, 2),
            cpu_avg_while_running_percent = Math.Round(g.Average(m => m.CpuAvg), 2),
            cpu_max_percent = Math.Round(g.Max(m => m.CpuMax), 2),
            memory_max_bytes = g.Max(m => m.MemoryMax),
            disk_read_bytes = g.Sum(m => m.ReadBytes),
            disk_write_bytes = g.Sum(m => m.WriteBytes),
        }).ToList();
        var machine = ctx.Reports.Resources(from, to, 1);
        return Json(new
        {
            from = T(from),
            to = T(to),
            machine = machine.Recorded ? new
            {
                cpu_avg_percent = machine.AvgCpuPercent, cpu_peak_percent = machine.PeakCpuPercent, memory_used_avg_bytes = machine.AvgMemoryUsedBytes,
                memory_total_bytes = machine.MemoryTotalBytes, gpu_avg_percent = machine.AvgGpuPercent, net_sent_bytes = machine.NetSentBytes, net_received_bytes = machine.NetRecvBytes,
            } : null,
            by_cpu = programs.OrderByDescending(p => p.cpu_avg_percent).Take(n).ToList(),
            by_memory = programs.OrderByDescending(p => p.memory_max_bytes).Take(n).ToList(),
            by_disk = programs.OrderByDescending(p => p.disk_read_bytes + p.disk_write_bytes).Take(n).ToList(),
            note = minutes.Count == 0 ? "No per-minute records in this range (collector not running then)." : "cpu percentages are shares of the whole machine (all cores = 100). " + UntrustedNote,
        });
    }

    [McpServerTool(Name = "get_recent_metrics", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The last minutes of the collector's in-memory ring buffer (2-second frames, up to 30 minutes): machine CPU and memory over time, the top programs over the period, and the busiest moments with what ran then. For analysing a stall that just happened.")]
    public async Task<string> GetRecentMetrics(
        [Description("Minutes back, 1-30. Default 5.")] int? minutes = null,
        [Description("Programs per list, at most 30. Default 10.")] int? top = null,
        CancellationToken ct = default)
    {
        var m = Math.Clamp(minutes ?? 5, 1, 30);
        var n = Math.Clamp(top ?? 10, 1, 30);
        var recent = await ctx.Recent(m, ct);
        if (recent.Frames is not { Count: > 0 } frames)
        {
            return Json(new { available = false, reason = recent.Unavailable ?? "The ring buffer is empty: collection has just started or is not running." });
        }

        // At most 120 points for the machine series: average neighbouring frames.
        var step = Math.Max(1, (int)Math.Ceiling(frames.Count / 120.0));
        var series = frames.Chunk(step).Select(c => new
        {
            time = T(c[0].TimeUtc),
            cpu_percent = c.Any(f => f.CpuPercent is not null) ? Math.Round(c.Where(f => f.CpuPercent is not null).Average(f => f.CpuPercent!.Value), 1) : (double?)null,
            memory_used_bytes = (long)c.Average(f => f.MemoryUsedBytes),
        }).ToList();
        var programs = frames.SelectMany(f => f.Processes).GroupBy(p => p.Image, StringComparer.OrdinalIgnoreCase).Select(g => new
        {
            image_untrusted = ctx.U(g.Key),
            cpu_avg_percent = Math.Round(g.Sum(p => p.CpuPercent) / frames.Count, 2),
            cpu_max_percent = Math.Round(g.Max(p => p.CpuPercent), 1),
            memory_max_bytes = g.Max(p => p.WorkingSetBytes),
            disk_read_bytes = g.Sum(p => p.ReadBytes),
            disk_write_bytes = g.Sum(p => p.WriteBytes),
        }).ToList();
        var peaks = frames.Where(f => f.CpuPercent is not null).OrderByDescending(f => f.CpuPercent).Take(5).OrderBy(f => f.TimeUtc).Select(f => new
        {
            time = T(f.TimeUtc),
            cpu_percent = Math.Round(f.CpuPercent!.Value, 1),
            top_untrusted = f.Processes.OrderByDescending(p => p.CpuPercent).Take(5).Select(p => $"{ctx.U(p.Image)} {p.CpuPercent:0.#}%").ToList(),
        }).ToList();
        return Json(new
        {
            available = true,
            from = T(frames[0].TimeUtc),
            to = T(frames[^1].TimeUtc),
            frames = frames.Count,
            seconds_per_point = step * 2,
            series,
            by_cpu = programs.OrderByDescending(p => p.cpu_avg_percent).Take(n).ToList(),
            by_memory = programs.OrderByDescending(p => p.memory_max_bytes).Take(n).ToList(),
            by_disk = programs.OrderByDescending(p => p.disk_read_bytes + p.disk_write_bytes).Take(n).ToList(),
            cpu_peaks = peaks,
            note = UntrustedNote,
        });
    }
}
