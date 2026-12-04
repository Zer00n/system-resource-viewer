using System.ComponentModel;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using Srv.Core;
using Srv.Core.Apps;
using Srv.Core.Scoring;
using Srv.Storage;
using Srv.Web;

namespace Srv.Mcp;

public sealed partial class SrvTools
{
    private static readonly TimeSpan SuspectsFresh = TimeSpan.FromMinutes(10);
    private readonly SemaphoreSlim _scoring = new(1, 1);

    private async Task<SuspectReport> ScoredAsync(bool refresh, CancellationToken ct)
    {
        await _scoring.WaitAsync(ct);
        try
        {
            if (!refresh && ctx.Suspects.Last is { } last && Now - last.TimeUtc < SuspectsFresh)
            {
                return last;
            }

            return await ctx.Suspects.RunAsync(ct);
        }
        finally
        {
            _scoring.Release();
        }
    }

    // ---------------------------------------------------------------- suspects

    [McpServerTool(Name = "list_suspects", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Scored programs, persistence points and process runs: score, tier (hint ≥20, suspect ≥40, high ≥70), the deterministic rules that matched with their weights, and points taken off for context. Use get_evidence_pack on an item_id for the full evidence. The first call scores the PC and can take a minute.")]
    public async Task<string> ListSuspects(
        [Description("Lowest tier to list: hint (default), suspect or high.")] string? min_tier = null,
        [Description("Score again instead of using a result up to 10 minutes old. Default false.")] bool refresh = false,
        [Description("Rows per page, at most 200. Default 50.")] int? limit = null,
        [Description("next_cursor from the previous page.")] string? cursor = null,
        CancellationToken ct = default)
    {
        var tier = (min_tier ?? SuspectLevel.Hint).Trim().ToLowerInvariant();
        var min = tier switch
        {
            SuspectLevel.High => SuspectLevel.HighAt,
            SuspectLevel.Suspect => SuspectLevel.SuspectAt,
            SuspectLevel.Hint => SuspectLevel.HintAt,
            _ => throw new McpException("min_tier must be hint, suspect or high."),
        };
        var report = await ScoredAsync(refresh, ct);
        var list = report.Suspects.Where(s => s.Score >= min && s.Whitelisted is null).OrderByDescending(s => s.Score).Select(s => new
        {
            item_id = s.Id,
            subject = s.Subject,
            name_untrusted = ctx.U(s.Name),
            path_untrusted = ctx.U(s.Path),
            score = s.Score,
            tier = s.Level,
            rules = s.Hits.Select(h => new { id = h.Rule, weight = h.Weight, reducible = h.Reducible }).ToList(),
            reductions = s.Reductions.Select(r => new { reason = r.Reason, points = r.Points }).ToList(),
            signature = s.Signature,
            signer_untrusted = ctx.U(s.Signer),
            app_untrusted = ctx.U(s.App),
            persistence = s.Persistence.Take(5).Select(r => r.Kind + "|" + r.Key).ToList(),
            time = T(s.TimeUtc),
        }).ToList();
        var page = Paging.Of(list, cursor, limit, $"suspects|{tier}|{report.TimeUtc:O}");
        return Json(new
        {
            scored_at = T(report.TimeUtc),
            files_checked = report.Files,
            counts = new
            {
                high = report.Suspects.Count(s => s.Level == SuspectLevel.High && s.Whitelisted is null),
                suspect = report.Suspects.Count(s => s.Level == SuspectLevel.Suspect && s.Whitelisted is null),
                hint = report.Suspects.Count(s => s.Level == SuspectLevel.Hint && s.Whitelisted is null),
                whitelisted = report.Suspects.Count(s => s.Whitelisted is not null),
            },
            page.Total,
            items = page.Items,
            next_cursor = page.NextCursor,
            note = "Tiers come from deterministic rules; your analysis must not lower them. Whitelisted items (by certificate thumbprint or file hash) are left out. " + UntrustedNote,
        });
    }

    [McpServerTool(Name = "get_evidence_pack", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The full evidence for one suspect item: matched rules with the facts each used, the file (hash, size, PE header facts, signature, Mark of the Web, folder writability), who wrote it, persistence points, recent runs with parents, network use, unsigned DLLs it loaded, other files in its folder, events around its first appearance, and its application.")]
    public async Task<string> GetEvidencePack(
        [Description("item_id from list_suspects (file:…, item:…|… or proc:…).")] string item_id,
        CancellationToken ct = default)
    {
        var report = await ScoredAsync(false, ct);
        var s = report.Suspects.FirstOrDefault(x => x.Id.Equals(item_id?.Trim(), StringComparison.OrdinalIgnoreCase));
        if (s is null)
        {
            report = await ScoredAsync(true, ct);
            s = report.Suspects.FirstOrDefault(x => x.Id.Equals(item_id?.Trim(), StringComparison.OrdinalIgnoreCase))
                ?? throw new McpException($"Unknown item_id '{item_id}'. Call list_suspects for valid ids.");
        }

        var input = ctx.Suspects.LastInput;
        var path = s.Path is { Length: > 3 } p && p[1] == ':' ? p : null;
        FileEvidence? f = path is not null && input?.Files.TryGetValue(path, out var fe) == true ? fe : null;
        var profile = path is null ? null : ctx.Programs.Get([path]).Values.FirstOrDefault();

        // Who wrote the file (watched folders only), and the session it happened in.
        var writes = path is null ? [] : ctx.Events.WatchEventsOn(path, 20);
        var created = writes.FirstOrDefault();
        var firstSeen = created?.TimeUtc ?? profile?.FirstSeenUtc;
        string? sessionOf(DateTime t) => ctx.Sessions.Read(t.AddDays(-30), t.AddMinutes(1)).Sessions
            .LastOrDefault(x => x.StartUtc <= t && (x.EndUtc is null || x.EndUtc >= t)) is { } ss ? SessionId(ss) : null;

        // Runs of the program with their parents.
        var runs = path is null ? [] : ctx.Events.RunsOf(path, 200).TakeLast(20).ToList();
        if (s.Subject == "process" && long.TryParse(s.Id.AsSpan(5), out var pkey) && Process(pkey) is { } own)
        {
            runs = [own.Start];
        }

        // Network of the program over the scoring window.
        var since = Now - SuspectService.ActivityWindow;
        var flows = path is null ? [] : ctx.Events.NetFlows(since, Now, 200_000).Where(x => path.Equals(x.Image, StringComparison.OrdinalIgnoreCase)).ToList();
        var beacons = path is null ? [] : ctx.Events.Beacons(since, Now, 50_000).Where(x => path.Equals(x.Image, StringComparison.OrdinalIgnoreCase)).ToList();
        var loads = path is null || input is null ? [] : input.Activity.Loads.Where(l => path.Equals(l.Image, StringComparison.OrdinalIgnoreCase)).ToList();
        var folder = path is null ? null : path[..Math.Max(0, path.LastIndexOf('\\'))];
        var siblings = folder is null || input is null ? [] : input.Files.Values
            .Where(x => !x.Path.Equals(path, StringComparison.OrdinalIgnoreCase) && x.Path.StartsWith(folder + "\\", StringComparison.OrdinalIgnoreCase) && x.Path.IndexOf('\\', folder.Length + 1) < 0)
            .Take(20).ToList();
        var stored = ctx.Inventory.Items(includeRemoved: true).ToDictionary(i => i.Item.Kind + "|" + i.Item.Key, StringComparer.OrdinalIgnoreCase);
        var refs = s.Persistence.Select(r => r.Kind + "|" + r.Key).ToList();
        if (s.Subject == "persistence" && s.Id.StartsWith("item:", StringComparison.Ordinal))
        {
            refs.Add(s.Id[5..]);
        }

        object? timelineWindow = null;
        if (firstSeen is { } fs)
        {
            var a = fs.AddMinutes(-10);
            var b = fs.AddMinutes(10);
            var events = ctx.Events.ProcessEvents(a, b, 5_000).Where(e => e.Kind == "start").Select(e => (e.TimeUtc, (object)new
                {
                    kind = "process", time = T(e.TimeUtc), process_key = Key(e.ProcessKey), image_untrusted = ctx.U(e.Image), command_line_untrusted = ctx.U(e.CommandLine),
                }))
                .Concat(ctx.Events.WatchEvents(a, b, 5_000).Select(e => (e.TimeUtc, (object)new
                {
                    kind = e.Area, time = T(e.TimeUtc), operation = e.Operation, target_untrusted = ctx.U(e.Target), image_untrusted = ctx.U(e.Image),
                })))
                .Concat(ctx.Inventory.Changes(a, b).Select(c => (c.TimeUtc, (object)new
                {
                    kind = "change", time = T(c.TimeUtc), change = c.Change, item = c.Item.Kind + "|" + c.Item.Key, name_untrusted = ctx.U(c.Item.Name),
                })))
                .OrderBy(x => x.Item1).Take(60).Select(x => x.Item2).ToList();
            timelineWindow = new { from = T(a), to = T(b), anchor = created is not null ? "first write seen" : "first seen by this program", events };
        }

        var cluster = path is null ? null : Clusters().Apps.FirstOrDefault(c => c.Programs.Contains(path, StringComparer.OrdinalIgnoreCase));
        var motw = path is null ? null : ctx.Motw(path);
        long? size = null;
        try
        {
            size = path is not null && File.Exists(path) ? new FileInfo(path).Length : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }

        return Json(new
        {
            item_id = s.Id,
            subject = s.Subject,
            name_untrusted = ctx.U(s.Name),
            score = s.Score,
            tier = s.Level,
            whitelisted = s.Whitelisted,
            rules = s.Hits.Select(h => new
            {
                id = h.Rule,
                weight = h.Weight,
                reducible = h.Reducible,
                evidence_ref = h.Evidence.Select(e => e.Field).FirstOrDefault(),
                evidence = h.Evidence.Select(e => new { field = e.Field, value_untrusted = ctx.U(e.Value) }).ToList(),
            }).ToList(),
            reductions = s.Reductions.Select(r => new { reason = r.Reason, points = r.Points, text = r.Text }).ToList(),
            file = path is null ? null : new
            {
                path_untrusted = ctx.U(path),
                exists = f?.Exists ?? (ctx.FileExists?.Invoke(path) ?? false),
                sha256 = f?.Sha256 ?? profile?.Detail?.Sha256,
                size,
                modified = T(f?.ModifiedUtc),
                pe = f?.Pe is not { } pe ? null : new
                {
                    machine = pe.Machine,
                    is_dll = pe.IsDll,
                    is_dotnet = pe.IsDotNet,
                    compile_time = pe.Reproducible ? "reproducible build (timestamp is a hash)" : T(pe.CompileTimeUtc),
                    original_filename_untrusted = ctx.U(pe.Version?.OriginalFilename ?? f.OriginalName),
                    company_untrusted = ctx.U(pe.Version?.CompanyName ?? f.Company),
                    product_untrusted = ctx.U(pe.Version?.ProductName ?? f.Product),
                    description_untrusted = ctx.U(pe.Version?.FileDescription ?? f.Description),
                    section_entropy = pe.Sections.Select(x => new { name_untrusted = ctx.U(x.Name), entropy = Math.Round(x.Entropy, 2), executable = x.Executable, writable = x.Writable }).ToList(),
                    import_count = pe.ImportedFunctions,
                    imported_dlls_untrusted = pe.ImportedDlls.Take(40).ToList(),
                    overlay_bytes = pe.OverlayBytes,
                    pdb_path_untrusted = ctx.U(pe.PdbPath),
                    problems = pe.Problems,
                },
                signature = new
                {
                    status = f?.Signature ?? profile?.Signature,
                    signed = (f?.Signature ?? profile?.Signature) is { } st && st != SignatureStatus.Unsigned,
                    valid = (f?.Signature ?? profile?.Signature) == SignatureStatus.Valid,
                    signer_untrusted = ctx.U(f?.Signer ?? profile?.Signer),
                    thumbprint = f?.Thumbprint ?? profile?.Detail?.Thumbprint,
                    signed_at = T(f?.SignedUtc ?? profile?.Detail?.SignedUtc),
                    catalog = profile?.Detail?.Catalog,
                },
                motw = motw is null ? null : new
                {
                    zone = motw.ZoneId,
                    host_url_untrusted = ctx.U(motw.HostUrl),
                    referrer_url_untrusted = ctx.U(motw.ReferrerUrl),
                    writer_package_untrusted = ctx.U(motw.LastWriterPackageFamilyName),
                },
                dir_user_writable = AppClustering.IsUserWritable(path, ctx.SystemRoot),
                first_seen_here = T(profile?.FirstSeenUtc),
            },
            provenance = created is null ? null : new
            {
                created_by_process_key = created.ProcessKey is { } ck ? Key(ck) : null,
                created_by_image_untrusted = ctx.U(created.Image),
                operation = created.Operation,
                created_at = T(created.TimeUtc),
                session_id = sessionOf(created.TimeUtc),
            },
            provenance_note = created is null ? "No write of this file was recorded: it is outside the watched folders or was written before collection." : null,
            persistence = refs.Distinct(StringComparer.OrdinalIgnoreCase).Select(id => stored.TryGetValue(id, out var i)
                ? (object)new { id, type = i.Item.Kind, name_untrusted = ctx.U(i.Item.Name), enabled = i.Item.Enabled, command_untrusted = ctx.U(i.Item.Path), flags = i.Item.Flags, first_seen = T(i.FirstSeenUtc), removed = T(i.RemovedUtc) }
                : new { id, type = id.Split('|')[0] }).ToList(),
            executions = runs.Select(r =>
            {
                var parent = r.ParentKey is { } pk2 ? Process(pk2)?.Start : null;
                return new
                {
                    process_key = Key(r.ProcessKey),
                    start = T(r.TimeUtc),
                    command_line_untrusted = ctx.U(r.CommandLine),
                    user_untrusted = ctx.U(r.User),
                    parent_key = r.ParentKey is { } k ? Key(k) : null,
                    parent_image_untrusted = ctx.U(parent?.Image),
                };
            }).ToList(),
            network = flows.GroupBy(x => (x.RemoteAddress, x.RemotePort)).OrderByDescending(g => g.Sum(x => x.Connections)).Take(20).Select(g =>
            {
                var b = beacons.Where(x => x.RemoteAddress == g.Key.RemoteAddress && x.RemotePort == g.Key.RemotePort && x.IntervalMeanSeconds > 0)
                    .OrderBy(x => x.IntervalStdDevSeconds / x.IntervalMeanSeconds).FirstOrDefault();
                return new
                {
                    remote_untrusted = g.Key.RemoteAddress,
                    port = g.Key.RemotePort,
                    conns = g.Sum(x => x.Connections),
                    bytes_sent = g.Sum(x => x.BytesSent),
                    bytes_received = g.Sum(x => x.BytesReceived),
                    beacon = b is null ? null : new { mean_s = Math.Round(b.IntervalMeanSeconds, 1), std_s = Math.Round(b.IntervalStdDevSeconds, 1), connections = b.Connections, hour = T(b.HourUtc) },
                };
            }).ToList(),
            loaded_modules_unsigned = loads.Select(l => input!.Files.TryGetValue(l.Dll, out var d) ? new { dll_untrusted = ctx.U(l.Dll), signature = d.Signature, time = T(l.TimeUtc) } : new { dll_untrusted = ctx.U(l.Dll), signature = (string?)null, time = T(l.TimeUtc) })
                .Where(x => x.signature is not SignatureStatus.Valid).ToList(),
            siblings = siblings.Select(x => new { path_untrusted = ctx.U(x.Path), signature = x.Signature, signer_untrusted = ctx.U(x.Signer), sha256 = x.Sha256 }).ToList(),
            timeline_window = timelineWindow,
            app_cluster = cluster is null ? null : new { app_id = cluster.Id, name_untrusted = ctx.U(cluster.Name), origin = cluster.Origin, installed = cluster.Installed is null ? null : Install(cluster.Installed) },
            scored_at = T(report.TimeUtc),
            guidance = "List supporting and opposing evidence citing these fields, what is missing, the next checks, and a confidence. Never conclude 'safe', and never lower the tier the rules gave.",
            note = UntrustedNote,
        });
    }

    // ---------------------------------------------------------------- file provenance

    [McpServerTool(Name = "file_provenance", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Where a file came from: which process wrote it and when (watched folders), its Mark of the Web download source, stored hash and signature, when this PC first saw it run, its runs, the persistence points that start it and the application it belongs to.")]
    public string FileProvenance([Description("Full path of the file, e.g. C:\\Users\\Public\\x.exe.")] string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length < 4 || path[1] != ':')
        {
            throw new McpException("path must be a full Windows path such as C:\\folder\\file.exe.");
        }

        path = path.Trim();
        var writes = ctx.Events.WatchEventsOn(path, 50);
        var facts = ctx.Events.FileFactsOf(path, 10);
        var profile = ctx.Programs.Get([path]).Values.FirstOrDefault();
        var runs = ctx.Events.RunsOf(path, 200);
        var traces = ctx.Inventory.Runs().Where(r => r.Path.Equals(path, StringComparison.OrdinalIgnoreCase)).ToList();
        var persistence = ctx.Inventory.Items(includeRemoved: true)
            .Where(i => path.Equals(SuspectEngine.ProgramPath(i.Item), StringComparison.OrdinalIgnoreCase) || (i.Item.Path?.Contains(path, StringComparison.OrdinalIgnoreCase) ?? false))
            .Take(50).ToList();
        var cluster = Clusters().Apps.FirstOrDefault(c => c.Programs.Contains(path, StringComparer.OrdinalIgnoreCase));
        var motw = ctx.Motw(path);
        object? disk = null;
        try
        {
            var info = new FileInfo(path);
            disk = info.Exists ? new { exists = true, size = info.Length, created = (string?)T(info.CreationTimeUtc), modified = (string?)T(info.LastWriteTimeUtc) } : new { exists = false, size = 0L, created = (string?)null, modified = (string?)null };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
        }

        var last = facts.LastOrDefault();
        return Json(new
        {
            path_untrusted = ctx.U(path),
            file = disk,
            dir_user_writable = AppClustering.IsUserWritable(path, ctx.SystemRoot),
            written_by = writes.Select(w => new
            {
                time = T(w.TimeUtc), operation = w.Operation, area = w.Area, process_key = w.ProcessKey is { } k ? Key(k) : null,
                image_untrusted = ctx.U(w.Image), detail_untrusted = ctx.U(w.Detail),
            }).ToList(),
            written_by_note = writes.Count == 0 ? "No write recorded: the collector watches persistence folders, startup folders, Downloads, Temp and new executables; others are not watched, and nothing before collection is known." : null,
            motw = motw is null ? null : new { zone = motw.ZoneId, from_internet = motw.FromInternet, host_url_untrusted = ctx.U(motw.HostUrl), referrer_url_untrusted = ctx.U(motw.ReferrerUrl), writer_package_untrusted = ctx.U(motw.LastWriterPackageFamilyName) },
            facts = last is null && profile is null ? null : new
            {
                sha256 = last?.Sha256 ?? profile?.Detail?.Sha256,
                original_file_name_untrusted = ctx.U(last?.OriginalFileName ?? profile?.Detail?.OriginalName),
                signature = last?.SignStatus ?? profile?.Signature,
                signer_untrusted = ctx.U(last?.Signer ?? profile?.Signer),
                company_untrusted = ctx.U(profile?.Company),
                product_untrusted = ctx.U(profile?.Product),
                version_untrusted = ctx.U(profile?.Version),
                first_seen_here = T(profile?.FirstSeenUtc),
                last_seen_here = T(profile?.LastSeenUtc),
                mark = profile?.Mark,
            },
            runs_recorded = runs.Count,
            first_run = T(runs.FirstOrDefault()?.TimeUtc),
            last_run = T(runs.LastOrDefault()?.TimeUtc),
            recent_runs = runs.TakeLast(10).Select(r => new { process_key = Key(r.ProcessKey), start = T(r.TimeUtc), parent_key = r.ParentKey is { } k ? Key(k) : null, command_line_untrusted = ctx.U(r.CommandLine), user_untrusted = ctx.U(r.User) }).ToList(),
            windows_run_traces = traces.Select(t => new { source = t.Source, first = T(t.FirstRunUtc), last = T(t.LastRunUtc), runs = t.Runs, user_untrusted = ctx.U(t.User) }).ToList(),
            persistence = persistence.Select(Persistence).ToList(),
            app = cluster is null ? null : new { app_id = cluster.Id, name_untrusted = ctx.U(cluster.Name), origin = cluster.Origin, installed = cluster.Installed is null ? null : Install(cluster.Installed) },
            note = UntrustedNote,
        });
    }
}
