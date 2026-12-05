using System.Collections.Concurrent;
using System.Text.Json;
using Srv.Core.Pe;
using Srv.Storage;
using Srv.Storage.Fixtures;

namespace Srv.Mcp;

/// <summary>
/// Exports a time window of a live data folder as a fixture (task book §9.1, M6-1). It scores the
/// window the way the MCP server would, then opens the evidence pack and provenance of every
/// scored item, and records every question asked about a file on the way (exists, size and times,
/// signature and version info, PE headers, Mark of the Web). A replay of the fixture then gets the
/// same answers without the files.
/// </summary>
public static class FixtureRecorder
{
    /// <summary>What the live PC answers about files; all optional except existence.</summary>
    public sealed record LiveFiles(
        Func<string, bool> Exists,
        Func<string, FileStat?>? Stat = null,
        Func<string, PeInfo?>? Pe = null,
        Func<string, MarkOfTheWeb?>? Motw = null,
        IProgramInspector? Inspector = null);

    public sealed record Result(FixtureManifest Manifest, int Suspects, int EvidencePacks);

    public static async Task<Result> ExportAsync(
        string dataDir,
        string output,
        DateTime fromUtc,
        DateTime toUtc,
        LiveFiles live,
        string systemRoot,
        TimeZoneInfo zone,
        string? scenario,
        string? source,
        string? os,
        CancellationToken ct)
    {
        var exists = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var stats = new ConcurrentDictionary<string, FileStat?>(StringComparer.OrdinalIgnoreCase);
        var pes = new ConcurrentDictionary<string, PeInfo?>(StringComparer.OrdinalIgnoreCase);
        var motws = new ConcurrentDictionary<string, MarkOfTheWeb?>(StringComparer.OrdinalIgnoreCase);
        var inspector = new RecordingInspector(live.Inspector);

        bool Exists(string p) => exists.GetOrAdd(p, live.Exists);
        FileStat? Stat(string p) => stats.GetOrAdd(p, x => live.Stat?.Invoke(x));
        PeInfo? Pe(string p) => pes.GetOrAdd(p, x => live.Pe?.Invoke(x));
        MarkOfTheWeb? Motw(string p) => motws.GetOrAdd(p, x => live.Motw?.Invoke(x));

        var ctx = new McpContext(
            dataDir,
            new Redactor(),
            zone,
            () => toUtc,
            systemRoot,
            Exists,
            (_, _) => Task.FromResult(new RecentFrames(null, "not recorded")),
            Motw,
            Pe,
            live.Inspector is null ? null : inspector,
            Stat);
        var tools = new SrvTools(ctx);
        var report = await ctx.Suspects.RunAsync(ct);
        var packs = 0;
        foreach (var s in report.Suspects)
        {
            ct.ThrowIfCancellationRequested();
            await tools.GetEvidencePack(s.Id, ct);
            packs++;
            if (s.Path is { Length: > 3 } p && p[1] == ':')
            {
                tools.FileProvenance(p);
            }
        }

        // Every scored file: its size and times, for evidence packs opened on replay.
        foreach (var path in ctx.Suspects.LastInput?.Files.Keys ?? [])
        {
            Stat(path);
            Exists(path);
        }

        var paths = exists.Keys.Concat(stats.Keys).Concat(pes.Keys).Concat(motws.Keys).Concat(inspector.Facts.Keys)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var files = paths.Select(p =>
        {
            stats.TryGetValue(p, out var st);
            var present = exists.TryGetValue(p, out var e) ? e : st is not null;
            pes.TryGetValue(p, out var pe);
            motws.TryGetValue(p, out var motw);
            inspector.Facts.TryGetValue(p, out var facts);
            return new FixtureFile(p, present, st, facts, pe, motw);
        });

        var manifest = FixtureExporter.Export(dataDir, output, fromUtc, toUtc, files, systemRoot, zone.Id, scenario, source, os);
        return new Result(manifest, report.Suspects.Count, packs);
    }

    /// <summary>A one-line summary of a fixture for the console.</summary>
    public static string Describe(FixtureManifest m) => JsonSerializer.Serialize(m, McpJson.Options);

    private sealed class RecordingInspector(IProgramInspector? inner) : IProgramInspector
    {
        public ConcurrentDictionary<string, ProgramFacts> Facts { get; } = new(StringComparer.OrdinalIgnoreCase);

        public async Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct)
        {
            var missing = paths.Where(p => !Facts.ContainsKey(p)).ToList();
            if (inner is not null && missing.Count > 0)
            {
                foreach (var f in await inner.InspectAsync(missing, ct))
                {
                    Facts[f.Path] = f;
                }
            }

            return paths.Select(p => Facts.TryGetValue(p, out var f) ? f : null).OfType<ProgramFacts>().ToList();
        }
    }
}
