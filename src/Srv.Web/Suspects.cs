using System.Collections.Concurrent;
using Srv.Core;
using Srv.Core.Apps;
using Srv.Core.Pe;
using Srv.Core.Scoring;
using Srv.Storage;

namespace Srv.Web;

/// <summary>What the page shows about the last scoring run.</summary>
public sealed record SuspectStatus(bool Running, DateTime? LastRunUtc, int Files, double Seconds, string? Error);

/// <summary>The result of one scoring run.</summary>
public sealed record SuspectReport(DateTime TimeUtc, IReadOnlyList<Suspect> Suspects, int Files);

/// <summary>
/// Scores the program files and persistence points this PC has (task book §6). Reads state.db and
/// programs.db and the files themselves; writes nothing but the whitelist and the facts it read.
/// One run at a time, in the background; file facts are cached by path, size and modified time.
/// </summary>
public sealed class SuspectService(
    InventoryStore inventory,
    ProgramStore programs,
    IProgramInspector? inspector,
    Func<string, PeInfo?>? peReader = null,
    string? systemRoot = null,
    Func<string, bool>? fileExists = null,
    Func<DateTime>? clock = null,
    Srv.Storage.Events.EventReader? events = null,
    Func<string, Srv.Storage.Fixtures.FileStat?>? fileStat = null)
{
    /// <summary>How far back processes, network and DLL loads are looked at.</summary>
    public static readonly TimeSpan ActivityWindow = TimeSpan.FromDays(3);

    private const int Batch = 50;
    private readonly ConcurrentDictionary<string, (long Size, DateTime Modified, FileEvidence Evidence)> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _start = new();
    private readonly Func<DateTime> _clock = clock ?? (() => DateTime.UtcNow);
    private readonly Func<string, PeInfo?> _pe = peReader ?? PeReader.TryRead;
    // Whether program files exist, for the catalog and the orphan check (missing programs).
    private readonly Func<string, bool>? _exists = fileExists ?? (OperatingSystem.IsWindows() ? File.Exists : null);
    private readonly string _windows = systemRoot ?? (OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : @"C:\Windows");
    private Task? _running;
    private SuspectReport? _last;
    private string? _error;
    private double _seconds;

    public ProgramStore Programs => programs;

    public SuspectStatus Status => new(_running is { IsCompleted: false }, _last?.TimeUtc, _last?.Files ?? 0, _seconds, _error);

    public SuspectReport? Last => _last;

    /// <summary>What the last run scored (files, persistence, activity), for evidence packs.</summary>
    public ScoringInput? LastInput { get; private set; }

    /// <summary>Starts a run unless one is running; returns the running task.</summary>
    public Task Refresh()
    {
        lock (_start)
        {
            if (_running is { IsCompleted: false })
            {
                return _running;
            }

            return _running = Task.Run(() => RunAsync(CancellationToken.None));
        }
    }

    public async Task<SuspectReport> RunAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            var input = await BuildInputAsync(ct);
            var report = new SuspectReport(_clock(), SuspectEngine.Score(input), input.Files.Count);
            LastInput = input;
            _last = report;
            _error = null;
            return report;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException or InvalidOperationException)
        {
            _error = "可疑项检查失败：" + e.Message;
            Console.Error.WriteLine(_error);
            throw;
        }
        finally
        {
            _seconds = watch.Elapsed.TotalSeconds;
            _gate.Release();
        }
    }

    private async Task<ScoringInput> BuildInputAsync(CancellationToken ct)
    {
        var stored = inventory.Items().Where(i => InventoryKind.Persistence.Contains(i.Item.Kind)).ToList();
        var firstScans = inventory.Kinds().ToDictionary(k => k.Kind, k => k.FirstScanUtc);
        var persistence = stored
            .Select(s => new PersistenceFact(s.Item, s.FirstSeenUtc, firstScans.TryGetValue(s.Item.Kind, out var first) && s.FirstSeenUtc > first.AddMinutes(1)))
            .ToList();

        var catalog = inventory.Catalog(_windows, _exists);
        var profiles = programs.List();
        var activity = Activity();
        var paths = catalog.Select(p => p.Path)
            .Concat(persistence.Select(p => SuspectEngine.ProgramPath(p.Item)).OfType<string>())
            .Concat(activity.Loads.SelectMany(l => new[] { l.Image, l.Dll }))
            .Concat(activity.Beacons.Select(b => b.Image).Concat(activity.Flows.Select(f => f.Image)).Concat(activity.Dns.Select(d => d.Image)).OfType<string>())
            .Concat(profiles.Select(p => p.Path))
            .Where(p => p.Length > 3 && p[1] == ':')
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var files = await FilesAsync(paths, profiles.ToDictionary(p => p.Path, StringComparer.OrdinalIgnoreCase), ct);

        var identities = files.Values.ToDictionary(f => f.Path, f => new FileIdentity(f.Company, f.Product, f.Signer), StringComparer.OrdinalIgnoreCase);
        var (apps, orphans) = AppClustering.Build(catalog, inventory.Apps(), persistence.Select(p => p.Item).ToList(), identities, _windows, _exists);
        var appOf = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in apps.Where(a => a.Origin == ProgramOrigin.Installed))
        {
            foreach (var p in a.Programs)
            {
                appOf.TryAdd(p, a.Name);
            }
        }

        var signers = files.Values
            .Where(f => f.Signature == SignatureStatus.Valid && f.Signer is not null)
            .GroupBy(f => f.Signer!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        var whitelist = programs.Whitelist();
        return new ScoringInput(
            files,
            persistence,
            appOf,
            orphans.Select(o => o.Kind + "|" + o.Key).ToHashSet(StringComparer.OrdinalIgnoreCase),
            signers,
            SuspectWhitelist.Of(whitelist.Where(w => w.Kind == "thumbprint").Select(w => w.Value), whitelist.Where(w => w.Kind == "sha256").Select(w => w.Value)),
            _clock(),
            _windows)
        {
            Activity = activity,
        };
    }

    private ActivityInput Activity()
    {
        if (events is null)
        {
            return ActivityInput.Empty;
        }

        var to = _clock().AddMinutes(1);
        var from = to - ActivityWindow;
        var processes = events.ProcessEvents(from, to, 200_000)
            .Select(p => new ProcessFact(p.TimeUtc, p.Kind, p.ProcessKey, p.ParentKey, p.Image, p.CommandLine))
            .ToList();
        var flows = events.NetFlows(from, to, 200_000)
            .Where(f => f.Outbound)
            .GroupBy(f => (Image: f.Image ?? string.Empty, f.RemoteAddress, f.RemotePort))
            .Select(g => new NetFact(g.Key.Image.Length == 0 ? null : g.Key.Image, g.Key.RemoteAddress, g.Key.RemotePort, g.Sum(f => f.Connections)))
            .ToList();
        var dns = events.Dns(from, to, 200_000)
            .GroupBy(d => (d.Image ?? string.Empty, d.Name), StringTupleComparer.Instance)
            .Select(g => new DnsFact(g.Key.Item1.Length == 0 ? null : g.Key.Item1, g.Key.Item2,
                g.SelectMany(d => (d.Answers ?? string.Empty).Split(';', StringSplitOptions.RemoveEmptyEntries)).Distinct().ToList()))
            .ToList();
        var beacons = events.Beacons(from, to, 50_000)
            .Select(b => new BeaconFact(b.HourUtc, b.Image, b.RemoteAddress, b.RemotePort, b.Connections, b.IntervalMeanSeconds, b.IntervalStdDevSeconds))
            .ToList();
        var loads = events.ImageLoads(from, to, 50_000)
            .DistinctBy(l => (l.Image.ToUpperInvariant(), l.Dll.ToUpperInvariant()))
            .Select(l => new LoadFact(l.TimeUtc, l.Image, l.Dll))
            .ToList();
        return new ActivityInput(processes, flows, dns, beacons, loads);
    }

    private sealed class StringTupleComparer : IEqualityComparer<(string, string)>
    {
        public static readonly StringTupleComparer Instance = new();

        public bool Equals((string, string) x, (string, string) y) =>
            StringComparer.OrdinalIgnoreCase.Equals(x.Item1, y.Item1) && StringComparer.OrdinalIgnoreCase.Equals(x.Item2, y.Item2);

        public int GetHashCode((string, string) obj) =>
            HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Item1), StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Item2));
    }

    private async Task<Dictionary<string, FileEvidence>> FilesAsync(IReadOnlyList<string> paths, Dictionary<string, ProgramProfile> profiles, CancellationToken ct)
    {
        var result = new Dictionary<string, FileEvidence>(StringComparer.OrdinalIgnoreCase);
        var toInspect = new List<(string Path, long Size, DateTime Modified)>();
        foreach (var path in paths)
        {
            if (Stat(path) is not { } st)
            {
                continue;
            }

            if (_cache.TryGetValue(path, out var c) && c.Size == st.Size && c.Modified == st.Modified)
            {
                result[path] = c.Evidence;
            }
            else if (inspector is null && profiles.TryGetValue(path, out var p))
            {
                // No inspector (tests, other platforms): what the profile store has.
                result[path] = Remember(path, st, Evidence(path, st.Modified, p.Signature, p.Signer, p.Company, p.Product, p.Description, p.Detail));
            }
            else if (inspector is not null)
            {
                toInspect.Add((path, st.Size, st.Modified));
            }
        }

        foreach (var chunk in toInspect.Chunk(Batch))
        {
            ct.ThrowIfCancellationRequested();
            var facts = await inspector!.InspectAsync(chunk.Select(c => c.Path).ToList(), ct);
            if (!programs.ReadOnly)
            {
                programs.SaveFacts(facts);
            }

            var byPath = facts.ToDictionary(f => f.Path, StringComparer.OrdinalIgnoreCase);
            foreach (var (path, size, modified) in chunk)
            {
                if (byPath.TryGetValue(path, out var f))
                {
                    result[path] = Remember(path, (size, modified), Evidence(path, modified, f.Signature, f.Signer, f.Company, f.Product, f.Description, f.Detail));
                }
            }
        }

        return result;
    }

    private FileEvidence Evidence(string path, DateTime modified, string? sig, string? signer, string? company, string? product, string? description, SignatureDetail? d)
    {
        PeInfo? pe = null;
        try
        {
            pe = _pe(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }

        return new FileEvidence(path, true, sig, signer, d?.Thumbprint, d?.SignedUtc, d?.Sha256, company, product, description,
            d?.OriginalName ?? pe?.Version?.OriginalFilename, modified == DateTime.MinValue ? null : modified, pe);
    }

    private FileEvidence Remember(string path, (long Size, DateTime Modified) st, FileEvidence e)
    {
        if (_cache.Count > 50_000)
        {
            _cache.Clear();
        }

        _cache[path] = (st.Size, st.Modified, e);
        return e;
    }

    private (long Size, DateTime Modified)? Stat(string path)
    {
        try
        {
            // The MCP server and fixtures pass how they see files; size and time feed the cache and the
            // compile-time rule, so they must be the real ones, not placeholders.
            if (fileStat is not null)
            {
                return fileStat(path) is { } st ? (st.Size, st.ModifiedUtc) : null;
            }

            if (fileExists is not null)
            {
                return fileExists(path) ? (0, DateTime.MinValue) : null;
            }

            var info = new FileInfo(path);
            return info.Exists ? (info.Length, info.LastWriteTimeUtc) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}
