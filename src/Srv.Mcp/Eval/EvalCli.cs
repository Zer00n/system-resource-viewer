using System.Globalization;
using System.Text.Json;
using Srv.Storage;
using Srv.Storage.Fixtures;

namespace Srv.Mcp.Eval;

/// <summary>
/// The M6 command lines, shared by <c>SystemResourceViewer</c> and the cross-platform eval host:
/// <c>fixture export|info</c>, <c>eval</c> and <c>capacity</c>.
/// </summary>
public static class EvalCli
{
    public const string FixtureUsage = """
        Usage:
          SystemResourceViewer fixture export --out <folder|file.zip> [--data-dir <path>] [--from <time>] [--to <time>] [--hours <n>] [--scenario <label>]
          SystemResourceViewer fixture info <folder|file.zip>

        export  Copies a time window of the data folder into a fixture: the databases trimmed to the window,
                plus fixture.db with the facts of every file the scoring and the evidence packs looked at,
                so the fixture can be replayed on another PC (SystemResourceViewer mcp --fixture, SystemResourceViewer eval).
                Times are ISO 8601 with a time zone; default window: the last 24 hours (--hours to change).
                Settings, the page token and the model key are not copied. Command lines and paths are copied
                as recorded: look before you share a fixture.
        info    Prints the fixture's manifest.
        """;

    public const string EvalUsage = """
        Usage: SystemResourceViewer eval (--fixture <folder|zip> | --data-dir <path>) [--scenario <file.json>] [--weights <file.json>]
                                  [--json <out.json>] [--md <out.md>] [--fail-on-miss] [--max-background-high <n>]

        Scores the data the way list_suspects does and checks a scenario (eval/scenarios/*.json): which expected
        rules each planted item hit, recall per rule, and how many background (not planted) items reach each level.
        Without --scenario everything counts as background (a clean baseline). --weights re-scores with other rule
        weights ({"RULE_ID": weight}) for tuning. Exit code 3 when --fail-on-miss or --max-background-high is not met.
        """;

    public const string CapacityUsage = """
        Usage: SystemResourceViewer capacity [--data-dir <path>] [--json <out.json>] [--md <out.md>]

        Data volume per day and the collector's own CPU, memory and dropped ETW events, against the targets
        (≤ 50 MB a day, CPU < 1 %, memory < 200 MB). Run it after 3 days of collection.
        """;

    public static async Task<int> FixtureAsync(string[] args, string defaultDataDir, Func<FixtureRecorder.LiveFiles> live, string systemRoot, string? source, CancellationToken ct)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.Error.WriteLine(FixtureUsage);
            return args.Length == 0 ? 2 : 0;
        }

        if (args[0] == "info")
        {
            if (args.Length < 2)
            {
                Console.Error.WriteLine(FixtureUsage);
                return 2;
            }

            using var f = FixtureStore.Open(args[1]);
            Console.WriteLine(JsonSerializer.Serialize(f.Manifest, Pretty));
            return 0;
        }

        if (args[0] != "export")
        {
            Console.Error.WriteLine($"error: unknown fixture command '{args[0]}'");
            Console.Error.WriteLine(FixtureUsage);
            return 2;
        }

        var o = Options.Parse(args[1..], ["--out", "--data-dir", "--from", "--to", "--hours", "--scenario"], []);
        if (o.Error is not null || o.Value("--out") is not { } output)
        {
            Console.Error.WriteLine("error: " + (o.Error ?? "--out is required"));
            Console.Error.WriteLine(FixtureUsage);
            return 2;
        }

        var dataDir = o.Value("--data-dir") ?? defaultDataDir;
        if (!Directory.Exists(dataDir))
        {
            Console.Error.WriteLine($"error: data folder '{dataDir}' does not exist.");
            return 1;
        }

        var (from, to, timeError) = Window(o, DateTime.UtcNow);
        if (timeError is not null)
        {
            Console.Error.WriteLine("error: " + timeError);
            return 2;
        }

        var watch = System.Diagnostics.Stopwatch.StartNew();
        var result = await FixtureRecorder.ExportAsync(dataDir, output, from, to, live(), systemRoot, TimeZoneInfo.Local, o.Value("--scenario"), source,
            Environment.OSVersion.VersionString, ct);
        var bytes = File.Exists(output) ? new FileInfo(output).Length : Directory.EnumerateFiles(output, "*", SearchOption.AllDirectories).Sum(x => new FileInfo(x).Length);
        Console.Error.WriteLine(string.Create(CultureInfo.InvariantCulture,
            $"fixture written to {output}: {result.Manifest.Databases.Count} databases, {result.Manifest.Files} files recorded, {result.Suspects} scored items, {result.EvidencePacks} evidence packs, {bytes / 1024.0:0} KB in {watch.Elapsed.TotalSeconds:0.0} s"));
        Console.WriteLine(JsonSerializer.Serialize(result.Manifest, Pretty));
        return 0;
    }

    public static async Task<int> EvalAsync(string[] args, Func<string, McpContext> liveContext, CancellationToken ct)
    {
        if (args.Contains("-h") || args.Contains("--help"))
        {
            Console.Error.WriteLine(EvalUsage);
            return 0;
        }

        var o = Options.Parse(args, ["--fixture", "--data-dir", "--scenario", "--weights", "--json", "--md", "--max-background-high"], ["--fail-on-miss"]);
        if (o.Error is not null || (o.Value("--fixture") is null) == (o.Value("--data-dir") is null))
        {
            Console.Error.WriteLine("error: " + (o.Error ?? "give exactly one of --fixture and --data-dir"));
            Console.Error.WriteLine(EvalUsage);
            return 2;
        }

        var scenario = o.Value("--scenario") is { } sp ? Scenario.Load(sp) : Scenario.Clean;
        var weights = o.Value("--weights") is { } wp ? Evaluator.LoadWeights(wp) : null;
        FixtureStore? fixture = null;
        try
        {
            McpContext ctx;
            string source;
            if (o.Value("--fixture") is { } fp)
            {
                fixture = FixtureStore.Open(fp);
                ctx = McpContext.FromFixture(fixture);
                source = $"fixture {Path.GetFileName(fp.TrimEnd('/', '\\'))}（{fixture.Manifest.Scenario ?? "未标注"}，{Iso(fixture.Manifest.FromUtc)} 至 {Iso(fixture.Manifest.ToUtc)}）";
            }
            else
            {
                ctx = liveContext(o.Value("--data-dir")!);
                source = "live data folder";
            }

            var report = await ctx.Suspects.RunAsync(ct);
            var result = Evaluator.Run(scenario, report.Suspects, source, Iso(report.TimeUtc), report.Files, weights);
            if (o.Value("--json") is { } jp)
            {
                File.WriteAllText(jp, JsonSerializer.Serialize(result, Pretty));
            }

            if (o.Value("--md") is { } mp)
            {
                File.WriteAllText(mp, Evaluator.Markdown(result));
            }

            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"{scenario.Name}: expected rules hit {result.HitPairs}/{result.ExpectedPairs} ({result.Recall:P0}); background hint/suspect/high {result.Background.Hint}/{result.Background.Suspect}/{result.Background.High}; planted {result.Planted.Hint}/{result.Planted.Suspect}/{result.Planted.High}"));
            foreach (var e in result.Expectations.Where(e => !e.Ok))
            {
                Console.WriteLine($"  MISS {e.Match}: {string.Join(", ", e.Rules.Where(r => !r.Hit).Select(r => r.Rule))} level {e.Level ?? "none"} (wanted {e.MinLevel ?? "any"}), items {e.Items}");
            }

            foreach (var i in result.Items.Where(i => !i.Planted && i.Level == Srv.Core.Scoring.SuspectLevel.High))
            {
                Console.WriteLine($"  BACKGROUND HIGH {i.Score} {i.Path ?? i.Name}: {string.Join(' ', i.Rules)}");
            }

            var failed = (o.Flag("--fail-on-miss") && !result.AllHit)
                || (o.Value("--max-background-high") is { } mh && result.Background.High > int.Parse(mh, CultureInfo.InvariantCulture));
            return failed ? 3 : 0;
        }
        finally
        {
            fixture?.Dispose();
        }
    }

    public static int Capacity(string[] args, string defaultDataDir)
    {
        if (args.Contains("-h") || args.Contains("--help"))
        {
            Console.Error.WriteLine(CapacityUsage);
            return 0;
        }

        var o = Options.Parse(args, ["--data-dir", "--json", "--md"], []);
        if (o.Error is not null)
        {
            Console.Error.WriteLine("error: " + o.Error);
            Console.Error.WriteLine(CapacityUsage);
            return 2;
        }

        var dir = o.Value("--data-dir") ?? defaultDataDir;
        if (!Directory.Exists(dir))
        {
            Console.Error.WriteLine($"error: data folder '{dir}' does not exist.");
            return 1;
        }

        var report = CapacityReport.Build(dir);
        var md = report.Markdown();
        if (o.Value("--json") is { } jp)
        {
            File.WriteAllText(jp, JsonSerializer.Serialize(report, Pretty));
        }

        if (o.Value("--md") is { } mp)
        {
            File.WriteAllText(mp, md);
        }

        Console.WriteLine(md);
        return 0;
    }

    /// <summary>Window from --from / --to / --hours; default the last 24 hours.</summary>
    public static (DateTime From, DateTime To, string? Error) Window(Options o, DateTime nowUtc)
    {
        try
        {
            var to = McpTime.In(o.Value("--to"), nowUtc, "--to");
            var hours = o.Value("--hours") is { } h ? double.Parse(h, CultureInfo.InvariantCulture) : 24;
            var from = McpTime.In(o.Value("--from"), to.AddHours(-hours), "--from");
            return from < to ? (from, to, null) : (from, to, "--from must be before --to");
        }
        catch (Exception e) when (e is ModelContextProtocol.McpException or FormatException)
        {
            return (default, default, e.Message);
        }
    }

    private static string Iso(DateTime utc) => utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    private static readonly JsonSerializerOptions Pretty = new(McpJson.Options) { WriteIndented = true };

    /// <summary>A tiny "--name value" / "--flag" parser.</summary>
    public sealed class Options
    {
        private readonly Dictionary<string, string> _values = new(StringComparer.Ordinal);
        private readonly HashSet<string> _flags = new(StringComparer.Ordinal);

        public string? Error { get; private set; }

        public string? Value(string name) => _values.GetValueOrDefault(name);

        public bool Flag(string name) => _flags.Contains(name);

        public static Options Parse(string[] args, IReadOnlyCollection<string> valued, IReadOnlyCollection<string> flags)
        {
            var o = new Options();
            for (var i = 0; i < args.Length; i++)
            {
                if (valued.Contains(args[i]) && i + 1 < args.Length)
                {
                    o._values[args[i]] = args[++i];
                }
                else if (flags.Contains(args[i]))
                {
                    o._flags.Add(args[i]);
                }
                else
                {
                    o.Error = $"unknown or incomplete option '{args[i]}'";
                    break;
                }
            }

            return o;
        }
    }
}
