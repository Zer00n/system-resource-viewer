using System.Globalization;
using System.Text;
using System.Text.Json;
using Srv.Engine;
using Srv.Storage;

namespace Srv.Collector;

/// <summary>
/// <c>SystemResourceViewer report</c>: reads the daily databases and prints what happened while the user was away.
/// Needs no administrator rights and does not touch ETW or Sysmon.
/// </summary>
internal static class ReportCommand
{
    public const string Usage = """
        SystemResourceViewer report - what the computer did while you were away.

        Usage: SystemResourceViewer report [options]   (no administrator rights needed)

          --data-dir <path>       Folder with the daily SQLite files (same default as the collector)
          --hours <n>             Look back this many hours from now (default 24)
          --date <yyyy-MM-dd>     Look at one local day instead of --hours
          --away-minutes <n>      Idle time that counts as away (default 5)
          --top <n>               Programs listed per layer (default 5)
          --json                  Print JSON instead of text
          -h, --help              Show this help
        """;

    public static int Run(string[] args)
    {
        var dataDir = Options.DefaultDataDir();
        var hours = 24;
        DateOnly? date = null;
        var awayMinutes = 5;
        var top = 5;
        var json = false;

        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i];
            string? Next() => i + 1 < args.Length ? args[++i] : null;
            int? NextInt(int min) =>
                int.TryParse(Next(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n >= min ? n : null;

            switch (a)
            {
                case "--data-dir":
                    dataDir = Next() ?? string.Empty;
                    break;
                case "--hours":
                    hours = NextInt(1) ?? -1;
                    break;
                case "--date":
                    date = DateOnly.TryParseExact(Next(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : DateOnly.MinValue;
                    break;
                case "--away-minutes":
                    awayMinutes = NextInt(1) ?? -1;
                    break;
                case "--top":
                    top = NextInt(1) ?? -1;
                    break;
                case "--json":
                    json = true;
                    break;
                case "-h" or "--help" or "/?":
                    Console.Error.WriteLine(Usage);
                    return 0;
                default:
                    return Fail($"unknown option '{a}'");
            }

            if (dataDir.Length == 0 || hours < 0 || awayMinutes < 0 || top < 0 || date == DateOnly.MinValue)
            {
                return Fail($"{a} needs a valid value");
            }
        }

        DateTime fromUtc, toUtc;
        if (date is { } day)
        {
            fromUtc = day.ToDateTime(TimeOnly.MinValue, DateTimeKind.Local).ToUniversalTime();
            toUtc = day.AddDays(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Local).ToUniversalTime();
        }
        else
        {
            toUtc = DateTime.UtcNow;
            fromUtc = toUtc.AddHours(-hours);
        }

        if (!Directory.Exists(dataDir))
        {
            Console.Error.WriteLine($"No data folder at {dataDir}. Run the collector first, or pass --data-dir.");
            return 1;
        }

        var reports = new AwayReportBuilder(dataDir).Build(fromUtc, toUtc, TimeSpan.FromMinutes(awayMinutes), top);
        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(reports, JsonOptions));
            return 0;
        }

        UseUtf8();
        if (reports.Count == 0)
        {
            Console.WriteLine($"这段时间里没有超过 {awayMinutes} 分钟的离开记录。");
            return 0;
        }

        foreach (var r in reports)
        {
            Console.WriteLine(AwayReportFormatter.Text(r));
        }

        return 0;
    }

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
    };

    /// <summary>The Windows console defaults to the OEM code page; Chinese text needs UTF-8.</summary>
    public static void UseUtf8()
    {
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
        }
        catch (IOException)
        {
            // Output is redirected to something that has no encoding to set.
        }
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine("error: " + message);
        Console.Error.WriteLine();
        Console.Error.WriteLine(Usage);
        return 2;
    }
}
