using System.Security.Principal;
using System.Text.Json;
using Srv.Collector;
using Srv.Core;
using Srv.Storage;

if (args.Length > 0 && args[0] == "report")
{
    return ReportCommand.Run(args[1..]);
}

if (args.Length > 0 && args[0] == "web")
{
    return await WebCommand.RunAsync(args[1..]);
}

var (options, error) = Options.Parse(args);
if (options is null)
{
    if (error is not null)
    {
        Console.Error.WriteLine("error: " + error);
        Console.Error.WriteLine();
    }

    Console.Error.WriteLine(Options.Usage);
    return error is null ? 0 : 2;
}

if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("srv-collector only runs on Windows.");
    return 1;
}

ReportCommand.UseUtf8();

using (var identity = WindowsIdentity.GetCurrent())
{
    if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
    {
        Console.Error.WriteLine("srv-collector needs administrator rights (kernel ETW). Run it from an elevated terminal.");
        return 1;
    }
}

var aggregator = new WindowAggregator(
    new PathBucketer(options.PathDepth, VolumeMap.Read()),
    Math.Max(options.TopProcesses, Options.StoredProcesses),
    Math.Max(options.TopDirectories, Options.StoredDirectories),
    monitorProcesses: options.IncludeMonitors ? [] : null);
var processes = new ProcessInfoCache();
var files = new FileTable();
var labeler = new ServiceLabeler(TimeSpan.FromSeconds(30));
var sysmonWindow = new SysmonWindow();

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};
if (options.DurationSeconds is { } duration)
{
    cts.CancelAfter(TimeSpan.FromSeconds(duration));
}

using var etw = new EtwDiskCollector(aggregator, processes, files);
etw.Start(options.FileIo, TimeSpan.FromMinutes(options.RundownMinutes));

SysmonWatcher? sysmon = null;
var sysmonProblem = options.Sysmon ? SysmonWatcher.Probe(options.SysmonChannel) : "disabled by --no-sysmon";
if (sysmonProblem is null)
{
    sysmon = new SysmonWatcher(options.SysmonChannel, sysmonWindow, processes);
    sysmon.Start();
}

Console.WriteLine($"srv-collector: ETW session '{EtwDiskCollector.SessionName}' started, window {options.IntervalSeconds}s"
    + (options.FileIo ? ", disk + file I/O" : ", disk I/O only"));
Console.WriteLine(etw.LastRundownError is null
    ? $"File rundown: {etw.LastRundownNames} already-open files named"
    : $"File rundown failed: {etw.LastRundownError}");
Console.WriteLine(sysmonProblem is null ? $"Sysmon: reading '{options.SysmonChannel}'" : $"Sysmon: {sysmonProblem}");
Console.WriteLine("Press Ctrl+C to stop.");
Console.WriteLine();

using var store = options.DataDir is null ? null : new SqliteWindowStore(options.DataDir, options.RetainDays);
Console.WriteLine(store is null
    ? "Database: off (--no-db)"
    : $"Database: {Path.GetFullPath(options.DataDir!)} (one file per day, keeping {options.RetainDays} days)");
await using var web = store is not null && options.WebPort is { } webPort
    ? await WebCommand.StartBesideCollectorAsync(options.DataDir!, webPort)
    : null;
Console.WriteLine();

StreamWriter? jsonl = null;
if (options.JsonlPath is not null)
{
    var dir = Path.GetDirectoryName(Path.GetFullPath(options.JsonlPath));
    if (!string.IsNullOrEmpty(dir))
    {
        Directory.CreateDirectory(dir);
    }

    jsonl = new StreamWriter(options.JsonlPath, append: true) { AutoFlush = true };
}

var jsonOptions = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
using var timer = new PeriodicTimer(TimeSpan.FromSeconds(options.IntervalSeconds));
aggregator.Flush(); // discard events from session start-up
var isWarmup = true;
var awayThreshold = TimeSpan.FromMinutes(options.AwayMinutes);
DateTime? awaySinceUtc = null;
try
{
    while (await timer.WaitForNextTickAsync(cts.Token))
    {
        var report = aggregator.Flush(labeler);
        var context = new ReportContext(
            IdleDetector.UserIdle(),
            sysmonWindow.Flush(),
            SysmonAvailable: sysmon is not null,
            etw.EventsLost);

        Console.Write(ConsoleReportFormatter.Format(report, context, options.TopProcesses, options.TopDirectories));
        if (isWarmup)
        {
            Console.WriteLine("  (warm-up window: disk writes buffered before start cannot be attributed)");
        }

        Console.WriteLine();

        if (store is not null)
        {
            try
            {
                store.Write(report, context, isWarmup);
            }
            catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Database write failed: {e.Message}");
            }
        }

        if (store is not null && options.AwayMinutes > 0 && context.UserIdle is { } idle)
        {
            if (idle >= awayThreshold)
            {
                awaySinceUtc ??= report.EndUtc - idle;
            }
            else if (awaySinceUtc is { } since)
            {
                awaySinceUtc = null;
                PrintAwayReport(options.DataDir!, since, report.EndUtc, awayThreshold);
            }
        }

        if (jsonl is not null)
        {
            var line = JsonSerializer.Serialize(
                new
                {
                    window = report,
                    userIdleSeconds = context.UserIdle?.TotalSeconds,
                    sysmon = context.Sysmon,
                    etwEventsLost = context.EtwEventsLost,
                    fileNamesKnown = files.NameCount,
                    lastRundownNames = etw.LastRundownNames,
                    isWarmup,
                },
                jsonOptions);
            await jsonl.WriteLineAsync(line);
        }

        isWarmup = false;
    }
}
catch (OperationCanceledException)
{
    // Ctrl+C
}
finally
{
    sysmon?.Dispose();
    jsonl?.Dispose();
}

// Stopped (usually Ctrl+C on coming back) while still away: the next window that would have
// noticed the return never comes, so report the open period now.
if (awaySinceUtc is { } openSince && options.DataDir is not null)
{
    Console.WriteLine();
    PrintAwayReport(options.DataDir, openSince, DateTime.UtcNow, awayThreshold);
}

Console.WriteLine("Stopped.");
return 0;

// The user just came back: summarize the period they were away from what is already in the database.
static void PrintAwayReport(string dataDir, DateTime sinceUtc, DateTime nowUtc, TimeSpan threshold)
{
    try
    {
        var reports = new AwayReportBuilder(dataDir).Build(sinceUtc.AddMinutes(-1), nowUtc, threshold);
        if (reports.Count > 0)
        {
            Console.WriteLine(AwayReportFormatter.Text(reports[^1]));
        }
    }
    catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException)
    {
        Console.Error.WriteLine($"Away report failed: {e.Message}");
    }
}
