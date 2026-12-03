using System.Security.Principal;
using System.Text.Json;
using Srv.Collector;
using Srv.Core;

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

using (var identity = WindowsIdentity.GetCurrent())
{
    if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
    {
        Console.Error.WriteLine("srv-collector needs administrator rights (kernel ETW). Run it from an elevated terminal.");
        return 1;
    }
}

var aggregator = new WindowAggregator(
    new PathBucketer(options.PathDepth),
    options.TopProcesses,
    options.TopDirectories,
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

        Console.Write(ConsoleReportFormatter.Format(report, context));
        Console.WriteLine();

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
                },
                jsonOptions);
            await jsonl.WriteLineAsync(line);
        }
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

Console.WriteLine("Stopped.");
return 0;
