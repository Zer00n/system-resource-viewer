using System.Security.Principal;
using System.Text.Json;
using Srv.Core;
using Srv.Core.Metrics;
using Srv.Core.Network;
using Srv.Core.Processes;
using Srv.Storage;
using Srv.Storage.Events;

namespace Srv.Engine;

/// <summary>
/// One collection run: kernel ETW, Sysmon and the database, from start until cancelled.
/// Used by <c>SystemResourceViewer collect</c> (console) and by the app's "采集" button.
/// </summary>
/// <param name="idle">Where the user's idle time comes from; default: this session's last input.</param>
/// <param name="mode">Reported in <see cref="CollectorStatus.Mode"/>.</param>
internal sealed class CollectorSession(Options options, bool echoWindows, Func<TimeSpan?>? idle = null, string mode = "app")
{
    private readonly Func<TimeSpan?> _idle = idle ?? IdleDetector.UserIdle;
    private readonly object _gate = new();
    private CollectorStatus _status = CollectorStatus.Idle(IsAdministrator()) with { Mode = mode };
    private EtwDiskCollector? _etw;
    private MetricRing? _ring;
    private EventStore? _events;

    /// <summary>Recent 2-second frames, cut for a reader (see <see cref="ICollectorControl.RecentAsync"/>). Empty when not running.</summary>
    public IReadOnlyList<MetricFrame> Recent(int minutes, int top) =>
        _ring is { } r ? MetricFrames.Top(r.Since(DateTime.UtcNow.AddMinutes(-Math.Clamp(minutes, 1, 30))), Math.Clamp(top, 1, 50)) : [];

    /// <summary>Writes the whole ring buffer into today's event file.</summary>
    public async Task<FreezeResult> FreezeAsync(string? reason)
    {
        if (_ring is not { } ring)
        {
            return new FreezeResult(null, 0, "没有在采集，内存里没有可冻结的数据。");
        }

        if (_events is not { } events)
        {
            return new FreezeResult(null, 0, "采集没有写数据库（--no-db），无法保存快照。");
        }

        var frames = ring.All();
        try
        {
            var row = await events.WriteSnapshotAsync(DateTime.UtcNow, reason, frames);
            return new FreezeResult(row.TakenUtc, row.Frames, null);
        }
        catch (IOException e)
        {
            return new FreezeResult(null, 0, e.Message);
        }
    }

    /// <summary>Shrinks the file-name table (see <see cref="EtwDiskCollector.Trim"/>). No-op when not running.</summary>
    public void Trim(int level) => _etw?.Trim(level);

    public CollectorStatus Status
    {
        get
        {
            lock (_gate)
            {
                return _status;
            }
        }
    }

    public static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private void Update(Func<CollectorStatus, CollectorStatus> change)
    {
        lock (_gate)
        {
            _status = change(_status);
        }
    }

    /// <summary>Collects until <paramref name="ct"/> is cancelled. Throws if ETW cannot start.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        var aggregator = new WindowAggregator(
            new PathBucketer(options.PathDepth, VolumeMap.Read()),
            Math.Max(options.TopProcesses, Options.StoredProcesses),
            Math.Max(options.TopDirectories, Options.StoredDirectories),
            monitorProcesses: options.IncludeMonitors ? [] : null);
        var processes = new ProcessInfoCache();
        var files = new FileTable();
        var labeler = new ServiceLabeler(TimeSpan.FromSeconds(30));
        var sysmonWindow = new SysmonWindow();

        var net = new NetCounter();
        var io = new IoCounter();
        using var etw = new EtwDiskCollector(aggregator, processes, files, net, io);
        etw.Start(options.FileIo, TimeSpan.FromMinutes(options.RundownMinutes), imageLoads: options.DataDir is not null);
        _etw = etw;
        using var sampler = new WindowsResourceSampler();
        var tracker = new ResourceTracker(Environment.ProcessorCount);

        SysmonWatcher? sysmon = null;
        var sysmonProblem = options.Sysmon ? SysmonWatcher.Probe(options.SysmonChannel) : "disabled by --no-sysmon";
        if (sysmonProblem is null)
        {
            sysmon = new SysmonWatcher(options.SysmonChannel, sysmonWindow, processes);
            sysmon.Start();
        }

        Console.WriteLine($"Collecting: ETW session '{EtwDiskCollector.SessionName}', window {options.IntervalSeconds}s"
            + (options.FileIo ? ", disk + file I/O" : ", disk I/O only"));
        Console.WriteLine(etw.LastRundownError is null
            ? $"File rundown: {etw.LastRundownNames} already-open files named"
            : $"File rundown failed: {etw.LastRundownError}");
        Console.WriteLine(sysmonProblem is null ? $"Sysmon: reading '{options.SysmonChannel}'" : $"Sysmon: {sysmonProblem}");

        using var store = options.DataDir is null ? null : new SqliteWindowStore(options.DataDir, options.RetainDays);
        Console.WriteLine(store is null
            ? "Database: off (--no-db)"
            : $"Database: {Path.GetFullPath(options.DataDir!)} (one file per day, keeping {options.RetainDays} days)");

        // The day files of the new storage (events-YYYY-MM-DD.db) and their monthly roll-up.
        await using var events = options.DataDir is null ? null : new EventStore(options.DataDir, options.EventRetainDays);
        events?.Start();
        _events = events;
        var metrics = options.DataDir is null ? null : new MetricsStore(options.DataDir);

        // Process runs get a key from (PID, start time) and are linked to their parent's run.
        var lineage = new ProcessTracker(VolumeMap.Read());
        using var facts = events is null ? null : new FileFacts(events.Add);
        if (events is not null)
        {
            etw.ProcessLifecycle += e =>
            {
                if (lineage.On(e) is not { } t)
                {
                    return;
                }

                var f = t.Kind == "start" ? facts!.Get(t.Image) : null;
                events.Add(new ProcessEventRow(t.TimeUtc, t.Kind, t.ProcessKey, t.ParentKey, t.ProcessId, t.ParentProcessId, t.Image, t.CommandLine,
                    null, t.SessionId, null, f?.OriginalFileName, f?.Sha256, f?.Signer, f?.SignStatus, "etw", t.ExitCode));
            };
        }

        // Side-load candidates (task book §6.3 SIDELOAD_UNSIGNED_SYSDLL); their signatures are checked when scoring.
        if (events is not null)
        {
            etw.SideLoad += (time, pid, image, dll) =>
            {
                events.Add(new ImageLoadRow(time, lineage.KeyOf(pid), image, dll));
                facts!.Get(dll);
            };
        }

        // Network in 5-minute buckets and DNS in 1-hour buckets, summed before anything is written;
        // connection spacing per remote end for the beaconing rule.
        var flows = FlowAggregator.FiveMinutes();
        var lookups = DnsAggregator.OneHour();
        var beacons = new BeaconTracker();
        using var dns = events is null ? null : new DnsWatcher(processes, lookups.Add);
        if (events is not null)
        {
            etw.Network += e =>
            {
                flows.Add(e);
                if (e.Connect == true)
                {
                    beacons.Connected(e.TimeUtc, e.Image, e.RemoteAddress, e.RemotePort);
                }
            };
            if (dns!.Start() is { } dnsProblem)
            {
                Console.Error.WriteLine(dnsProblem);
            }
        }

        void SaveNetwork(bool all)
        {
            if (events is null)
            {
                return;
            }

            var now = DateTime.UtcNow;
            foreach (var f in flows.TakeFinished(now, all))
            {
                events.Add(new NetFlowRow(f.BucketUtc, f.Image, f.RemoteAddress, f.RemotePort, f.Protocol, f.Outbound, f.Connections, f.Sent, f.Received));
            }

            foreach (var d in lookups.TakeFinished(now, all))
            {
                events.Add(new DnsRow(d.BucketUtc, d.Image, d.Name, d.Status, d.Count, d.Answers is { Count: > 0 } a ? string.Join(';', a) : null));
            }

            foreach (var b in beacons.TakeFinished(now, all))
            {
                events.Add(new BeaconRow(b.HourUtc, b.Image, b.RemoteAddress, b.RemotePort, b.Connections, b.IntervalMeanSeconds, b.IntervalStdDevSeconds));
            }
        }

        // Targeted watchers (persistence keys, startup/task folders, new executables, service/task/MSI/Defender
        // log events) into watch_events. Log bookmarks live in sessions.db.
        // A watched change to a persistence point brings the next inventory comparison forward (task book §5.7).
        var inventoryWake = new SemaphoreSlim(0, 1);
        using var watchers = events is null ? null : new TargetedWatchers(
            c =>
            {
                events.Add(new WatchEventRow(c.TimeUtc, c.Area, c.Operation, c.Target, null, c.Image, c.Detail));
                if (c.Area is "registry" or "service" or "task" || (c.Area == "file" && Srv.Core.Watch.FileWatchRules.IsStartupOrTasks(c.Target)))
                {
                    try
                    {
                        inventoryWake.Release();
                    }
                    catch (SemaphoreFullException)
                    {
                    }
                }
            },
            options.DataDir is null ? null : new SessionStore(options.DataDir));
        if (watchers is not null)
        {
            watchers.Start();
            Console.WriteLine($"Watchers: registry, files and event logs" + (watchers.Problems.Count > 0 ? $" ({watchers.Problems.Count} places not watched: {string.Join("; ", watchers.Problems.Take(3))})" : string.Empty));
        }

        // Session boundaries from the System log, and what was already running before collection began.
        var sessions = options.DataDir is null ? null : new SessionTracker(new SessionStore(options.DataDir), options.SysmonChannel);
        if (sessions is not null)
        {
            var (newEvents, pollError) = sessions.Poll();
            var (backfilled, backfillError, starts) = sessions.Backfill(DateTime.UtcNow);
            foreach (var b in starts)
            {
                lineage.Seed(b.ProcessId, b.TimeUtc, b.ProcessPath);
                events?.Add(new ProcessEventRow(b.TimeUtc, "running", ProcessKey.Of(b.ProcessId, b.TimeUtc), null, b.ProcessId, null,
                    b.ProcessPath ?? b.ProcessName, b.CommandLine, b.UserName, null, null, null, null, null, null, b.Source == "sysmon" ? "sysmon" : "backfill"));
            }

            Console.WriteLine($"Sessions: {newEvents} new boot/sleep/sign-in events, {backfilled} processes backfilled");
            foreach (var problem in new[] { pollError, backfillError }.OfType<string>())
            {
                Console.Error.WriteLine(problem);
            }
        }

        Console.WriteLine();

        Update(s => s with
        {
            Running = true,
            StartedUtc = DateTime.UtcNow,
            Windows = 0,
            LastWindowEndUtc = null,
            Sysmon = sysmonProblem is null ? "reading" : sysmonProblem,
            LastError = null,
        });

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

        // Every 2 seconds: every process into the 30-minute ring buffer, and per minute and program into
        // minute_metrics. Its own sampler, so the window's CPU figures are not disturbed.
        var ring = new MetricRing();
        var minutes = new MinuteRollup();
        using var ringStop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var ringLoop = Task.Run(() => RunRing(ring, minutes, processes, io, events, ringStop.Token), CancellationToken.None);
        _ring = ring;

        // Inventory of software and persistence points into state.db: at start, every 15 minutes, and soon
        // after a watcher saw a change.
        var inventoryLoop = options.DataDir is null || !OperatingSystem.IsWindows()
            ? Task.CompletedTask
            : Task.Run(() => RunInventory(new InventoryStore(options.DataDir), inventoryWake, ringStop.Token), CancellationToken.None);

        var jsonOptions = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(options.IntervalSeconds));
        aggregator.Flush(); // discard events from session start-up
        net.Flush();
        TrySample(sampler, tracker, processes, net, files);
        var isWarmup = true;
        var windowsSincePoll = 0;
        DateOnly? rolledOn = null;
        var awayThreshold = TimeSpan.FromMinutes(options.AwayMinutes);
        DateTime? awaySinceUtc = null;
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                var report = aggregator.Flush(labeler);
                var resources = TrySample(sampler, tracker, processes, net, files);
                var context = new ReportContext(
                    _idle(),
                    sysmonWindow.Flush(),
                    SysmonAvailable: sysmon is not null,
                    etw.EventsLost)
                {
                    Resources = resources,
                };

                if (echoWindows)
                {
                    Console.Write(ConsoleReportFormatter.Format(report, context, options.TopProcesses, options.TopDirectories));
                    if (isWarmup)
                    {
                        Console.WriteLine("  (warm-up window: disk writes buffered before start cannot be attributed)");
                    }

                    Console.WriteLine();
                }

                string? writeError = null;
                if (store is not null)
                {
                    try
                    {
                        store.Write(report, context, isWarmup);
                    }
                    catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException)
                    {
                        writeError = $"Database write failed: {e.Message}";
                        Console.Error.WriteLine(writeError);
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
                            processesKnown = processes.Count,
                            cpuPercent = resources?.CpuPercent,
                            selfPrivateBytes = resources?.SelfPrivateBytes,
                            lastRundownNames = etw.LastRundownNames,
                            isWarmup,
                        },
                        jsonOptions);
                    await jsonl.WriteLineAsync(line);
                }

                // New boundary events every minute or so; resuming from sleep shows up here.
                if (sessions is not null && ++windowsSincePoll * options.IntervalSeconds >= 60)
                {
                    windowsSincePoll = 0;
                    if (sessions.Poll().Error is { } pollError)
                    {
                        Console.Error.WriteLine(pollError);
                    }

                    // Once a day (the first poll after midnight), finished days go into the month file.
                    if (metrics is not null && DateOnly.FromDateTime(DateTime.Now) != rolledOn)
                    {
                        rolledOn = DateOnly.FromDateTime(DateTime.Now);
                        try
                        {
                            metrics.RollUpPending(DateTime.UtcNow);
                        }
                        catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException)
                        {
                            Console.Error.WriteLine("Monthly roll-up failed: " + e.Message);
                        }
                    }
                }

                SaveNetwork(all: false);
                isWarmup = false;
                Update(s => s with
                {
                    Windows = s.Windows + 1,
                    LastWindowEndUtc = report.EndUtc,
                    EtwEventsLost = context.EtwEventsLost,
                    FileNamesKnown = files.NameCount,
                    ProcessesKnown = processes.Count,
                    LastError = writeError,
                });
            }
        }
        catch (OperationCanceledException)
        {
            // Stopped.
        }
        finally
        {
            // Stopping: write the buckets still open, partial as they are.
            SaveNetwork(all: true);
            ringStop.Cancel();
            await ringLoop;
            await inventoryLoop;
            foreach (var m in minutes.TakeFinished(DateTime.UtcNow, all: true))
            {
                events?.Add(new MinuteMetricRow(m.MinuteUtc, m.Image, m.CpuAvg, m.CpuMax, m.MemoryMax, m.ReadBytes, m.WriteBytes));
            }

            _ring = null;
            _events = null;
            _etw = null;

            // Stop the kernel session before the file-facts worker, the watchers and the event store
            // are disposed, so no ETW callback reaches them afterwards.
            etw.Dispose();
            if (etw.DllLoadsSeen > 0 || events is not null)
            {
                Console.WriteLine($"DLL loads seen: {etw.DllLoadsSeen}, side-load candidates: {etw.SideLoadsFound}; last from outside Windows: {etw.LastOutsideLoad ?? "none"}");
            }

            sysmon?.Dispose();
            jsonl?.Dispose();
            Update(s => s with { Running = false });
        }

        // Stopped (usually on coming back) while still away: the next window that would have
        // noticed the return never comes, so report the open period now.
        if (awaySinceUtc is { } openSince && options.DataDir is not null)
        {
            Console.WriteLine();
            PrintAwayReport(options.DataDir, openSince, DateTime.UtcNow, awayThreshold);
        }

        Console.WriteLine("Collection stopped.");
    }

    public static readonly TimeSpan InventoryEvery = TimeSpan.FromMinutes(15);

    private const string EtwRunsUntilKey = "etw_runs_until";

    /// <summary>Program starts recorded in the day files since the last scan, per program (task book §5.1, third source).</summary>
    private (IReadOnlyList<Srv.Core.Apps.ExecutionTrace> Runs, DateTime Until) EtwRuns(InventoryStore store)
    {
        // Rows are committed about once a second: leave the last few seconds for the next scan.
        var until = DateTime.UtcNow.AddSeconds(-10);
        var since = DateTime.TryParse(store.GetMeta(EtwRunsUntilKey), System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind, out var s) ? s : until.AddDays(-14);
        if (options.DataDir is null)
        {
            return ([], until);
        }

        var runs = new Srv.Storage.Events.EventReader(options.DataDir).ProcessEvents(since, until, 200_000)
            .Where(e => e.Kind == "start" && e.Image is { Length: > 3 } i && i[1] == ':')
            .GroupBy(e => e.Image!, StringComparer.OrdinalIgnoreCase)
            .Select(g => new Srv.Core.Apps.ExecutionTrace(g.Key, Srv.Core.Apps.ExecutionSource.Etw, g.Min(e => e.TimeUtc), g.Max(e => e.TimeUtc), g.Count()))
            .ToList();
        return (runs, until);
    }

    private async Task RunInventory(InventoryStore store, SemaphoreSlim wake, CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(3), ct);
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var snapshot = await Task.Run(WindowsInventory.Read, ct);
                    var (etwRuns, until) = EtwRuns(store);
                    var result = store.Record(snapshot with { Runs = [.. snapshot.Runs, .. etwRuns] });
                    store.SetMeta(EtwRunsUntilKey, until.ToString("o", System.Globalization.CultureInfo.InvariantCulture));
                    Update(st => st with { InventoryUtc = result.TimeUtc, InventoryItems = result.Items });
                    Console.WriteLine($"Inventory: {result.Items} items, {result.Changes.Count} changes"
                        + (result.BaselineKinds.Count > 0 ? $" (new baseline: {string.Join(", ", result.BaselineKinds)})" : string.Empty));
                    foreach (var c in result.Changes.Take(20))
                    {
                        Console.WriteLine($"  {c.Change} {c.Item.Kind} {c.Item.Name}: {c.Item.Path}");
                    }
                }
                catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException or InvalidOperationException)
                {
                    Console.Error.WriteLine("Inventory failed: " + e.Message);
                }

                // Wait for the next round or a watcher; then let a burst of changes (an installer) settle.
                if (await wake.WaitAsync(InventoryEvery, ct))
                {
                    await Task.Delay(TimeSpan.FromSeconds(5), ct);
                    while (wake.CurrentCount > 0)
                    {
                        await wake.WaitAsync(ct);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static async Task RunRing(MetricRing ring, MinuteRollup minutes, ProcessInfoCache processes, IoCounter io, EventStore? events, CancellationToken ct)
    {
        using var sampler = new WindowsResourceSampler(gpu: false);
        var builder = new FrameBuilder(Environment.ProcessorCount);
        using var timer = new PeriodicTimer(MetricRing.DefaultStep);
        try
        {
            builder.Next(sampler.Sample(), io.Flush(), (_, n) => n);
            while (await timer.WaitForNextTickAsync(ct))
            {
                try
                {
                    var frame = builder.Next(sampler.Sample(), io.Flush(), (pid, name) => processes.Get(pid, name).Path ?? name);
                    if (frame is null)
                    {
                        continue;
                    }

                    ring.Add(frame);
                    minutes.Add(frame);
                    foreach (var m in minutes.TakeFinished(frame.TimeUtc))
                    {
                        events?.Add(new MinuteMetricRow(m.MinuteUtc, m.Image, m.CpuAvg, m.CpuMax, m.MemoryMax, m.ReadBytes, m.WriteBytes));
                    }
                }
                catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or OutOfMemoryException)
                {
                    Console.Error.WriteLine("Ring buffer sample failed: " + e.Message);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>
    /// CPU/memory/GPU snapshot for the window that just ended, plus this program's own footprint.
    /// A failure here must not stop disk collection, so it only costs this window's resource data.
    /// </summary>
    private static ResourceReport? TrySample(WindowsResourceSampler sampler, ResourceTracker tracker, ProcessInfoCache processes, NetCounter net, FileTable files)
    {
        try
        {
            var sample = sampler.Sample();
            processes.Prune(sample.Processes.Select(p => p.ProcessId).ToHashSet());
            var report = tracker.Next(sample, (pid, name) =>
            {
                var p = processes.Get(pid, name);
                return (p.Name.Length > 0 ? p.Name : name, p.Path);
            }, net.Flush());
            if (report is null)
            {
                return null;
            }

            using var me = System.Diagnostics.Process.GetCurrentProcess();
            return report with
            {
                SelfPrivateBytes = me.PrivateMemorySize64,
                SelfWorkingSetBytes = me.WorkingSet64,
                FileNames = files.NameCount,
            };
        }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or OutOfMemoryException or ArgumentException)
        {
            Console.Error.WriteLine($"Resource sample failed: {e.Message}");
            return null;
        }
    }

    /// <summary>The user just came back: summarize the period they were away from the database.</summary>
    private static void PrintAwayReport(string dataDir, DateTime sinceUtc, DateTime nowUtc, TimeSpan threshold)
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
}
