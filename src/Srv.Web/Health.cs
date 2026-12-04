using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime;
using Srv.Core;
using Srv.Storage;

namespace Srv.Web;

/// <summary>This program's own process.</summary>
public sealed record SelfStats(
    long PrivateBytes,
    long WorkingSetBytes,
    long GcHeapBytes,
    int Threads,
    int Handles,
    double? CpuPercent,
    double UptimeSeconds,
    string Version);

/// <summary>The collector's in-memory tables.</summary>
public sealed record CacheStats(bool Collecting, int? FileNames, int? ProcessesKnown);

/// <summary>One daily database and its size (with -wal and -shm).</summary>
public sealed record DayFile(DateOnly Day, long Bytes);

/// <summary>What is in the data folder.</summary>
public sealed record DataDirStats(
    string Path,
    long TotalBytes,
    IReadOnlyList<DayFile> Days,
    long InventoryBytes,
    long ProgramsBytes,
    long OtherBytes,
    long? DriveFreeBytes,
    long? DriveTotalBytes);

/// <summary>A cleanup that ran, by itself or on request.</summary>
public sealed record CleanupRecord(DateTime TimeUtc, bool Manual, IReadOnlyList<string> Reasons, IReadOnlyList<string> Actions);

/// <summary>Everything the "自身占用" card shows.</summary>
public sealed record HealthReport(
    DateTime TimeUtc,
    SelfStats Self,
    CacheStats Caches,
    DataDirStats Data,
    HealthSettings Settings,
    IReadOnlyList<string> Over,
    IReadOnlyList<CleanupRecord> History);

/// <summary>What a cleanup should do.</summary>
/// <param name="TrimFileNames">0 nothing, 1 drop the older half of the file-name table, 2 drop all of it and re-learn open files.</param>
public sealed record CleanupPlan(int TrimFileNames, bool CollectGarbage, IReadOnlyList<DateOnly> DeleteDays, IReadOnlyList<string> Reasons)
{
    public bool IsEmpty => TrimFileNames == 0 && !CollectGarbage && DeleteDays.Count == 0;
}

/// <summary>Decides what to clean up from the current numbers. No side effects.</summary>
public static class HealthPolicy
{
    private const long Mb = 1024 * 1024;

    /// <summary>Limits crossed right now, in words for the page.</summary>
    public static IReadOnlyList<string> Over(HealthSettings s, long privateBytes, int? fileNames, long dataDirBytes)
    {
        var over = new List<string>();
        if (privateBytes > s.MaxMemoryMb * Mb)
        {
            over.Add($"内存 {ByteFormat(privateBytes)} 超过上限 {s.MaxMemoryMb} MB");
        }

        if (fileNames > s.MaxFileNames)
        {
            over.Add($"文件名缓存 {fileNames:N0} 条超过上限 {s.MaxFileNames:N0} 条");
        }

        if (dataDirBytes > s.MaxDataDirMb * Mb)
        {
            over.Add($"数据目录 {ByteFormat(dataDirBytes)} 超过上限 {s.MaxDataDirMb} MB");
        }

        return over;
    }

    /// <param name="manual">Requested on the page: always tidy memory, even below the limits.</param>
    public static CleanupPlan Decide(
        HealthSettings s,
        long privateBytes,
        int? fileNames,
        IReadOnlyList<DayFile> days,
        long dataDirBytes,
        DateOnly today,
        bool manual)
    {
        var reasons = Over(s, privateBytes, fileNames, dataDirBytes).ToList();
        var trim = 0;
        var gc = manual;
        if (fileNames is { } names)
        {
            if (names > s.MaxFileNames * 3L / 2)
            {
                trim = 2;
            }
            else if (names > s.MaxFileNames || manual)
            {
                trim = 1;
            }
        }

        if (privateBytes > s.MaxMemoryMb * Mb)
        {
            gc = true;
            if (fileNames > s.MaxFileNames / 4)
            {
                trim = Math.Max(trim, 1);
            }
        }

        var delete = new List<DateOnly>();
        if (dataDirBytes > s.MaxDataDirMb * Mb)
        {
            var keepFrom = today.AddDays(-(s.MinRetainDays - 1));
            var total = dataDirBytes;
            foreach (var d in days.OrderBy(d => d.Day))
            {
                if (total <= s.MaxDataDirMb * Mb || d.Day >= keepFrom)
                {
                    break;
                }

                delete.Add(d.Day);
                total -= d.Bytes;
            }

            if (total > s.MaxDataDirMb * Mb)
            {
                reasons.Add($"删除后仍超过上限：最近 {s.MinRetainDays} 天的数据始终保留，可以调大上限或减少至少保留的天数");
            }
        }

        if (manual)
        {
            reasons.Insert(0, "手动清理");
        }

        return new CleanupPlan(trim, gc, delete, reasons);
    }

    public static string ByteFormat(long bytes) => Srv.Core.ByteFormat.Human(bytes);
}

/// <summary>
/// Watches this program's memory, the collector's caches and the data folder, and cleans up when a
/// limit in <see cref="HealthSettings"/> is crossed.
/// </summary>
public sealed class HealthMonitor(string dataDir, AppSettingsStore settings, ICollectorControl? collector, Func<DateTime>? clock = null)
{
    private const int HistoryLength = 20;
    private readonly Func<DateTime> _clock = clock ?? (() => DateTime.UtcNow);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<CleanupRecord> _history = [];
    private readonly DateTime _started = Process.GetCurrentProcess().StartTime.ToUniversalTime();
    private (DateTime At, TimeSpan Cpu)? _lastCpu;

    public static string Version
    {
        get
        {
            var v = (Assembly.GetEntryAssembly() ?? typeof(HealthMonitor).Assembly)
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "dev";
            var plus = v.IndexOf('+', StringComparison.Ordinal);
            return plus > 0 ? v[..plus] : v;
        }
    }

    public IReadOnlyList<CleanupRecord> History
    {
        get
        {
            lock (_history)
            {
                return _history.ToList();
            }
        }
    }

    public SelfStats Self()
    {
        using var p = Process.GetCurrentProcess();
        var now = DateTime.UtcNow;
        var cpu = p.TotalProcessorTime;
        double? pct = null;
        lock (_history)
        {
            if (_lastCpu is { } last && now > last.At)
            {
                pct = Math.Round(100.0 * (cpu - last.Cpu).TotalSeconds / ((now - last.At).TotalSeconds * Environment.ProcessorCount), 2);
            }

            _lastCpu = (now, cpu);
        }

        int handles;
        try
        {
            handles = p.HandleCount;
        }
        catch (Exception e) when (e is PlatformNotSupportedException or InvalidOperationException)
        {
            handles = 0;
        }

        return new SelfStats(
            p.PrivateMemorySize64,
            p.WorkingSet64,
            GC.GetTotalMemory(false),
            p.Threads.Count,
            handles,
            pct,
            (now - _started).TotalSeconds,
            Version);
    }

    public DataDirStats Data()
    {
        var full = Path.GetFullPath(dataDir);
        long total = 0, inventory = 0, programs = 0, other = 0;
        var days = new Dictionary<DateOnly, long>();
        if (Directory.Exists(full))
        {
            // The page's own files sit in the user folder in service mode; count them too.
            var user = new DirectoryInfo(Path.Combine(full, DataLayout.UserFolder));
            var files = new DirectoryInfo(full).EnumerateFiles();
            if (user.Exists)
            {
                files = files.Concat(user.EnumerateFiles());
            }

            foreach (var f in files)
            {
                long len;
                try
                {
                    len = f.Length;
                }
                catch (IOException)
                {
                    continue;
                }

                total += len;
                var name = f.Name;
                if (name.StartsWith(InventoryStore.FileName, StringComparison.OrdinalIgnoreCase) || name.StartsWith(InventoryStore.OldFileName, StringComparison.OrdinalIgnoreCase))
                {
                    inventory += len;
                }
                else if (name.StartsWith(ProgramStore.FileName, StringComparison.OrdinalIgnoreCase))
                {
                    programs += len;
                }
                else if (DayOf(name) is { } day)
                {
                    days[day] = days.GetValueOrDefault(day) + len;
                }
                else
                {
                    other += len;
                }
            }
        }

        long? free = null, size = null;
        try
        {
            var root = Path.GetPathRoot(full);
            if (!string.IsNullOrEmpty(root))
            {
                var drive = new DriveInfo(root);
                free = drive.AvailableFreeSpace;
                size = drive.TotalSize;
            }
        }
        catch (Exception e) when (e is IOException or ArgumentException or UnauthorizedAccessException)
        {
        }

        return new DataDirStats(full, total, days.OrderBy(d => d.Key).Select(d => new DayFile(d.Key, d.Value)).ToList(), inventory, programs, other, free, size);
    }

    /// <summary>"srv-2026-12-04.db", "-wal" and "-shm" belong to 2026-12-04.</summary>
    public static DateOnly? DayOf(string fileName)
    {
        if (!fileName.StartsWith(SqliteWindowStore.FilePrefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var rest = fileName[SqliteWindowStore.FilePrefix.Length..];
        return rest.Length >= 10
            && rest[10..].StartsWith(SqliteWindowStore.FileSuffix, StringComparison.OrdinalIgnoreCase)
            && DateOnly.TryParseExact(rest[..10], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)
            ? d
            : null;
    }

    public HealthReport Read()
    {
        var s = settings.Load().Health;
        var self = Self();
        var status = collector?.Status;
        var caches = new CacheStats(status?.Running ?? false, status?.FileNamesKnown, status?.ProcessesKnown);
        var data = Data();
        return new HealthReport(_clock(), self, caches, data, s, HealthPolicy.Over(s, self.PrivateBytes, caches.FileNames, data.TotalBytes), History);
    }

    /// <summary>Applies the policy. Automatic checks do nothing unless a limit is crossed and auto cleanup is on.</summary>
    /// <returns>The cleanup that ran, or null.</returns>
    public async Task<CleanupRecord?> CheckAsync(bool manual)
    {
        var s = settings.Load().Health;
        if (!manual && !s.AutoCleanup)
        {
            return null;
        }

        await _gate.WaitAsync();
        try
        {
            var self = Self();
            var data = Data();
            var status = collector?.Status;
            var plan = HealthPolicy.Decide(s, self.PrivateBytes, status?.Running == true ? status.FileNamesKnown : null, data.Days, data.TotalBytes,
                DateOnly.FromDateTime(_clock().ToLocalTime()), manual);
            if (plan.IsEmpty && !manual)
            {
                return null;
            }

            var actions = new List<string>();
            if (plan.TrimFileNames > 0 && collector is not null && status?.Running == true)
            {
                var before = status.FileNamesKnown;
                await collector.TrimAsync(plan.TrimFileNames);
                actions.Add(plan.TrimFileNames == 2
                    ? $"清空文件名缓存（原 {before:N0} 条）并重新获取已打开文件的名字"
                    : $"丢弃较早的一半文件名缓存（原 {before:N0} 条）");
            }

            foreach (var day in plan.DeleteDays)
            {
                var file = Path.Combine(dataDir, SqliteWindowStore.FileNameFor(day));
                var bytes = data.Days.FirstOrDefault(d => d.Day == day)?.Bytes ?? 0;
                actions.Add(SqliteWindowStore.DeleteFiles(file)
                    ? $"删除 {day:yyyy-MM-dd} 的数据（{HealthPolicy.ByteFormat(bytes)}）"
                    : $"{day:yyyy-MM-dd} 的数据暂时删不掉（正被占用，或在服务模式下只有服务能删），下次再试");
            }

            if (plan.CollectGarbage)
            {
                var before = Self().PrivateBytes;
                GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
                GC.WaitForPendingFinalizers();
                var after = Self().PrivateBytes;
                actions.Add($"整理内存：{HealthPolicy.ByteFormat(before)} → {HealthPolicy.ByteFormat(after)}");
            }

            if (actions.Count == 0)
            {
                actions.Add("没有需要清理的");
            }

            var record = new CleanupRecord(_clock(), manual, plan.Reasons, actions);
            lock (_history)
            {
                _history.Insert(0, record);
                if (_history.Count > HistoryLength)
                {
                    _history.RemoveAt(_history.Count - 1);
                }
            }

            if (!manual)
            {
                Console.WriteLine($"Self-check cleanup: {string.Join("; ", actions)}");
            }

            return record;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task RunPeriodicAsync(TimeSpan every, CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(every);
            while (await timer.WaitForNextTickAsync(ct))
            {
                try
                {
                    await CheckAsync(manual: false);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
                {
                    Console.Error.WriteLine($"Self-check failed: {e.Message}");
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
