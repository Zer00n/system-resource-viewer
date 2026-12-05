namespace Srv.Core;

/// <summary>Read/write totals for one key (a process or a directory).</summary>
public sealed record IoTotals(long ReadBytes, long WriteBytes, long Operations)
{
    public long TotalBytes => ReadBytes + WriteBytes;
}

/// <summary>A directory and its I/O inside one process.</summary>
public sealed record DirectoryStat(string Directory, IoTotals Totals);

/// <summary>One process's I/O in a window, for one layer.</summary>
public sealed record ProcessStat(
    int ProcessId,
    string ProcessName,
    string? ProcessPath,
    string? Label,
    IoTotals Totals,
    long ViaKernelBytes,
    IReadOnlyList<DirectoryStat> TopDirectories);

/// <summary>The result of one aggregation window.</summary>
public sealed record WindowReport(
    DateTime StartUtc,
    DateTime EndUtc,
    IoTotals DiskTotals,
    IoTotals FileTotals,
    long DiskUnnamedBytes,
    long FileUnnamedBytes,
    IReadOnlyList<ProcessStat> TopDiskProcesses,
    IReadOnlyList<ProcessStat> TopFileProcesses)
{
    /// <summary>Disk I/O of monitoring tools (Sysmon, this collector). Not part of <see cref="DiskTotals"/>.</summary>
    public IoTotals MonitorDiskTotals { get; init; } = new(0, 0, 0);

    /// <summary>File I/O of monitoring tools. Not part of <see cref="FileTotals"/>.</summary>
    public IoTotals MonitorFileTotals { get; init; } = new(0, 0, 0);
}

/// <summary>Gives a human label to a process, e.g. the services hosted by a svchost.exe.</summary>
public interface IProcessLabeler
{
    string? Label(int processId, string processName);
}

/// <summary>
/// Accumulates <see cref="IoSample"/>s in memory and produces one <see cref="WindowReport"/> per flush.
/// Thread-safe: ETW callbacks call <see cref="Add"/> while a timer calls <see cref="Flush"/>.
/// Memory is bounded by (processes x directories) seen in one window, not by event count.
/// </summary>
public sealed class WindowAggregator
{
    /// <summary>
    /// Processes whose I/O is the act of monitoring itself. Sysmon, for example, re-reads
    /// System32\drivers thousands of times per minute; listing it would hide what the user asked about.
    /// </summary>
    public static readonly IReadOnlyList<string> DefaultMonitorProcesses =
        ["sysmon.exe", "sysmon64.exe", "SystemResourceViewer.exe", "srv-collector.exe"];

    private readonly object _gate = new();
    private readonly PathBucketer _bucketer;
    private readonly int _topProcesses;
    private readonly int _topDirectories;
    private readonly Func<DateTime> _clock;

    private Dictionary<(IoLayer Layer, int Pid), ProcessAccumulator> _current = new();
    private DateTime _windowStartUtc;
    private long _diskUnnamed;
    private long _fileUnnamed;
    private readonly HashSet<string> _monitors;
    private Counter _monitorDisk = new();
    private Counter _monitorFile = new();

    /// <param name="monitorProcesses">Image names counted separately as monitoring overhead.
    /// Null means <see cref="DefaultMonitorProcesses"/>; pass an empty list to rank them like any process.</param>
    public WindowAggregator(
        PathBucketer bucketer,
        int topProcesses = 5,
        int topDirectories = 3,
        Func<DateTime>? clock = null,
        IEnumerable<string>? monitorProcesses = null)
    {
        _monitors = new HashSet<string>(monitorProcesses ?? DefaultMonitorProcesses, StringComparer.OrdinalIgnoreCase);
        _bucketer = bucketer;
        _topProcesses = topProcesses;
        _topDirectories = topDirectories;
        _clock = clock ?? (() => DateTime.UtcNow);
        _windowStartUtc = _clock();
    }

    public void Add(in IoSample sample)
    {
        if (sample.ReadBytes <= 0 && sample.WriteBytes <= 0)
        {
            return;
        }

        if (_monitors.Contains(sample.ProcessName))
        {
            lock (_gate)
            {
                var c = sample.Layer == IoLayer.Disk ? _monitorDisk : _monitorFile;
                c.Read += sample.ReadBytes;
                c.Write += sample.WriteBytes;
                c.Ops++;
            }

            return;
        }

        var bucket = _bucketer.Bucket(sample.FilePath);
        lock (_gate)
        {
            var key = (sample.Layer, sample.ProcessId);
            if (!_current.TryGetValue(key, out var acc))
            {
                acc = new ProcessAccumulator(sample.ProcessName);
                _current[key] = acc;
            }
            else if (acc.Name.Length == 0 && sample.ProcessName.Length > 0)
            {
                acc.Name = sample.ProcessName;
            }

            acc.Path ??= sample.ProcessPath;
            if (bucket == PathBucketer.UnknownBucket)
            {
                if (sample.Layer == IoLayer.Disk)
                {
                    _diskUnnamed += sample.ReadBytes + sample.WriteBytes;
                }
                else
                {
                    _fileUnnamed += sample.ReadBytes + sample.WriteBytes;
                }
            }

            acc.Add(bucket, sample.ReadBytes, sample.WriteBytes);
            if (sample.ViaKernel)
            {
                acc.ViaKernel += sample.ReadBytes + sample.WriteBytes;
            }
        }
    }

    /// <summary>Closes the current window and starts a new one.</summary>
    public WindowReport Flush(IProcessLabeler? labeler = null)
    {
        Dictionary<(IoLayer Layer, int Pid), ProcessAccumulator> snapshot;
        DateTime start;
        long diskUnnamed, fileUnnamed;
        Counter monitorDisk, monitorFile;
        var end = _clock();
        lock (_gate)
        {
            snapshot = _current;
            start = _windowStartUtc;
            diskUnnamed = _diskUnnamed;
            fileUnnamed = _fileUnnamed;
            _diskUnnamed = 0;
            _fileUnnamed = 0;
            monitorDisk = _monitorDisk;
            monitorFile = _monitorFile;
            _monitorDisk = new Counter();
            _monitorFile = new Counter();
            _current = new Dictionary<(IoLayer, int), ProcessAccumulator>();
            _windowStartUtc = end;
        }

        return new WindowReport(
            start,
            end,
            Sum(snapshot, IoLayer.Disk),
            Sum(snapshot, IoLayer.File),
            diskUnnamed,
            fileUnnamed,
            Top(snapshot, IoLayer.Disk, labeler),
            Top(snapshot, IoLayer.File, labeler))
        {
            MonitorDiskTotals = new IoTotals(monitorDisk.Read, monitorDisk.Write, monitorDisk.Ops),
            MonitorFileTotals = new IoTotals(monitorFile.Read, monitorFile.Write, monitorFile.Ops),
        };
    }

    private static IoTotals Sum(Dictionary<(IoLayer Layer, int Pid), ProcessAccumulator> data, IoLayer layer)
    {
        long r = 0, w = 0, ops = 0;
        foreach (var (key, acc) in data)
        {
            if (key.Layer != layer)
            {
                continue;
            }

            r += acc.Read;
            w += acc.Write;
            ops += acc.Ops;
        }

        return new IoTotals(r, w, ops);
    }

    private List<ProcessStat> Top(
        Dictionary<(IoLayer Layer, int Pid), ProcessAccumulator> data,
        IoLayer layer,
        IProcessLabeler? labeler)
    {
        return data
            .Where(kv => kv.Key.Layer == layer)
            .OrderByDescending(kv => kv.Value.Read + kv.Value.Write)
            .ThenBy(kv => kv.Key.Pid)
            .Take(_topProcesses)
            .Select(kv => new ProcessStat(
                kv.Key.Pid,
                kv.Value.Name,
                kv.Value.Path,
                labeler?.Label(kv.Key.Pid, kv.Value.Name),
                new IoTotals(kv.Value.Read, kv.Value.Write, kv.Value.Ops),
                kv.Value.ViaKernel,
                kv.Value.Directories
                    .OrderByDescending(d => d.Value.Read + d.Value.Write)
                    .ThenBy(d => d.Key, StringComparer.Ordinal)
                    .Take(_topDirectories)
                    .Select(d => new DirectoryStat(d.Key, new IoTotals(d.Value.Read, d.Value.Write, d.Value.Ops)))
                    .ToList()))
            .ToList();
    }

    private sealed class Counter
    {
        public long Read;
        public long Write;
        public long Ops;
    }

    private sealed class ProcessAccumulator(string name)
    {
        public string Name = name;
        public string? Path;
        public long ViaKernel;
        public long Read;
        public long Write;
        public long Ops;
        public readonly Dictionary<string, Counter> Directories = new(StringComparer.OrdinalIgnoreCase);

        public void Add(string bucket, long read, long write)
        {
            Read += read;
            Write += write;
            Ops++;
            if (!Directories.TryGetValue(bucket, out var c))
            {
                c = new Counter();
                Directories[bucket] = c;
            }

            c.Read += read;
            c.Write += write;
            c.Ops++;
        }
    }
}
