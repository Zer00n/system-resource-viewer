namespace Srv.Core.Metrics;

/// <summary>One process in one frame of the ring buffer.</summary>
/// <param name="Image">Full program path when known, else the image name.</param>
/// <param name="CpuPercent">Share of the whole machine since the previous frame (all cores = 100).</param>
/// <param name="WorkingSetBytes">Private working set (Task Manager's "Memory").</param>
/// <param name="ReadBytes">Physical disk bytes read since the previous frame, after lazy-writer attribution.</param>
public readonly record struct ProcessMetric(
    int ProcessId,
    string Image,
    float CpuPercent,
    long WorkingSetBytes,
    long PrivateBytes,
    long ReadBytes,
    long WriteBytes);

/// <summary>Every process at one moment, plus the machine totals.</summary>
public sealed record MetricFrame(DateTime TimeUtc, double? CpuPercent, long MemoryUsedBytes, IReadOnlyList<ProcessMetric> Processes);

/// <summary>Per-process physical disk bytes since the last <see cref="Flush"/>, fed from the ETW thread.</summary>
public sealed class IoCounter
{
    private readonly object _gate = new();
    private Dictionary<int, (long Read, long Write)> _current = new();

    public void Add(int processId, long read, long write)
    {
        if (read <= 0 && write <= 0)
        {
            return;
        }

        lock (_gate)
        {
            var c = _current.GetValueOrDefault(processId);
            _current[processId] = (c.Read + Math.Max(0, read), c.Write + Math.Max(0, write));
        }
    }

    public IReadOnlyDictionary<int, (long Read, long Write)> Flush()
    {
        lock (_gate)
        {
            var snapshot = _current;
            _current = new Dictionary<int, (long, long)>();
            return snapshot;
        }
    }
}

/// <summary>
/// The last <see cref="Capacity"/> frames in memory (30 minutes at 2 seconds by default). Thread-safe:
/// one writer, any number of readers. The oldest frame is dropped when full.
/// </summary>
public sealed class MetricRing(int capacity = MetricRing.DefaultCapacity)
{
    /// <summary>30 minutes at one frame every 2 seconds.</summary>
    public const int DefaultCapacity = 900;

    public static readonly TimeSpan DefaultStep = TimeSpan.FromSeconds(2);

    private readonly MetricFrame?[] _frames = new MetricFrame?[Math.Max(1, capacity)];
    private readonly object _gate = new();
    private int _next;
    private int _count;

    public int Capacity => _frames.Length;

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _count;
            }
        }
    }

    public void Add(MetricFrame frame)
    {
        lock (_gate)
        {
            _frames[_next] = frame;
            _next = (_next + 1) % _frames.Length;
            _count = Math.Min(_count + 1, _frames.Length);
        }
    }

    /// <summary>Frames at or after <paramref name="fromUtc"/>, oldest first.</summary>
    public IReadOnlyList<MetricFrame> Since(DateTime fromUtc)
    {
        lock (_gate)
        {
            var result = new List<MetricFrame>(_count);
            var first = (_next - _count + _frames.Length) % _frames.Length;
            for (var i = 0; i < _count; i++)
            {
                var f = _frames[(first + i) % _frames.Length]!;
                if (f.TimeUtc >= fromUtc)
                {
                    result.Add(f);
                }
            }

            return result;
        }
    }

    /// <summary>Everything in the buffer, oldest first.</summary>
    public IReadOnlyList<MetricFrame> All() => Since(DateTime.MinValue);
}

/// <summary>Shaping frames for a reader that cannot take every process of every frame.</summary>
public static class MetricFrames
{
    /// <summary>
    /// Each frame with only its <paramref name="top"/> busiest processes by CPU, plus any other process that
    /// did disk I/O in that frame (the usual suspects when the machine stalls).
    /// </summary>
    public static IReadOnlyList<MetricFrame> Top(IReadOnlyList<MetricFrame> frames, int top) =>
        frames.Select(f =>
        {
            var busiest = f.Processes.OrderByDescending(p => p.CpuPercent).Take(Math.Max(0, top)).ToHashSet();
            return f with { Processes = f.Processes.Where(p => busiest.Contains(p) || p.ReadBytes > 0 || p.WriteBytes > 0).ToList() };
        }).ToList();
}

/// <summary>Turns consecutive system snapshots into ring-buffer frames: CPU from the difference in consumed time.</summary>
public sealed class FrameBuilder(int processorCount)
{
    private SystemSample? _previous;
    private Dictionary<(int Pid, long Created), long> _previousCpu = new();

    /// <summary>The frame for the time since the previous sample; null for the first one.</summary>
    /// <param name="io">Disk bytes per pid since the previous sample.</param>
    /// <param name="image">pid + image name to the full program path or the name.</param>
    public MetricFrame? Next(SystemSample sample, IReadOnlyDictionary<int, (long Read, long Write)> io, Func<int, string, string> image)
    {
        var prev = _previous;
        var prevCpu = _previousCpu;
        _previous = sample;
        _previousCpu = new Dictionary<(int, long), long>(sample.Processes.Count);
        foreach (var p in sample.Processes)
        {
            _previousCpu[(p.ProcessId, p.CreateTimeTicks)] = p.CpuTime100ns;
        }

        if (prev is null)
        {
            return null;
        }

        var elapsed = Math.Max(1, (sample.TimeUtc - prev.TimeUtc).Ticks);
        var capacity = elapsed * (double)Math.Max(1, processorCount);
        double? cpu = null;
        var busy = sample.KernelTime - prev.KernelTime + sample.UserTime - prev.UserTime;
        var idle = sample.IdleTime - prev.IdleTime;
        if (busy > 0)
        {
            cpu = Math.Clamp(100.0 * (busy - idle) / busy, 0, 100);
        }

        var list = new List<ProcessMetric>(sample.Processes.Count);
        foreach (var p in sample.Processes)
        {
            if (p.ProcessId == 0)
            {
                continue; // idle
            }

            // A process that started since the previous sample used all of its time inside this step.
            var before = prevCpu.TryGetValue((p.ProcessId, p.CreateTimeTicks), out var b) ? b : 0;
            var used = Math.Max(0, p.CpuTime100ns - before);
            var (read, write) = io.GetValueOrDefault(p.ProcessId);
            list.Add(new ProcessMetric(
                p.ProcessId,
                image(p.ProcessId, p.Name),
                (float)Math.Clamp(100.0 * used / capacity, 0, 100),
                p.WorkingSetBytes,
                p.PrivateBytes,
                read,
                write));
        }

        return new MetricFrame(sample.TimeUtc, cpu, Math.Max(0, sample.MemoryTotalBytes - sample.MemoryAvailableBytes), list);
    }
}

/// <summary>One program in one minute, as stored in <c>minute_metrics</c>.</summary>
/// <param name="CpuAvg">Mean over the minute's frames of the program's summed CPU (a frame without it counts as 0).</param>
/// <param name="MemoryMax">Highest summed private working set in any frame.</param>
public sealed record MinuteMetric(DateTime MinuteUtc, string Image, double CpuAvg, double CpuMax, long MemoryMax, long ReadBytes, long WriteBytes);

/// <summary>
/// Sums ring-buffer frames per minute and program. A program is written for a minute only when it did
/// something (CPU at least <see cref="MinCpuPercent"/> in some frame, or any disk I/O) or holds at least
/// <see cref="MinMemoryBytes"/>; idle small processes would otherwise make most of the rows.
/// </summary>
public sealed class MinuteRollup
{
    public const double MinCpuPercent = 0.1;
    public const long MinMemoryBytes = 100L << 20;

    private readonly Dictionary<DateTime, (int Frames, Dictionary<string, Acc> Programs)> _open = [];

    public void Add(MetricFrame frame)
    {
        var minute = Floor(frame.TimeUtc);
        if (!_open.TryGetValue(minute, out var m))
        {
            m = (0, new Dictionary<string, Acc>(StringComparer.OrdinalIgnoreCase));
        }

        var perFrame = new Dictionary<string, (double Cpu, long Memory, long Read, long Write)>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in frame.Processes)
        {
            var c = perFrame.GetValueOrDefault(p.Image);
            perFrame[p.Image] = (c.Cpu + p.CpuPercent, c.Memory + p.WorkingSetBytes, c.Read + p.ReadBytes, c.Write + p.WriteBytes);
        }

        foreach (var (image, v) in perFrame)
        {
            if (!m.Programs.TryGetValue(image, out var acc))
            {
                acc = new Acc();
                m.Programs[image] = acc;
            }

            acc.CpuSum += v.Cpu;
            acc.CpuMax = Math.Max(acc.CpuMax, v.Cpu);
            acc.MemoryMax = Math.Max(acc.MemoryMax, v.Memory);
            acc.Read += v.Read;
            acc.Write += v.Write;
        }

        _open[minute] = (m.Frames + 1, m.Programs);
    }

    /// <summary>Minutes that ended at or before <paramref name="nowUtc"/>; with <paramref name="all"/> the current one too.</summary>
    public IReadOnlyList<MinuteMetric> TakeFinished(DateTime nowUtc, bool all = false)
    {
        var current = Floor(nowUtc);
        var result = new List<MinuteMetric>();
        foreach (var minute in _open.Keys.Where(k => all || k < current).OrderBy(k => k).ToList())
        {
            var (frames, programs) = _open[minute];
            _open.Remove(minute);
            foreach (var (image, a) in programs)
            {
                if (a.CpuMax >= MinCpuPercent || a.Read > 0 || a.Write > 0 || a.MemoryMax >= MinMemoryBytes)
                {
                    result.Add(new MinuteMetric(minute, image, Math.Round(a.CpuSum / Math.Max(1, frames), 3), Math.Round(a.CpuMax, 3), a.MemoryMax, a.Read, a.Write));
                }
            }
        }

        return result;
    }

    private static DateTime Floor(DateTime utc) => new(utc.Ticks - (utc.Ticks % TimeSpan.TicksPerMinute), DateTimeKind.Utc);

    private sealed class Acc
    {
        public double CpuSum;
        public double CpuMax;
        public long MemoryMax;
        public long Read;
        public long Write;
    }
}
