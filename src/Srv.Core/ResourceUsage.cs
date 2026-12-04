namespace Srv.Core;

/// <summary>One process as seen in a system-wide snapshot.</summary>
/// <param name="CreateTimeTicks">Process creation time; together with the pid it identifies the process across snapshots.</param>
/// <param name="CpuTime100ns">User + kernel time consumed so far, in 100 ns units.</param>
/// <param name="WorkingSetBytes">Private working set (the "Memory" column of Task Manager).</param>
/// <param name="PrivateBytes">Committed private memory.</param>
public readonly record struct ProcessCpuSample(
    int ProcessId,
    string Name,
    long CreateTimeTicks,
    long CpuTime100ns,
    long WorkingSetBytes,
    long PrivateBytes);

/// <summary>GPU use per process at one moment (PDH "GPU Engine" and "GPU Process Memory").</summary>
/// <param name="PercentByPid">Busiest engine's utilization per process, 0-100.</param>
/// <param name="MemoryByPid">Dedicated GPU memory per process.</param>
/// <param name="TotalPercent">Busiest engine across the whole GPU, 0-100.</param>
public sealed record GpuSample(
    IReadOnlyDictionary<int, double> PercentByPid,
    IReadOnlyDictionary<int, long> MemoryByPid,
    double? TotalPercent);

/// <summary>A system-wide snapshot: CPU counters, memory and every process.</summary>
/// <param name="IdleTime">GetSystemTimes idle time (100 ns, summed over all CPUs).</param>
/// <param name="KernelTime">GetSystemTimes kernel time, which includes idle time.</param>
/// <param name="UserTime">GetSystemTimes user time.</param>
public sealed record SystemSample(
    DateTime TimeUtc,
    long IdleTime,
    long KernelTime,
    long UserTime,
    long MemoryTotalBytes,
    long MemoryAvailableBytes,
    IReadOnlyList<ProcessCpuSample> Processes,
    GpuSample? Gpu);

/// <summary>A program's CPU, memory, GPU and network use in one window. Processes of one program are summed.</summary>
/// <param name="Processes">How many processes of this program were running.</param>
/// <param name="CpuPercent">Share of the whole machine (all cores = 100).</param>
public sealed record ProgramResource(
    string ProcessName,
    string? ProcessPath,
    int Processes,
    double CpuPercent,
    double CpuSeconds,
    long WorkingSetBytes,
    long PrivateBytes,
    double? GpuPercent,
    long? GpuMemoryBytes,
    long NetSentBytes,
    long NetRecvBytes);

/// <summary>The resource side of one window.</summary>
public sealed record ResourceReport(
    DateTime StartUtc,
    DateTime EndUtc,
    double? CpuPercent,
    long MemoryUsedBytes,
    long MemoryTotalBytes,
    double? GpuPercent,
    long NetSentBytes,
    long NetRecvBytes,
    IReadOnlyList<ProgramResource> Programs)
{
    /// <summary>This program's own committed memory at the end of the window.</summary>
    public long? SelfPrivateBytes { get; init; }

    public long? SelfWorkingSetBytes { get; init; }

    /// <summary>Entries in the collector's file-name table at the end of the window.</summary>
    public int? FileNames { get; init; }
}

/// <summary>
/// Thread-safe per-process network byte counter fed by ETW TCP/UDP events and emptied once per window.
/// </summary>
public sealed class NetCounter
{
    private readonly object _gate = new();
    private Dictionary<int, (long Sent, long Recv)> _current = new();

    public void Add(int processId, long sent, long recv)
    {
        if (sent <= 0 && recv <= 0)
        {
            return;
        }

        lock (_gate)
        {
            var c = _current.GetValueOrDefault(processId);
            _current[processId] = (c.Sent + Math.Max(0, sent), c.Recv + Math.Max(0, recv));
        }
    }

    public IReadOnlyDictionary<int, (long Sent, long Recv)> Flush()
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
/// Turns consecutive <see cref="SystemSample"/>s into per-window <see cref="ResourceReport"/>s:
/// CPU from the difference in consumed time, memory and GPU as of the later sample.
/// </summary>
public sealed class ResourceTracker(int processorCount, int topPerMetric = 8)
{
    private SystemSample? _previous;
    private Dictionary<(int Pid, long Created), long> _previousCpu = new();

    /// <summary>True once a first sample has been taken.</summary>
    public bool Primed => _previous is not null;

    /// <summary>Remembers the starting point without producing a report.</summary>
    public void Prime(SystemSample sample)
    {
        _previous = sample;
        _previousCpu = sample.Processes.ToDictionary(p => (p.ProcessId, p.CreateTimeTicks), p => p.CpuTime100ns);
    }

    /// <summary>
    /// Report for the time between the previous sample and <paramref name="sample"/>.
    /// Returns null for the very first sample.
    /// </summary>
    /// <param name="resolve">pid + image name to (display name, full path).</param>
    /// <param name="net">Bytes sent and received per pid during the window.</param>
    public ResourceReport? Next(
        SystemSample sample,
        Func<int, string, (string Name, string? Path)> resolve,
        IReadOnlyDictionary<int, (long Sent, long Recv)>? net = null)
    {
        if (_previous is not { } prev)
        {
            Prime(sample);
            return null;
        }

        var elapsed = (sample.TimeUtc - prev.TimeUtc).Ticks;
        var capacity = Math.Max(1, elapsed) * (double)Math.Max(1, processorCount);

        double? cpu = null;
        var busy = sample.KernelTime - prev.KernelTime + sample.UserTime - prev.UserTime;
        var idle = sample.IdleTime - prev.IdleTime;
        if (busy > 0)
        {
            cpu = Math.Clamp(100.0 * (busy - idle) / busy, 0, 100);
        }

        net ??= new Dictionary<int, (long, long)>();
        var gpuPct = sample.Gpu?.PercentByPid;
        var gpuMem = sample.Gpu?.MemoryByPid;
        var groups = new Dictionary<string, Acc>(StringComparer.OrdinalIgnoreCase);
        var seenPids = new HashSet<int>();
        var cpuNow = new Dictionary<(int, long), long>(sample.Processes.Count);
        foreach (var p in sample.Processes)
        {
            cpuNow[(p.ProcessId, p.CreateTimeTicks)] = p.CpuTime100ns;
            if (p.ProcessId == 0)
            {
                continue; // the idle process is not a program
            }

            // A process that started during the window used all of its time inside the window.
            var before = _previousCpu.TryGetValue((p.ProcessId, p.CreateTimeTicks), out var b) ? b : 0;
            var used = Math.Max(0, p.CpuTime100ns - before);
            var (name, path) = resolve(p.ProcessId, p.Name);
            var key = path ?? name;
            if (key.Length == 0)
            {
                continue;
            }

            if (!groups.TryGetValue(key, out var acc))
            {
                acc = new Acc(name, path);
                groups[key] = acc;
            }

            seenPids.Add(p.ProcessId);
            acc.Processes++;
            acc.Cpu100ns += used;
            acc.WorkingSet += p.WorkingSetBytes;
            acc.Private += p.PrivateBytes;
            if (gpuPct is not null && gpuPct.TryGetValue(p.ProcessId, out var g))
            {
                acc.Gpu = Math.Max(acc.Gpu ?? 0, g);
            }

            if (gpuMem is not null && gpuMem.TryGetValue(p.ProcessId, out var gm))
            {
                acc.GpuMemory = (acc.GpuMemory ?? 0) + gm;
            }

            if (net.TryGetValue(p.ProcessId, out var n))
            {
                acc.Sent += n.Sent;
                acc.Recv += n.Recv;
            }
        }

        // Traffic of processes that exited before the snapshot still counts, under the name ETW knew.
        foreach (var (pid, n) in net)
        {
            if (seenPids.Contains(pid))
            {
                continue;
            }

            var (name, path) = resolve(pid, string.Empty);
            var key = path ?? name;
            if (key.Length == 0)
            {
                key = name = "[exited]";
            }

            if (!groups.TryGetValue(key, out var acc))
            {
                acc = new Acc(name, path);
                groups[key] = acc;
            }

            acc.Sent += n.Sent;
            acc.Recv += n.Recv;
        }

        _previous = sample;
        _previousCpu = cpuNow;

        var all = groups.Values.Select(a => new ProgramResource(
            a.Name,
            a.Path,
            a.Processes,
            Math.Round(100.0 * a.Cpu100ns / capacity, 3),
            Math.Round(a.Cpu100ns / 1e7, 3),
            a.WorkingSet,
            a.Private,
            a.Gpu is { } gp ? Math.Round(gp, 2) : null,
            a.GpuMemory,
            a.Sent,
            a.Recv)).ToList();

        var keep = new HashSet<ProgramResource>(ReferenceEqualityComparer.Instance);
        void Take(Func<ProgramResource, double> metric)
        {
            foreach (var p in all.Where(p => metric(p) > 0).OrderByDescending(metric).Take(topPerMetric))
            {
                keep.Add(p);
            }
        }

        Take(p => p.CpuPercent);
        Take(p => p.WorkingSetBytes);
        Take(p => p.GpuPercent ?? 0);
        Take(p => p.NetSentBytes + p.NetRecvBytes);

        return new ResourceReport(
            prev.TimeUtc,
            sample.TimeUtc,
            cpu.HasValue ? Math.Round(cpu.Value, 2) : null,
            Math.Max(0, sample.MemoryTotalBytes - sample.MemoryAvailableBytes),
            sample.MemoryTotalBytes,
            sample.Gpu?.TotalPercent is { } total ? Math.Round(total, 2) : null,
            net.Values.Sum(v => v.Sent),
            net.Values.Sum(v => v.Recv),
            keep.OrderByDescending(p => p.CpuPercent).ThenByDescending(p => p.WorkingSetBytes).ToList());
    }

    private sealed class Acc(string name, string? path)
    {
        public readonly string Name = name;
        public readonly string? Path = path;
        public int Processes;
        public long Cpu100ns;
        public long WorkingSet;
        public long Private;
        public double? Gpu;
        public long? GpuMemory;
        public long Sent;
        public long Recv;
    }
}

/// <summary>Parses PDH GPU counter instance names such as "pid_1234_luid_0x0_0xD1F0_phys_0_eng_3_engtype_3D".</summary>
public static class GpuCounters
{
    /// <summary>pid, adapter (luid + phys), engine type. Null when the name does not look like a GPU instance.</summary>
    public static (int Pid, string Adapter, string Engine)? ParseEngine(string instance)
    {
        var parts = instance.Split('_');
        int? pid = null;
        string adapter = string.Empty, engType = string.Empty, eng = string.Empty;
        for (var i = 0; i + 1 < parts.Length; i++)
        {
            switch (parts[i])
            {
                case "pid" when int.TryParse(parts[i + 1], out var p):
                    pid = p;
                    break;
                case "luid" when i + 2 < parts.Length:
                    adapter = parts[i + 1] + "_" + parts[i + 2];
                    break;
                case "phys":
                    adapter += "_" + parts[i + 1];
                    break;
                case "eng":
                    eng = parts[i + 1];
                    break;
                case "engtype":
                    engType = string.Join('_', parts[(i + 1)..]);
                    break;
            }
        }

        return pid is { } pp ? (pp, adapter, engType.Length > 0 ? engType : eng) : null;
    }

    /// <summary>
    /// Per-process and overall utilization from raw engine values, the way Task Manager shows it:
    /// a process's GPU is its busiest engine type; the GPU's is its busiest engine type over all processes.
    /// </summary>
    public static (Dictionary<int, double> PerPid, double? Total) Utilization(IEnumerable<(string Instance, double Value)> engines)
    {
        var perPidEngine = new Dictionary<(int, string, string), double>();
        var perEngine = new Dictionary<(string, string), double>();
        var any = false;
        foreach (var (instance, value) in engines)
        {
            if (ParseEngine(instance) is not { } e || double.IsNaN(value) || value < 0)
            {
                continue;
            }

            any = true;
            perPidEngine[(e.Pid, e.Adapter, e.Engine)] = perPidEngine.GetValueOrDefault((e.Pid, e.Adapter, e.Engine)) + value;
            perEngine[(e.Adapter, e.Engine)] = perEngine.GetValueOrDefault((e.Adapter, e.Engine)) + value;
        }

        var perPid = new Dictionary<int, double>();
        foreach (var ((pid, _, _), v) in perPidEngine)
        {
            if (pid > 0)
            {
                perPid[pid] = Math.Min(100, Math.Max(perPid.GetValueOrDefault(pid), v));
            }
        }

        return (perPid, any ? Math.Min(100, perEngine.Values.DefaultIfEmpty(0).Max()) : null);
    }

    /// <summary>Dedicated memory per process from "GPU Process Memory" instances (summed over adapters).</summary>
    public static Dictionary<int, long> Memory(IEnumerable<(string Instance, long Bytes)> values)
    {
        var result = new Dictionary<int, long>();
        foreach (var (instance, bytes) in values)
        {
            if (ParseEngine(instance) is { } e && e.Pid > 0 && bytes > 0)
            {
                result[e.Pid] = result.GetValueOrDefault(e.Pid) + bytes;
            }
        }

        return result;
    }
}
