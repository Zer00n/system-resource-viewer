using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using Srv.Core;

namespace Srv.Engine;

/// <summary>
/// Real-time kernel ETW session that feeds disk and file I/O into a <see cref="WindowAggregator"/>.
/// </summary>
/// <remarks>
/// Uses a named kernel session (supported since Windows 8), so it does not fight with other tools
/// over the single "NT Kernel Logger" session. A session left behind by a crash is replaced on start.
/// <para>
/// File names: the session's own file-name events cover files opened after it started; a periodic
/// <see cref="FileRundown"/> covers files that were already open. Both go into one <see cref="FileTable"/>.
/// </para>
/// </remarks>
internal sealed class EtwDiskCollector : IDisposable
{
    public const string SessionName = "SystemResourceViewer-Collector";

    private readonly WindowAggregator _aggregator;
    private readonly ProcessInfoCache _processes;
    private readonly FileTable _files;
    private readonly IoResolver _resolver;
    private readonly int _selfPid = Environment.ProcessId;
    private TraceEventSession? _session;
    private Thread? _thread;
    private Timer? _maintenance;
    private int _maintenanceRunning;

    private readonly NetCounter? _net;
    private readonly Srv.Core.Metrics.IoCounter? _io;

    /// <summary>Every process start and stop, on the ETW thread; handlers must be quick.</summary>
    public event Action<Srv.Core.Processes.ProcessLifecycle>? ProcessLifecycle;

    public EtwDiskCollector(WindowAggregator aggregator, ProcessInfoCache processes, FileTable files, NetCounter? net = null, Srv.Core.Metrics.IoCounter? io = null)
    {
        _io = io;
        _aggregator = aggregator;
        _processes = processes;
        _files = files;
        _net = net;
        _resolver = new IoResolver(files);
    }

    /// <summary>Events the kernel dropped because buffers were full. Non-zero means numbers are low.</summary>
    public long EventsLost => _session?.EventsLost ?? 0;

    /// <summary>Names reported by the most recent rundown, or -1 before the first one finished.</summary>
    public int LastRundownNames { get; private set; } = -1;

    /// <summary>Message from the last failed rundown, if any.</summary>
    public string? LastRundownError { get; private set; }

    /// <param name="rundownInterval">How often to refresh names of already-open files (and rotate the file table).</param>
    /// <param name="imageLoads">Also watch DLL loads for side-load candidates (<see cref="SideLoad"/>).</param>
    public void Start(bool includeFileIo, TimeSpan rundownInterval, bool imageLoads = false)
    {
        _session = new TraceEventSession(SessionName) { StopOnDispose = true };

        // DiskIO: physical reads/writes. DiskFileIO + FileIOInit: file-name events.
        // Process: keeps the pid -> image table current.
        var keywords = KernelTraceEventParser.Keywords.DiskIO
            | KernelTraceEventParser.Keywords.DiskFileIO
            | KernelTraceEventParser.Keywords.FileIOInit
            | KernelTraceEventParser.Keywords.Process;
        if (includeFileIo)
        {
            // Logical reads/writes, including cache hits. Much higher volume than DiskIO, and the
            // source for attributing System's lazy-writer flushes back to the writing process.
            keywords |= KernelTraceEventParser.Keywords.FileIO;
        }

        if (_net is not null)
        {
            // TCP/UDP send and receive with byte counts per process.
            keywords |= KernelTraceEventParser.Keywords.NetworkTCPIP;
        }

        if (imageLoads)
        {
            // Every DLL load; only the few named like a System32 DLL but loaded from elsewhere are passed on.
            keywords |= KernelTraceEventParser.Keywords.ImageLoad;
            _sideLoads = new SideLoadFilter(Environment.GetFolderPath(Environment.SpecialFolder.Windows), volumes: VolumeMap.Read());
        }

        _session.EnableKernelProvider(keywords);

        var kernel = _session.Source.Kernel;
        kernel.ProcessStart += p =>
        {
            _sideLoads?.Started(p.ProcessID);
            _processes.OnStart(p.ProcessID, p.ImageFileName);
            ProcessLifecycle?.Invoke(new Srv.Core.Processes.ProcessLifecycle(true, p.TimeStamp.ToUniversalTime(), p.ProcessID, p.ParentID,
                p.KernelImageFileName, p.ImageFileName, p.CommandLine, p.SessionID, null));
        };
        kernel.ProcessStop += p =>
        {
            _sideLoads?.Stopped(p.ProcessID);
            _processes.OnStop(p.ProcessID);
            ProcessLifecycle?.Invoke(new Srv.Core.Processes.ProcessLifecycle(false, p.TimeStamp.ToUniversalTime(), p.ProcessID, p.ParentID,
                p.KernelImageFileName, p.ImageFileName, null, p.SessionID, p.ExitStatus));
        };
        if (_sideLoads is { } filter)
        {
            kernel.ImageLoad += e =>
            {
                Interlocked.Increment(ref _dllLoads);
                if (e.ProcessID != _selfPid && SideLoad is { } handler && filter.OnLoad(e.ProcessID, e.FileName, _processes.Get(e.ProcessID, null).Path) is { } image)
                {
                    Interlocked.Increment(ref _sideLoadsFound);
                    handler(e.TimeStamp.ToUniversalTime(), e.ProcessID, image, filter.Dos(e.FileName ?? string.Empty));
                }
            };
        }

        kernel.FileIOName += e => _files.SetName(e.FileKey, e.FileName);
        kernel.FileIOFileCreate += e => _files.SetName(e.FileKey, e.FileName);
        kernel.FileIOFileRundown += e => _files.SetName(e.FileKey, e.FileName);
        kernel.DiskIORead += d => OnDisk(d, isRead: true);
        kernel.DiskIOWrite += d => OnDisk(d, isRead: false);
        if (includeFileIo)
        {
            kernel.FileIORead += f => OnFile(f, isRead: true);
            kernel.FileIOWrite += f => OnFile(f, isRead: false);
        }

        if (_net is not null)
        {
            // Kernel TCP/IP events give the local end as source and the remote end as destination.
            kernel.TcpIpSend += e => OnNet(e.TimeStamp, e.ProcessID, e.ProcessName, "tcp", e.saddr, e.daddr, e.dport, e.size, sent: true);
            kernel.TcpIpRecv += e => OnNet(e.TimeStamp, e.ProcessID, e.ProcessName, "tcp", e.saddr, e.daddr, e.dport, e.size, sent: false);
            kernel.TcpIpSendIPV6 += e => OnNet(e.TimeStamp, e.ProcessID, e.ProcessName, "tcp", e.saddr, e.daddr, e.dport, e.size, sent: true);
            kernel.TcpIpRecvIPV6 += e => OnNet(e.TimeStamp, e.ProcessID, e.ProcessName, "tcp", e.saddr, e.daddr, e.dport, e.size, sent: false);
            kernel.UdpIpSend += e => OnNet(e.TimeStamp, e.ProcessID, e.ProcessName, "udp", e.saddr, e.daddr, e.dport, e.size, sent: true);
            kernel.UdpIpRecv += e => OnNet(e.TimeStamp, e.ProcessID, e.ProcessName, "udp", e.saddr, e.daddr, e.dport, e.size, sent: false);
            kernel.UdpIpSendIPV6 += e => OnNet(e.TimeStamp, e.ProcessID, e.ProcessName, "udp", e.saddr, e.daddr, e.dport, e.size, sent: true);
            kernel.UdpIpRecvIPV6 += e => OnNet(e.TimeStamp, e.ProcessID, e.ProcessName, "udp", e.saddr, e.daddr, e.dport, e.size, sent: false);
            kernel.TcpIpConnect += e => OnConnect(e.TimeStamp, e.ProcessID, e.ProcessName, e.saddr, e.daddr, e.dport, outbound: true);
            kernel.TcpIpConnectIPV6 += e => OnConnect(e.TimeStamp, e.ProcessID, e.ProcessName, e.saddr, e.daddr, e.dport, outbound: true);
            kernel.TcpIpAccept += e => OnConnect(e.TimeStamp, e.ProcessID, e.ProcessName, e.saddr, e.daddr, e.dport, outbound: false);
            kernel.TcpIpAcceptIPV6 += e => OnConnect(e.TimeStamp, e.ProcessID, e.ProcessName, e.saddr, e.daddr, e.dport, outbound: false);
        }

        _thread = new Thread(() => _session.Source.Process())
        {
            IsBackground = true,
            Name = "etw-kernel",
        };
        _thread.Start();

        // First rundown before returning, so the first window already has names; then periodically.
        Maintain(rotate: false);
        _maintenance = new Timer(_ => Maintain(rotate: true), null, rundownInterval, rundownInterval);
    }

    private void Maintain(bool rotate)
    {
        if (Interlocked.Exchange(ref _maintenanceRunning, 1) == 1)
        {
            return;
        }

        try
        {
            // Rotate first, so the rundown refills the new generation with every file still open.
            if (rotate)
            {
                _files.Rotate();
            }

            LastRundownNames = FileRundown.Capture(_files, TimeSpan.FromSeconds(10));
            LastRundownError = null;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            LastRundownError = e.Message;
        }
        finally
        {
            Volatile.Write(ref _maintenanceRunning, 0);
        }
    }

    private void OnNet(DateTime time, int pid, string? name, string protocol, System.Net.IPAddress? source, System.Net.IPAddress? dest, int port, int size, bool sent)
    {
        // Loopback traffic (this page, local services) never leaves the machine.
        if (pid == _selfPid || size <= 0 || IsLoopback(source, dest))
        {
            return;
        }

        _net!.Add(pid, sent ? size : 0, sent ? 0 : size);
        if (Network is { } handler && dest is not null)
        {
            handler(new Srv.Core.Network.NetEvent(time.ToUniversalTime(), _processes.Get(pid, name).Path ?? name, protocol, dest.ToString(), port, sent ? size : 0, sent ? 0 : size));
        }
    }

    private void OnConnect(DateTime time, int pid, string? name, System.Net.IPAddress? source, System.Net.IPAddress? dest, int port, bool outbound)
    {
        if (pid == _selfPid || dest is null || IsLoopback(source, dest) || Network is not { } handler)
        {
            return;
        }

        handler(new Srv.Core.Network.NetEvent(time.ToUniversalTime(), _processes.Get(pid, name).Path ?? name, "tcp", dest.ToString(), port, 0, 0, outbound));
    }

    private static bool IsLoopback(System.Net.IPAddress? source, System.Net.IPAddress? dest) =>
        (dest is not null && System.Net.IPAddress.IsLoopback(dest)) || (source is not null && System.Net.IPAddress.IsLoopback(source));

    private SideLoadFilter? _sideLoads;
    private long _dllLoads;
    private long _sideLoadsFound;

    /// <summary>DLL loads seen (all of them) and side-load candidates passed on.</summary>
    public long DllLoadsSeen => Interlocked.Read(ref _dllLoads);

    public long SideLoadsFound => Interlocked.Read(ref _sideLoadsFound);

    /// <summary>The last DLL load from outside the Windows folder, for the stop message.</summary>
    public string? LastOutsideLoad => _sideLoads?.LastOutside is { } l ? $"{l.Dll} by {l.Image ?? "?"}" : null;

    /// <summary>
    /// A process loaded a DLL from its own folder that has the name of a System32 DLL: (time, pid,
    /// process image, DLL path), once per image and DLL. On the ETW thread.
    /// </summary>
    public event Action<DateTime, int, string, string>? SideLoad;

    /// <summary>Every TCP/UDP send, receive, connect and accept to or from another machine, on the ETW thread.</summary>
    public event Action<Srv.Core.Network.NetEvent>? Network;

    /// <summary>
    /// Shrinks the file-name table on request from the self-check: level 1 forgets the older generation,
    /// level 2 forgets everything and runs a rundown to re-learn the files that are still open.
    /// </summary>
    public void Trim(int level)
    {
        if (level >= 2)
        {
            _files.Rotate();
            _files.Rotate();
            ThreadPool.QueueUserWorkItem(_ => Maintain(rotate: false));
        }
        else if (level == 1)
        {
            _files.DropOld();
        }
    }

    private void OnDisk(DiskIOTraceData d, bool isRead)
    {
        var pid = d.ProcessID;
        if (pid == _selfPid)
        {
            return;
        }

        long size = d.TransferSize;
        var sample = _resolver.Disk(
            d.TimeStamp.ToUniversalTime(),
            _processes.Get(pid, d.ProcessName),
            d.FileKey,
            d.FileName,
            isRead ? size : 0,
            isRead ? 0 : size);
        _aggregator.Add(sample);

        // Per-process disk bytes for the 2-second ring buffer, after lazy-writer attribution.
        _io?.Add(sample.ProcessId, sample.ReadBytes, sample.WriteBytes);
    }

    private void OnFile(FileIOReadWriteTraceData f, bool isRead)
    {
        var pid = f.ProcessID;
        if (pid == _selfPid)
        {
            return;
        }

        long size = f.IoSize;
        var sample = _resolver.File(
            f.TimeStamp.ToUniversalTime(),
            _processes.Get(pid, f.ProcessName),
            f.FileKey,
            f.FileName,
            isRead ? size : 0,
            isRead ? 0 : size);
        if (sample is { } s)
        {
            _aggregator.Add(s);
        }
    }

    private int _disposed;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
        {
            return;
        }

        _maintenance?.Dispose();
        _session?.Dispose();
        _thread?.Join(TimeSpan.FromSeconds(3));
    }
}
