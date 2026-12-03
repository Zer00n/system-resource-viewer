using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using Srv.Core;

namespace Srv.Collector;

/// <summary>
/// Real-time kernel ETW session that feeds disk and file I/O into a <see cref="WindowAggregator"/>.
/// </summary>
/// <remarks>
/// Uses a named kernel session (supported since Windows 8), so it does not fight with other tools
/// over the single "NT Kernel Logger" session. A session left behind by a crash is replaced on start.
/// </remarks>
internal sealed class EtwDiskCollector : IDisposable
{
    public const string SessionName = "SystemResourceViewer-Collector";

    private readonly WindowAggregator _aggregator;
    private readonly ProcessNameCache _names;
    private readonly int _selfPid = Environment.ProcessId;
    private TraceEventSession? _session;
    private Thread? _thread;

    public EtwDiskCollector(WindowAggregator aggregator, ProcessNameCache names)
    {
        _aggregator = aggregator;
        _names = names;
    }

    /// <summary>Events the kernel dropped because buffers were full. Non-zero means numbers are low.</summary>
    public long EventsLost => _session?.EventsLost ?? 0;

    public void Start(bool includeFileIo)
    {
        _session = new TraceEventSession(SessionName) { StopOnDispose = true };

        // DiskIO: physical reads/writes. DiskFileIO + FileIOInit: let TraceEvent map file objects to names.
        // Process: keeps the pid -> image name table current.
        var keywords = KernelTraceEventParser.Keywords.DiskIO
            | KernelTraceEventParser.Keywords.DiskFileIO
            | KernelTraceEventParser.Keywords.FileIOInit
            | KernelTraceEventParser.Keywords.Process;
        if (includeFileIo)
        {
            // Logical reads/writes, including cache hits. Much higher volume than DiskIO.
            keywords |= KernelTraceEventParser.Keywords.FileIO;
        }

        _session.EnableKernelProvider(keywords);

        var kernel = _session.Source.Kernel;
        kernel.ProcessStart += p => _names.Set(p.ProcessID, p.ImageFileName);
        kernel.ProcessDCStart += p => _names.Set(p.ProcessID, p.ImageFileName);
        kernel.DiskIORead += d => OnDisk(d, isRead: true);
        kernel.DiskIOWrite += d => OnDisk(d, isRead: false);
        if (includeFileIo)
        {
            kernel.FileIORead += f => OnFile(f, isRead: true);
            kernel.FileIOWrite += f => OnFile(f, isRead: false);
        }

        _thread = new Thread(() => _session.Source.Process())
        {
            IsBackground = true,
            Name = "etw-kernel",
        };
        _thread.Start();
    }

    private void OnDisk(DiskIOTraceData d, bool isRead)
    {
        var pid = d.ProcessID;
        if (pid == _selfPid)
        {
            return;
        }

        long size = d.TransferSize;
        _aggregator.Add(new IoSample(
            d.TimeStamp.ToUniversalTime(),
            IoLayer.Disk,
            pid,
            _names.Get(pid, d.ProcessName),
            d.FileName,
            isRead ? size : 0,
            isRead ? 0 : size));
    }

    private void OnFile(FileIOReadWriteTraceData f, bool isRead)
    {
        var pid = f.ProcessID;
        if (pid == _selfPid)
        {
            return;
        }

        long size = f.IoSize;
        _aggregator.Add(new IoSample(
            f.TimeStamp.ToUniversalTime(),
            IoLayer.File,
            pid,
            _names.Get(pid, f.ProcessName),
            f.FileName,
            isRead ? size : 0,
            isRead ? 0 : size));
    }

    public void Dispose()
    {
        _session?.Dispose();
        _thread?.Join(TimeSpan.FromSeconds(3));
    }
}
