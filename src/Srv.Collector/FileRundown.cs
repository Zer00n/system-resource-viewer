using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using Srv.Core;

namespace Srv.Collector;

/// <summary>
/// Learns the names of files that were already open before the main session started.
/// </summary>
/// <remarks>
/// The kernel reports a file's name when the file is opened. For files opened earlier it only does
/// so in a rundown, which a kernel session with file-name events emits when it stops. This class
/// starts a short helper session, stops it, and copies every name from the rundown into the shared
/// <see cref="FileTable"/>. File keys are kernel addresses, so they match across sessions.
/// </remarks>
internal static class FileRundown
{
    public const string SessionName = "SystemResourceViewer-Rundown";

    /// <returns>How many names the rundown reported.</returns>
    public static int Capture(FileTable files, TimeSpan timeout)
    {
        var count = 0;
        using var session = new TraceEventSession(SessionName) { StopOnDispose = true };
        session.EnableKernelProvider(
            KernelTraceEventParser.Keywords.DiskFileIO | KernelTraceEventParser.Keywords.FileIOInit);

        var kernel = session.Source.Kernel;
        kernel.FileIOFileRundown += e =>
        {
            files.SetName(e.FileKey, e.FileName);
            Interlocked.Increment(ref count);
        };
        kernel.FileIOName += e => files.SetName(e.FileKey, e.FileName);

        var consumer = new Thread(() => session.Source.Process()) { IsBackground = true, Name = "etw-rundown" };
        consumer.Start();

        // Give the session a moment to start, then stop it: stopping is what triggers the rundown.
        Thread.Sleep(500);
        session.Stop();
        consumer.Join(timeout);
        return count;
    }
}
