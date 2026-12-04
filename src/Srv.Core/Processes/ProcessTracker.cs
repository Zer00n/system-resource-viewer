namespace Srv.Core.Processes;

/// <summary>A kernel process start or stop as ETW reports it.</summary>
/// <param name="KernelImage">Full image path in kernel form (<c>\Device\HarddiskVolume3\…</c>), when the event carries it.</param>
public sealed record ProcessLifecycle(bool Start, DateTime TimeUtc, int ProcessId, int ParentProcessId, string? KernelImage, string? ImageName, string? CommandLine, int SessionId, int? ExitCode);

/// <summary>A process start or stop with its <see cref="ProcessKey"/> and its parent's, ready to store.</summary>
public sealed record TrackedProcessEvent(string Kind, DateTime TimeUtc, long ProcessKey, long? ParentKey, int ProcessId, int? ParentProcessId, string? Image, string? CommandLine, int? SessionId, int? ExitCode);

/// <summary>
/// Gives each process run its <see cref="ProcessKey"/> and links it to its parent's run. PIDs are
/// reused, so a parent PID only counts when that run started before the child; otherwise the parent
/// key is left empty rather than guessed. Thread-safe.
/// </summary>
public sealed class ProcessTracker(IReadOnlyDictionary<string, string> volumeDrives)
{
    private readonly object _gate = new();
    private readonly Dictionary<int, (long Key, DateTime StartUtc, string? Image)> _running = [];

    public int Running
    {
        get
        {
            lock (_gate)
            {
                return _running.Count;
            }
        }
    }

    /// <summary>A process found running when collection began (its start time from the system).</summary>
    public void Seed(int pid, DateTime startUtc, string? image)
    {
        lock (_gate)
        {
            if (!_running.TryGetValue(pid, out var known) || known.StartUtc < startUtc)
            {
                _running[pid] = (ProcessKey.Of(pid, startUtc), startUtc, image);
            }
        }
    }

    /// <summary>The key of the running process with this PID, or null.</summary>
    public long? KeyOf(int pid)
    {
        lock (_gate)
        {
            return _running.TryGetValue(pid, out var run) ? run.Key : null;
        }
    }

    /// <summary>Turns a start or stop into an event to store; null for a stop of a process whose start is unknown.</summary>
    public TrackedProcessEvent? On(ProcessLifecycle e)
    {
        lock (_gate)
        {
            if (e.Start)
            {
                var key = ProcessKey.Of(e.ProcessId, e.TimeUtc);
                // On some systems the kernel path field holds the bare file name too; only a path counts.
                var kernel = ToDosPath(e.KernelImage, volumeDrives);
                var image = (kernel?.Contains('\\') == true ? kernel : null) ?? PathFromCommandLine(e.CommandLine, e.ImageName) ?? kernel ?? e.ImageName;
                long? parentKey = _running.TryGetValue(e.ParentProcessId, out var parent) && parent.StartUtc <= e.TimeUtc ? parent.Key : null;
                _running[e.ProcessId] = (key, e.TimeUtc, image);
                return new TrackedProcessEvent("start", e.TimeUtc, key, parentKey, e.ProcessId, e.ParentProcessId, image, e.CommandLine, e.SessionId, null);
            }

            if (!_running.Remove(e.ProcessId, out var run))
            {
                return null;
            }

            return new TrackedProcessEvent("stop", e.TimeUtc, run.Key, null, e.ProcessId, null, run.Image ?? ToDosPath(e.KernelImage, volumeDrives) ?? e.ImageName, null, e.SessionId, e.ExitCode);
        }
    }

    /// <summary>
    /// The program path at the start of a command line, when it is a full drive path whose file name is
    /// <paramref name="imageName"/>. The classic kernel provider gives only the file name; Windows writes
    /// the full path first in most command lines, and the name check keeps a spoofed first word out.
    /// </summary>
    public static string? PathFromCommandLine(string? commandLine, string? imageName)
    {
        if (string.IsNullOrWhiteSpace(commandLine) || string.IsNullOrEmpty(imageName))
        {
            return null;
        }

        var text = commandLine.TrimStart();
        string first;
        if (text.StartsWith('"'))
        {
            var close = text.IndexOf('"', 1);
            if (close < 0)
            {
                return null;
            }

            first = text[1..close];
        }
        else
        {
            var space = text.IndexOf(' ');
            first = space < 0 ? text : text[..space];
        }

        if (first.Length < 4 || first[1] != ':' || first[2] != '\\' || !char.IsAsciiLetter(first[0]))
        {
            return null;
        }

        var name = first[(first.LastIndexOf('\\') + 1)..];
        return name.Equals(imageName, StringComparison.OrdinalIgnoreCase) ? first : null;
    }

    /// <summary><c>\Device\HarddiskVolume3\Windows\x.exe</c> → <c>C:\Windows\x.exe</c> with the volume map; other forms unchanged; null stays null.</summary>
    public static string? ToDosPath(string? kernelPath, IReadOnlyDictionary<string, string> volumeDrives)
    {
        if (string.IsNullOrEmpty(kernelPath))
        {
            return null;
        }

        const string Device = @"\Device\";
        if (kernelPath.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            return kernelPath[4..];
        }

        if (!kernelPath.StartsWith(Device, StringComparison.OrdinalIgnoreCase))
        {
            return kernelPath;
        }

        var end = kernelPath.IndexOf('\\', Device.Length);
        var volume = end < 0 ? kernelPath[Device.Length..] : kernelPath[Device.Length..end];
        return volumeDrives.TryGetValue(volume, out var drive)
            ? drive.TrimEnd('\\') + (end < 0 ? "\\" : kernelPath[end..])
            : kernelPath;
    }
}
