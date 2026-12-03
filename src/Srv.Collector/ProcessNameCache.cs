using System.Collections.Concurrent;
using System.Diagnostics;

namespace Srv.Collector;

/// <summary>
/// pid -> image name. Filled from kernel ProcessStart/DCStart events; falls back to
/// <see cref="Process.GetProcessById(int)"/> for processes that started before the session.
/// </summary>
internal sealed class ProcessNameCache
{
    // Kernel-owned processes that have no executable image.
    private static readonly HashSet<string> PseudoProcesses =
        new(StringComparer.OrdinalIgnoreCase) { "System", "Idle", "Registry", "Secure System", "Memory Compression" };

    private readonly ConcurrentDictionary<int, string> _names = new();

    public void Set(int pid, string? imageFileName)
    {
        if (pid > 0 && !string.IsNullOrEmpty(imageFileName))
        {
            _names[pid] = imageFileName;
        }
    }

    /// <param name="fromEvent">The name TraceEvent attached to the event, used when present (pseudo-processes Idle/System excepted).</param>
    public string Get(int pid, string? fromEvent)
    {
        if (pid <= 0)
        {
            return pid == 0 ? "Idle" : "[unattributed]";
        }

        if (pid == 4)
        {
            return "System";
        }

        if (!string.IsNullOrEmpty(fromEvent))
        {
            return fromEvent.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || PseudoProcesses.Contains(fromEvent)
                ? fromEvent
                : fromEvent + ".exe";
        }

        if (_names.TryGetValue(pid, out var cached))
        {
            return cached;
        }

        // Only cache successful lookups: an exited process may be looked up again under a reused pid.
        var name = LookUp(pid);
        if (name.Length > 0)
        {
            _names[pid] = name;
        }

        return name;
    }

    private static string LookUp(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName + ".exe";
        }
        catch (ArgumentException)
        {
            // Process already exited.
            return string.Empty;
        }
        catch (InvalidOperationException)
        {
            return string.Empty;
        }
    }
}
