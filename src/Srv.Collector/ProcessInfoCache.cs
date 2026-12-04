using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Srv.Core;

namespace Srv.Collector;

/// <summary>
/// pid -> <see cref="ProcessRef"/> (image name and full image path).
/// </summary>
/// <remarks>
/// Filled when a process starts (kernel ProcessStart, Sysmon event 1) and, for processes that were
/// already running, on first sight via QueryFullProcessImageName. A pid is dropped when its process
/// exits, so a reused pid is looked up again.
/// </remarks>
internal sealed partial class ProcessInfoCache
{
    private const uint ProcessQueryLimitedInformation = 0x1000;

    // Kernel-owned processes that have no executable image.
    private static readonly HashSet<string> PseudoProcesses =
        new(StringComparer.OrdinalIgnoreCase) { "System", "Idle", "Registry", "Secure System", "Memory Compression" };

    private readonly ConcurrentDictionary<int, ProcessRef> _byPid = new();

    /// <summary>Called on process start. Resolves the full path while the process is surely alive.</summary>
    public void OnStart(int pid, string? imageFileName)
    {
        if (pid <= 4)
        {
            return;
        }

        var path = QueryPath(pid);
        var name = path is not null ? Path.GetFileName(path) : Normalize(imageFileName);
        _byPid[pid] = new ProcessRef(pid, name, path);
    }

    /// <summary>Sysmon event 1 carries the full image path even for processes that exit quickly.</summary>
    public void OnSysmonStart(int pid, string imagePath)
    {
        if (pid > 4 && imagePath.Length > 0)
        {
            _byPid[pid] = new ProcessRef(pid, Path.GetFileName(imagePath), imagePath);
        }
    }

    public void OnStop(int pid) => _byPid.TryRemove(pid, out _);

    public int Count => _byPid.Count;

    /// <summary>Forgets processes that are no longer running (a missed stop event would otherwise keep them forever).</summary>
    public void Prune(IReadOnlySet<int> alive)
    {
        foreach (var pid in _byPid.Keys)
        {
            if (!alive.Contains(pid))
            {
                _byPid.TryRemove(pid, out _);
            }
        }
    }

    /// <param name="fromEvent">Image name TraceEvent attached to the event, used if nothing better is known.</param>
    public ProcessRef Get(int pid, string? fromEvent)
    {
        if (pid <= 0)
        {
            return new ProcessRef(pid, pid == 0 ? "Idle" : "[unattributed]", null);
        }

        if (pid == 4)
        {
            return new ProcessRef(4, "System", null);
        }

        if (_byPid.TryGetValue(pid, out var known))
        {
            return known;
        }

        var path = QueryPath(pid);
        var name = path is not null ? Path.GetFileName(path) : Normalize(fromEvent);
        var created = new ProcessRef(pid, name, path);

        // Only cache what was actually resolved; an exited process may come back under a reused pid.
        if (path is not null || name.Length > 0)
        {
            _byPid[pid] = created;
        }

        return created;
    }

    private static string Normalize(string? imageName)
    {
        if (string.IsNullOrEmpty(imageName))
        {
            return string.Empty;
        }

        return imageName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || PseudoProcesses.Contains(imageName)
            ? imageName
            : imageName + ".exe";
    }

    private static string? QueryPath(int pid)
    {
        using var handle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
        if (handle.IsInvalid)
        {
            return null;
        }

        const int Capacity = 32768;
        var buffer = new char[Capacity];
        var size = (uint)Capacity;
        unsafe
        {
            fixed (char* p = buffer)
            {
                return QueryFullProcessImageNameW(handle, 0, p, ref size) ? new string(p, 0, (int)size) : null;
            }
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial SafeProcessHandle OpenProcess(
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageNameW(
        SafeProcessHandle process,
        uint flags,
        char* exeName,
        ref uint size);
}
