using System.Collections.Concurrent;

namespace Srv.Core;

/// <summary>A process as shown in reports: pid, image name and full image path.</summary>
public sealed record ProcessRef(int ProcessId, string Name, string? Path)
{
    /// <summary>
    /// Idle (0), System (4) and events with no process (-1). Disk I/O issued by the kernel on behalf
    /// of someone else (lazy writer, paging) lands on these.
    /// </summary>
    public bool IsKernel => ProcessId <= 0 || ProcessId == 4;
}

/// <summary>
/// Remembers, per kernel file key, the file's name and the last user process that read or wrote it.
/// </summary>
/// <remarks>
/// ETW only reports a file's name when the file is opened, or during a rundown. Files opened before
/// the session started therefore need the names gathered by a rundown; see the collector.
/// <para>
/// Memory is bounded with two generations: <see cref="Rotate"/> drops the older one. Lookups check
/// both, so an entry survives at least one full rotation period after it was last written.
/// Entries are deliberately not removed when a file is closed, because the lazy writer often
/// flushes a file to disk after its last handle is gone.
/// </para>
/// </remarks>
public sealed class FileTable
{
    private readonly object _rotateGate = new();
    private ConcurrentDictionary<ulong, string> _names = new();
    private ConcurrentDictionary<ulong, string> _oldNames = new();
    private ConcurrentDictionary<ulong, ProcessRef> _accessors = new();
    private ConcurrentDictionary<ulong, ProcessRef> _oldAccessors = new();

    public int NameCount => _names.Count + _oldNames.Count;

    public void SetName(ulong fileKey, string? name)
    {
        if (fileKey != 0 && !string.IsNullOrEmpty(name))
        {
            _names[fileKey] = name;
        }
    }

    public string? GetName(ulong fileKey)
    {
        if (fileKey == 0)
        {
            return null;
        }

        if (_names.TryGetValue(fileKey, out var n))
        {
            return n;
        }

        if (_oldNames.TryGetValue(fileKey, out n))
        {
            // Promote, so a file in steady use survives rotations.
            _names[fileKey] = n;
            return n;
        }

        return null;
    }

    public void RecordAccess(ulong fileKey, ProcessRef process)
    {
        if (fileKey != 0 && !process.IsKernel)
        {
            _accessors[fileKey] = process;
        }
    }

    public ProcessRef? GetAccessor(ulong fileKey)
    {
        if (fileKey == 0)
        {
            return null;
        }

        if (_accessors.TryGetValue(fileKey, out var p))
        {
            return p;
        }

        return _oldAccessors.TryGetValue(fileKey, out p) ? p : null;
    }

    /// <summary>Forgets the older generation only (memory relief between rotations).</summary>
    public void DropOld()
    {
        lock (_rotateGate)
        {
            _oldNames = new ConcurrentDictionary<ulong, string>();
            _oldAccessors = new ConcurrentDictionary<ulong, ProcessRef>();
        }
    }

    /// <summary>Drops the older generation and starts a new one.</summary>
    public void Rotate()
    {
        lock (_rotateGate)
        {
            _oldNames = _names;
            _names = new ConcurrentDictionary<ulong, string>();
            _oldAccessors = _accessors;
            _accessors = new ConcurrentDictionary<ulong, ProcessRef>();
        }
    }
}

/// <summary>
/// Turns raw ETW fields into <see cref="IoSample"/>s: fills in missing file names from the
/// <see cref="FileTable"/>, and moves disk I/O that the kernel issued for a file back to the
/// process that last used that file.
/// </summary>
public sealed class IoResolver(FileTable files)
{
    public IoSample Disk(DateTime timestampUtc, ProcessRef process, ulong fileKey, string? eventFileName, long read, long write)
    {
        var path = Name(fileKey, eventFileName);
        var viaKernel = false;
        if (process.IsKernel && files.GetAccessor(fileKey) is { } owner)
        {
            process = owner;
            viaKernel = true;
        }

        return new IoSample(timestampUtc, IoLayer.Disk, process.ProcessId, process.Name, path, read, write)
        {
            ProcessPath = process.Path,
            ViaKernel = viaKernel,
        };
    }

    /// <summary>
    /// Resolves a logical file read or write. Returns null for kernel I/O on a file a user process
    /// already used: that is the lazy writer or read-ahead moving the same bytes the process's own
    /// event already counted, and the physical side of it is in the disk layer.
    /// </summary>
    public IoSample? File(DateTime timestampUtc, ProcessRef process, ulong fileKey, string? eventFileName, long read, long write)
    {
        var path = Name(fileKey, eventFileName);
        if (process.IsKernel && files.GetAccessor(fileKey) is not null)
        {
            return null;
        }

        files.RecordAccess(fileKey, process);
        return new IoSample(timestampUtc, IoLayer.File, process.ProcessId, process.Name, path, read, write)
        {
            ProcessPath = process.Path,
        };
    }

    private string? Name(ulong fileKey, string? eventFileName)
    {
        if (!string.IsNullOrEmpty(eventFileName))
        {
            files.SetName(fileKey, eventFileName);
            return eventFileName;
        }

        return files.GetName(fileKey);
    }
}
