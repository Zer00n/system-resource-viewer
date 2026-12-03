namespace Srv.Core;

/// <summary>Which layer an I/O observation came from.</summary>
public enum IoLayer
{
    /// <summary>Physical disk I/O (ETW DiskIo). This is what makes the drive busy.</summary>
    Disk,

    /// <summary>Logical file read/write (ETW FileIo). Includes requests served from the file cache.</summary>
    File,
}

/// <summary>One observed I/O operation, already resolved to a process and a file path.</summary>
public readonly record struct IoSample(
    DateTime TimestampUtc,
    IoLayer Layer,
    int ProcessId,
    string ProcessName,
    string? FilePath,
    long ReadBytes,
    long WriteBytes)
{
    /// <summary>Full path of the process image, e.g. C:\Program Files\Mozilla Firefox\firefox.exe.</summary>
    public string? ProcessPath { get; init; }

    /// <summary>
    /// True when the kernel (System, pid 4) did this disk I/O and it was attributed back to the
    /// process that last used the file, e.g. a lazy-writer flush of data the process wrote earlier.
    /// </summary>
    public bool ViaKernel { get; init; }
}
