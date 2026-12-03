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
    long WriteBytes);
