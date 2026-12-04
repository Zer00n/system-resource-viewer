namespace Srv.Storage.Events;

/// <summary>A process start, stop or backfill. Strings are stored once per day file and referenced by ID.</summary>
/// <param name="Kind"><c>start</c>, <c>stop</c> or <c>running</c> (already running when collection began).</param>
/// <param name="Source"><c>etw</c>, <c>backfill</c> (enumerated) or <c>sysmon</c>.</param>
public sealed record ProcessEventRow(
    DateTime TimeUtc,
    string Kind,
    long ProcessKey,
    long? ParentKey,
    int ProcessId,
    int? ParentProcessId,
    string? Image,
    string? CommandLine,
    string? User,
    int? SessionId,
    string? Integrity,
    string? OriginalFileName,
    string? Sha256,
    string? Signer,
    string? SignStatus,
    string Source,
    int? ExitCode = null);

/// <summary>Connections of one program to one remote end in a 5-minute bucket.</summary>
public sealed record NetFlowRow(
    DateTime BucketUtc,
    string? Image,
    string RemoteAddress,
    int RemotePort,
    string Protocol,
    bool Outbound,
    int Connections,
    long BytesSent,
    long BytesReceived);

/// <summary>DNS lookups of one name by one program in a 1-hour bucket.</summary>
/// <param name="Answers">IP addresses in the answers, separated by ';'.</param>
public sealed record DnsRow(DateTime BucketUtc, string? Image, string Name, int Status, int Count, string? Answers = null);

/// <summary>A change seen by the targeted file and registry watchers.</summary>
public sealed record WatchEventRow(DateTime TimeUtc, string Area, string Operation, string Target, long? ProcessKey, string? Image, string? Detail);

/// <summary>One program's use of the machine in one minute (all its processes together).</summary>
public sealed record MinuteMetricRow(DateTime MinuteUtc, string Image, double CpuAvg, double CpuMax, long MemoryMax, long ReadBytes, long WriteBytes);

/// <summary>What a program file is: computed once per (path, size, modified time) in the background, stored when known.</summary>
public sealed record FileFactRow(DateTime TimeUtc, string Path, long Size, DateTime ModifiedUtc, string? Sha256, string? OriginalFileName, string? Signer, string? SignStatus);

/// <summary>Spacing of one program's new connections to one remote end within an hour (beaconing statistics).</summary>
public sealed record BeaconRow(DateTime HourUtc, string? Image, string RemoteAddress, int RemotePort, int Connections, double IntervalMeanSeconds, double IntervalStdDevSeconds);

/// <summary>
/// A program loaded a DLL from its own folder that has the name of a System32 DLL (a side-load
/// candidate). Recorded once per program and DLL per collector run.
/// </summary>
public sealed record ImageLoadRow(DateTime TimeUtc, long? ProcessKey, string Image, string Dll);

/// <summary>One frozen copy of the ring buffer. <paramref name="Frames"/> 2-second frames from <paramref name="FirstUtc"/> to <paramref name="LastUtc"/>.</summary>
public sealed record SnapshotRow(DateTime TakenUtc, string? Reason, DateTime? FirstUtc, DateTime? LastUtc, int Frames);
