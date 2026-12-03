using System.Diagnostics.Eventing.Reader;
using Srv.Core;

namespace Srv.Collector;

/// <summary>Subscribes to the Sysmon event log and feeds a <see cref="SysmonWindow"/>.</summary>
internal sealed class SysmonWatcher(string channel, SysmonWindow window, ProcessInfoCache processes) : IDisposable
{
    public const string DefaultChannel = "Microsoft-Windows-Sysmon/Operational";

    // Process start, network connect, process exit, file create, DNS query, file delete.
    private const string Query =
        "*[System[(EventID=1 or EventID=3 or EventID=5 or EventID=11 or EventID=22 or EventID=23 or EventID=26)]]";

    private EventLogWatcher? _watcher;

    /// <summary>Why Sysmon is unavailable, or null when it is ready.</summary>
    public static string? Probe(string channel)
    {
        try
        {
            using var config = new EventLogConfiguration(channel);
            return config.IsEnabled ? null : $"event log '{channel}' exists but is disabled";
        }
        catch (EventLogNotFoundException)
        {
            return $"event log '{channel}' not found (Sysmon not enabled?)";
        }
        catch (UnauthorizedAccessException)
        {
            return $"no permission to read '{channel}' (run as administrator)";
        }
    }

    public void Start()
    {
        var query = new EventLogQuery(channel, PathType.LogName, Query);
        _watcher = new EventLogWatcher(query);
        _watcher.EventRecordWritten += OnRecord;
        _watcher.Enabled = true;
    }

    private void OnRecord(object? sender, EventRecordWrittenEventArgs e)
    {
        using var record = e.EventRecord;
        if (record is null)
        {
            return;
        }

        var parsed = SysmonEventParser.Parse(record.ToXml());
        if (parsed is null)
        {
            return;
        }

        if (parsed.AsProcessStart() is { } start)
        {
            processes.OnSysmonStart(start.ProcessId, start.Image);
            window.AddProcessStart(start);
        }
        else if (parsed.AsConnection() is { } connection)
        {
            window.AddConnection(connection);
        }
        else if (parsed.AsDnsQuery() is { } query)
        {
            window.AddDnsQuery(query);
        }
        else
        {
            window.Count(parsed.EventId);
        }
    }

    public void Dispose()
    {
        if (_watcher is not null)
        {
            _watcher.Enabled = false;
            _watcher.EventRecordWritten -= OnRecord;
            _watcher.Dispose();
        }
    }
}
