using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Management;
using Srv.Core;
using Srv.Core.Sessions;
using Srv.Storage;

namespace Srv.Engine;

/// <summary>
/// Keeps <see cref="SessionStore"/> current: reads new boot / shutdown / sleep / sign-in events from the
/// System log, and when collection starts records what was already running (and, with Sysmon, what
/// started since the session began) so the time before collection is not a blank.
/// </summary>
internal sealed class SessionTracker(SessionStore store, string sysmonChannel)
{
    /// <summary>First read on a new data folder: this far back.</summary>
    private static readonly TimeSpan FirstRead = TimeSpan.FromDays(14);

    /// <summary>Reads new System-log events and stores them. Returns how many were new; a failure is reported, not thrown.</summary>
    public (int Added, string? Error) Poll()
    {
        try
        {
            var after = store.LastRecordId();
            var events = Read(after, after == 0 ? FirstRead : null);
            return (store.AddEvents(events, DateTime.UtcNow), null);
        }
        catch (Exception e) when (e is EventLogException or UnauthorizedAccessException or IOException or Microsoft.Data.Sqlite.SqliteException)
        {
            return (0, "读取开关机事件失败：" + e.Message);
        }
    }

    internal static List<PowerEvent> Read(long afterRecordId, TimeSpan? maxAge)
    {
        var events = new List<PowerEvent>();
        var query = new EventLogQuery("System", PathType.LogName, PowerEventParser.Query(afterRecordId, maxAge));
        using var reader = new EventLogReader(query);
        for (var record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
        {
            using (record)
            {
                if (PowerEventParser.Parse(record.ToXml()) is { } e)
                {
                    events.Add(e);
                }
            }
        }

        return events;
    }

    /// <summary>
    /// Records the processes running at <paramref name="startedUtc"/> (when collection began) that started
    /// before it, plus Sysmon's process starts since the current session began. Returns how many were new.
    /// </summary>
    public (int Added, string? Error, IReadOnlyList<BackfilledStart> Starts) Backfill(DateTime startedUtc)
    {
        var starts = new List<BackfilledStart>();
        string? error = null;
        try
        {
            starts.AddRange(Running(startedUtc));
        }
        catch (Exception e) when (e is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            error = "列出运行中的进程失败：" + e.Message;
        }

        var since = store.Read(startedUtc, startedUtc.AddSeconds(1)).Sessions.LastOrDefault()?.StartUtc;
        if (since is { } from && SysmonWatcher.Probe(sysmonChannel) is null)
        {
            try
            {
                starts.AddRange(SysmonStarts(from, startedUtc));
            }
            catch (Exception e) when (e is EventLogException or UnauthorizedAccessException)
            {
                error ??= "读取 Sysmon 历史事件失败：" + e.Message;
            }
        }

        try
        {
            return (store.AddBackfill(starts, DateTime.UtcNow), error, starts);
        }
        catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException)
        {
            return (0, error ?? "保存补录的进程失败：" + e.Message, starts);
        }
    }

    private static List<BackfilledStart> Running(DateTime beforeUtc)
    {
        var rows = new List<(int Pid, int Parent, string Name, string? Path, string? CommandLine, DateTime? Created)>();
        using (var searcher = new ManagementObjectSearcher("SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate FROM Win32_Process"))
        using (var results = searcher.Get())
        {
            foreach (var o in results.Cast<ManagementObject>())
            {
                using (o)
                {
                    var created = o["CreationDate"] is string cd && cd.Length > 0 ? (DateTime?)ManagementDateTimeConverter.ToDateTime(cd).ToUniversalTime() : null;
                    rows.Add((Convert.ToInt32(o["ProcessId"], CultureInfo.InvariantCulture), Convert.ToInt32(o["ParentProcessId"], CultureInfo.InvariantCulture),
                        o["Name"] as string ?? "?", o["ExecutablePath"] as string, o["CommandLine"] as string, created));
                }
            }
        }

        var paths = rows.ToDictionary(r => r.Pid, r => r.Path);
        return rows
            .Where(r => r.Created is { } c && c < beforeUtc && r.Pid > 4)
            .Select(r => new BackfilledStart(r.Created!.Value, r.Pid, r.Name, r.Path, r.CommandLine,
                paths.GetValueOrDefault(r.Parent), null, "running"))
            .ToList();
    }

    private IEnumerable<BackfilledStart> SysmonStarts(DateTime fromUtc, DateTime toUtc)
    {
        var from = fromUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        var to = toUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        var query = new EventLogQuery(sysmonChannel, PathType.LogName, $"*[System[EventID=1 and TimeCreated[@SystemTime >= '{from}' and @SystemTime < '{to}']]]");
        using var reader = new EventLogReader(query);
        for (var record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
        {
            using (record)
            {
                if (SysmonEventParser.Parse(record.ToXml())?.AsProcessStart() is { } s)
                {
                    yield return new BackfilledStart(s.TimestampUtc, s.ProcessId, Path.GetFileName(s.Image), s.Image, s.CommandLine, s.ParentImage, s.User, "sysmon");
                }
            }
        }
    }
}
