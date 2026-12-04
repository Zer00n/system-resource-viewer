using System.Globalization;
using Srv.Core;
using Srv.Storage;

namespace Srv.Web;

/// <summary>Shows a Windows notification; implemented by the Windows app (tray icon).</summary>
public interface INotifier
{
    bool Available { get; }

    void Show(string title, string text);
}

/// <summary>Alert kinds, as stored in the alert log.</summary>
public static class AlertKind
{
    public const string AwayWrite = "away-write";
    public const string AwayNet = "away-net";
    public const string NewProgram = "new-program";
    public const string SystemChange = "system-change";
    public const string Test = "test";
}

/// <summary>
/// Checks the alert rules in <see cref="AlertSettings"/> against the stored data and raises each alert
/// once: a Windows notification (up to <see cref="AlertSettings.MaxPerHour"/>) and a line in the alert log.
/// </summary>
public sealed class AlertMonitor(
    AwayReportBuilder reports,
    ProgramStore programs,
    InventoryStore inventory,
    AppSettingsStore settings,
    INotifier? notifier,
    Func<DateTime>? clock = null)
{
    private const string InventoryWatermark = "inventory_alerted_until";
    private const long Mb = 1024 * 1024;
    private readonly Func<DateTime> _clock = clock ?? (() => DateTime.UtcNow);
    private readonly SemaphoreSlim _gate = new(1, 1);

    public bool CanNotify => notifier?.Available == true;

    /// <summary>Evaluates every rule once. Returns the alerts raised.</summary>
    public async Task<IReadOnlyList<AlertRecord>> CheckAsync()
    {
        await _gate.WaitAsync();
        try
        {
            var s = settings.Load().Alerts;
            var now = _clock();
            var raised = new List<AlertRecord>();
            if (!s.Enabled)
            {
                // Do not replay old system changes when alerts are turned back on.
                programs.SetMeta(InventoryWatermark, ProgramStore.Iso(now));
                return raised;
            }

            Away(s, now, raised);
            NewPrograms(s, now, raised);
            SystemChanges(s, now, raised);
            return raised;
        }
        finally
        {
            _gate.Release();
        }
    }

    private void Away(AlertSettings s, DateTime now, List<AlertRecord> raised)
    {
        var activity = reports.Activity(now.AddHours(-12), now.AddMinutes(1));
        if (activity.Count == 0)
        {
            return;
        }

        var last = activity[^1];
        if (now - last.EndUtc > TimeSpan.FromMinutes(2) || last.IdleSeconds is not { } idle || idle < s.AwayMinutes * 60)
        {
            return; // not collecting right now, or the user is here
        }

        var start = last.EndUtc - TimeSpan.FromSeconds(idle);
        var period = activity.Where(w => w.EndUtc > start).ToList();
        var key = start.ToString("yyyy-MM-ddTHH:mmZ", CultureInfo.InvariantCulture);
        var minutes = Math.Max(1, (int)Math.Round((last.EndUtc - start).TotalMinutes));

        var written = period.Sum(w => w.DiskWriteBytes);
        if (written >= s.AwayWriteMb * Mb && !programs.HasAlert(AlertKind.AwayWrite, key))
        {
            var top = reports.Summarize(start, last.EndUtc, 3).DiskPrograms
                .Where(p => p.WriteBytes > 0)
                .Select(p => $"{p.ProcessName} {ByteFormat.Human(p.WriteBytes)}");
            raised.Add(Raise(s, AlertKind.AwayWrite, key,
                $"离开期间写盘 {ByteFormat.Human(written)}",
                $"离开 {minutes} 分钟，硬盘写入 {ByteFormat.Human(written)}，超过 {s.AwayWriteMb} MB。写得最多：{string.Join("、", top)}。"));
        }

        var traffic = period.Sum(w => w.NetSentBytes + w.NetRecvBytes);
        if (traffic >= s.AwayNetMb * Mb && !programs.HasAlert(AlertKind.AwayNet, key))
        {
            var top = reports.Resources(start, last.EndUtc, 3, "net").Programs
                .Select(p => $"{p.ProcessName} {ByteFormat.Human(p.NetSentBytes + p.NetRecvBytes)}");
            raised.Add(Raise(s, AlertKind.AwayNet, key,
                $"离开期间联网 {ByteFormat.Human(traffic)}",
                $"离开 {minutes} 分钟，网络收发 {ByteFormat.Human(traffic)}（发送 {ByteFormat.Human(period.Sum(w => w.NetSentBytes))}），超过 {s.AwayNetMb} MB。最多：{string.Join("、", top)}。"));
        }
    }

    private void NewPrograms(AlertSettings s, DateTime now, List<AlertRecord> raised)
    {
        foreach (var p in programs.PendingNew())
        {
            // Wait a little for the signature check, so the notification can say whether it is signed.
            if (p.InspectedUtc is null && now - p.FirstSeenUtc < TimeSpan.FromMinutes(5))
            {
                continue;
            }

            programs.SetAlerted(p.Path);
            if (!s.NewPrograms || p.Mark == ProgramMark.Known || (s.NewProgramsUnsignedOnly && p.Signature == SignatureStatus.Valid))
            {
                continue;
            }

            // Found late (the profiler was not running): log it without a popup.
            var quiet = now - p.FirstSeenUtc > TimeSpan.FromDays(1);
            var facts = string.Join(" · ", new[] { ProgramProfiler.SignatureText(p.Signature, p.Signer), p.Company, p.Description }
                .Where(x => !string.IsNullOrWhiteSpace(x)));
            var record = Raise(s, AlertKind.NewProgram, p.Path, $"新程序：{p.Name}", $"{LlmPrompt.Mask(p.Path)}\n{facts}", popup: !quiet);
            raised.Add(record);
        }
    }

    private void SystemChanges(AlertSettings s, DateTime now, List<AlertRecord> raised)
    {
        var since = programs.GetMeta(InventoryWatermark) is { } w ? ProgramStore.Parse(w) : now;
        programs.SetMeta(InventoryWatermark, ProgramStore.Iso(now));
        if (!s.SystemChanges)
        {
            return;
        }

        var added = inventory.Changes(since, now.AddSeconds(1))
            .Where(c => c.Change == InventoryDiff.Added
                || (c.Change == InventoryDiff.Changed && c.Item.Kind is InventoryKind.Startup or InventoryKind.Service && c.OldPath != c.Item.Path))
            .ToList();
        if (added.Count == 0)
        {
            return;
        }

        var counts = added.GroupBy(c => c.Item.Kind)
            .OrderBy(g => InventoryKind.All.ToList().IndexOf(g.Key))
            .Select(g => $"{g.Count()} 个{LlmPrompt.KindName(g.Key)}");
        var names = added.Take(5).Select(c => $"{(c.Change == InventoryDiff.Added ? "新增" : "路径变更")}{LlmPrompt.KindName(c.Item.Kind)}：{c.Item.Name}");
        var more = added.Count > 5 ? $"\n等 {added.Count} 项" : string.Empty;
        raised.Add(Raise(s, AlertKind.SystemChange, ProgramStore.Iso(added[^1].TimeUtc),
            $"系统新增了 {string.Join("、", counts)}",
            string.Join("\n", names) + more));
    }

    /// <summary>Sends a test notification (not rate limited).</summary>
    public AlertRecord Test()
    {
        const string title = "系统资源查看器：测试提醒";
        const string body = "看到这条通知，说明提醒功能工作正常。";
        var shown = TryShow(title, body);
        return programs.AddAlert(AlertKind.Test, ProgramStore.Iso(_clock()), title, body, shown);
    }

    private AlertRecord Raise(AlertSettings s, string kind, string key, string title, string body, bool popup = true)
    {
        var shown = popup
            && programs.NotifiedSince(_clock().AddHours(-1)) < s.MaxPerHour
            && TryShow(title, body);
        return programs.AddAlert(kind, key, title, body, shown);
    }

    private bool TryShow(string title, string body)
    {
        if (notifier is not { Available: true })
        {
            return false;
        }

        try
        {
            notifier.Show(title, body);
            return true;
        }
        catch (Exception e) when (e is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            Console.Error.WriteLine($"Notification failed: {e.Message}");
            return false;
        }
    }

    public async Task RunPeriodicAsync(TimeSpan every, CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(every);
            while (await timer.WaitForNextTickAsync(ct))
            {
                try
                {
                    await CheckAsync();
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException or InvalidOperationException)
                {
                    Console.Error.WriteLine($"Alert check failed: {e.Message}");
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
