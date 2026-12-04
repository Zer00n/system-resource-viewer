using Srv.Storage;

namespace Srv.Web;

/// <summary>Reads a program file's signature and version info; implemented by the Windows collector.</summary>
public interface IProgramInspector
{
    /// <summary>Facts for each path. A path left out of the result could not be read.</summary>
    Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct);
}

/// <summary>What the page shows about the profiler.</summary>
public sealed record ProfilerStatus(bool CanInspect, DateTime? LastRunUtc, int Programs, DateTime CreatedUtc, DateTime LearningUntilUtc, string? LastError);

/// <summary>
/// Keeps <see cref="ProgramStore"/> up to date: every run records the programs that appear in the daily
/// databases since the last run, then inspects the ones not inspected yet.
/// </summary>
public sealed class ProgramProfiler(AwayReportBuilder reports, ProgramStore store, IProgramInspector? inspector, AppSettingsStore settings, Func<DateTime>? clock = null)
{
    private const string Watermark = "seen_until";
    private const int Batch = 40;
    private const int MaxPerRun = 400;

    private readonly Func<DateTime> _clock = clock ?? (() => DateTime.UtcNow);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private DateTime? _lastRun;
    private string? _lastError;

    public ProgramStore Store => store;

    public DateTime LearningUntilUtc => store.CreatedUtc.AddHours(settings.Load().Alerts.LearningHours);

    public ProfilerStatus Status => new(inspector is not null, _lastRun, store.Count(), store.CreatedUtc, LearningUntilUtc, _lastError);

    /// <summary>One pass. Returns the programs that were new to the store.</summary>
    public async Task<IReadOnlyList<ProgramProfile>> RunOnceAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var now = _clock();
            var from = store.GetMeta(Watermark) is { } w ? ProgramStore.Parse(w).AddMinutes(-2) : now.AddDays(-32);
            var seen = reports.ProgramsSeen(from, now.AddSeconds(1));
            var added = store.Observe(seen, LearningUntilUtc);
            store.SetMeta(Watermark, ProgramStore.Iso(now));

            if (inspector is not null)
            {
                for (var done = 0; done < MaxPerRun; done += Batch)
                {
                    var paths = store.Uninspected(Batch);
                    if (paths.Count == 0)
                    {
                        break;
                    }

                    var facts = await inspector.InspectAsync(paths, ct);
                    var found = facts.Select(f => f.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);

                    // Unreadable files (gone, access denied) are stored as unknown so they are not retried forever.
                    store.SaveFacts(facts.Concat(paths.Where(p => !found.Contains(p))
                        .Select(p => new ProgramFacts(p, SignatureStatus.Unknown, null, null, null, null, null))));
                }
            }

            _lastRun = now;
            _lastError = null;
            return added;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException or InvalidOperationException)
        {
            _lastError = "整理程序画像失败：" + e.Message;
            Console.Error.WriteLine(_lastError);
            return [];
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task RunPeriodicAsync(TimeSpan every, CancellationToken ct)
    {
        try
        {
            await RunOnceAsync(ct);
            using var timer = new PeriodicTimer(every);
            while (await timer.WaitForNextTickAsync(ct))
            {
                await RunOnceAsync(ct);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>Short words for a signature status.</summary>
    public static string SignatureText(string? status, string? signer) => status switch
    {
        SignatureStatus.Valid => signer is null ? "已签名" : $"已签名（{signer}）",
        SignatureStatus.Unsigned => "未签名",
        SignatureStatus.Invalid => "签名无效（文件在签名后被改动）",
        SignatureStatus.Untrusted => signer is null ? "签名不受信任" : $"签名不受信任（{signer}）",
        SignatureStatus.Unknown => "无法检查签名",
        _ => "尚未检查",
    };
}
