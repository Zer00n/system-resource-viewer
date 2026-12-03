using Srv.Core;
using Srv.Storage;

namespace Srv.Web;

/// <summary>Reads what is installed or registered on this PC; implemented by the Windows collector.</summary>
public interface IInventorySource
{
    Task<InventorySnapshot> ReadAsync(CancellationToken ct);
}

/// <summary>What the page shows about the last scan.</summary>
public sealed record InventoryStatus(bool Available, bool Scanning, DateTime? LastScanUtc, int? LastChanges, string? LastError);

/// <summary>Runs one scan at a time: read the system, compare with the stored state, log the changes.</summary>
public sealed class InventoryScanner(InventoryStore store, IInventorySource? source)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private volatile bool _scanning;
    private DateTime? _lastScanUtc;
    private int? _lastChanges;
    private string? _lastError;

    public InventoryStore Store => store;

    public InventoryStatus Status => new(source is not null, _scanning, _lastScanUtc, _lastChanges, _lastError);

    /// <summary>Scans now; returns null when a scan is already running or there is no source.</summary>
    public async Task<InventoryScanResult?> ScanAsync(CancellationToken ct)
    {
        if (source is null || !await _gate.WaitAsync(0, ct))
        {
            return null;
        }

        _scanning = true;
        try
        {
            var snapshot = await source.ReadAsync(ct);
            var result = store.Record(snapshot);
            _lastScanUtc = result.TimeUtc;
            _lastChanges = result.Changes.Count;
            _lastError = null;
            if (result.Changes.Count > 0)
            {
                Console.WriteLine($"System changes: {result.Changes.Count} (added {result.Changes.Count(c => c.Change == InventoryDiff.Added)}, removed {result.Changes.Count(c => c.Change == InventoryDiff.Removed)})");
            }

            return result;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException or InvalidOperationException)
        {
            _lastError = "检查系统变化失败：" + e.Message;
            Console.Error.WriteLine(_lastError);
            return null;
        }
        finally
        {
            _scanning = false;
            _gate.Release();
        }
    }

    /// <summary>Scans now and then every <paramref name="every"/> until cancelled.</summary>
    public async Task RunPeriodicAsync(TimeSpan every, CancellationToken ct)
    {
        try
        {
            await ScanAsync(ct);
            using var timer = new PeriodicTimer(every);
            while (await timer.WaitForNextTickAsync(ct))
            {
                await ScanAsync(ct);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
