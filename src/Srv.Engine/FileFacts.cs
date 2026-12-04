using System.Collections.Concurrent;
using System.Security.Cryptography;
using Srv.Core.Pe;
using Srv.Storage.Events;

namespace Srv.Engine;

/// <summary>
/// SHA-256 and the version resource's original file name of program files, computed on one
/// low-priority background thread and cached by (path, size, modified time), so a program that
/// starts a thousand times is read once. Results are handed to <c>found</c> as they are ready.
/// </summary>
/// <remarks>Signatures use the native check (<see cref="Authenticode"/>), catalogs included.</remarks>
internal sealed class FileFacts : IDisposable
{
    private const long MaxBytes = 512L * 1024 * 1024;
    private readonly ConcurrentDictionary<(string Path, long Size, DateTime Modified), FileFactRow> _known = new();
    private readonly BlockingCollection<string> _queue = new(new ConcurrentQueue<string>(), 10_000);
    private readonly ConcurrentDictionary<string, byte> _queued = new(StringComparer.OrdinalIgnoreCase);
    private readonly Action<FileFactRow> _found;
    private readonly Thread _worker;

    public FileFacts(Action<FileFactRow> found)
    {
        _found = found;
        _worker = new Thread(Work) { IsBackground = true, Priority = ThreadPriority.Lowest, Name = "srv-file-facts" };
        _worker.Start();
    }

    /// <summary>The facts when already known for the file as it is now; otherwise queues it and returns null.</summary>
    public FileFactRow? Get(string? path)
    {
        if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path))
        {
            return null;
        }

        if (Stat(path) is { } key && _known.TryGetValue(key, out var facts))
        {
            return facts;
        }

        if (Volatile.Read(ref _disposed) || !_queued.TryAdd(path, 0))
        {
            return null;
        }

        try
        {
            if (!_queue.TryAdd(path))
            {
                _queued.TryRemove(path, out _);
            }
        }
        catch (Exception e) when (e is InvalidOperationException or ObjectDisposedException)
        {
            // Stopping: ETW can still deliver a process start or two after this was disposed.
            _queued.TryRemove(path, out _);
        }

        return null;
    }

    private static (string, long, DateTime)? Stat(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? (path.ToUpperInvariant(), info.Length, info.LastWriteTimeUtc) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    private void Work()
    {
        foreach (var path in _queue.GetConsumingEnumerable())
        {
            _queued.TryRemove(path, out _);
            if (Stat(path) is not { } key || _known.ContainsKey(key))
            {
                continue;
            }

            string? sha = null, original = null;
            SignatureInfo? sig = null;
            try
            {
                if (key.Item2 <= MaxBytes)
                {
                    using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
                    sha = Convert.ToHexStringLower(SHA256.HashData(f));
                }

                original = PeReader.TryRead(path)?.Version?.OriginalFilename;
                if (OperatingSystem.IsWindows())
                {
                    sig = Authenticode.Verify(path);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Locked or gone: try again the next time the program starts.
                continue;
            }

            var row = new FileFactRow(DateTime.UtcNow, path, key.Item2, key.Item3, sha, original, sig?.Signer, sig?.Status);
            if (_known.Count > 20_000)
            {
                _known.Clear();
            }

            _known[key] = row;
            _found(row);
        }
    }

    private bool _disposed;

    public void Dispose()
    {
        Volatile.Write(ref _disposed, true);
        _queue.CompleteAdding();
        _worker.Join(TimeSpan.FromSeconds(5));
        _queue.Dispose();
    }
}
