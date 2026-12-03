namespace Srv.Core;

/// <summary>
/// Collapses a full file path into a directory "bucket" so that thousands of files
/// under one folder are reported as one line.
/// </summary>
/// <remarks>
/// Rules, in order:
/// <list type="number">
/// <item>Empty or null path becomes <see cref="UnknownBucket"/>.</item>
/// <item>NTFS metadata files (<c>$Mft</c>, <c>$LogFile</c>, <c>$Extend\...</c>) become <see cref="NtfsMetadataBucket"/>.</item>
/// <item><c>X:\Users\&lt;name&gt;</c> is replaced by <c>%USERPROFILE%</c> so reports do not leak the account name.</item>
/// <item>The result keeps at most <see cref="Depth"/> directory levels below the anchor
/// (drive root or <c>%USERPROFILE%</c>); the file name itself is dropped.</item>
/// </list>
/// </remarks>
public sealed class PathBucketer
{
    public const string UnknownBucket = "[unknown file]";
    public const string NtfsMetadataBucket = "[NTFS metadata]";
    public const string UserProfileToken = "%USERPROFILE%";

    private readonly IReadOnlyDictionary<string, string> _volumes;

    /// <param name="depth">Directory levels kept below the anchor.</param>
    /// <param name="volumeDrives">
    /// Device name to drive letter, e.g. <c>HarddiskVolume3</c> to <c>C:</c>, so kernel device paths
    /// such as <c>\Device\HarddiskVolume3\Windows</c> read as <c>C:\Windows</c>.
    /// </param>
    public PathBucketer(int depth = 3, IReadOnlyDictionary<string, string>? volumeDrives = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(depth, 1);
        Depth = depth;
        _volumes = volumeDrives is null
            ? new Dictionary<string, string>()
            : new Dictionary<string, string>(volumeDrives, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Maximum number of directory levels kept below the anchor.</summary>
    public int Depth { get; }

    public string Bucket(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return UnknownBucket;
        }

        var parts = path.Replace('/', '\\')
            .Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return UnknownBucket;
        }

        if (parts.Length >= 2
            && parts[0].Equals("Device", StringComparison.OrdinalIgnoreCase)
            && _volumes.TryGetValue(parts[1], out var drive))
        {
            // \Device\HarddiskVolume3\Windows\x -> C:\Windows\x. A bare volume (raw access, e.g. defrag) ends in a separator.
            parts = parts.Length == 2 ? [drive, string.Empty] : [drive, .. parts[2..]];
        }

        // Index of the first component after the anchor, and the anchor text itself.
        string anchor;
        int start;
        if (parts.Length >= 3
            && IsDrive(parts[0])
            && parts[1].Equals("Users", StringComparison.OrdinalIgnoreCase))
        {
            anchor = UserProfileToken;
            start = 3;
        }
        else if (IsDrive(parts[0]))
        {
            anchor = parts[0].ToUpperInvariant();
            start = 1;
        }
        else if (parts.Length >= 2 && parts[0].Equals("Device", StringComparison.OrdinalIgnoreCase))
        {
            // Device paths such as \Device\HarddiskVolume3\... that were not mapped to a drive letter.
            anchor = "\\Device\\" + parts[1];
            start = 2;
        }
        else
        {
            anchor = "\\" + parts[0];
            start = 1;
        }

        if (start < parts.Length && parts[start].StartsWith('$') && anchor != UserProfileToken)
        {
            return NtfsMetadataBucket;
        }

        // Directory components only: drop the last part (the file name).
        var dirEnd = parts.Length - 1;
        var take = Math.Min(Depth, Math.Max(0, dirEnd - start));
        if (take == 0)
        {
            return anchor + "\\";
        }

        return anchor + "\\" + string.Join('\\', parts, start, take);
    }

    private static bool IsDrive(string part) =>
        part.Length == 2 && part[1] == ':' && char.IsAsciiLetter(part[0]);
}
