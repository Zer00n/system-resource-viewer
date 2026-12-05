using System.Text.Json;
using Srv.Core;

namespace Srv.Web;

/// <summary>Limits for this program's own footprint, and what to do when they are crossed.</summary>
public sealed record HealthSettings
{
    /// <summary>Clean up by itself when a limit is crossed. Off: only show it.</summary>
    public bool AutoCleanup { get; init; } = true;

    /// <summary>Committed memory of this program, in MB.</summary>
    public int MaxMemoryMb { get; init; } = 600;

    /// <summary>Entries in the file-name table (names of open files, needed to name disk I/O).</summary>
    public int MaxFileNames { get; init; } = 400_000;

    /// <summary>Size of the data folder, in MB. Oldest days go first; <see cref="MinRetainDays"/> are always kept.</summary>
    public int MaxDataDirMb { get; init; } = 4096;

    /// <summary>Days of databases never deleted by the size limit, counting today.</summary>
    public int MinRetainDays { get; init; } = 3;

    public string? Validate() =>
        MaxMemoryMb is < 100 or > 16384 ? "内存上限需要在 100 到 16384 MB 之间"
        : MaxFileNames is < 20_000 or > 10_000_000 ? "文件名缓存上限需要在 2 万到 1000 万条之间"
        : MaxDataDirMb is < 100 or > 1_000_000 ? "数据目录上限需要在 100 MB 到 1000 GB 之间"
        : MinRetainDays is < 1 or > 31 ? "至少保留的天数需要在 1 到 31 之间"
        : null;
}

/// <summary>When to show a Windows notification.</summary>
public sealed record AlertSettings
{
    public bool Enabled { get; init; } = true;

    /// <summary>Idle this long counts as away.</summary>
    public int AwayMinutes { get; init; } = 5;

    /// <summary>Disk writes during one away period, in MB.</summary>
    public int AwayWriteMb { get; init; } = 1024;

    /// <summary>Network traffic (sent + received) during one away period, in MB.</summary>
    public int AwayNetMb { get; init; } = 500;

    /// <summary>A program runs for the first time.</summary>
    public bool NewPrograms { get; init; } = true;

    /// <summary>Only new programs without a valid signature.</summary>
    public bool NewProgramsUnsignedOnly { get; init; }

    /// <summary>After the first start, programs seen during this many hours are the baseline, not "new".</summary>
    public int LearningHours { get; init; } = 24;

    /// <summary>New startup items, services, drivers, scheduled tasks and software.</summary>
    public bool SystemChanges { get; init; } = true;

    /// <summary>Notifications shown per hour at most; the rest are only logged on the page.</summary>
    public int MaxPerHour { get; init; } = 6;

    public string? Validate() =>
        AwayMinutes is < 1 or > 240 ? "离开判定需要在 1 到 240 分钟之间"
        : AwayWriteMb is < 1 or > 1_000_000 ? "离开期间写盘阈值需要在 1 MB 到 1000 GB 之间"
        : AwayNetMb is < 1 or > 1_000_000 ? "离开期间联网阈值需要在 1 MB 到 1000 GB 之间"
        : LearningHours is < 0 or > 720 ? "学习期需要在 0 到 720 小时之间"
        : MaxPerHour is < 1 or > 120 ? "每小时最多通知次数需要在 1 到 120 之间"
        : null;
}

/// <summary>What the MCP server (SystemResourceViewer mcp) hides from the agent (task book §8.1).</summary>
public sealed record McpSettings
{
    /// <summary>Mask passwords, tokens and Authorization headers in command lines and other text.</summary>
    public bool Redact { get; init; } = true;

    /// <summary>Replace the user name in paths (C:\Users\name) with a placeholder.</summary>
    public bool HideUserName { get; init; }
}

/// <summary>Settings edited on the page, kept in <c>&lt;data-dir&gt;\settings.json</c>.</summary>
public sealed record AppSettings
{
    public HealthSettings Health { get; init; } = new();

    public AlertSettings Alerts { get; init; } = new();

    public McpSettings Mcp { get; init; } = new();

    public string? Validate() => (Health ?? new()).Validate() ?? (Alerts ?? new()).Validate();
}

/// <summary>Reads and writes <see cref="AppSettings"/>. A missing or broken file gives the defaults.</summary>
public sealed class AppSettingsStore(string dataDir)
{
    public const string FileName = "settings.json";

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
    };

    private readonly object _gate = new();
    private AppSettings? _cached;

    private string FilePath => Path.Combine(DataLayout.UserDir(dataDir), FileName);

    public AppSettings Load()
    {
        lock (_gate)
        {
            if (_cached is not null)
            {
                return _cached;
            }

            try
            {
                if (File.Exists(FilePath))
                {
                    var s = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath), Json);
                    if (s is not null)
                    {
                        _cached = s with { Health = s.Health ?? new(), Alerts = s.Alerts ?? new(), Mcp = s.Mcp ?? new() };
                        return _cached;
                    }
                }
            }
            catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"settings.json could not be read, using defaults: {e.Message}");
            }

            _cached = new AppSettings();
            return _cached;
        }
    }

    public void Save(AppSettings settings)
    {
        lock (_gate)
        {
            Directory.CreateDirectory(dataDir);
            var tmp = FilePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(settings, Json));
            File.Move(tmp, FilePath, overwrite: true);
            _cached = settings;
        }
    }
}
