using System.Globalization;

namespace Srv.Engine;

internal sealed record Options
{
    public int IntervalSeconds { get; init; } = 10;
    public int TopProcesses { get; init; } = 5;
    public int TopDirectories { get; init; } = 3;
    public int PathDepth { get; init; } = 3;
    public bool FileIo { get; init; } = true;
    public bool Sysmon { get; init; } = true;
    public string SysmonChannel { get; init; } = SysmonWatcher.DefaultChannel;
    public string? JsonlPath { get; init; }
    public int? DurationSeconds { get; init; }
    public int RundownMinutes { get; init; } = 5;
    public bool IncludeMonitors { get; init; }
    public string? DataDir { get; init; } = DefaultDataDir();
    public int RetainDays { get; init; } = 7;

    /// <summary>Days of <c>events-YYYY-MM-DD.db</c> files kept (task book: 14).</summary>
    public int EventRetainDays { get; init; } = Srv.Storage.Events.EventStore.DefaultRetainDays;
    public int AwayMinutes { get; init; } = 5;
    public int? WebPort { get; init; }

    /// <summary>Processes and folders kept per window in the database (the console shows fewer).</summary>
    public const int StoredProcesses = 10;
    public const int StoredDirectories = 3;

    /// <summary>True when the arguments are collector flags (old command lines without "collect").</summary>
    public static bool LooksLikeCollectFlags(string[] args) =>
        args.Any(a => a is "--interval" or "--top" or "--dirs" or "--depth" or "--no-fileio" or "--no-sysmon"
            or "--include-monitors" or "--sysmon-channel" or "--jsonl" or "--retain-days" or "--no-db"
            or "--duration" or "--rundown-minutes" or "--away-minutes" or "--web-port");

    /// <summary>Collection settings used when the page's "采集" button starts collecting.</summary>
    public static Options ForApp(string dataDir) => new() { DataDir = dataDir, WebPort = null };

    /// <summary>D:\SystemResourceViewer\data when a D: drive exists, else under ProgramData.</summary>
    public static string DefaultDataDir()
    {
        const string onD = @"D:\SystemResourceViewer\data";
        try
        {
            if (Directory.Exists(@"D:\"))
            {
                return onD;
            }
        }
        catch (IOException)
        {
        }

        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "SystemResourceViewer",
            "data");
    }

    public const string Usage = """
        SystemResourceViewer collect - collect in this console (run from an elevated terminal).
        Without "collect", SystemResourceViewer opens the page instead; see SystemResourceViewer --help.

        Usage: SystemResourceViewer collect [options]

          --interval <sec>        Window length in seconds (default 10)
          --top <n>               Processes shown per window (default 5)
          --dirs <n>              Folders shown per process (default 3)
          --depth <n>             Folder levels kept below the drive or user profile (default 3)
          --no-fileio             Skip logical file I/O; only physical disk I/O (lower overhead)
          --no-sysmon             Do not read the Sysmon event log
          --include-monitors      Rank Sysmon and this collector like other processes (default: counted apart)
          --sysmon-channel <name> Sysmon log name (default Microsoft-Windows-Sysmon/Operational)
          --data-dir <path>       Folder for the daily SQLite files (default D:\SystemResourceViewer\data
                                  when D: exists, else %ProgramData%\SystemResourceViewer\data)
          --retain-days <n>       Days of databases to keep, counting today (default 7)
          --no-db                 Do not write the database
          --web-port <n>          Also serve the page (read-only) on this port of 127.0.0.1
          --away-minutes <n>      When you come back after this long idle, print what happened meanwhile
                                  (default 5; 0 turns it off; needs the database)
          --jsonl <path>          Also append one JSON line per window to this file, e.g. D:\srv\m0.jsonl
          --rundown-minutes <n>   How often to re-learn names of already-open files (default 5)
          --duration <sec>        Stop by itself after this many seconds (default: run until Ctrl+C)
          -h, --help              Show this help
        """;

    /// <summary>Parses command-line arguments. Returns null and an error message on bad input.</summary>
    public static (Options? Options, string? Error) Parse(string[] args)
    {
        var o = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i];
            string Next() => i + 1 < args.Length ? args[++i] : throw new FormatException($"{a} needs a value");
            int NextInt(int min)
            {
                var v = Next();
                if (!int.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) || n < min)
                {
                    throw new FormatException($"{a} expects an integer >= {min}, got '{v}'");
                }

                return n;
            }

            try
            {
                o = a switch
                {
                    "--interval" => o with { IntervalSeconds = NextInt(1) },
                    "--top" => o with { TopProcesses = NextInt(1) },
                    "--dirs" => o with { TopDirectories = NextInt(0) },
                    "--depth" => o with { PathDepth = NextInt(1) },
                    "--no-fileio" => o with { FileIo = false },
                    "--no-sysmon" => o with { Sysmon = false },
                    "--include-monitors" => o with { IncludeMonitors = true },
                    "--sysmon-channel" => o with { SysmonChannel = Next() },
                    "--jsonl" => o with { JsonlPath = Next() },
                    "--data-dir" => o with { DataDir = Next() },
                    "--retain-days" => o with { RetainDays = NextInt(1) },
                    "--no-db" => o with { DataDir = null },
                    "--away-minutes" => o with { AwayMinutes = NextInt(0) },
                    "--web-port" => o with { WebPort = NextInt(1) },
                    "--duration" => o with { DurationSeconds = NextInt(1) },
                    "--rundown-minutes" => o with { RundownMinutes = NextInt(1) },
                    "-h" or "--help" or "/?" => throw new HelpRequested(),
                    _ => throw new FormatException($"unknown option '{a}'"),
                };
            }
            catch (FormatException e)
            {
                return (null, e.Message);
            }
            catch (HelpRequested)
            {
                return (null, null);
            }
        }

        return (o, null);
    }

    private sealed class HelpRequested : Exception;
}
