using System.Security.Principal;
using System.ServiceProcess;
using Srv.Engine;

namespace Srv.Collector;

/// <summary>
/// <c>SystemResourceViewer service …</c>: run as the Windows service, or install / remove / show it.
/// Without the service the program stays portable; see <see cref="WindowsServiceManager"/>.
/// </summary>
internal static class ServiceCommand
{
    public const string Usage = """
        SystemResourceViewer service - service mode: collect from boot on, before anyone signs in.

        Usage:
          SystemResourceViewer service install [--data-dir <path>] [--user <account or SID>]
                                                              Install and start the service (administrator)
          SystemResourceViewer service uninstall                     Stop and remove the service; data stays (administrator)
          SystemResourceViewer service status                        Show whether it is installed and running
          SystemResourceViewer service --console [--data-dir <path>] Run the service's work in this console (for testing)

        Installing copies the program to %ProgramFiles%\SystemResourceViewer, because a program that runs
        as SYSTEM must not be in a folder ordinary users can change. Afterwards only the service may
        change the data folder; the registered user (--user, default: whoever runs the command) may read
        it and keeps the page's own files in its "user" subfolder. The page offers the same in 设置.
        """;

    public static async Task<int> RunAsync(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("The service only runs on Windows.");
            return 1;
        }

        var sub = args.Length > 0 && !args[0].StartsWith('-') ? args[0] : null;
        var rest = sub is null ? args : args[1..];
        string? dataDir = null;
        string? userArg = null;
        var console = false;
        for (var i = 0; i < rest.Length; i++)
        {
            switch (rest[i])
            {
                case "--data-dir" when i + 1 < rest.Length:
                    dataDir = rest[++i];
                    break;
                case "--user" when i + 1 < rest.Length:
                    userArg = rest[++i];
                    break;
                case "--console":
                    console = true;
                    break;
                case "-h" or "--help" or "/?":
                    Console.Error.WriteLine(Usage);
                    return 0;
                default:
                    Console.Error.WriteLine($"error: bad option '{rest[i]}'");
                    Console.Error.WriteLine(Usage);
                    return 2;
            }
        }

        switch (sub)
        {
            case null when console:
                return await RunInConsoleAsync(dataDir ?? Options.DefaultDataDir());
            case null:
                RunUnderServiceManager(dataDir ?? Options.DefaultDataDir());
                return 0;
            case "install":
                return Install(dataDir ?? Options.DefaultDataDir(), userArg);
            case "uninstall":
                return Uninstall();
            case "status":
                var (installed, running, program, dir) = WindowsServiceManager.Query();
                Console.WriteLine(installed
                    ? $"Installed, {(running ? "running" : "not running")}.\nProgram: {program}\nData: {dir}"
                    : "Not installed (portable mode).");
                return 0;
            default:
                Console.Error.WriteLine($"error: unknown service command '{sub}'");
                Console.Error.WriteLine(Usage);
                return 2;
        }
    }

    private static int Install(string dataDir, string? userArg)
    {
        if (!CollectorSession.IsAdministrator())
        {
            Console.Error.WriteLine("Installing the service needs administrator rights.");
            return 5;
        }

        SecurityIdentifier? user;
        try
        {
            user = ResolveUser(userArg);
        }
        catch (Exception e) when (e is ArgumentException or IdentityNotMappedException or System.ComponentModel.Win32Exception)
        {
            Console.Error.WriteLine($"error: unknown user '{userArg}': {e.Message}");
            return 2;
        }

        try
        {
            WindowsServiceManager.Install(Path.GetFullPath(dataDir), user);
            Console.WriteLine($"Service installed and running. Data: {Path.GetFullPath(dataDir)}");
            return 0;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException or System.ServiceProcess.TimeoutException)
        {
            Console.Error.WriteLine($"Installing the service failed: {e.Message}");
            return 1;
        }
    }

    /// <summary>An account name or SID that maps to a real account; null → the current user.</summary>
    private static SecurityIdentifier? ResolveUser(string? arg)
    {
        if (arg is null)
        {
            using var me = WindowsIdentity.GetCurrent();
            return me.User;
        }

        var sid = arg.StartsWith("S-", StringComparison.OrdinalIgnoreCase) ? new SecurityIdentifier(arg) : (SecurityIdentifier)new NTAccount(arg).Translate(typeof(SecurityIdentifier));
        _ = sid.Translate(typeof(NTAccount)); // throws for a SID with no account
        return sid;
    }

    private static int Uninstall()
    {
        if (!CollectorSession.IsAdministrator())
        {
            Console.Error.WriteLine("Removing the service needs administrator rights.");
            return 5;
        }

        try
        {
            WindowsServiceManager.Uninstall();
            Console.WriteLine("Service removed. The data folder was kept.");
            return 0;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException or UnauthorizedAccessException or System.ServiceProcess.TimeoutException)
        {
            Console.Error.WriteLine($"Removing the service failed: {e.Message}");
            return 1;
        }
    }

    private static async Task<int> RunInConsoleAsync(string dataDir)
    {
        if (!CollectorSession.IsAdministrator())
        {
            Console.Error.WriteLine("Collecting needs administrator rights.");
            return 5;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        Console.WriteLine("Running the service's work in this console. Ctrl+C stops.");
        await new ServiceRunner(dataDir).RunAsync(cts.Token);
        return 0;
    }

    /// <summary>Started by the service control manager: there is no console, so output goes to a log in the data folder.</summary>
    private static void RunUnderServiceManager(string dataDir)
    {
        Directory.CreateDirectory(dataDir);
        var log = Path.Combine(dataDir, "service.log");
        try
        {
            if (File.Exists(log) && new FileInfo(log).Length > 1024 * 1024)
            {
                File.Move(log, log + ".1", overwrite: true);
            }
        }
        catch (IOException)
        {
        }

        var writer = new StreamWriter(new FileStream(log, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true };
        Console.SetOut(writer);
        Console.SetError(writer);
        Console.WriteLine($"{DateTime.Now:yyyy-MM-dd HH:mm:ss} Service starting, data: {dataDir}");
        ServiceBase.Run(new CollectorWindowsService(dataDir));
    }
}
