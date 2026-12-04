using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;

namespace Srv.Engine;

/// <summary>
/// Registers the collector as a LocalSystem service that starts with Windows, and removes it again.
/// </summary>
/// <remarks>
/// A program run as SYSTEM must not live in a folder ordinary users can write to, or anyone could
/// replace it and get SYSTEM rights. So installing copies the program to
/// <c>%ProgramFiles%\SystemResourceViewer</c> (writable only by administrators) and registers that
/// copy; the downloaded exe stays a portable program. Removing the service deletes the copy and
/// keeps the data.
/// </remarks>
[SupportedOSPlatform("windows")]
internal static partial class WindowsServiceManager
{
    public const string ServiceName = "SystemResourceViewer";
    public const string DisplayName = "System Resource Viewer";
    public const string Description = "记录开机后和空闲时电脑在做什么（进程、磁盘、网络），供系统资源查看器和 MCP 查询。只读，不修改系统。";

    public static string InstallDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SystemResourceViewer");

    /// <summary>Installed, running, and the program and data folder it was registered with.</summary>
    public static (bool Installed, bool Running, string? ProgramPath, string? DataDir) Query()
    {
        try
        {
            using var sc = new ServiceController(ServiceName);
            var status = sc.Status; // throws if not installed
            var (path, dataDir) = ParseImagePath(ReadImagePath());
            return (true, status is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending, path, dataDir);
        }
        catch (InvalidOperationException)
        {
            return (false, false, null, null);
        }
    }

    private static string? ReadImagePath()
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{ServiceName}");
        return key?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
    }

    /// <summary>"\"C:\…\srv-collector.exe\" service --data-dir \"D:\…\"" → (exe, data folder).</summary>
    internal static (string? Program, string? DataDir) ParseImagePath(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return (null, null);
        }

        var args = SplitQuoted(imagePath);
        string? dataDir = null;
        for (var i = 1; i + 1 < args.Count; i++)
        {
            if (args[i] == "--data-dir")
            {
                dataDir = args[i + 1];
            }
        }

        return (args.Count > 0 ? args[0] : null, dataDir);
    }

    /// <summary>Splits on spaces outside double quotes; enough for the image path this class writes.</summary>
    private static List<string> SplitQuoted(string text)
    {
        var result = new List<string>();
        var sb = new System.Text.StringBuilder();
        var quoted = false;
        var any = false;
        foreach (var c in text)
        {
            if (c == '"')
            {
                quoted = !quoted;
                any = true;
            }
            else if (c == ' ' && !quoted)
            {
                if (any)
                {
                    result.Add(sb.ToString());
                }

                sb.Clear();
                any = false;
            }
            else
            {
                sb.Append(c);
                any = true;
            }
        }

        if (any)
        {
            result.Add(sb.ToString());
        }

        return result;
    }

    /// <summary>True when this process runs from the installed copy.</summary>
    public static bool RunningFromInstallDir() =>
        Path.GetFullPath(AppContext.BaseDirectory).TrimEnd('\\').Equals(Path.GetFullPath(InstallDir).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Copies the program, registers and starts the service. Needs administrator rights.
    /// <paramref name="user"/> (the person installing) gets modify rights on the data folder so the
    /// page they open can keep working with files the service creates.
    /// </summary>
    public static void Install(string dataDir, SecurityIdentifier? user)
    {
        var (installed, _, _, _) = Query();
        if (installed)
        {
            Uninstall(keepProgram: RunningFromInstallDir());
        }

        var exe = CopyProgram();
        Directory.CreateDirectory(dataDir);
        if (user is not null)
        {
            GrantModify(dataDir, user);
        }

        var imagePath = $"\"{exe}\" service --data-dir \"{dataDir.TrimEnd('\\')}\"";
        using (var scm = OpenSCManagerW(null, null, ScManagerCreateService))
        {
            Check(!scm.IsInvalid, "OpenSCManager");
            using var svc = CreateServiceW(
                scm, ServiceName, DisplayName, ServiceAllAccess, ServiceWin32OwnProcess, ServiceAutoStart, ServiceErrorNormal,
                imagePath, null, IntPtr.Zero, null, null /* LocalSystem */, null);
            Check(!svc.IsInvalid, "CreateService");

            var description = new ServiceDescription { Description = Marshal.StringToHGlobalUni(Description) };
            try
            {
                ChangeServiceConfig2W(svc, ServiceConfigDescription, ref description);
            }
            finally
            {
                Marshal.FreeHGlobal(description.Description);
            }

            SetRestartOnFailure(svc);
        }

        using var sc = new ServiceController(ServiceName);
        sc.Start();
        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
    }

    /// <summary>Stops and deletes the service, then the program copy unless <paramref name="keepProgram"/>. Data stays.</summary>
    public static void Uninstall(bool keepProgram = false)
    {
        try
        {
            using var sc = new ServiceController(ServiceName);
            if (sc.Status is not (ServiceControllerStatus.Stopped or ServiceControllerStatus.StopPending))
            {
                sc.Stop();
            }

            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
        }
        catch (InvalidOperationException)
        {
            // Not installed, or already stopped.
        }

        using (var scm = OpenSCManagerW(null, null, ScManagerConnect))
        {
            Check(!scm.IsInvalid, "OpenSCManager");
            using var svc = OpenServiceW(scm, ServiceName, Delete);
            if (!svc.IsInvalid)
            {
                Check(DeleteService(svc) || Marshal.GetLastWin32Error() == ErrorServiceMarkedForDelete, "DeleteService");
            }
        }

        if (!keepProgram)
        {
            DeleteInstallDir();
        }
    }

    private static string CopyProgram()
    {
        var source = Environment.ProcessPath ?? throw new InvalidOperationException("program path unknown");
        var target = InstallDir;
        Directory.CreateDirectory(target);
        var sourceDir = AppContext.BaseDirectory;

        // A development build is the exe plus DLLs next to it; the release is one self-contained file.
        var singleFile = !File.Exists(Path.Combine(sourceDir, "srv-collector.dll"));
        if (RunningFromInstallDir())
        {
            return source;
        }

        if (singleFile)
        {
            File.Copy(source, Path.Combine(target, Path.GetFileName(source)), overwrite: true);
        }
        else
        {
            foreach (var file in Directory.EnumerateFiles(sourceDir, "*", SearchOption.AllDirectories))
            {
                var dest = Path.Combine(target, Path.GetRelativePath(sourceDir, file));
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                File.Copy(file, dest, overwrite: true);
            }
        }

        return Path.Combine(target, Path.GetFileName(source));
    }

    private static void DeleteInstallDir()
    {
        var dir = InstallDir;
        if (!Directory.Exists(dir))
        {
            return;
        }

        // The service process may need a moment to let go of the exe after stopping.
        for (var attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                Directory.Delete(dir, recursive: true);
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(500);
            }
        }
    }

    private static void GrantModify(string dir, SecurityIdentifier user)
    {
        var info = new DirectoryInfo(dir);
        var acl = info.GetAccessControl();
        acl.AddAccessRule(new FileSystemAccessRule(
            user,
            FileSystemRights.Modify | FileSystemRights.Synchronize,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        info.SetAccessControl(acl);

        // Existing files keep their own ACLs; give the user the same rights on them.
        foreach (var file in info.EnumerateFiles())
        {
            try
            {
                var fa = file.GetAccessControl();
                fa.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.Modify | FileSystemRights.Synchronize, AccessControlType.Allow));
                file.SetAccessControl(fa);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private static void SetRestartOnFailure(SafeServiceHandle svc)
    {
        // Restart after 1 minute, twice; reset the failure count after a day.
        var actions = new ScAction[]
        {
            new() { Type = ScActionRestart, Delay = 60_000 },
            new() { Type = ScActionRestart, Delay = 60_000 },
            new() { Type = ScActionNone, Delay = 0 },
        };
        var size = Marshal.SizeOf<ScAction>();
        var buffer = Marshal.AllocHGlobal(size * actions.Length);
        try
        {
            for (var i = 0; i < actions.Length; i++)
            {
                Marshal.StructureToPtr(actions[i], buffer + (i * size), false);
            }

            var fa = new ServiceFailureActions { ResetPeriod = 86_400, ActionCount = actions.Length, Actions = buffer };
            ChangeServiceConfig2W(svc, ServiceConfigFailureActions, ref fa);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static void Check(bool ok, string what)
    {
        if (!ok)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), what + " failed");
        }
    }

    private const uint ScManagerConnect = 0x0001;
    private const uint ScManagerCreateService = 0x0002;
    private const uint ServiceAllAccess = 0xF01FF;
    private const uint Delete = 0x10000;
    private const uint ServiceWin32OwnProcess = 0x10;
    private const uint ServiceAutoStart = 2;
    private const uint ServiceErrorNormal = 1;
    private const uint ServiceConfigDescription = 1;
    private const uint ServiceConfigFailureActions = 2;
    private const int ScActionNone = 0;
    private const int ScActionRestart = 1;
    private const int ErrorServiceMarkedForDelete = 1072;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceDescription
    {
        public IntPtr Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ScAction
    {
        public int Type;
        public uint Delay;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceFailureActions
    {
        public int ResetPeriod;
        public IntPtr RebootMsg;
        public IntPtr Command;
        public int ActionCount;
        public IntPtr Actions;
    }

    internal sealed class SafeServiceHandle() : Microsoft.Win32.SafeHandles.SafeHandleZeroOrMinusOneIsInvalid(true)
    {
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeServiceHandle OpenSCManagerW(string? machine, string? database, uint access);

    [LibraryImport("advapi32.dll", EntryPoint = "CreateServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeServiceHandle CreateServiceW(
        SafeServiceHandle scm, string name, string displayName, uint access, uint type, uint start, uint errorControl,
        string binaryPath, string? loadOrderGroup, IntPtr tagId, string? dependencies, string? account, string? password);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeServiceHandle OpenServiceW(SafeServiceHandle scm, string name, uint access);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteService(SafeServiceHandle service);

    [LibraryImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ChangeServiceConfig2W(SafeServiceHandle service, uint infoLevel, ref ServiceDescription info);

    [LibraryImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ChangeServiceConfig2W(SafeServiceHandle service, uint infoLevel, ref ServiceFailureActions info);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(IntPtr handle);
}
