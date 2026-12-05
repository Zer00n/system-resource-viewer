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

    private const string ServiceKey = $@"SYSTEM\CurrentControlSet\Services\{ServiceName}";
    private const string UserValue = "RegisteredUser";

    /// <summary>The program's file name as built (AssemblyName) and as installed.</summary>
    public const string ExeName = "SystemResourceViewer.exe";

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
        using var key = Registry.LocalMachine.OpenSubKey(ServiceKey);
        return key?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
    }

    /// <summary>"\"C:\…\SystemResourceViewer.exe\" service --data-dir \"D:\…\"" → (exe, data folder).</summary>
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
    /// <paramref name="user"/> (the person installing) is the registered user: they may read what the
    /// service records and keep the page's own files in the data folder's user subfolder (see
    /// <see cref="SecureDataDir"/>).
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
            SecureDataDir(dataDir, user);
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

        if (user is not null)
        {
            using var parameters = Registry.LocalMachine.CreateSubKey($@"{ServiceKey}\Parameters");
            parameters.SetValue(UserValue, user.Value);
        }

        using var sc = new ServiceController(ServiceName);
        sc.Start();
        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
    }

    /// <summary>Stops and deletes the service, then the program copy unless <paramref name="keepProgram"/>. Data stays.</summary>
    public static void Uninstall(bool keepProgram = false)
    {
        var (_, _, _, dataDir) = Query();
        var user = RegisteredUser();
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

        // Back to portable: the registered user may write the whole data folder again.
        if (dataDir is not null && user is not null && Directory.Exists(dataDir))
        {
            AddRule(new DirectoryInfo(dataDir), user, FileSystemRights.Modify);
        }
    }

    /// <summary>The user registered at install, who may read the data; null when not installed or unknown.</summary>
    public static SecurityIdentifier? RegisteredUser()
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"{ServiceKey}\Parameters");
        try
        {
            return key?.GetValue(UserValue) is string sid ? new SecurityIdentifier(sid) : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string CopyProgram()
    {
        var source = Environment.ProcessPath ?? throw new InvalidOperationException("program path unknown");
        var target = InstallDir;
        Directory.CreateDirectory(target);
        var sourceDir = AppContext.BaseDirectory;

        // A development build is the exe plus DLLs next to it; the release is one self-contained file.
        var singleFile = !File.Exists(Path.Combine(sourceDir, ExeName[..^4] + ".dll"));
        if (RunningFromInstallDir())
        {
            return source;
        }

        if (singleFile)
        {
            // The download carries its version in the name; the installed copy gets the plain name so the
            // path the MCP configs point at stays the same across upgrades.
            var exe = Path.Combine(target, ExeName);
            File.Copy(source, exe, overwrite: true);
            return exe;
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

    /// <summary>
    /// Makes the data folder writable only by SYSTEM and administrators, readable by <paramref name="user"/>,
    /// and gives the user a subfolder of their own for the page's files, which are moved there.
    /// </summary>
    /// <remarks>
    /// The folder's access list stops inheriting (a folder on D:\ would otherwise let every
    /// signed-in user write), and existing files and folders are handed to the administrators group,
    /// because an owner can always change a file's access list.
    /// </remarks>
    internal static void SecureDataDir(string dataDir, SecurityIdentifier user)
    {
        var root = new DirectoryInfo(dataDir);
        var userDir = new DirectoryInfo(Path.Combine(dataDir, Srv.Core.DataLayout.UserFolder));
        userDir.Create();
        AddRule(userDir, user, FileSystemRights.Modify);
        MoveUserFiles(root, userDir);

        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        acl.SetOwner(admins);
        acl.AddAccessRule(Rule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl));
        acl.AddAccessRule(Rule(admins, FileSystemRights.FullControl));
        acl.AddAccessRule(Rule(user, FileSystemRights.ReadAndExecute));
        root.SetAccessControl(acl);

        foreach (var entry in root.EnumerateFileSystemInfos("*", SearchOption.AllDirectories))
        {
            try
            {
                ResetToInherited(entry, admins, keepUserRule: entry.FullName.Equals(userDir.FullName, StringComparison.OrdinalIgnoreCase) ? user : null);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Could not reset the access list of {entry.FullName}: {e.Message}");
            }
        }
    }

    /// <summary>Moves the page's files from the top of the data folder into the user folder; retries briefly while the page has one open.</summary>
    private static void MoveUserFiles(DirectoryInfo root, DirectoryInfo userDir)
    {
        foreach (var name in Srv.Core.DataLayout.UserFiles)
        {
            var from = Path.Combine(root.FullName, name);
            var to = Path.Combine(userDir.FullName, name);
            for (var attempt = 0; attempt < 10 && File.Exists(from); attempt++)
            {
                try
                {
                    File.Move(from, to, overwrite: true);
                }
                catch (IOException)
                {
                    Thread.Sleep(200);
                }
            }
        }
    }

    /// <summary>Owner → administrators, explicit entries removed so only the folder's rules apply (plus the user's rule on their own folder).</summary>
    private static void ResetToInherited(FileSystemInfo entry, SecurityIdentifier owner, SecurityIdentifier? keepUserRule)
    {
        FileSystemSecurity acl = entry is DirectoryInfo d ? d.GetAccessControl() : ((FileInfo)entry).GetAccessControl();
        acl.SetOwner(owner);
        acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)))
        {
            acl.RemoveAccessRuleSpecific(rule);
        }

        if (keepUserRule is not null)
        {
            acl.AddAccessRule(Rule(keepUserRule, FileSystemRights.Modify));
        }

        if (entry is DirectoryInfo dir)
        {
            dir.SetAccessControl((DirectorySecurity)acl);
        }
        else
        {
            ((FileInfo)entry).SetAccessControl((FileSecurity)acl);
        }
    }

    private static void AddRule(DirectoryInfo dir, SecurityIdentifier user, FileSystemRights rights)
    {
        var acl = dir.GetAccessControl();
        acl.AddAccessRule(Rule(user, rights));
        dir.SetAccessControl(acl);
    }

    private static FileSystemAccessRule Rule(SecurityIdentifier who, FileSystemRights rights) =>
        new(who, rights | FileSystemRights.Synchronize, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow);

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
