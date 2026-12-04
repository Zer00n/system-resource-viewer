using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Srv.Core;
using Srv.Core.Apps;
using Srv.Core.CommandLines;

namespace Srv.Engine;

/// <summary>
/// Installed apps with their install facts (Uninstall keys per hive, packaged apps per user) and the
/// run records Windows keeps (BAM, Prefetch). Task book §5.2 and §5.5.
/// </summary>
internal sealed partial class WindowsInventory
{
    private const string PackagesKey = @"_Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

    [SupportedOSPlatform("windows")]
    private static void Software(List<InventoryItem> list, List<AppFacts> facts, IReadOnlyList<UserHive> users, ResolveContext system)
    {
        var msi = MsiInstalls();
        var places = new List<(Func<RegistryKey?> Open, string Label, ResolveContext Context)>
        {
            (() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(UninstallKey), "HKLM", system),
            (() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32).OpenSubKey(UninstallKey), "HKLM32", system),
        };
        places.AddRange(users.Select(u => ((Func<RegistryKey?>)(() => Registry.Users.OpenSubKey(u.Sid + @"\" + UninstallKey)), u.Label, u.Context)));

        foreach (var (open, label, context) in places)
        {
            using var uninstall = open();
            if (uninstall is null)
            {
                continue;
            }

            foreach (var name in uninstall.GetSubKeyNames())
            {
                using var k = uninstall.OpenSubKey(name);
                var display = Str(k, "DisplayName");
                if (k is null || display is null || Int(k, "SystemComponent") == 1 || Str(k, "ParentKeyName") is not null
                    || Str(k, "ReleaseType") is "Update" or "Hotfix" or "Security Update")
                {
                    continue;
                }

                var version = Str(k, "DisplayVersion");
                var location = Str(k, "InstallLocation")?.Trim('"');
                var uninstallDir = UninstallerDir(Str(k, "UninstallString") ?? Str(k, "QuietUninstallString"), context);
                var path = location ?? Str(k, "DisplayIcon")?.Split(',')[0].Trim('"') ?? Str(k, "UninstallString");
                var key = $@"{label}\{name}";
                list.Add(new InventoryItem(InventoryKind.Software, key, display, path, version is null ? null : "版本 " + version, Str(k, "Publisher"),
                    InventoryParsing.InstallDate(Str(k, "InstallDate"))));
                facts.Add(new AppFacts(key, "uninstall", location, uninstallDir, LastWrite(k), DirCreated(location ?? uninstallDir),
                    msi.TryGetValue(display, out var t) ? t : null));
            }
        }

        Packages(list, facts, users);
    }

    /// <summary>
    /// Packaged (MSIX / Store) apps of each user, from the per-user package repository. The key's
    /// write time stands in for the install time; framework and resource packages are left out.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static void Packages(List<InventoryItem> list, List<AppFacts> facts, IReadOnlyList<UserHive> users)
    {
        foreach (var u in users)
        {
            RegistryKey? packages;
            try
            {
                packages = Registry.Users.OpenSubKey(u.Sid + PackagesKey);
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException)
            {
                continue;
            }

            using (packages)
            {
                foreach (var full in packages?.GetSubKeyNames() ?? [])
                {
                    using var k = packages!.OpenSubKey(full);
                    var root = Str(k, "PackageRootFolder");
                    var parts = full.Split('_');
                    if (k is null || root is null || parts.Length < 5 || parts[3].Length > 0 && parts[3] != "~"
                        || root.Contains(@"\SystemApps\", StringComparison.OrdinalIgnoreCase)
                        || parts[0].StartsWith("Microsoft.VCLibs", StringComparison.OrdinalIgnoreCase)
                        || parts[0].StartsWith("Microsoft.NET.", StringComparison.OrdinalIgnoreCase)
                        || parts[0].StartsWith("Microsoft.UI.Xaml", StringComparison.OrdinalIgnoreCase)
                        || parts[0].StartsWith("Microsoft.WindowsAppRuntime", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var display = Str(k, "DisplayName") is { } d && !d.StartsWith("@", StringComparison.Ordinal) && !d.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase)
                        ? d
                        : parts[0];
                    var key = $@"{u.Label}\MSIX\{parts[0]}_{parts[^1]}";
                    var written = LastWrite(k);
                    list.Add(new InventoryItem(InventoryKind.Software, key, display, root, "版本 " + parts[1], null, written));
                    facts.Add(new AppFacts(key, "msix", root, null, written, DirCreated(root), null));
                }
            }
        }
    }

    /// <summary>Folder of an uninstaller that is the app's own (not msiexec or another Windows program).</summary>
    private static string? UninstallerDir(string? command, ResolveContext context)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return null;
        }

        try
        {
            var image = CommandLineParser.Parse(command, context).Image;
            return image is null || image.StartsWith(context.SystemRoot + "\\", StringComparison.OrdinalIgnoreCase) ? null : Path.GetDirectoryName(image);
        }
        catch (Exception e) when (e is ArgumentException or FormatException or IndexOutOfRangeException)
        {
            return null;
        }
    }

    private static DateTime? DirCreated(string? dir)
    {
        try
        {
            return !string.IsNullOrEmpty(dir) && Directory.Exists(dir) ? Directory.GetCreationTimeUtc(dir) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Product name → last "Windows Installer installed the product" (1033) time in the Application log.</summary>
    [SupportedOSPlatform("windows")]
    private static Dictionary<string, DateTime> MsiInstalls()
    {
        var map = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var reader = new EventLogReader(new EventLogQuery("Application", PathType.LogName, "*[System[Provider[@Name='MsiInstaller'] and EventID=1033]]"));
            for (var e = reader.ReadEvent(); e is not null; e = reader.ReadEvent())
            {
                using (e)
                {
                    if (e.Properties.Count > 0 && e.Properties[0].Value is string product && e.TimeCreated is { } t)
                    {
                        var utc = t.ToUniversalTime();
                        if (!map.TryGetValue(product.Trim(), out var known) || utc > known)
                        {
                            map[product.Trim()] = utc;
                        }
                    }
                }
            }
        }
        catch (Exception e) when (e is EventLogException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("Inventory: MsiInstaller events not read (" + e.Message + ")");
        }

        return map;
    }

    /// <summary>Last run of each program per user from BAM (needs administrator rights).</summary>
    [SupportedOSPlatform("windows")]
    private static void Bam(List<ExecutionTrace> runs, IReadOnlyDictionary<string, string> volumes)
    {
        foreach (var path in new[] { @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", @"SYSTEM\CurrentControlSet\Services\bam\UserSettings" })
        {
            try
            {
                using var settings = Registry.LocalMachine.OpenSubKey(path);
                foreach (var sid in settings?.GetSubKeyNames() ?? [])
                {
                    using var k = settings!.OpenSubKey(sid);
                    foreach (var name in k?.GetValueNames() ?? [])
                    {
                        if (RunTraces.Bam(name, k!.GetValue(name) as byte[]) is { } bam && RunTraces.FromDevicePath(bam.DevicePath, volumes) is { } file)
                        {
                            runs.Add(new ExecutionTrace(file, ExecutionSource.Bam, bam.LastRunUtc, bam.LastRunUtc, 1, sid));
                        }
                    }
                }
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
                Console.Error.WriteLine("Inventory: BAM not read (" + e.Message + ")");
            }
        }
    }

    /// <summary>Runs from C:\Windows\Prefetch (compressed since Windows 10; needs administrator rights).</summary>
    [SupportedOSPlatform("windows")]
    private static void Prefetch(List<ExecutionTrace> runs)
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        if (!Directory.Exists(dir))
        {
            return;
        }

        var serials = VolumeSerials();
        try
        {
            foreach (var file in Directory.EnumerateFiles(dir, "*.pf"))
            {
                try
                {
                    var bytes = Decompress(File.ReadAllBytes(file));
                    if (bytes is not null && RunTraces.Prefetch(bytes) is { Path: { } vpath, RunsUtc.Count: > 0 } pf
                        && RunTraces.FromVolumePath(vpath, serials) is { } path)
                    {
                        runs.Add(new ExecutionTrace(path, ExecutionSource.Prefetch, pf.RunsUtc.Min(), pf.RunsUtc.Max(), Math.Max(1, pf.RunCount)));
                    }
                }
                catch (IOException)
                {
                }
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException)
        {
            Console.Error.WriteLine("Inventory: Prefetch not read (" + e.Message + ")");
        }
    }

    private static Dictionary<uint, string> VolumeSerials()
    {
        var map = new Dictionary<uint, string>();
        foreach (var d in DriveInfo.GetDrives())
        {
            if (d.DriveType is DriveType.Fixed or DriveType.Removable && GetVolumeInformationW(d.RootDirectory.FullName, IntPtr.Zero, 0, out var serial, out _, out _, IntPtr.Zero, 0))
            {
                map.TryAdd(serial, d.Name.TrimEnd('\\'));
            }
        }

        return map;
    }

    /// <summary>"MAM\x04" + size + Xpress Huffman data → the SCCA bytes; uncompressed files are returned as they are.</summary>
    private static byte[]? Decompress(byte[] file)
    {
        if (file.Length < 8)
        {
            return null;
        }

        if (file[0] != (byte)'M' || file[1] != (byte)'A' || file[2] != (byte)'M')
        {
            return file;
        }

        const ushort CompressionFormatXpressHuff = 4;
        var size = BitConverter.ToInt32(file, 4);
        if (size <= 0 || size > 64 * 1024 * 1024
            || RtlGetCompressionWorkSpaceSize(CompressionFormatXpressHuff, out var workSize, out _) != 0)
        {
            return null;
        }

        var output = new byte[size];
        var work = new byte[workSize];
        uint status, final;
        unsafe
        {
            fixed (byte* o = output, i = &file[8], w = work)
            {
                status = RtlDecompressBufferEx(CompressionFormatXpressHuff, o, (uint)size, i, (uint)(file.Length - 8), out final, w);
            }
        }

        return status == 0 ? output.AsSpan(0, (int)final).ToArray() : null;
    }

    private static DateTime? LastWrite(RegistryKey? k)
    {
        if (k is null)
        {
            return null;
        }

        return RegQueryInfoKeyW(k.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out var ft) == 0 && ft > 0
            ? DateTime.FromFileTimeUtc(ft)
            : null;
    }

    [LibraryImport("advapi32.dll")]
    private static partial int RegQueryInfoKeyW(SafeRegistryHandle key, IntPtr cls, IntPtr clsLen, IntPtr reserved, IntPtr subKeys, IntPtr maxSubKeyLen,
        IntPtr maxClassLen, IntPtr values, IntPtr maxValueNameLen, IntPtr maxValueLen, IntPtr securityDescriptor, out long lastWriteTime);

    [LibraryImport("ntdll.dll")]
    private static partial uint RtlGetCompressionWorkSpaceSize(ushort format, out uint bufferWorkSpaceSize, out uint fragmentWorkSpaceSize);

    [LibraryImport("ntdll.dll")]
    private static unsafe partial uint RtlDecompressBufferEx(ushort format, byte* uncompressed, uint uncompressedSize, byte* compressed, uint compressedSize, out uint finalSize, byte* workSpace);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetVolumeInformationW(string root, IntPtr name, uint nameSize, out uint serial, out uint maxComponent, out uint flags, IntPtr fsName, uint fsNameSize);
}
