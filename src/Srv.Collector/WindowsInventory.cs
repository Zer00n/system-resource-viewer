using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;
using Srv.Core;
using Srv.Web;

namespace Srv.Collector;

/// <summary>
/// Reads installed software, services, drivers, scheduled tasks and startup items from the
/// registry and the task folder. Read-only. Scheduled tasks need administrator rights; without
/// them that kind is left out of the snapshot (and so is not compared).
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsInventory : IInventorySource
{
    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    public Task<InventorySnapshot> ReadAsync(CancellationToken ct) => Task.Run(Read, ct);

    private static InventorySnapshot Read()
    {
        var items = new List<InventoryItem>();
        var kinds = new List<string>();
        void Add(string kind, Action<List<InventoryItem>> read)
        {
            var list = new List<InventoryItem>();
            try
            {
                read(list);
                items.AddRange(list);
                kinds.Add(kind);
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                Console.Error.WriteLine($"Inventory: {kind} not read ({e.Message})");
            }
        }

        Add(InventoryKind.Software, Software);
        Add(InventoryKind.Service, l => Services(l, drivers: false));
        Add(InventoryKind.Driver, l => Services(l, drivers: true));
        if (CollectorSession.IsAdministrator())
        {
            Add(InventoryKind.Task, Tasks);
        }

        Add(InventoryKind.Startup, Startup);
        return new InventorySnapshot(DateTime.UtcNow, items, kinds);
    }

    private static void Software(List<InventoryItem> list)
    {
        foreach (var (hive, view, label) in new[]
        {
            (RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM"),
            (RegistryHive.LocalMachine, RegistryView.Registry32, "HKLM32"),
            (RegistryHive.CurrentUser, RegistryView.Default, "HKCU"),
        })
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var uninstall = root.OpenSubKey(UninstallKey);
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
                var path = Str(k, "InstallLocation") ?? Str(k, "DisplayIcon")?.Split(',')[0].Trim('"') ?? Str(k, "UninstallString");
                list.Add(new InventoryItem(
                    InventoryKind.Software,
                    $@"{label}\{name}",
                    display,
                    path,
                    version is null ? null : "版本 " + version,
                    Str(k, "Publisher"),
                    InventoryParsing.InstallDate(Str(k, "InstallDate"))));
            }
        }
    }

    private static void Services(List<InventoryItem> list, bool drivers)
    {
        using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services")
            ?? throw new IOException("Services key missing");
        foreach (var name in services.GetSubKeyNames())
        {
            using var k = services.OpenSubKey(name);
            if (k is null || Int(k, "Type") is not { } type)
            {
                continue;
            }

            // 0x80: a per-user instance (name_1a2b3c) that comes and goes with each logon.
            if ((type & 0x80) != 0)
            {
                continue;
            }

            var isDriver = (type & 0x3) != 0;
            var isService = (type & 0x30) != 0;
            if (drivers ? !isDriver : !isService)
            {
                continue;
            }

            string? dll = null;
            using (var p = k.OpenSubKey("Parameters"))
            {
                dll = Str(p, "ServiceDll");
            }

            var image = Str(k, "ImagePath");
            var start = Int(k, "Start") switch
            {
                0 => "启动时加载",
                1 => "系统加载",
                2 => Int(k, "DelayedAutostart") == 1 ? "自动（延迟）" : "自动",
                3 => "手动",
                4 => "禁用",
                _ => null,
            };
            list.Add(new InventoryItem(
                drivers ? InventoryKind.Driver : InventoryKind.Service,
                name,
                Resolve(Str(k, "DisplayName")) ?? name,
                dll is null ? image : $"{image} → {dll}",
                start,
                null,
                null));
        }
    }

    private static void Tasks(List<InventoryItem> list)
    {
        var root = Path.Combine(Environment.SystemDirectory, "Tasks");
        foreach (var file in Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = false }))
        {
            string xml;
            try
            {
                xml = File.ReadAllText(file);
            }
            catch (IOException)
            {
                continue;
            }

            var key = file[root.Length..];
            if (InventoryParsing.Task(key, xml, File.GetCreationTimeUtc(file)) is { } item)
            {
                list.Add(item);
            }
        }
    }

    private static void Startup(List<InventoryItem> list)
    {
        foreach (var (hive, view, label) in new[]
        {
            (RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM"),
            (RegistryHive.LocalMachine, RegistryView.Registry32, "HKLM32"),
            (RegistryHive.CurrentUser, RegistryView.Default, "HKCU"),
        })
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            foreach (var sub in new[] { "Run", "RunOnce" })
            {
                using var k = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\" + sub);
                if (k is null)
                {
                    continue;
                }

                foreach (var value in k.GetValueNames())
                {
                    list.Add(new InventoryItem(
                        InventoryKind.Startup,
                        $@"{label}\{sub}\{value}",
                        value.Length == 0 ? "(默认)" : value,
                        k.GetValue(value)?.ToString(),
                        $@"{label}\…\{sub}",
                        null,
                        null));
                }
            }
        }

        foreach (var (folder, label) in new[]
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "所有用户的启动文件夹"),
            (Environment.GetFolderPath(Environment.SpecialFolder.Startup), "当前用户的启动文件夹"),
        })
        {
            if (folder.Length == 0 || !Directory.Exists(folder))
            {
                continue;
            }

            foreach (var file in Directory.EnumerateFiles(folder))
            {
                if (Path.GetFileName(file).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                list.Add(new InventoryItem(
                    InventoryKind.Startup,
                    file,
                    Path.GetFileNameWithoutExtension(file),
                    file,
                    label,
                    null,
                    File.GetCreationTimeUtc(file)));
            }
        }
    }

    private static string? Str(RegistryKey? k, string name) =>
        k?.GetValue(name) is { } v && v.ToString() is { Length: > 0 } s ? s.Trim() : null;

    private static int? Int(RegistryKey k, string name) => k.GetValue(name) is int i ? i : null;

    /// <summary>Resolves "@%SystemRoot%\system32\x.dll,-100" display names to text.</summary>
    private static string? Resolve(string? s)
    {
        if (s is null || !s.StartsWith('@'))
        {
            return s;
        }

        var sb = new StringBuilder(512);
        return SHLoadIndirectString(s, sb, sb.Capacity, IntPtr.Zero) == 0 && sb.Length > 0 ? sb.ToString() : null;
    }

    [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)]
    private static extern int SHLoadIndirectString(string source, StringBuilder output, int capacity, IntPtr reserved);
}
