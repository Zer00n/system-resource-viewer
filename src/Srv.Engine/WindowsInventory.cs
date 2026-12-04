using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;
using Srv.Core;
using Srv.Core.CommandLines;

namespace Srv.Engine;

/// <summary>
/// Reads installed software, services, drivers, scheduled tasks and startup items from the
/// registry and the task folder. Read-only. Scheduled tasks need administrator rights; without
/// them that kind is left out of the snapshot (and so is not compared).
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed partial class WindowsInventory : IInventorySource
{
    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private const string Cv = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
    private const string Nt = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    public Task<InventorySnapshot> ReadAsync(CancellationToken ct) => Task.Run(Read, ct);

    /// <summary>A signed-in user's hive under HKEY_USERS, with the folders needed to resolve their command lines.</summary>
    private sealed record UserHive(string Sid, string Label, string? Profile, ResolveContext Context);

    internal static InventorySnapshot Read()
    {
        var items = new List<InventoryItem>();
        var kinds = new List<string>();
        var facts = new List<Srv.Core.Apps.AppFacts>();
        var runs = new List<Srv.Core.Apps.ExecutionTrace>();
        var system = ResolveContext.Current();
        var users = Users(system);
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

        Add(InventoryKind.Software, l => Software(l, facts, users, system));
        Add(InventoryKind.Service, l => Services(l, drivers: false));
        Add(InventoryKind.Driver, l => Services(l, drivers: true));
        if (CollectorSession.IsAdministrator())
        {
            Add(InventoryKind.Task, Tasks);

            // Readable by SYSTEM (the service); an administrator is usually refused, which leaves the kind out.
            Add(InventoryKind.DefenderExclusion, DefenderExclusions);
        }

        Add(InventoryKind.Startup, l => Startup(l, users));
        Add(InventoryKind.Winlogon, l => Winlogon(l, users));
        Add(InventoryKind.Ifeo, l =>
        {
            Ifeo(l);
            FileTypeHijacks(l);
        });
        Add(InventoryKind.SystemHook, SystemHooks);
        Add(InventoryKind.Wmi, Wmi);
        Add(InventoryKind.AppxStartup, l => AppxStartup(l, users));
        Add(InventoryKind.ShellExtension, l => ShellExtensions(l, users));
        Add(InventoryKind.Com, l => ComServers(l, users, system.SystemRoot));
        Add(InventoryKind.UrlProtocol, l => UrlProtocols(l, users));
        Add(InventoryKind.Firewall, Firewall);
        Add(InventoryKind.PathDir, l => PathDirs(l, users, system.SystemRoot));

        // The real target of every command line, resolved for the user it runs as.
        var annotated = items.Select(i =>
        {
            var user = users.FirstOrDefault(u => i.Key.StartsWith(u.Label + "\\", StringComparison.OrdinalIgnoreCase)
                || (u.Profile is not null && i.Key.StartsWith(u.Profile + "\\", StringComparison.OrdinalIgnoreCase)));
            try
            {
                return InventoryTargets.Annotate(i, user?.Context ?? system);
            }
            catch (Exception e) when (e is ArgumentException or FormatException or IndexOutOfRangeException)
            {
                return i with { Flags = "unresolved" };
            }
        }).ToList();

        // What Windows remembers about runs: BAM and Prefetch are readable by administrators.
        if (CollectorSession.IsAdministrator())
        {
            Bam(runs, VolumeMap.Read());
            Prefetch(runs);
        }

        return new InventorySnapshot(DateTime.UtcNow, annotated, kinds)
        {
            Apps = kinds.Contains(InventoryKind.Software) ? facts : [],
            Runs = runs,
        };
    }

    /// <summary>Loaded user hives (S-1-5-21-…), each with an environment for resolving its paths.</summary>
    private static List<UserHive> Users(ResolveContext system)
    {
        var list = new List<UserHive>();
        // Without administrator rights other users' hives are closed: only this user's is read.
        var self = CollectorSession.IsAdministrator() ? null : System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value;
        foreach (var sid in Registry.Users.GetSubKeyNames().Where(n => n.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !n.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)
            && (self is null || n.Equals(self, StringComparison.OrdinalIgnoreCase))))
        {
            string? profile = null;
            try
            {
                using var p = Registry.LocalMachine.OpenSubKey($@"{Nt}\ProfileList\{sid}");
                profile = Environment.ExpandEnvironmentVariables(Str(p, "ProfileImagePath") ?? string.Empty) is { Length: > 0 } x ? x : null;
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
            }

            var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables(EnvironmentVariableTarget.Machine))
            {
                if (e.Key is string k && e.Value is string v)
                {
                    env[k] = v;
                }
            }

            env["SystemRoot"] = system.SystemRoot;
            if (profile is not null)
            {
                env["USERPROFILE"] = profile;
                env["APPDATA"] = profile + @"\AppData\Roaming";
                env["LOCALAPPDATA"] = profile + @"\AppData\Local";
                env["TEMP"] = env["TMP"] = profile + @"\AppData\Local\Temp";
            }

            // The user's own variables (and PATH additions) from their hive.
            try
            {
                using var e = Registry.Users.OpenSubKey(sid + @"\Environment");
                foreach (var name in e?.GetValueNames() ?? [])
                {
                    if (e!.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string v)
                    {
                        env[name] = name.Equals("PATH", StringComparison.OrdinalIgnoreCase) && env.TryGetValue("PATH", out var machine) ? machine + ";" + v : v;
                    }
                }
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
            }

            list.Add(new UserHive(sid, @"HKU\" + sid, profile, new ResolveContext(env, system.FileExists, system.SystemRoot)));
        }

        return list;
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

            // A driver without ImagePath is loaded from System32\drivers by its service name.
            var image = Str(k, "ImagePath") ?? (isDriver ? $@"%SystemRoot%\System32\drivers\{name}.sys" : null);
            var startValue = Int(k, "Start");
            var start = startValue switch
            {
                0 => "启动时加载",
                1 => "系统加载",
                2 => Int(k, "DelayedAutostart") == 1 ? "自动（延迟）" : "自动",
                3 => "手动",
                4 => "禁用",
                _ => null,
            };
            var account = Str(k, "ObjectName");
            var detail = account is null || drivers ? start : $"{start} | 以 {InventoryParsing.Account(account)} 运行";
            list.Add(new InventoryItem(
                drivers ? InventoryKind.Driver : InventoryKind.Service,
                name,
                Resolve(Str(k, "DisplayName")) ?? name,
                dll is null ? image : $"{image} → {dll}",
                detail,
                null,
                null)
            {
                Enabled = startValue is null ? null : startValue != 4,
            });
        }
    }

    private static void Tasks(List<InventoryItem> list)
    {
        var tasks = new List<InventoryItem>();
        TaskFiles(tasks);
        list.AddRange(TaskCacheCheck(tasks));
    }

    private static void TaskFiles(List<InventoryItem> list)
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
                // COM handler actions run a DLL registered for the class: "COM {clsid} = C:\…\x.dll".
                list.Add(item.Path is { } p && p.Contains("COM {", StringComparison.Ordinal)
                    ? item with { Path = System.Text.RegularExpressions.Regex.Replace(p, @"COM (\{[0-9A-Fa-f-]{36}\})", m => ComServer(m.Groups[1].Value) is { } dll ? $"COM {m.Groups[1].Value} = {dll}" : m.Value) }
                    : item);
            }
        }
    }

    /// <summary>The InprocServer32 (or LocalServer32) of a COM class, unexpanded, or null.</summary>
    private static string? ComServer(string clsid)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, view);
            foreach (var server in new[] { "InprocServer32", "LocalServer32" })
            {
                using var k = root.OpenSubKey($@"CLSID\{clsid}\{server}");
                if (k?.GetValue(null, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string v && v.Trim().Length > 0)
                {
                    return v.Trim();
                }
            }
        }

        return null;
    }

    private static void Startup(List<InventoryItem> list, IReadOnlyList<UserHive> users)
    {
        // (root key, label, Run key path, the StartupApproved key that switches its entries on and off)
        var places = new List<(RegistryKey Root, string Label, string Run, string Approved)>
        {
            (RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64), "HKLM", Cv, Cv + @"\Explorer\StartupApproved\Run"),
            (RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32), "HKLM32", Cv, Cv + @"\Explorer\StartupApproved\Run32"),
        };
        foreach (var u in users)
        {
            if (Registry.Users.OpenSubKey(u.Sid) is { } hive)
            {
                places.Add((hive, u.Label, @"Software\Microsoft\Windows\CurrentVersion", @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"));
            }
        }

        // The 32-bit view of HKLM reads StartupApproved through the 64-bit key.
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        foreach (var (root, label, run, approvedPath) in places)
        {
            using var approved = (label == "HKLM32" ? hklm : root).OpenSubKey(approvedPath);
            foreach (var sub in new[] { "Run", "RunOnce" })
            {
                using var k = root.OpenSubKey(run + "\\" + sub);
                if (k is null)
                {
                    continue;
                }

                foreach (var value in k.GetValueNames())
                {
                    var on = sub == "RunOnce" || InventoryParsing.StartupApproved(approved?.GetValue(value) as byte[]);
                    list.Add(new InventoryItem(
                        InventoryKind.Startup,
                        $@"{label}\{sub}\{value}",
                        value.Length == 0 ? "(默认)" : value,
                        k.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString(),
                        $@"{label}\…\{sub}" + (on ? string.Empty : " | 已禁用"),
                        null,
                        null)
                    {
                        Enabled = on,
                    });
                }
            }

            if (label != "HKLM")
            {
                root.Dispose();
            }
        }

        var folders = new List<(string Folder, string Label, RegistryKey? Approved)>
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "所有用户的启动文件夹", hklm.OpenSubKey(Cv + @"\Explorer\StartupApproved\StartupFolder")),
        };
        foreach (var u in users.Where(u => u.Profile is not null))
        {
            folders.Add((Path.Combine(u.Profile!, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"), Path.GetFileName(u.Profile!) + " 的启动文件夹",
                Registry.Users.OpenSubKey(u.Sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder")));
        }

        foreach (var (folder, label, approved) in folders)
        {
            using (approved)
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

                    var on = InventoryParsing.StartupApproved(approved?.GetValue(Path.GetFileName(file)) as byte[]);
                    list.Add(new InventoryItem(
                        InventoryKind.Startup,
                        file,
                        Path.GetFileNameWithoutExtension(file),
                        file,
                        label + (on ? string.Empty : " | 已禁用"),
                        null,
                        File.GetCreationTimeUtc(file))
                    {
                        Enabled = on,
                    });
                }
            }
        }
    }

    private static void Winlogon(List<InventoryItem> list, IReadOnlyList<UserHive> users)
    {
        var systemRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        void Read(RegistryKey? k, string label, string[] names)
        {
            foreach (var name in names)
            {
                if (k?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string value)
                {
                    continue;
                }

                var normal = InventoryParsing.IsDefaultWinlogon(name, value, systemRoot);
                list.Add(new InventoryItem(InventoryKind.Winlogon, $@"{label}\Winlogon\{name}", name, value.Trim(), normal ? "默认" : "已改动", null, null)
                {
                    Enabled = true,
                    Flags = normal ? null : "non_default",
                });
            }
        }

        using (var k = Registry.LocalMachine.OpenSubKey(Nt + @"\Winlogon"))
        {
            Read(k, "HKLM", ["Shell", "Userinit"]);
        }

        foreach (var u in users)
        {
            using var k = Registry.Users.OpenSubKey(u.Sid + @"\Software\Microsoft\Windows NT\CurrentVersion\Winlogon");
            Read(k, u.Label, ["Shell"]);
        }
    }

    private static void Ifeo(List<InventoryItem> list)
    {
        const int MonitorSilentProcessExit = 0x200;
        var flags = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var (path, label) in new[] { (Nt + @"\Image File Execution Options", "IFEO"), (@"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "IFEO32") })
        {
            using var ifeo = Registry.LocalMachine.OpenSubKey(path);
            foreach (var exe in ifeo?.GetSubKeyNames() ?? [])
            {
                using var k = ifeo!.OpenSubKey(exe);
                if (k is null)
                {
                    continue;
                }

                if (label == "IFEO" && k.GetValue("GlobalFlag") is { } gf && int.TryParse(gf.ToString()!.Replace("0x", string.Empty, StringComparison.OrdinalIgnoreCase),
                    gf is string ? System.Globalization.NumberStyles.HexNumber : System.Globalization.NumberStyles.Integer, null, out var g))
                {
                    flags[exe] = g;
                }

                if (Str(k, "Debugger") is { } debugger)
                {
                    list.Add(new InventoryItem(InventoryKind.Ifeo, $@"{label}\{exe}\Debugger", exe, debugger, "启动 " + exe + " 时改为运行", null, null)
                    {
                        Enabled = true,
                    });
                }
            }
        }

        using var spe = Registry.LocalMachine.OpenSubKey(Nt + @"\SilentProcessExit");
        foreach (var exe in spe?.GetSubKeyNames() ?? [])
        {
            using var k = spe!.OpenSubKey(exe);
            if (Str(k, "MonitorProcess") is not { } monitor)
            {
                continue;
            }

            var on = (flags.GetValueOrDefault(exe) & MonitorSilentProcessExit) != 0;
            list.Add(new InventoryItem(InventoryKind.Ifeo, $@"SilentProcessExit\{exe}", exe, monitor, exe + " 退出时运行" + (on ? string.Empty : " | 未生效（缺 GlobalFlag 0x200）"), null, null)
            {
                Enabled = on,
            });
        }
    }

    private static void DefenderExclusions(List<InventoryItem> list)
    {
        using var root = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions");
        foreach (var (sub, label) in new[] { ("Paths", "路径"), ("Extensions", "扩展名"), ("Processes", "进程"), ("IpAddresses", "地址") })
        {
            using var k = root?.OpenSubKey(sub);
            foreach (var value in k?.GetValueNames() ?? [])
            {
                list.Add(new InventoryItem(InventoryKind.DefenderExclusion, $@"{sub}\{value}", value, sub is "Paths" or "Processes" ? value : null, "不扫描的" + label, null, null));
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
