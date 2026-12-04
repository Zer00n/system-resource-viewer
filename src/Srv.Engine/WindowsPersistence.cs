using System.Management;
using Microsoft.Win32;
using Srv.Core;
using Srv.Core.Apps;

namespace Srv.Engine;

/// <summary>
/// P1 persistence points (task book §5.3): WMI subscriptions, packaged-app startup tasks, Explorer
/// extensions, COM servers, URL protocols, firewall rules, PATH folders, and the task cache check for
/// hidden scheduled tasks.
/// </summary>
internal sealed partial class WindowsInventory
{
    private const string AppDataKey = @"_Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";

    /// <summary>Each __FilterToConsumerBinding in root\subscription with its consumer's command or script.</summary>
    private static void Wmi(List<InventoryItem> list)
    {
        try
        {
            var scope = new ManagementScope(@"\\.\root\subscription");
            scope.Connect();
            using var bindings = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM __FilterToConsumerBinding"));
            foreach (ManagementObject b in bindings.Get())
            {
                using (b)
                {
                    var consumerPath = b["Consumer"] as string;
                    var filterPath = b["Filter"] as string;
                    if (consumerPath is null)
                    {
                        continue;
                    }

                    using var consumer = new ManagementObject(scope, new ManagementPath(consumerPath), null);
                    consumer.Get();
                    string? query = null;
                    if (filterPath is not null)
                    {
                        using var filter = new ManagementObject(scope, new ManagementPath(filterPath), null);
                        filter.Get();
                        query = filter["Query"] as string;
                    }

                    var cls = consumer.ClassPath.ClassName;
                    var name = consumer["Name"] as string ?? consumerPath;
                    string? path = null;
                    string? flags = null;
                    switch (cls)
                    {
                        case "CommandLineEventConsumer":
                            path = consumer["CommandLineTemplate"] as string ?? consumer["ExecutablePath"] as string;
                            break;
                        case "ActiveScriptEventConsumer":
                            path = consumer["ScriptFileName"] as string;
                            flags = "script";
                            break;
                    }

                    var detail = cls + (query is null ? string.Empty : " | 条件：" + (query.Length > 160 ? query[..160] + "…" : query));
                    list.Add(new InventoryItem(InventoryKind.Wmi, consumerPath, name, path, detail, null, null) { Enabled = true, Flags = flags });
                }
            }
        }
        catch (ManagementException e)
        {
            throw new IOException("WMI: " + e.Message, e);
        }
        catch (System.Runtime.InteropServices.COMException e)
        {
            throw new IOException("WMI: " + e.Message, e);
        }
    }

    /// <summary>StartupTask entries of packaged apps, per user, with their on/off state.</summary>
    private static void AppxStartup(List<InventoryItem> list, IReadOnlyList<UserHive> users)
    {
        foreach (var u in users)
        {
            using var root = Registry.Users.OpenSubKey(u.Sid + AppDataKey);
            foreach (var family in root?.GetSubKeyNames() ?? [])
            {
                using var app = root!.OpenSubKey(family);
                foreach (var task in app?.GetSubKeyNames() ?? [])
                {
                    using var k = app!.OpenSubKey(task);
                    if (k?.GetValue("State") is not int state)
                    {
                        continue;
                    }

                    var (on, text) = InventoryParsing.AppxStartupState(state);
                    var appName = family.Split('_')[0];
                    list.Add(new InventoryItem(InventoryKind.AppxStartup, $@"{u.Label}\AppX\{family}\{task}", $"{appName} ({task})", family, text, null, null)
                    {
                        Enabled = on,
                    });
                }
            }
        }
    }

    /// <summary>Context-menu handlers of files, folders and drives, with the DLL each loads.</summary>
    private static void ShellExtensions(List<InventoryItem> list, IReadOnlyList<UserHive> users)
    {
        var roots = new List<(Func<RegistryKey?> Open, string Label)> { (() => Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Classes"), "HKLM") };
        roots.AddRange(users.Select(u => ((Func<RegistryKey?>)(() => Registry.Users.OpenSubKey(u.Sid + @"\Software\Classes")), u.Label)));
        foreach (var (open, label) in roots)
        {
            using var classes = open();
            if (classes is null)
            {
                continue;
            }

            foreach (var type in new[] { "*", "AllFilesystemObjects", "Directory", @"Directory\Background", "Drive", "Folder" })
            {
                foreach (var (handler, what) in new[] { ("ContextMenuHandlers", "右键菜单"), ("PropertySheetHandlers", "属性页"), ("DragDropHandlers", "拖放"), ("CopyHookHandlers", "复制挂钩"), ("ColumnHandlers", "列") })
                {
                    using var handlers = classes.OpenSubKey(type + @"\shellex\" + handler);
                    foreach (var name in handlers?.GetSubKeyNames() ?? [])
                    {
                        using var h = handlers!.OpenSubKey(name);
                        var clsid = (h?.GetValue(null) as string)?.Trim() is { Length: > 0 } v && v.StartsWith('{') ? v : name.StartsWith('{') ? name : null;
                        if (clsid is null)
                        {
                            continue;
                        }

                        var server = ComServer(clsid);
                        var key = handler == "ContextMenuHandlers" ? $@"{label}\{type}\{name}" : $@"{label}\{type}\{handler}\{name}";
                        list.Add(new InventoryItem(InventoryKind.ShellExtension, key, name, server, $"{what}（{type}） | {clsid}", null, null)
                        {
                            Enabled = server is not null,
                        });
                    }
                }
            }
        }

        // Explorer-wide hooks: icon overlays, shell service objects, execute hooks, browser helper objects.
        foreach (var (view, label) in new[] { (RegistryView.Registry64, "HKLM"), (RegistryView.Registry32, "HKLM32") })
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            void Clsid(string place, string what, string name, string? clsid)
            {
                if (clsid is not { Length: > 0 } || !clsid.StartsWith('{'))
                {
                    return;
                }

                var server = ComServer(clsid);
                list.Add(new InventoryItem(InventoryKind.ShellExtension, $@"{label}\{place}\{name}", name.Trim(), server, $"{what} | {clsid}", null, null) { Enabled = server is not null });
            }

            foreach (var (place, what, subkeys) in new[]
            {
                (@"Explorer\ShellIconOverlayIdentifiers", "图标叠加", true),
                (@"Explorer\Browser Helper Objects", "浏览器辅助对象", true),
                (@"Explorer\ShellServiceObjects", "外壳服务对象", true),
                ("ShellServiceObjectDelayLoad", "外壳服务对象", false),
                (@"Explorer\ShellExecuteHooks", "ShellExecute 挂钩", false),
                (@"Explorer\SharedTaskScheduler", "共享任务调度", false),
            })
            {
                using var k = hklm.OpenSubKey(Cv + @"\" + place);
                if (k is null)
                {
                    continue;
                }

                if (subkeys)
                {
                    foreach (var n in k.GetSubKeyNames())
                    {
                        using var c = k.OpenSubKey(n);
                        Clsid(place, what, n, n.StartsWith('{') ? n : c?.GetValue(null) as string);
                    }
                }
                else
                {
                    foreach (var n in k.GetValueNames().Where(n => n.Length > 0))
                    {
                        Clsid(place, what, n, n.StartsWith('{') ? n : k.GetValue(n) as string);
                    }
                }
            }
        }
    }

    /// <summary>
    /// COM servers registered per user (they take precedence over the machine's, a known hijack), and
    /// machine ones whose file is in a folder users can change.
    /// </summary>
    private static void ComServers(List<InventoryItem> list, IReadOnlyList<UserHive> users, string systemRoot)
    {
        foreach (var u in users)
        {
            using var clsids = Registry.Users.OpenSubKey(u.Sid + @"\Software\Classes\CLSID");
            foreach (var clsid in clsids?.GetSubKeyNames() ?? [])
            {
                if (Server(clsids!, clsid) is { } s)
                {
                    list.Add(new InventoryItem(InventoryKind.Com, $@"{u.Label}\CLSID\{clsid}", Name(clsids!, clsid), s.Path, "用户注册 | " + s.Kind, null, null)
                    {
                        Enabled = true,
                        Flags = "per_user",
                    });
                }
            }
        }

        foreach (var (view, label) in new[] { (RegistryView.Registry64, "HKLM"), (RegistryView.Registry32, "HKLM32") })
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var clsids = hklm.OpenSubKey(@"SOFTWARE\Classes\CLSID");
            foreach (var clsid in clsids?.GetSubKeyNames() ?? [])
            {
                if (Server(clsids!, clsid) is { } s
                    && Environment.ExpandEnvironmentVariables(s.Path.Trim('"')) is var file && file.Length > 3 && file[1] == ':'
                    && AppClustering.IsUserWritable(file, systemRoot))
                {
                    list.Add(new InventoryItem(InventoryKind.Com, $@"{label}\CLSID\{clsid}", Name(clsids!, clsid), s.Path, "用户可写目录 | " + s.Kind, null, null)
                    {
                        Enabled = true,
                        Flags = "user_writable",
                    });
                }
            }
        }

        static (string Path, string Kind)? Server(RegistryKey clsids, string clsid)
        {
            foreach (var kind in new[] { "InprocServer32", "LocalServer32" })
            {
                try
                {
                    using var k = clsids.OpenSubKey(clsid + @"\" + kind);
                    if (k?.GetValue(null, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string v && v.Trim().Length > 0)
                    {
                        return (v.Trim(), kind);
                    }
                }
                catch (System.Security.SecurityException)
                {
                }
            }

            return null;
        }

        static string Name(RegistryKey clsids, string clsid)
        {
            using var k = clsids.OpenSubKey(clsid);
            return (k?.GetValue(null) as string)?.Trim() is { Length: > 0 } n ? n : clsid;
        }
    }

    /// <summary>Classes marked "URL Protocol" and the command their links open.</summary>
    private static void UrlProtocols(List<InventoryItem> list, IReadOnlyList<UserHive> users)
    {
        var roots = new List<(Func<RegistryKey?> Open, string Label)> { (() => Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Classes"), "HKLM") };
        roots.AddRange(users.Select(u => ((Func<RegistryKey?>)(() => Registry.Users.OpenSubKey(u.Sid + @"\Software\Classes")), u.Label)));
        foreach (var (open, label) in roots)
        {
            using var classes = open();
            foreach (var name in classes?.GetSubKeyNames() ?? [])
            {
                if (name.StartsWith('.') || name.StartsWith('{') || name.Contains('.', StringComparison.Ordinal))
                {
                    continue; // extensions, CLSIDs and ProgIDs (Vendor.Thing) are not protocols
                }

                try
                {
                    using var k = classes!.OpenSubKey(name);
                    if (k is null || !k.GetValueNames().Contains("URL Protocol", StringComparer.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    using var cmd = k.OpenSubKey(@"shell\open\command");
                    var command = cmd?.GetValue(null, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    list.Add(new InventoryItem(InventoryKind.UrlProtocol, $@"{label}\{name}", name + ":", command?.Trim(), (k.GetValue(null) as string)?.Trim(), null, null)
                    {
                        Enabled = !string.IsNullOrWhiteSpace(command),
                    });
                }
                catch (System.Security.SecurityException)
                {
                }
            }
        }
    }

    /// <summary>Firewall rules that name a program.</summary>
    private static void Firewall(List<InventoryItem> list)
    {
        using var rules = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
        foreach (var id in rules?.GetValueNames() ?? [])
        {
            if (rules!.GetValue(id) is not string value)
            {
                continue;
            }

            var r = InventoryParsing.FirewallRule(value);
            if (!r.TryGetValue("App", out var app) || app.Length == 0 || app.Equals("System", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var name = Resolve(r.GetValueOrDefault("Name")) ?? id;
            var detail = string.Join(" ", new[] { r.GetValueOrDefault("Action") == "Block" ? "阻止" : "允许", r.GetValueOrDefault("Dir") == "Out" ? "出站" : "入站",
                r.GetValueOrDefault("Protocol") switch { "6" => "TCP", "17" => "UDP", null => null, var p => "协议 " + p },
                r.TryGetValue("LPort", out var lp) ? "本地端口 " + lp : null }.Where(x => x is not null));
            list.Add(new InventoryItem(InventoryKind.Firewall, id, name, app, detail, null, null)
            {
                Enabled = string.Equals(r.GetValueOrDefault("Active"), "TRUE", StringComparison.OrdinalIgnoreCase),
            });
        }
    }

    /// <summary>Folders in the machine and each user's PATH; a machine folder users can change lets them plant programs found by name.</summary>
    private static void PathDirs(List<InventoryItem> list, IReadOnlyList<UserHive> users, string systemRoot)
    {
        void Add(RegistryKey? env, string label, bool machine)
        {
            if (env?.GetValue("Path", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string value)
            {
                return;
            }

            foreach (var dir in InventoryParsing.PathEntries(value))
            {
                var expanded = Environment.ExpandEnvironmentVariables(dir);
                var flags = new List<string>();
                if (!Directory.Exists(expanded))
                {
                    flags.Add("missing");
                }
                else if (machine && expanded.Length > 3 && expanded[1] == ':' && AppClustering.IsUserWritable(expanded + "\\", systemRoot))
                {
                    flags.Add("user_writable");
                }

                list.Add(new InventoryItem(InventoryKind.PathDir, $@"{label}\PATH\{dir}", dir, dir, machine ? "系统 PATH" : "用户 PATH", null, null)
                {
                    Enabled = true,
                    Target = expanded,
                    Flags = flags.Count == 0 ? null : string.Join(",", flags),
                });
            }
        }

        using (var env = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"))
        {
            Add(env, "HKLM", machine: true);
        }

        foreach (var u in users)
        {
            using var env = Registry.Users.OpenSubKey(u.Sid + @"\Environment");
            Add(env, u.Label, machine: false);
        }
    }

    /// <summary>
    /// Compares the task files with the task cache: a cached task without a security descriptor (SD) is
    /// hidden from the Task Scheduler tools; one with no file runs from the cache alone.
    /// </summary>
    private static List<InventoryItem> TaskCacheCheck(List<InventoryItem> tasks)
    {
        var cache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        void Walk(RegistryKey k, string path)
        {
            foreach (var sub in k.GetSubKeyNames())
            {
                using var c = k.OpenSubKey(sub);
                if (c is null)
                {
                    continue;
                }

                var p = path + @"\" + sub;
                if (c.GetValue("Id") is string)
                {
                    cache[p] = c.GetValue("SD") is byte[] { Length: > 0 };
                }

                Walk(c, p);
            }
        }

        using (var tree = Registry.LocalMachine.OpenSubKey(Nt + @"\Schedule\TaskCache\Tree"))
        {
            if (tree is null)
            {
                return tasks;
            }

            Walk(tree, string.Empty);
        }

        var result = tasks.Select(t => cache.TryGetValue(t.Key, out var hasSd) && !hasSd
            ? t with { Detail = t.Detail + " | 任务缓存无安全描述符（被隐藏）", Flags = string.IsNullOrEmpty(t.Flags) ? "no_sd" : t.Flags + ",no_sd" }
            : t).ToList();
        var files = new HashSet<string>(tasks.Select(t => t.Key), StringComparer.OrdinalIgnoreCase);
        foreach (var (path, hasSd) in cache.Where(c => !files.Contains(c.Key)))
        {
            result.Add(new InventoryItem(InventoryKind.Task, path, path.TrimStart('\\'), null, "只在任务缓存里，没有任务文件" + (hasSd ? string.Empty : " | 无安全描述符"), null, null)
            {
                Flags = hasSd ? "no_file" : "no_file,no_sd",
            });
        }

        return result;
    }
}
