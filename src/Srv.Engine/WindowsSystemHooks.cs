using Microsoft.Win32;
using Srv.Core;

namespace Srv.Engine;

/// <summary>
/// The remaining places autorunsc lists under Logon, Winlogon, Boot Execute, Drivers and Image Hijacks
/// (M3-5 comparison), read as <see cref="InventoryKind.SystemHook"/> items, plus file-type command hijacks
/// as <see cref="InventoryKind.Ifeo"/>.
/// </summary>
internal sealed partial class WindowsInventory
{
    private static void SystemHooks(List<InventoryItem> list)
    {
        void Add(string key, string name, string? path, string detail, bool enabled = true, string? flags = null) =>
            list.Add(new InventoryItem(InventoryKind.SystemHook, key, name, path, detail, null, null) { Enabled = enabled, Flags = flags });
        static string Sys(string file, string ext) =>
            file.Contains('\\') || file.Contains('.') ? file : $@"%SystemRoot%\System32\{file}{ext}";

        // Programs the session manager runs before Windows starts (autochk).
        using (var sm = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager"))
        {
            foreach (var name in new[] { "BootExecute", "SetupExecute", "Execute", "S0InitialCommand" })
            {
                var values = sm?.GetValue(name) switch { string[] a => a, string v => [v], _ => [] };
                foreach (var v in values.Where(v => !string.IsNullOrWhiteSpace(v)))
                {
                    var parts = v.Trim().Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
                    var (program, args) = parts[0].Equals("autocheck", StringComparison.OrdinalIgnoreCase) && parts.Length > 1
                        ? (parts[1].Split(' ', 2)[0], parts[1].Split(' ', 2).ElementAtOrDefault(1))
                        : (parts[0], parts.ElementAtOrDefault(1));
                    var normal = name == "BootExecute" && v.Trim().StartsWith("autocheck autochk ", StringComparison.OrdinalIgnoreCase);
                    Add($@"SessionManager\{name}\{v.Trim()}", v.Trim(), Sys(program, ".exe") + (args is null ? string.Empty : " " + args), "开机前运行（" + name + "）",
                        flags: normal ? null : "non_default");
                }
            }
        }

        // Active Setup: runs once per user at sign-in.
        foreach (var (view, label) in new[] { (RegistryView.Registry64, "HKLM"), (RegistryView.Registry32, "HKLM32") })
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var setup = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Active Setup\Installed Components");
            foreach (var id in setup?.GetSubKeyNames() ?? [])
            {
                using var k = setup!.OpenSubKey(id);
                if (Str(k, "StubPath") is not { } stub)
                {
                    continue;
                }

                var installed = k!.GetValue("IsInstalled") is not int i || i != 0;
                Add($@"{label}\ActiveSetup\{id}", Resolve(Str(k, null!)) ?? id, stub, "Active Setup：每个用户登录时运行一次", installed);
            }
        }

        // Remote Desktop session programs.
        using (var rdp = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd"))
        {
            foreach (var p in (Str(rdp, "StartupPrograms") ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                Add($@"rdpwd\StartupPrograms\{p}", p, Sys(p, ".exe"), "远程桌面会话开始时运行");
            }
        }

        // Winlogon helpers besides Shell and Userinit.
        using (var wl = Registry.LocalMachine.OpenSubKey(Nt + @"\Winlogon"))
        {
            foreach (var name in new[] { "VmApplet", "AppSetup", "Taskman", "GinaDLL", "System" })
            {
                foreach (var p in (Str(wl, name) ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                {
                    Add($@"Winlogon\{name}\{p}", p, p, "登录时（Winlogon " + name + "）");
                }
            }

            using var notify = wl?.OpenSubKey("Notify");
            foreach (var n in notify?.GetSubKeyNames() ?? [])
            {
                using var k = notify!.OpenSubKey(n);
                Add($@"Winlogon\Notify\{n}", n, Str(k, "DllName"), "Winlogon 通知");
            }

            using var shells = wl?.OpenSubKey(@"AlternateShells\AvailableShells");
            foreach (var n in shells?.GetValueNames() ?? [])
            {
                if (Str(shells, n) is { } shell)
                {
                    Add($@"Winlogon\AlternateShells\{n}", shell, shell, "备用外壳");
                }
            }

            using var gp = wl?.OpenSubKey("GpExtensions");
            foreach (var id in gp?.GetSubKeyNames() ?? [])
            {
                using var k = gp!.OpenSubKey(id);
                if (Str(k, "DllName") is { } dll)
                {
                    Add($@"Winlogon\GpExtensions\{id}", Resolve(Str(k, null!)) ?? id, dll, "组策略扩展");
                }
            }
        }

        // Credential providers, their filters and pre-logon access providers.
        foreach (var (sub, what) in new[] { ("Credential Providers", "凭据提供程序"), ("Credential Provider Filters", "凭据提供程序过滤器"), ("PLAP Providers", "登录前访问提供程序") })
        {
            using var k = Registry.LocalMachine.OpenSubKey(Cv + @"\Authentication\" + sub);
            foreach (var id in k?.GetSubKeyNames() ?? [])
            {
                using var p = k!.OpenSubKey(id);
                Add($@"Authentication\{sub}\{id}", Str(p, null!) ?? id, ComServer(id), what);
            }
        }

        // LSA packages: loaded into lsass.
        using (var lsa = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa"))
        using (var os = lsa?.OpenSubKey("OSConfig"))
        {
            foreach (var (k, name) in new[] { (lsa, "Authentication Packages"), (lsa, "Notification Packages"), (lsa, "Security Packages"), (os, "Security Packages") })
            {
                var values = k?.GetValue(name) switch { string[] a => a, string v => v.Split(' ', ','), _ => [] };
                foreach (var v in values.Select(v => v.Trim().Trim('"')).Where(v => v.Length > 0))
                {
                    Add($@"Lsa\{(k == os ? "OSConfig\\" : string.Empty)}{name}\{v}", v, Sys(v, ".dll"), "LSA " + name);
                }
            }
        }

        // Print monitors: loaded by the spooler.
        using (var monitors = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Print\Monitors"))
        {
            foreach (var m in monitors?.GetSubKeyNames() ?? [])
            {
                using var k = monitors!.OpenSubKey(m);
                if (Str(k, "Driver") is { } dll)
                {
                    Add($@"Print\Monitors\{m}", m, Sys(dll, string.Empty), "打印监视器");
                }
            }
        }

        // Network providers: told the password at every sign-in.
        using (var order = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\NetworkProvider\Order"))
        {
            foreach (var p in (Str(order, "ProviderOrder") ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{p}\NetworkProvider");
                Add($@"NetworkProvider\{p}", Str(k, "Name") ?? p, Str(k, "ProviderPath"), "网络提供程序（登录时收到密码）");
            }
        }

        // AppInit_DLLs (loaded into every program that uses user32) and the icon service library.
        foreach (var (view, label) in new[] { (RegistryView.Registry64, "HKLM"), (RegistryView.Registry32, "HKLM32") })
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var w = hklm.OpenSubKey(Nt + @"\Windows");
            var load = w?.GetValue("LoadAppInit_DLLs") is int l && l != 0;
            foreach (var dll in (Str(w, "AppInit_DLLs") ?? string.Empty).Split([',', ' '], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                Add($@"{label}\AppInit_DLLs\{dll}", dll, dll, "AppInit_DLLs" + (load ? string.Empty : "（未启用）"), load, "appinit");
            }

            if (label == "HKLM" && Str(w, "IconServiceLib") is { } icon)
            {
                Add(@"Windows\IconServiceLib", icon, Sys(icon, string.Empty), "图标服务库");
            }
        }

        // Font drivers.
        using (var fonts = Registry.LocalMachine.OpenSubKey(Nt + @"\Font Drivers"))
        {
            foreach (var n in fonts?.GetValueNames() ?? [])
            {
                if (Str(fonts, n) is { } dll)
                {
                    Add($@"FontDrivers\{n}", n, Sys(dll, string.Empty), "字体驱动");
                }
            }
        }
    }

    /// <summary>
    /// What opening a program or script file runs. Windows runs the file itself ("%1" %*); anything else
    /// in front of it sees every launch.
    /// </summary>
    private static void FileTypeHijacks(List<InventoryItem> list)
    {
        foreach (var cls in new[] { "exefile", "comfile", "batfile", "cmdfile", "piffile", "scrfile", "htafile", "htmlfile", "regfile", "vbsfile", "jsfile", "txtfile" })
        {
            using var k = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Classes\{cls}\shell\open\command");
            if (k?.GetValue(null, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string command || command.Trim().Length == 0)
            {
                continue;
            }

            var c = command.Trim();
            var self = c.StartsWith("\"%1\"", StringComparison.Ordinal) || c.StartsWith("%1", StringComparison.Ordinal);
            var expectedSelf = cls is "exefile" or "comfile" or "batfile" or "cmdfile" or "piffile" or "scrfile";
            list.Add(new InventoryItem(InventoryKind.Ifeo, $@"Assoc\{cls}", cls, self ? null : c, "打开 " + cls + " 时运行：" + c, null, null)
            {
                Enabled = true,
                Flags = expectedSelf && !self ? "non_default" : null,
            });
        }
    }
}
