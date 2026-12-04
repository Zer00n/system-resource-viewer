using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Management;
using System.Runtime.Versioning;
using Srv.Core;

namespace Srv.Engine;

/// <summary>
/// Finds out whether Sysmon is on, and turns on the built-in one with the recommended config.
/// An existing Sysmon (built-in with its own config, or the standalone download) is never changed.
/// </summary>
[SupportedOSPlatform("windows")]
/// <param name="recommendedConfigPath">Where the recommended config file is (it ships inside the page assembly).</param>
internal sealed class WindowsSysmonControl(string channel, Func<string> recommendedConfigPath) : ISysmonControl
{
    private string RecommendedConfigPath => recommendedConfigPath();

    private static string BuiltInExe => Path.Combine(Environment.SystemDirectory, "sysmon.exe");

    private (DateTime At, SysmonFacts Facts)? _cache;

    /// <summary>Reads facts; the feature query is slow, so an answer is reused for a minute.</summary>
    public async Task<SysmonFacts> ReadAsync(CancellationToken ct)
    {
        if (_cache is { } c && DateTime.UtcNow - c.At < TimeSpan.FromMinutes(1))
        {
            return c.Facts;
        }

        var facts = await ReadFreshAsync(ct);
        _cache = (DateTime.UtcNow, facts);
        return facts;
    }

    private async Task<SysmonFacts> ReadFreshAsync(CancellationToken ct)
    {
        var admin = CollectorSession.IsAdministrator();
        var services = Services();
        string? feature = null;
        if (admin)
        {
            var (code, output) = await RunAsync("powershell.exe",
                ["-NoProfile", "-NonInteractive", "-Command",
                 "$f = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue; if ($f) { [string]$f.State } else { 'NotPresent' }"],
                TimeSpan.FromSeconds(90), ct);
            feature = code == 0 && output.Trim() is { Length: > 0 } s ? s.Split('\n')[^1].Trim() : null;
        }

        string? dump = null;
        var installed = services.FirstOrDefault();
        if (admin && installed?.ImagePath is { } image && File.Exists(image))
        {
            var (code, output) = await RunAsync(image, ["-c"], TimeSpan.FromSeconds(30), ct);
            dump = code == 0 || output.Length > 0 ? StripBanner(output) : null;
        }

        return new SysmonFacts(admin, feature, services, ChannelState(channel), dump, File.Exists(BuiltInExe) ? BuiltInExe : null);
    }

    public async Task<string?> ApplyRecommendedAsync(SysmonPlan plan, CancellationToken ct)
    {
        // Check again right before changing anything: the page may be stale.
        _cache = null;
        var fresh = SysmonSetup.Plan(await ReadAsync(ct));
        try
        {
            return await ApplyAsync(fresh, ct);
        }
        finally
        {
            _cache = null;
        }
    }

    private async Task<string?> ApplyAsync(SysmonPlan fresh, CancellationToken ct)
    {
        if (!fresh.CanApply)
        {
            return fresh.Summary;
        }

        if (!File.Exists(RecommendedConfigPath))
        {
            return $"找不到推荐配置文件：{RecommendedConfigPath}";
        }

        if (fresh.Stage == SysmonStage.FeatureOff)
        {
            Console.WriteLine("Sysmon: enabling the Windows optional feature...");
            var (code, output) = await RunAsync("powershell.exe",
                ["-NoProfile", "-NonInteractive", "-Command",
                 "Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart -ErrorAction Stop | Out-Null; [string](Get-WindowsOptionalFeature -Online -FeatureName Sysmon).State"],
                TimeSpan.FromMinutes(10), ct);
            var state = output.Trim().Split('\n')[^1].Trim();
            if (code != 0 || state is not ("Enabled" or "EnablePending"))
            {
                return $"开启 Windows 功能 Sysmon 失败（{state}）：{Tail(output)}";
            }

            if (state == "EnablePending")
            {
                return "Windows 功能 Sysmon 已开启，但需要重启电脑后才能完成。重启后再点一次“一键启用”。";
            }
        }

        if (!File.Exists(BuiltInExe))
        {
            return $"功能已开启，但没有找到 {BuiltInExe}。";
        }

        Console.WriteLine("Sysmon: installing with the recommended config...");
        var (rc, log) = await RunAsync(BuiltInExe, ["-accepteula", "-i", RecommendedConfigPath], TimeSpan.FromMinutes(2), ct);
        if (rc != 0)
        {
            return $"sysmon -i 失败（退出码 {rc}）：{Tail(log)}";
        }

        return null;
    }

    private static List<SysmonService> Services()
    {
        var list = new List<SysmonService>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Name, PathName, State FROM Win32_Service WHERE Name LIKE 'Sysmon%'");
            foreach (var o in searcher.Get())
            {
                using (o)
                {
                    var name = o["Name"]?.ToString() ?? "Sysmon";
                    var image = ImagePath(o["PathName"]?.ToString());
                    var builtIn = image is not null
                        && Path.GetDirectoryName(image) is { } dir
                        && dir.Equals(Environment.SystemDirectory, StringComparison.OrdinalIgnoreCase);
                    list.Add(new SysmonService(name, image, o["State"]?.ToString() ?? "Unknown", builtIn));
                }
            }
        }
        catch (ManagementException)
        {
        }

        return list;
    }

    /// <summary>Win32_Service.PathName may be quoted and carry arguments.</summary>
    private static string? ImagePath(string? pathName)
    {
        if (string.IsNullOrWhiteSpace(pathName))
        {
            return null;
        }

        var p = pathName.Trim();
        if (p.StartsWith('"'))
        {
            var end = p.IndexOf('"', 1);
            return end > 1 ? p[1..end] : p.Trim('"');
        }

        var exe = p.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return exe > 0 ? p[..(exe + 4)] : p;
    }

    private static string ChannelState(string channel)
    {
        try
        {
            using var config = new EventLogConfiguration(channel);
            return config.IsEnabled ? "ok" : "disabled";
        }
        catch (EventLogNotFoundException)
        {
            return "missing";
        }
        catch (UnauthorizedAccessException)
        {
            return "denied";
        }
        catch (EventLogException)
        {
            return "missing";
        }
    }

    /// <summary>Drops the "System Monitor vX - ... Sysinternals" header lines from sysmon output.</summary>
    private static string StripBanner(string output)
    {
        var lines = output.Replace("\r", string.Empty).Split('\n').ToList();
        var start = lines.FindIndex(l => l.StartsWith("Current configuration", StringComparison.OrdinalIgnoreCase));
        return string.Join('\n', start >= 0 ? lines[start..] : lines).Trim();
    }

    private static string Tail(string s)
    {
        s = s.Trim();
        return s.Length > 400 ? "…" + s[^400..] : s.Length == 0 ? "（没有输出）" : s;
    }

    private static async Task<(int Code, string Output)> RunAsync(string exe, IEnumerable<string> args, TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(exe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        try
        {
            using var p = Process.Start(psi)!;
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(timeout);
            var stdout = p.StandardOutput.ReadToEndAsync(limit.Token);
            var stderr = p.StandardError.ReadToEndAsync(limit.Token);
            try
            {
                await p.WaitForExitAsync(limit.Token);
            }
            catch (OperationCanceledException)
            {
                p.Kill(entireProcessTree: true);
                return (-1, $"{Path.GetFileName(exe)} 超过 {timeout.TotalSeconds:0} 秒没有结束");
            }

            return (p.ExitCode, (await stdout) + (await stderr));
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            return (-1, e.Message);
        }
    }
}
