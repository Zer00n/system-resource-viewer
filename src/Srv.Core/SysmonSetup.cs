using System.Text.Json.Serialization;

namespace Srv.Core;

/// <summary>A Windows service whose name starts with "Sysmon".</summary>
/// <param name="BuiltIn">Runs from System32: the Windows 11 built-in Sysmon. Otherwise the Sysinternals download.</param>
public sealed record SysmonService(string Name, string? ImagePath, string Status, bool BuiltIn);

/// <summary>What the program could find out about Sysmon on this PC.</summary>
/// <param name="IsAdmin">Some facts (feature state, current config) need administrator rights.</param>
/// <param name="FeatureState">"Enabled", "Disabled", "EnablePending", null when unknown, "NotPresent" when Windows has no such feature.</param>
/// <param name="ChannelState">"ok", "missing", "disabled" or "denied".</param>
/// <param name="ConfigDump">Output of <c>sysmon -c</c> (the active rules), when it could be read.</param>
/// <param name="SysmonExe">Path of the built-in sysmon.exe, when present.</param>
public sealed record SysmonFacts(
    bool IsAdmin,
    string? FeatureState,
    IReadOnlyList<SysmonService> Services,
    string ChannelState,
    string? ConfigDump,
    string? SysmonExe);

/// <summary>Where Sysmon stands, in one word, for the page.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<SysmonStage>))]
public enum SysmonStage
{
    /// <summary>Installed and its log is readable: nothing to do.</summary>
    Ready,

    /// <summary>The standalone Sysinternals Sysmon is installed; the built-in one cannot run beside it. Left alone.</summary>
    Standalone,

    /// <summary>Installed but the log cannot be read or is disabled.</summary>
    LogProblem,

    /// <summary>Built-in feature on (or unknown) but no Sysmon service yet: install with the recommended config.</summary>
    NotInstalled,

    /// <summary>The optional feature is off: turn it on, then install.</summary>
    FeatureOff,

    /// <summary>This Windows has no built-in Sysmon.</summary>
    Unsupported,

    /// <summary>Not enough rights to tell or to change anything.</summary>
    NeedsAdmin,
}

/// <summary>What the page shows and whether "一键启用" is offered.</summary>
public sealed record SysmonPlan(SysmonStage Stage, string Summary, bool CanApply, IReadOnlyList<string> Steps, SysmonFacts Facts);

/// <summary>Decides what to tell the user and what one-click apply would do. Never overwrites an existing setup.</summary>
public static class SysmonSetup
{
    public static SysmonPlan Plan(SysmonFacts f)
    {
        var standalone = f.Services.FirstOrDefault(s => !s.BuiltIn);
        var builtIn = f.Services.FirstOrDefault(s => s.BuiltIn);

        if (standalone is not null)
        {
            return new SysmonPlan(SysmonStage.Standalone,
                $"已安装独立版 Sysmon（服务 {standalone.Name}）。程序会直接读取它的日志，不会改动它的配置。系统内置的 Sysmon 不能和独立版同时使用。",
                false, [], f);
        }

        if (builtIn is not null)
        {
            return f.ChannelState == "ok"
                ? new SysmonPlan(SysmonStage.Ready,
                    "系统内置的 Sysmon 已启用并在记录，采集时会读取它的日志。已有配置保持不变。", false, [], f)
                : new SysmonPlan(SysmonStage.LogProblem,
                    f.ChannelState == "denied"
                        ? "Sysmon 已安装，但当前权限读不到它的日志，以管理员身份运行后即可读取。"
                        : $"Sysmon 已安装（服务 {builtIn.Name}），但日志通道{(f.ChannelState == "disabled" ? "被禁用了" : "不存在")}。请在事件查看器里检查 Microsoft-Windows-Sysmon/Operational。",
                    false, [], f);
        }

        if (!f.IsAdmin && f.FeatureState is null)
        {
            return new SysmonPlan(SysmonStage.NeedsAdmin,
                "没有找到 Sysmon 服务。要查看能否启用系统内置的 Sysmon，需要以管理员身份运行本程序。", false, [], f);
        }

        if (f.FeatureState == "NotPresent")
        {
            return new SysmonPlan(SysmonStage.Unsupported,
                "这台电脑的 Windows 没有内置 Sysmon（需要较新的 Windows 11）。可以从 Sysinternals 下载独立版安装，本程序同样能读取。", false, [], f);
        }

        var installStep = "安装 Sysmon 服务并应用推荐配置（sysmon -accepteula -i 推荐配置.xml）";
        if (f.FeatureState is "Enabled" or null || f.SysmonExe is not null)
        {
            return new SysmonPlan(SysmonStage.NotInstalled,
                "系统内置的 Sysmon 功能已开启，但还没有安装服务。一键启用会用推荐配置安装，只记录进程启动和结束、网络连接、DNS 查询、文件创建和删除。",
                f.IsAdmin, [installStep], f);
        }

        return new SysmonPlan(SysmonStage.FeatureOff,
            "系统内置的 Sysmon 还没有开启。一键启用会先开启这个 Windows 功能，再用推荐配置安装，不需要重启。",
            f.IsAdmin,
            ["开启 Windows 可选功能 Sysmon（Enable-WindowsOptionalFeature -Online -FeatureName Sysmon）", installStep],
            f);
    }
}

/// <summary>Reads Sysmon facts and applies the recommended setup; implemented by the Windows collector.</summary>
public interface ISysmonControl
{
    Task<SysmonFacts> ReadAsync(CancellationToken ct);

    /// <summary>
    /// Carries out <see cref="SysmonPlan.Steps"/> for a plan with <see cref="SysmonPlan.CanApply"/>.
    /// Returns null on success, else a message. Must not touch an existing Sysmon install.
    /// </summary>
    Task<string?> ApplyRecommendedAsync(SysmonPlan plan, CancellationToken ct);
}
