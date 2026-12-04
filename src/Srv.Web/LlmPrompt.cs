using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Srv.Core;
using Srv.Storage;

namespace Srv.Web;

/// <summary>
/// Turns the aggregated data for a time range into the text sent to the model. Only summaries go
/// out: program names and paths, folders, byte counts, start counts, the hosts programs connected
/// to. No file names, no command lines, the Windows account name is replaced by %USERPROFILE%, and
/// private (LAN) addresses are replaced by a placeholder.
/// </summary>
public static partial class LlmPrompt
{
    public const string DefaultSystemPrompt = """
        你是一名 Windows 系统分析助手。用户在电脑上运行了一个采集器，记录了每个程序的硬盘读写、读写最多的目录、CPU/内存/GPU 占用和网络流量、新启动的进程，以及每个程序的网络连接和 DNS 查询（连了哪些域名或地址），还有期间系统新增或变更的软件、服务、驱动、计划任务和启动项。程序后面可能注明数字签名情况和用户自己的标记（已知/可疑）。下面会给出某个时段的汇总数据。

        请用中文回答，按下面的顺序：
        1. 一句话结论：这段时间硬盘（以及 CPU、风扇、网络，如果数据显示它们也很忙）主要在忙什么。
        2. 主要来源：逐个说明占比较大的程序是什么软件、它在那些目录里大概在做什么（同步、缓存、索引、更新、日志等），这种行为是否正常。
        3. 值得注意的地方：计划任务、系统维护、更新程序、不常见的路径或启动关系、不常见的联网对象、新装的软件或新增的服务、计划任务、启动项。如果有看起来可疑的进程，说明理由和核实办法；没有就直接说没有。
        4. 建议：如果用户想让硬盘安静一些，可以怎么做（关闭或推迟同步、调整计划任务、排除目录等），每条建议说明影响。

        只根据给出的数据判断。数据不足以下结论时，要明确说“不确定”，并说明还需要看什么。不要编造数据里没有的程序或数字。
        """;

    /// <summary>Builds the user message for one range.</summary>
    /// <param name="toLocal">Converts UTC to the time shown to the model (the user's local time).</param>
    public static string Build(
        AwayReport summary,
        IReadOnlyList<AwayReport> awayPeriods,
        IReadOnlyList<SeriesPoint> series,
        Func<DateTime, DateTime>? toLocal = null,
        NetworkReport? network = null,
        IReadOnlyList<InventoryChange>? systemChanges = null,
        ResourceSummary? resources = null,
        IReadOnlyDictionary<string, ProgramProfile>? profiles = null)
    {
        toLocal ??= t => t.ToLocalTime();
        var tag = Tagger(profiles, summary.StartUtc);
        var sb = new StringBuilder();
        var inv = CultureInfo.InvariantCulture;
        var from = toLocal(summary.StartUtc);
        var to = toLocal(summary.EndUtc);
        sb.AppendLine(inv, $"时段：{from:yyyy-MM-dd HH:mm} 至 {to:yyyy-MM-dd HH:mm}（本地时间，共 {Minutes(summary.Duration)}），有数据的统计窗口 {summary.Windows} 个。");

        if (awayPeriods.Count > 0)
        {
            sb.AppendLine("其中用户离开电脑的时段：");
            foreach (var a in awayPeriods)
            {
                sb.AppendLine(inv, $"- {toLocal(a.StartUtc):HH:mm} 至 {toLocal(a.EndUtc):HH:mm}（{Minutes(a.Duration)}）");
            }
        }
        else
        {
            sb.AppendLine("这段时间用户一直在使用电脑（没有超过 5 分钟的空闲）。");
        }

        sb.AppendLine();
        var unknown = summary.Disk.TotalBytes > 0 ? 100.0 * summary.DiskUnnamedBytes / summary.Disk.TotalBytes : 0;
        sb.AppendLine(inv, $"物理磁盘合计：读 {ByteFormat.Human(summary.Disk.ReadBytes)}，写 {ByteFormat.Human(summary.Disk.WriteBytes)}，{unknown:0.#}% 的字节没有拿到文件名。");
        Programs(sb, "物理磁盘读写最多的程序（“延迟写入”指由系统缓存稍后写盘、已归回该程序的部分）：", summary.DiskPrograms, summary.Disk.TotalBytes, 10, tag);
        sb.AppendLine();
        sb.AppendLine(inv, $"文件读写合计（含缓存命中，不一定落盘）：读 {ByteFormat.Human(summary.File.ReadBytes)}，写 {ByteFormat.Human(summary.File.WriteBytes)}。");
        Programs(sb, "文件读写最多的程序：", summary.FilePrograms, summary.File.TotalBytes, 5, tag);
        Resources(sb, resources, tag);

        var peaks = series.OrderByDescending(p => p.DiskReadBytes + p.DiskWriteBytes).Take(5).OrderBy(p => p.StartUtc).ToList();
        if (peaks.Count > 0 && peaks[0].Seconds > 0)
        {
            sb.AppendLine();
            sb.AppendLine(inv, $"硬盘最忙的 {peaks.Count} 个时间点（每点 {peaks[0].Seconds} 秒）：");
            foreach (var p in peaks)
            {
                sb.AppendLine(inv, $"- {toLocal(p.StartUtc):HH:mm:ss}：读 {ByteFormat.Human(p.DiskReadBytes)}，写 {ByteFormat.Human(p.DiskWriteBytes)}");
            }
        }

        sb.AppendLine();
        if (summary.ProcessStarts.Count == 0)
        {
            sb.AppendLine("期间没有记录到进程启动（可能没有开启 Sysmon）。");
        }
        else
        {
            var all = summary.ProcessStarts
                .GroupBy(s => (Path: s.ProcessPath.ToUpperInvariant(), Parent: s.ParentPath?.ToUpperInvariant()))
                .Select(g => (First: g.First(), Count: g.Count()))
                .OrderBy(g => g.Count > 1)
                .ThenBy(g => g.First.TimeUtc)
                .ToList();
            var known = all.Where(g => IsKnown(profiles, g.First.ProcessPath)).ToList();
            var groups = all.Except(known).ToList();
            sb.AppendLine(inv, $"期间启动的进程（共 {summary.ProcessStarts.Count} 次，{all.Count} 种；同一程序由同一父进程多次启动合并为一行）：");
            foreach (var (s, count) in groups.Take(40))
            {
                var parent = s.ParentPath is null ? "父进程未知" : "父进程 " + Mask(s.ParentPath);
                sb.AppendLine(inv, $"- {toLocal(s.TimeUtc):HH:mm:ss} {Mask(s.ProcessPath)}{tag(s.ProcessPath)}，{parent}{(count > 1 ? $"，共 {count} 次" : string.Empty)}");
            }

            if (known.Count > 0)
            {
                sb.AppendLine(inv, $"- 用户标记为已知的程序，不再逐条列出：{string.Join("、", known.Select(k => k.First.ProcessName).Distinct(StringComparer.OrdinalIgnoreCase).Take(30))}");
            }

            if (groups.Count > 40)
            {
                sb.AppendLine(inv, $"- 另有 {groups.Count - 40} 种未列出");
            }
        }

        var c = summary.SysmonCounts;
        if (c.Count > 0)
        {
            sb.AppendLine(inv,
                $"Sysmon 事件次数：网络连接 {c.GetValueOrDefault(3)}，DNS 查询 {c.GetValueOrDefault(22)}，文件创建 {c.GetValueOrDefault(11)}，文件删除 {c.GetValueOrDefault(26) + c.GetValueOrDefault(23)}，进程结束 {c.GetValueOrDefault(5)}。");
        }

        Network(sb, network);
        SystemChanges(sb, systemChanges, toLocal);
        return sb.ToString();
    }

    private static void Network(StringBuilder sb, NetworkReport? network)
    {
        if (network is null || !network.Recorded || network.Programs.Count == 0)
        {
            return;
        }

        var inv = CultureInfo.InvariantCulture;
        sb.AppendLine();
        sb.AppendLine(inv, $"联网的程序（共 {network.ProgramCount} 个，连接 {network.Connections} 次，DNS 查询 {network.Lookups} 次；“查询”指 DNS 查询，没有查询过的目的地只有 IP）：");
        foreach (var p in network.Programs.Take(12))
        {
            sb.AppendLine(inv, $"- {Mask(p.ProcessPath)}：连接 {p.Connections} 次，DNS 查询 {p.Lookups} 次，{p.DestinationCount} 个目的地");
            foreach (var d in p.Destinations.Take(5))
            {
                var ports = d.Ports.Count == 0 ? string.Empty : " 端口 " + string.Join("/", d.Ports);
                var notes = (d.Inbound ? "，有入站" : string.Empty) + (d.Unresolved ? "，没有解析到地址" : string.Empty);
                sb.AppendLine(inv, $"    {MaskAddress(d.Name)}{ports}：连接 {d.Connections}，查询 {d.Lookups}{notes}");
            }
        }

        if (network.Programs.Count > 12)
        {
            sb.AppendLine(inv, $"- 另有 {network.ProgramCount - 12} 个程序未列出");
        }
    }

    private static void SystemChanges(StringBuilder sb, IReadOnlyList<InventoryChange>? changes, Func<DateTime, DateTime> toLocal)
    {
        if (changes is null || changes.Count == 0)
        {
            return;
        }

        var inv = CultureInfo.InvariantCulture;
        sb.AppendLine();
        sb.AppendLine(inv, $"期间系统里新增、移除或变更的项目（软件、服务、驱动、计划任务、启动项，共 {changes.Count} 项）：");
        foreach (var c in changes.Take(40))
        {
            var what = c.Change switch { InventoryDiff.Added => "新增", InventoryDiff.Removed => "移除", _ => "变更" };
            var path = c.Item.Path is null ? string.Empty : "，" + Mask(c.Item.Path);
            var detail = c.Change == InventoryDiff.Changed && c.OldDetail != c.Item.Detail
                ? $"，{c.OldDetail} → {c.Item.Detail}"
                : c.Item.Detail is null ? string.Empty : "，" + c.Item.Detail;
            sb.AppendLine(inv, $"- {toLocal(c.TimeUtc):MM-dd HH:mm} {what}{KindName(c.Item.Kind)}：{c.Item.Name}{path}{detail}");
        }

        if (changes.Count > 40)
        {
            sb.AppendLine(inv, $"- 另有 {changes.Count - 40} 项未列出");
        }
    }

    public static string KindName(string kind) => kind switch
    {
        InventoryKind.Software => "软件",
        InventoryKind.Service => "服务",
        InventoryKind.Driver => "驱动",
        InventoryKind.Task => "计划任务",
        InventoryKind.Startup => "启动项",
        InventoryKind.Winlogon => "登录外壳",
        InventoryKind.Ifeo => "映像劫持",
        InventoryKind.DefenderExclusion => "Defender 排除项",
        InventoryKind.Wmi => "WMI 订阅",
        InventoryKind.AppxStartup => "应用启动任务",
        InventoryKind.ShellExtension => "右键菜单扩展",
        InventoryKind.Com => "COM 组件",
        InventoryKind.UrlProtocol => "URL 协议",
        InventoryKind.Firewall => "防火墙规则",
        InventoryKind.PathDir => "PATH 目录",
        InventoryKind.SystemHook => "系统挂接点",
        _ => kind,
    };

    /// <summary>Replaces a private, loopback or link-local IP address with a placeholder; leaves names and public addresses.</summary>
    public static string MaskAddress(string nameOrIp)
    {
        if (!System.Net.IPAddress.TryParse(nameOrIp, out var ip))
        {
            return nameOrIp;
        }

        if (System.Net.IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6UniqueLocal)
        {
            return "（局域网地址）";
        }

        var b = ip.GetAddressBytes();
        var lan = b.Length == 4 && (b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] is >= 64 and <= 127));
        return lan ? "（局域网地址）" : nameOrIp;
    }

    /// <summary>Replaces X:\Users\&lt;name&gt; with %USERPROFILE% so the account name is not sent.</summary>
    public static string Mask(string path) => UserProfile().Replace(path, "%USERPROFILE%");

    /// <summary>Signature and the user's mark for a program, e.g. "（未签名，用户标记为可疑）".</summary>
    public static Func<string?, string> Tagger(IReadOnlyDictionary<string, ProgramProfile>? profiles, DateTime rangeStartUtc) => path =>
    {
        if (path is null || profiles is null || !profiles.TryGetValue(path, out var p))
        {
            return string.Empty;
        }

        var notes = new List<string>();
        switch (p.Signature)
        {
            case SignatureStatus.Valid when p.Signer is not null:
                notes.Add("签名 " + p.Signer);
                break;
            case SignatureStatus.Unsigned:
                notes.Add("未签名");
                break;
            case SignatureStatus.Invalid:
                notes.Add("签名无效");
                break;
            case SignatureStatus.Untrusted:
                notes.Add("签名不受信任");
                break;
            case SignatureStatus.Revoked:
                notes.Add("签名证书已被吊销");
                break;
            case SignatureStatus.Expired:
                notes.Add("签名证书已过期");
                break;
        }

        if (!p.Baseline && p.FirstSeenUtc >= rangeStartUtc)
        {
            notes.Add("本时段首次出现");
        }

        if (p.Mark == ProgramMark.Suspicious)
        {
            notes.Add("用户标记为可疑" + (p.Note is { Length: > 0 } n ? "：" + n : string.Empty));
        }
        else if (p.Mark == ProgramMark.Known)
        {
            notes.Add("用户标记为已知");
        }

        return notes.Count == 0 ? string.Empty : "（" + string.Join("，", notes) + "）";
    };

    private static bool IsKnown(IReadOnlyDictionary<string, ProgramProfile>? profiles, string? path) =>
        path is not null && profiles is not null && profiles.TryGetValue(path, out var p) && p.Mark == ProgramMark.Known;

    private static void Resources(StringBuilder sb, ResourceSummary? r, Func<string?, string> tag)
    {
        if (r is null || !r.Recorded)
        {
            return;
        }

        var inv = CultureInfo.InvariantCulture;
        sb.AppendLine();
        var gpu = r.AvgGpuPercent is { } g ? $"，GPU 平均 {g:0.#}%（峰值 {r.PeakGpuPercent:0.#}%）" : string.Empty;
        sb.AppendLine(inv, $"整机：CPU 平均 {r.AvgCpuPercent:0.#}%（峰值 {r.PeakCpuPercent:0.#}%），内存平均已用 {ByteFormat.Human(r.AvgMemoryUsedBytes)} / 共 {ByteFormat.Human(r.MemoryTotalBytes)}{gpu}，网络发送 {ByteFormat.Human(r.NetSentBytes)}、接收 {ByteFormat.Human(r.NetRecvBytes)}。");
        if (r.Programs.Count == 0)
        {
            return;
        }

        sb.AppendLine("CPU 占用最多的程序（CPU 是占整机的比例；内存是私有工作集，即任务管理器“内存”一列）：");
        foreach (var p in r.Programs.Take(10))
        {
            var path = p.ProcessPath is null ? "路径未知或系统进程" : Mask(p.ProcessPath);
            var gp = p.AvgGpuPercent is { } pg && pg > 0 ? $"，GPU 平均 {pg:0.#}%" : string.Empty;
            var net = p.NetSentBytes + p.NetRecvBytes > 0 ? $"，网络收发 {ByteFormat.Human(p.NetSentBytes + p.NetRecvBytes)}" : string.Empty;
            sb.AppendLine(inv, $"- {p.ProcessName}{tag(p.ProcessPath)}，{path}，平均 CPU {p.AvgCpuPercent:0.##}%（峰值 {p.PeakCpuPercent:0.#}%），内存峰值 {ByteFormat.Human(p.PeakWorkingSetBytes)}{gp}{net}");
        }
    }

    private static void Programs(StringBuilder sb, string title, IReadOnlyList<AwayProgram> programs, long total, int max, Func<string?, string> tag)
    {
        if (programs.Count == 0)
        {
            sb.AppendLine("（没有记录）");
            return;
        }

        sb.AppendLine(title);
        foreach (var p in programs.Take(max))
        {
            var share = total > 0 ? string.Create(CultureInfo.InvariantCulture, $"{100.0 * p.TotalBytes / total:0}%") : "-";
            var label = p.Label is null ? string.Empty : $"（Windows 服务：{p.Label}）";
            var via = p.ViaKernelBytes > 0 ? $"，其中延迟写入 {ByteFormat.Human(p.ViaKernelBytes)}" : string.Empty;
            var path = p.ProcessPath is null ? "路径未知或系统进程" : Mask(p.ProcessPath);
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"- {p.ProcessName}{label}{tag(p.ProcessPath)}，{path}，占 {share}，读 {ByteFormat.Human(p.ReadBytes)}，写 {ByteFormat.Human(p.WriteBytes)}{via}");
            foreach (var d in p.TopDirectories)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"    目录 {Mask(d.Directory)}：{ByteFormat.Human(d.Bytes)}");
            }
        }
    }

    private static string Minutes(TimeSpan d) =>
        d.TotalHours >= 1
            ? $"{(int)d.TotalHours} 小时 {d.Minutes} 分钟"
            : $"{Math.Max(1, (int)Math.Round(d.TotalMinutes))} 分钟";

    [GeneratedRegex(@"(?<![^\s""'(])[A-Za-z]:\\Users\\(?!(?:Public|Default)(?:\\|$))[^\\]+", RegexOptions.IgnoreCase)]
    private static partial Regex UserProfile();
}
