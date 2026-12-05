using System.Globalization;
using System.Net;
using System.Text;
using Srv.Core;
using Srv.Storage;

namespace Srv.Web;

/// <summary>A finished export.</summary>
/// <param name="AiError">Why the AI section is missing, when it was asked for and failed.</param>
public sealed record ExportResult(string Content, string FileName, string ContentType, string? AiError);

/// <summary>What to export.</summary>
/// <param name="Format">"html" or "md".</param>
/// <param name="Ai">Ask the configured model for an interpretation and include it.</param>
/// <param name="Mask">Replace X:\Users\&lt;name&gt; with %USERPROFILE% (for sharing).</param>
/// <param name="Title">Shown at the top, e.g. "离开期间 08:12 – 09:40"; defaults to the range.</param>
public sealed record ExportRequest(DateTime FromUtc, DateTime ToUtc, string Format = "html", bool Ai = false, bool Mask = true, string? Title = null);

/// <summary>
/// Writes everything known about a time range (disk, CPU/memory/GPU, network, programs started, system
/// changes, new programs, alerts, and optionally the model's interpretation) as one self-contained
/// HTML page or Markdown file, for keeping or sharing.
/// </summary>
public sealed class ReportExporter(AwayReportBuilder reports, InventoryStore inventory, ProgramStore programs, LlmService llm)
{
    public async Task<ExportResult> ExportAsync(ExportRequest r, CancellationToken ct, Func<DateTime, DateTime>? toLocal = null)
    {
        toLocal ??= t => t.ToLocalTime();
        var from = r.FromUtc;
        var to = r.ToUtc;
        var bucket = (int)Math.Max(10, Math.Ceiling((to - from).TotalSeconds / 240 / 10) * 10);
        var m = new Model(
            reports.Summarize(from, to, 15),
            reports.Build(from, to, TimeSpan.FromMinutes(settingsAwayMinutes), 3),
            reports.Series(from, to, bucket),
            reports.ResourceSeries(from, to, bucket),
            reports.Resources(from, to, 15),
            reports.Network(from, to, 15, 5),
            inventory.Changes(from, to),
            programs.Alerts(200, from, to),
            programs.List(from, to).Where(p => !p.Baseline && p.FirstSeenUtc >= from && p.FirstSeenUtc < to).ToList(),
            reports.WatchEvents(from, to));
        var paths = m.Summary.DiskPrograms.Concat(m.Summary.FilePrograms).Select(p => p.ProcessPath)
            .Concat(m.Summary.ProcessStarts.Select(s => (string?)s.ProcessPath))
            .Concat(m.Resources.Programs.Select(p => p.ProcessPath))
            .Concat(m.Network.Programs.Select(p => (string?)p.ProcessPath))
            .OfType<string>();
        var profiles = programs.Get(paths);

        string? aiText = null, aiError = null, aiModel = null;
        if (r.Ai)
        {
            try
            {
                var a = await llm.ExplainAsync(from, to, ct);
                aiText = a.Text;
                aiModel = a.Model;
            }
            catch (LlmException e)
            {
                aiError = e.Message;
            }
        }

        var html = !string.Equals(r.Format, "md", StringComparison.OrdinalIgnoreCase);
        DocWriter w = html ? new HtmlWriter() : new MarkdownWriter();
        var ctx = new Ctx(w, profiles, toLocal, r.Mask, from);
        Write(ctx, r, m, aiText, aiModel, aiError);

        var name = string.Create(CultureInfo.InvariantCulture, $"srv-report-{toLocal(from):yyyyMMdd-HHmm}-{toLocal(to):HHmm}.{(html ? "html" : "md")}");
        return new ExportResult(w.Finish(Title(r, toLocal)), name, html ? "text/html; charset=utf-8" : "text/markdown; charset=utf-8", aiError);
    }

    /// <summary>Away threshold used to find away periods inside the range.</summary>
    private const int settingsAwayMinutes = 5;

    private static string Title(ExportRequest r, Func<DateTime, DateTime> toLocal) =>
        r.Title is { Length: > 0 } t ? "系统活动报告：" + t : $"系统活动报告：{Range(r.FromUtc, r.ToUtc, toLocal)}";

    private static string Range(DateTime from, DateTime to, Func<DateTime, DateTime> toLocal)
    {
        var f = toLocal(from);
        var t = toLocal(to);
        return f.Date == t.Date
            ? string.Create(CultureInfo.InvariantCulture, $"{f:yyyy-MM-dd HH:mm} – {t:HH:mm}")
            : string.Create(CultureInfo.InvariantCulture, $"{f:yyyy-MM-dd HH:mm} – {t:yyyy-MM-dd HH:mm}");
    }

    private sealed record Model(
        AwayReport Summary,
        IReadOnlyList<AwayReport> Away,
        IReadOnlyList<SeriesPoint> Series,
        IReadOnlyList<ResourcePoint> ResourceSeries,
        ResourceSummary Resources,
        NetworkReport Network,
        IReadOnlyList<InventoryChange> Changes,
        IReadOnlyList<AlertRecord> Alerts,
        IReadOnlyList<ProgramProfile> NewPrograms,
        IReadOnlyList<Srv.Storage.Events.WatchEventRow> Watch);

    private sealed record Ctx(DocWriter W, IReadOnlyDictionary<string, ProgramProfile> Profiles, Func<DateTime, DateTime> ToLocal, bool Mask, DateTime FromUtc)
    {
        public string P(string? path) => path is null ? "—" : Mask ? LlmPrompt.Mask(path) : path;

        public ProgramProfile? Profile(string? path) => path is not null && Profiles.TryGetValue(path, out var p) ? p : null;

        public bool Suspicious(string? path) => Profile(path)?.Mark == ProgramMark.Suspicious;

        public bool Known(string? path) => Profile(path)?.Mark == ProgramMark.Known;

        /// <summary>Program name with its signature and mark, e.g. "foo.exe [可疑] [未签名]".</summary>
        public string Name(string name, string? path)
        {
            var p = Profile(path);
            if (p is null)
            {
                return name;
            }

            var tags = new List<string>();
            if (p.Mark == ProgramMark.Suspicious)
            {
                tags.Add("可疑");
            }

            if (p.Signature is SignatureStatus.Unsigned or SignatureStatus.Invalid or SignatureStatus.Untrusted or SignatureStatus.Revoked or SignatureStatus.Expired)
            {
                tags.Add(ProgramProfiler.SignatureText(p.Signature, null));
            }

            if (!p.Baseline && p.FirstSeenUtc >= FromUtc)
            {
                tags.Add("新程序");
            }

            return tags.Count == 0 ? name : name + " " + string.Join(" ", tags.Select(t => $"[{t}]"));
        }

        public string Who(string? path)
        {
            var p = Profile(path);
            return p is null ? string.Empty : string.Join(" · ", new[] { p.Company, p.Signature == SignatureStatus.Valid ? p.Signer : null }.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct());
        }

        public string Time(DateTime utc) => ToLocal(utc).ToString("MM-dd HH:mm", CultureInfo.InvariantCulture);
    }

    private static void Write(Ctx c, ExportRequest r, Model m, string? aiText, string? aiModel, string? aiError)
    {
        var w = c.W;
        var s = m.Summary;
        var res = m.Resources;
        w.Para($"时段 {Range(r.FromUtc, r.ToUtc, c.ToLocal)}（本地时间），有数据的统计窗口 {s.Windows} 个。生成于 {c.ToLocal(DateTime.UtcNow):yyyy-MM-dd HH:mm}，系统资源查看器 {HealthMonitor.Version}。"
            + (r.Mask ? "路径中的用户名已替换为 %USERPROFILE%。" : string.Empty));

        w.Heading("概览");
        var awayTotal = TimeSpan.FromTicks(m.Away.Sum(a => a.Duration.Ticks));
        var stats = new List<(string Label, string Value, string? Sub, string Key)>
        {
            ("硬盘写入", ByteFormat.Human(s.Disk.WriteBytes), TopName(s.DiskPrograms, p => p.WriteBytes), "--c-write"),
            ("硬盘读取", ByteFormat.Human(s.Disk.ReadBytes), TopName(s.DiskPrograms, p => p.ReadBytes), "--c-read"),
        };
        if (res.Recorded)
        {
            stats.Add(("CPU 平均", res.AvgCpuPercent is { } cpu ? string.Create(CultureInfo.InvariantCulture, $"{cpu:0.0} %") : "—",
                res.PeakCpuPercent is { } peak ? string.Create(CultureInfo.InvariantCulture, $"峰值 {peak:0.#}%") : null, "--c-cpu"));
            stats.Add(("内存平均", ByteFormat.Human(res.AvgMemoryUsedBytes),
                res.MemoryTotalBytes > 0 ? string.Create(CultureInfo.InvariantCulture, $"共 {ByteFormat.Human(res.MemoryTotalBytes)}，占 {100.0 * res.AvgMemoryUsedBytes / res.MemoryTotalBytes:0}%") : null, "--c-mem"));
            stats.Add(("网络收发", ByteFormat.Human(res.NetSentBytes + res.NetRecvBytes),
                $"发送 {ByteFormat.Human(res.NetSentBytes)} · 接收 {ByteFormat.Human(res.NetRecvBytes)}", "--c-net"));
        }

        stats.Add(("离开电脑", $"{m.Away.Count} 次", m.Away.Count > 0 ? "共 " + Minutes(awayTotal) : null, "--muted"));
        w.Stats(stats);
        var overview = new List<string>
        {
            $"硬盘：读 {ByteFormat.Human(s.Disk.ReadBytes)}，写 {ByteFormat.Human(s.Disk.WriteBytes)}；文件读写（含缓存）读 {ByteFormat.Human(s.File.ReadBytes)}，写 {ByteFormat.Human(s.File.WriteBytes)}。",
            m.Away.Count == 0
                ? "没有超过 5 分钟的离开。"
                : $"离开 {m.Away.Count} 次，共 {Minutes(awayTotal)}；离开期间写盘 {ByteFormat.Human(m.Away.Sum(a => a.Disk.WriteBytes))}。",
        };
        if (res.Recorded)
        {
            var gpu = res.AvgGpuPercent is { } g ? $"；GPU 平均 {g:0.#}%（峰值 {res.PeakGpuPercent:0.#}%）" : string.Empty;
            overview.Add($"CPU 平均 {res.AvgCpuPercent:0.#}%（峰值 {res.PeakCpuPercent:0.#}%）；内存平均已用 {ByteFormat.Human(res.AvgMemoryUsedBytes)} / {ByteFormat.Human(res.MemoryTotalBytes)}{gpu}。");
            overview.Add($"网络流量：发送 {ByteFormat.Human(res.NetSentBytes)}，接收 {ByteFormat.Human(res.NetRecvBytes)}。");
        }

        if (m.Network.Recorded)
        {
            overview.Add($"联网：{m.Network.ProgramCount} 个程序，{m.Network.DestinationCount} 个目的地，连接 {m.Network.Connections} 次，DNS 查询 {m.Network.Lookups} 次。");
        }

        overview.Add($"启动进程 {s.ProcessStarts.Count} 次；系统变化 {m.Changes.Count} 项；新出现的程序 {m.NewPrograms.Count} 个；提醒 {m.Alerts.Count} 条。");
        var suspicious = c.Profiles.Values.Where(p => p.Mark == ProgramMark.Suspicious).Select(p => p.Name).Distinct().ToList();
        if (suspicious.Count > 0)
        {
            overview.Add($"本时段出现了你标记为可疑的程序：{string.Join("、", suspicious)}。");
        }

        w.Bullets(overview);

        if (aiText is not null)
        {
            w.Heading("AI 解读");
            w.Markdown(aiText);
            w.Note($"由 {aiModel} 根据汇总数据生成，仅供参考。");
        }
        else if (aiError is not null)
        {
            w.Heading("AI 解读");
            w.Note("没有生成：" + aiError);
        }

        if (m.Series.Count > 1)
        {
            w.Heading("硬盘读写");
            w.Chart(
                m.Series.Select(p => p.StartUtc).ToList(),
                [
                    ("写入 MB/s", "--c-write", m.Series.Select(p => (double?)(p.DiskWriteBytes / Math.Max(1, p.CoveredSeconds) / 1048576)).ToList()),
                    ("读取 MB/s", "--c-read", m.Series.Select(p => (double?)(p.DiskReadBytes / Math.Max(1, p.CoveredSeconds) / 1048576)).ToList()),
                ],
                m.Away.Select(a => (a.StartUtc, a.EndUtc)).ToList(),
                c.ToLocal);
        }

        w.Heading("谁在读写硬盘");
        ProgramTable(c, s.DiskPrograms, s.Disk.TotalBytes);

        if (res.Recorded)
        {
            w.Heading("CPU、内存、GPU");
            if (m.ResourceSeries.Count > 1)
            {
                var total = Math.Max(1, m.ResourceSeries.Max(p => p.MemoryTotal));
                w.Chart(
                    m.ResourceSeries.Select(p => p.StartUtc).ToList(),
                    [
                        ("CPU %", "--c-cpu", m.ResourceSeries.Select(p => p.CpuAvg).ToList()),
                        ("内存 %", "--c-mem", m.ResourceSeries.Select(p => (double?)(100.0 * p.MemoryUsedAvg / total)).ToList()),
                        ("GPU %", "--c-gpu", m.ResourceSeries.Select(p => p.GpuAvg).ToList()),
                    ],
                    m.Away.Select(a => (a.StartUtc, a.EndUtc)).ToList(),
                    c.ToLocal);
            }

            w.Table(
                ["程序", "平均 CPU", "峰值 CPU", "内存峰值", "GPU 平均", "网络收发", "路径"],
                res.Programs.Select(p => Row(c, p.ProcessPath,
                    c.Name(p.ProcessName, p.ProcessPath),
                    $"{p.AvgCpuPercent:0.##}%",
                    $"{p.PeakCpuPercent:0.#}%",
                    ByteFormat.Human(p.PeakWorkingSetBytes),
                    p.AvgGpuPercent is { } g ? $"{g:0.#}%" : "—",
                    p.NetSentBytes + p.NetRecvBytes > 0 ? ByteFormat.Human(p.NetSentBytes + p.NetRecvBytes) : "—",
                    c.P(p.ProcessPath))).ToList());
        }

        if (m.Away.Count > 0)
        {
            w.Heading("离开期间");
            w.Bullets(m.Away.Select(a => $"{Range(a.StartUtc, a.EndUtc, c.ToLocal)}：{AwayReportFormatter.Summary(a)}").ToList());
        }

        Starts(c, s);
        Network(c, m.Network);
        Watch(c, m.Watch);

        if (m.NewPrograms.Count > 0)
        {
            w.Heading("新出现的程序");
            w.Table(
                ["首次出现", "程序", "签名", "厂商", "路径"],
                m.NewPrograms.Take(100).Select(p => Row(c, p.Path,
                    c.Time(p.FirstSeenUtc), c.Name(p.Name, p.Path), ProgramProfiler.SignatureText(p.Signature, p.Signer), p.Company ?? "—", c.P(p.Path))).ToList());
        }

        if (m.Changes.Count > 0)
        {
            w.Heading("系统新增了什么");
            w.Table(
                ["时间", "变化", "名称", "详情"],
                m.Changes.Take(200).Select(ch => new TableRow(
                    [
                        c.Time(ch.TimeUtc),
                        (ch.Change switch { InventoryDiff.Added => "新增", InventoryDiff.Removed => "移除", _ => "变更" }) + LlmPrompt.KindName(ch.Item.Kind),
                        ch.Item.Name,
                        string.Join(" · ", new[] { ch.Item.Path is null ? null : c.P(ch.Item.Path), ch.Item.Publisher, ch.Item.Detail }.Where(x => !string.IsNullOrEmpty(x))),
                    ], null)).ToList());
        }

        if (m.Alerts.Count > 0)
        {
            w.Heading("提醒");
            w.Table(
                ["时间", "提醒", "内容"],
                m.Alerts.Select(a => new TableRow([c.Time(a.TimeUtc), a.Title, a.Body.Replace('\n', ' ')], null)).ToList());
        }
    }

    private static string? TopName(IReadOnlyList<AwayProgram> programs, Func<AwayProgram, long> by)
    {
        var top = programs.OrderByDescending(by).FirstOrDefault();
        return top is not null && by(top) > 0 ? "最多：" + top.ProcessName : null;
    }

    private static TableRow Row(Ctx c, string? path, params string[] cells) =>
        new(cells, c.Suspicious(path) ? "suspicious" : null);

    private static void ProgramTable(Ctx c, IReadOnlyList<AwayProgram> programs, long total)
    {
        if (programs.Count == 0)
        {
            c.W.Note("没有记录到读写。");
            return;
        }

        c.W.Table(
            ["程序", "读", "写", "占比", "厂商/签名", "主要目录"],
            programs.Select(p => Row(c, p.ProcessPath,
                c.Name(p.ProcessName, p.ProcessPath) + (p.Label is null ? string.Empty : $" [{p.Label}]"),
                ByteFormat.Human(p.ReadBytes),
                ByteFormat.Human(p.WriteBytes),
                total > 0 ? string.Create(CultureInfo.InvariantCulture, $"{100.0 * p.TotalBytes / total:0}%") : "—",
                c.Who(p.ProcessPath),
                string.Join("；", p.TopDirectories.Select(d => $"{c.P(d.Directory)} {ByteFormat.Human(d.Bytes)}")))).ToList());
    }

    private static void Starts(Ctx c, AwayReport s)
    {
        c.W.Heading("启动的程序");
        if (s.ProcessStarts.Count == 0)
        {
            c.W.Note("没有记录到进程启动（需要 Sysmon）。");
            return;
        }

        var groups = s.ProcessStarts
            .GroupBy(x => (x.ProcessPath.ToUpperInvariant(), x.ParentPath?.ToUpperInvariant()))
            .Select(g => (First: g.First(), Count: g.Count()))
            .OrderBy(g => g.Count > 1)
            .ThenBy(g => g.First.TimeUtc)
            .ToList();
        var known = groups.Where(g => c.Known(g.First.ProcessPath)).ToList();
        var rows = groups.Except(known).Take(200).Select(g => Row(c, g.First.ProcessPath,
            c.Time(g.First.TimeUtc),
            c.Name(g.First.ProcessName, g.First.ProcessPath),
            g.Count.ToString(CultureInfo.InvariantCulture),
            g.First.ParentPath is null ? "—" : Path.GetFileName(g.First.ParentPath.Replace('\\', '/')),
            c.P(g.First.ProcessPath))).ToList();
        c.W.Table(["首次", "程序", "次数", "由谁启动", "路径"], rows);
        if (known.Count > 0)
        {
            c.W.Collapsed(
                $"已知程序 {known.Count} 种（已折叠）",
                known.Select(g => $"{g.First.ProcessName} ×{g.Count}（{c.P(g.First.ProcessPath)}）").ToList());
        }
    }

    private static readonly IReadOnlyDictionary<string, string> WatchAreas = new Dictionary<string, string>
    {
        ["registry"] = "注册表", ["file"] = "文件", ["service"] = "服务", ["task"] = "计划任务", ["msi"] = "安装", ["defender"] = "Defender",
    };

    private static readonly IReadOnlyDictionary<string, string> WatchOperations = new Dictionary<string, string>
    {
        ["add"] = "新增", ["set"] = "修改", ["delete"] = "删除", ["create"] = "新建", ["rename"] = "改名", ["install"] = "安装",
        ["uninstall"] = "卸载", ["register"] = "注册", ["update"] = "更新", ["config"] = "配置变化", ["detect"] = "检出", ["action"] = "处置",
    };

    /// <summary>What the targeted watchers saw: persistence keys, startup folders, new executables and the system logs.</summary>
    private static void Watch(Ctx c, IReadOnlyList<Srv.Storage.Events.WatchEventRow> rows)
    {
        if (rows.Count == 0)
        {
            return;
        }

        c.W.Heading($"定点监听（{rows.Count} 条）");
        c.W.Table(
            ["时间", "类别", "动作", "对象", "详情"],
            rows.OrderByDescending(r => r.TimeUtc).Take(200).Select(r => new TableRow(
                [
                    c.Time(r.TimeUtc),
                    WatchAreas.GetValueOrDefault(r.Area, r.Area),
                    WatchOperations.GetValueOrDefault(r.Operation, r.Operation),
                    c.P(r.Target),
                    c.P(r.Detail ?? r.Image),
                ],
                r.Area == "defender" ? "suspicious" : null)).ToList());
    }

    private static void Network(Ctx c, NetworkReport n)
    {
        if (!n.Recorded || n.Programs.Count == 0)
        {
            return;
        }

        c.W.Heading("谁在联网");
        var known = n.Programs.Where(p => c.Known(p.ProcessPath)).ToList();
        c.W.Table(
            ["程序", "连接", "DNS", "主要目的地"],
            n.Programs.Except(known).Select(p => Row(c, p.ProcessPath,
                c.Name(p.ProcessName, p.ProcessPath),
                p.Connections.ToString(CultureInfo.InvariantCulture),
                p.Lookups.ToString(CultureInfo.InvariantCulture),
                string.Join("；", p.Destinations.Select(d => d.Name + (d.Ports.Count > 0 ? ":" + string.Join("/", d.Ports) : string.Empty))))).ToList());
        if (known.Count > 0)
        {
            c.W.Collapsed($"已知程序 {known.Count} 个（已折叠）",
                known.Select(p => $"{p.ProcessName}：{string.Join("、", p.Destinations.Select(d => d.Name))}").ToList());
        }
    }

    private static string Minutes(TimeSpan d) =>
        d.TotalHours >= 1 ? $"{(int)d.TotalHours} 小时 {d.Minutes} 分钟" : $"{Math.Max(1, (int)Math.Round(d.TotalMinutes))} 分钟";
}

/// <summary>A table row; <see cref="Class"/> "suspicious" highlights it.</summary>
public sealed record TableRow(IReadOnlyList<string> Cells, string? Class);

/// <summary>Writes the same document as Markdown or HTML.</summary>
internal abstract class DocWriter
{
    protected readonly StringBuilder Sb = new();

    public abstract void Heading(string text);

    public abstract void Para(string text);

    public abstract void Note(string text);

    public abstract void Bullets(IReadOnlyList<string> items);

    /// <summary>Headline numbers; <c>Key</c> is the CSS color token of the matching chart series.</summary>
    public abstract void Stats(IReadOnlyList<(string Label, string Value, string? Sub, string Key)> stats);

    public abstract void Table(IReadOnlyList<string> headers, IReadOnlyList<TableRow> rows);

    public abstract void Collapsed(string summary, IReadOnlyList<string> items);

    /// <summary>Model output, which is Markdown.</summary>
    public abstract void Markdown(string md);

    /// <summary>A line chart; each series' <c>Color</c> is a CSS color token such as <c>--c-write</c>.</summary>
    public abstract void Chart(IReadOnlyList<DateTime> x, IReadOnlyList<(string Name, string Color, IReadOnlyList<double?> Values)> series,
        IReadOnlyList<(DateTime From, DateTime To)> shaded, Func<DateTime, DateTime> toLocal);

    public abstract string Finish(string title);
}

internal sealed class MarkdownWriter : DocWriter
{
    private static string Cell(string s) => s.Replace("|", "\\|").Replace("\r", string.Empty).Replace("\n", " ");

    public override void Heading(string text) => Sb.Append("\n## ").AppendLine(text).AppendLine();

    public override void Para(string text) => Sb.AppendLine(text).AppendLine();

    public override void Note(string text) => Sb.Append("> ").AppendLine(text).AppendLine();

    public override void Bullets(IReadOnlyList<string> items)
    {
        foreach (var i in items)
        {
            Sb.Append("- ").AppendLine(i);
        }

        Sb.AppendLine();
    }

    // The overview bullets that follow carry the same numbers.
    public override void Stats(IReadOnlyList<(string Label, string Value, string? Sub, string Key)> stats)
    {
    }

    public override void Table(IReadOnlyList<string> headers, IReadOnlyList<TableRow> rows)
    {
        if (rows.Count == 0)
        {
            Note("（无）");
            return;
        }

        Sb.Append("| ").AppendJoin(" | ", headers.Select(Cell)).AppendLine(" |");
        Sb.Append('|').AppendJoin("|", headers.Select(_ => " --- ")).AppendLine("|");
        foreach (var r in rows)
        {
            var cells = r.Cells.Select(Cell).ToList();
            if (r.Class == "suspicious" && cells.Count > 0)
            {
                cells[0] = "**" + cells[0] + "**";
            }

            Sb.Append("| ").AppendJoin(" | ", cells).AppendLine(" |");
        }

        Sb.AppendLine();
    }

    public override void Collapsed(string summary, IReadOnlyList<string> items) =>
        Para($"{summary}：{string.Join("；", items)}");

    public override void Markdown(string md) => Sb.AppendLine(md.Trim()).AppendLine();

    public override void Chart(IReadOnlyList<DateTime> x, IReadOnlyList<(string Name, string Color, IReadOnlyList<double?> Values)> series,
        IReadOnlyList<(DateTime From, DateTime To)> shaded, Func<DateTime, DateTime> toLocal)
    {
        // Markdown has no charts: give the peaks instead.
        foreach (var (name, _, values) in series)
        {
            var peak = values.Select((v, i) => (v, i)).Where(p => p.v.HasValue).OrderByDescending(p => p.v).FirstOrDefault();
            if (peak.v is { } v)
            {
                Sb.AppendLine(CultureInfo.InvariantCulture, $"- {name} 峰值 {v:0.##}（{toLocal(x[peak.i]):MM-dd HH:mm}），平均 {values.Where(a => a.HasValue).Average():0.##}");
            }
        }

        Sb.AppendLine();
    }

    public override string Finish(string title) => $"# {title}\n\n{Sb}";
}

/// <summary>
/// A standalone HTML page in the same flat style as the app: light and dark themes (follows the
/// system, with a switch in the header), one card per section, inline SVG charts. No external files.
/// </summary>
internal sealed class HtmlWriter : DocWriter
{
    /// <summary>Columns shown in the monospace path style.</summary>
    private static readonly HashSet<string> PathColumns = ["路径", "完整路径", "主要目录"];

    private static readonly System.Text.RegularExpressions.Regex NumberUnit = new(@"(\d) (B|KB|MB|GB|TB|%)\b");

    private readonly StringBuilder _meta = new();
    private bool _inSection;

    private static string E(string s) => WebUtility.HtmlEncode(s);

    /// <summary>"1.5 GB" as a big number with a small unit.</summary>
    private static string Big(string value)
    {
        var i = value.LastIndexOf(' ');
        return i <= 0 ? E(value) : $"{E(value[..i])}<small>{E(value[(i + 1)..])}</small>";
    }

    public override void Heading(string text)
    {
        CloseSection();
        Sb.Append("<section class=\"card\"><h2>").Append(E(text)).AppendLine("</h2>");
        _inSection = true;
    }

    private void CloseSection()
    {
        if (_inSection)
        {
            Sb.AppendLine("</section>");
            _inSection = false;
        }
    }

    // Text before the first section describes the report: it goes under the title.
    public override void Para(string text) =>
        (_inSection ? Sb : _meta).Append(_inSection ? "<p>" : "<p class=\"meta\">").Append(E(text)).AppendLine("</p>");

    public override void Note(string text) => Sb.Append("<p class=\"note\">").Append(E(text)).AppendLine("</p>");

    public override void Bullets(IReadOnlyList<string> items) =>
        Sb.Append("<ul>").AppendJoin(string.Empty, items.Select(i => "<li>" + E(i) + "</li>")).AppendLine("</ul>");

    public override void Stats(IReadOnlyList<(string Label, string Value, string? Sub, string Key)> stats)
    {
        Sb.Append("<div class=\"kpis\">");
        foreach (var (label, value, sub, key) in stats)
        {
            Sb.Append("<div class=\"kpi\"><div class=\"kpi-label\"><i style=\"background:var(").Append(key).Append(")\"></i>").Append(E(label)).Append("</div>")
                .Append("<div class=\"kpi-value\">").Append(Big(value)).Append("</div>")
                .Append("<div class=\"kpi-sub\">").Append(E(sub ?? string.Empty)).Append("</div></div>");
        }

        Sb.AppendLine("</div>");
    }

    public override void Table(IReadOnlyList<string> headers, IReadOnlyList<TableRow> rows)
    {
        if (rows.Count == 0)
        {
            Note("（无）");
            return;
        }

        var isPath = headers.Select(h => PathColumns.Contains(h)).ToList();
        Sb.Append("<div class=\"scroll\"><table><thead><tr>").AppendJoin(string.Empty, headers.Select(h => "<th>" + E(h) + "</th>")).Append("</tr></thead><tbody>");
        foreach (var r in rows)
        {
            Sb.Append(r.Class is null ? "<tr>" : $"<tr class=\"{r.Class}\">");
            for (var i = 0; i < r.Cells.Count; i++)
            {
                var path = i < isPath.Count && isPath[i];
                // Keep "4.5 GB" and "12 %" on one line; paths may break anywhere.
                var text = path ? E(r.Cells[i]) : NumberUnit.Replace(E(r.Cells[i]), "$1&nbsp;$2");
                Sb.Append(path ? "<td class=\"path\">" : "<td>").Append(text).Append("</td>");
            }

            Sb.Append("</tr>");
        }

        Sb.AppendLine("</tbody></table></div>");
    }

    public override void Collapsed(string summary, IReadOnlyList<string> items) =>
        Sb.Append("<details><summary>").Append(E(summary)).Append("</summary><ul>")
            .AppendJoin(string.Empty, items.Select(i => "<li>" + E(i) + "</li>")).AppendLine("</ul></details>");

    /// <summary>Headings, lists, bold, inline code and paragraphs; everything escaped first.</summary>
    public override void Markdown(string md)
    {
        string Inline(string s)
        {
            var e = E(s);
            e = System.Text.RegularExpressions.Regex.Replace(e, @"\*\*(.+?)\*\*", "<b>$1</b>");
            return System.Text.RegularExpressions.Regex.Replace(e, "`([^`]+)`", "<code>$1</code>");
        }

        string? list = null;
        void Close()
        {
            if (list is not null)
            {
                Sb.Append("</").Append(list).Append('>');
                list = null;
            }
        }

        Sb.Append("<div class=\"ai\">");
        foreach (var raw in md.Split('\n'))
        {
            var line = raw.TrimEnd('\r', ' ');
            System.Text.RegularExpressions.Match mm;
            if ((mm = System.Text.RegularExpressions.Regex.Match(line, @"^#{1,6}\s+(.*)$")).Success)
            {
                Close();
                Sb.Append("<h3>").Append(Inline(mm.Groups[1].Value)).Append("</h3>");
            }
            else if ((mm = System.Text.RegularExpressions.Regex.Match(line, @"^\s*[-*•]\s+(.*)$")).Success)
            {
                if (list != "ul")
                {
                    Close();
                    Sb.Append("<ul>");
                    list = "ul";
                }

                Sb.Append("<li>").Append(Inline(mm.Groups[1].Value)).Append("</li>");
            }
            else if ((mm = System.Text.RegularExpressions.Regex.Match(line, @"^\s*\d+[.)、]\s*(.*)$")).Success)
            {
                if (list != "ol")
                {
                    Close();
                    Sb.Append("<ol>");
                    list = "ol";
                }

                Sb.Append("<li>").Append(Inline(mm.Groups[1].Value)).Append("</li>");
            }
            else if (line.Trim().Length == 0)
            {
                Close();
            }
            else
            {
                Close();
                Sb.Append("<p>").Append(Inline(line)).Append("</p>");
            }
        }

        Close();
        Sb.AppendLine("</div>");
    }

    public override void Chart(IReadOnlyList<DateTime> x, IReadOnlyList<(string Name, string Color, IReadOnlyList<double?> Values)> series,
        IReadOnlyList<(DateTime From, DateTime To)> shaded, Func<DateTime, DateTime> toLocal)
    {
        const double W = 900, H = 240, L = 44, R = 8, T = 18, B = 26;
        var inv = CultureInfo.InvariantCulture;
        var t0 = x[0].Ticks;
        var t1 = Math.Max(t0 + 1, x[^1].Ticks);
        var max = series.SelectMany(s => s.Values).Where(v => v.HasValue).Select(v => v!.Value).DefaultIfEmpty(0).Max();
        max = NiceMax(max);
        double X(long ticks) => L + (W - L - R) * (ticks - t0) / (double)(t1 - t0);
        double Y(double v) => T + (H - T - B) * (1 - v / max);
        var baseY = Y(0);

        // A gap of more than three typical steps means the collector was off: break the line there.
        var steps = x.Zip(x.Skip(1), (a, b) => b.Ticks - a.Ticks).Where(d => d > 0).OrderBy(d => d).ToList();
        var gap = steps.Count == 0 ? long.MaxValue : steps[steps.Count / 2] * 3;

        Sb.Append("<figure class=\"chart\"><div class=\"legend\">");
        foreach (var (name, color, _) in series)
        {
            Sb.Append("<span><i style=\"background:var(").Append(color).Append(")\"></i>").Append(E(name)).Append("</span>");
        }

        Sb.Append("</div>");
        Sb.Append(inv, $"<svg viewBox=\"0 0 {W} {H}\" role=\"img\" xmlns=\"http://www.w3.org/2000/svg\">");
        foreach (var (from, to) in shaded)
        {
            var a = X(Math.Clamp(from.Ticks, t0, t1));
            var b = X(Math.Clamp(to.Ticks, t0, t1));
            if (b > a)
            {
                Sb.Append(inv, $"<rect x=\"{a:0.#}\" y=\"{T}\" width=\"{b - a:0.#}\" height=\"{H - T - B}\" class=\"away\"/>");
                if (b - a > 28)
                {
                    Sb.Append(inv, $"<text x=\"{(a + b) / 2:0.#}\" y=\"{T - 5}\" text-anchor=\"middle\">离开</text>");
                }
            }
        }

        for (var i = 0; i <= 4; i++)
        {
            var v = max * i / 4;
            Sb.Append(inv, $"<line x1=\"{L}\" x2=\"{W - R}\" y1=\"{Y(v):0.#}\" y2=\"{Y(v):0.#}\" class=\"{(i == 0 ? "axis" : "grid")}\"/><text x=\"{L - 8}\" y=\"{Y(v) + 4:0.#}\" text-anchor=\"end\">{v:0.##}</text>");
        }

        var multiDay = toLocal(new DateTime(t0, DateTimeKind.Utc)).Date != toLocal(new DateTime(t1, DateTimeKind.Utc)).Date;
        for (var i = 0; i <= 4; i++)
        {
            var ticks = t0 + (t1 - t0) * i / 4;
            var anchor = i == 0 ? "start" : i == 4 ? "end" : "middle";
            var local = toLocal(new DateTime(ticks, DateTimeKind.Utc));
            Sb.Append(inv, $"<text x=\"{X(ticks):0.#}\" y=\"{H - 6}\" text-anchor=\"{anchor}\">{(multiDay ? local.ToString("M/d HH:mm", inv) : local.ToString("HH:mm", inv))}</text>");
        }

        foreach (var (_, color, values) in series)
        {
            // Split into runs of consecutive points; each run gets a light area and a line.
            var runs = new List<List<(double X, double Y)>>();
            List<(double X, double Y)>? run = null;
            long prev = 0;
            for (var i = 0; i < x.Count && i < values.Count; i++)
            {
                if (values[i] is not { } v || (run is not null && x[i].Ticks - prev > gap))
                {
                    run = null;
                }

                if (values[i] is { } value)
                {
                    if (run is null)
                    {
                        run = [];
                        runs.Add(run);
                    }

                    run.Add((X(x[i].Ticks), Y(Math.Min(value, max))));
                    prev = x[i].Ticks;
                }
            }

            foreach (var r in runs)
            {
                var pts = string.Join(' ', r.Select(p => string.Create(inv, $"{p.X:0.#},{p.Y:0.#}")));
                // Areas only for one or two series; three filled bands would muddy each other.
                if (r.Count > 1 && series.Count <= 2)
                {
                    Sb.Append(inv, $"<polygon class=\"area\" style=\"fill:var({color})\" points=\"{r[0].X:0.#},{baseY:0.#} {pts} {r[^1].X:0.#},{baseY:0.#}\"/>");
                }

                Sb.Append(inv, $"<polyline class=\"line\" style=\"stroke:var({color})\" points=\"{pts}\"/>");
            }
        }

        Sb.AppendLine("</svg></figure>");
    }

    /// <summary>An axis top a little above the peak whose quarter is a round step (1, 2, 2.5 or 5 times a power of ten).</summary>
    private static double NiceMax(double peak)
    {
        if (peak <= 0)
        {
            return 1;
        }

        var target = peak * 1.08 / 4;
        var p = Math.Pow(10, Math.Floor(Math.Log10(target)));
        foreach (var m in new[] { 1, 2, 2.5, 5, 10 })
        {
            if (m * p >= target)
            {
                return 4 * m * p;
            }
        }

        return 40 * p;
    }

    public override string Finish(string title)
    {
        CloseSection();
        return $$"""
        <!doctype html>
        <html lang="zh-CN">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="color-scheme" content="light dark">
        <title>{{E(title)}}</title>
        <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 256 256%22%3E%3Cdefs%3E%3ClinearGradient id=%22srv-logo-bg%22 x1=%220%22 y1=%220%22 x2=%220%22 y2=%221%22%3E%3Cstop offset=%220%22 stop-color=%22%232a2f5c%22/%3E%3Cstop offset=%221%22 stop-color=%22%23141733%22/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width=%22256%22 height=%22256%22 rx=%2256%22 fill=%22url(%23srv-logo-bg)%22/%3E%3Ccircle cx=%22128%22 cy=%22128%22 r=%2284%22 fill=%22none%22 stroke=%22%23f3e7c4%22 stroke-width=%2226%22/%3E%3Cpolyline points=%2220,136 84,136 110,80 146,184 172,136 236,136%22 fill=%22none%22 stroke=%22%23338ced%22 stroke-width=%2226%22 stroke-linecap=%22round%22 stroke-linejoin=%22round%22/%3E%3C/svg%3E">
        <script>
        (function () {
          var p = 'system';
          try { p = localStorage.getItem('srv-report-theme') || 'system'; } catch (e) {}
          window.srvApplyTheme = function (pref) {
            p = pref;
            try { if (p === 'system') localStorage.removeItem('srv-report-theme'); else localStorage.setItem('srv-report-theme', p); } catch (e) {}
            var dark = p === 'dark' || (p === 'system' && matchMedia('(prefers-color-scheme: dark)').matches);
            document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
            var bs = document.querySelectorAll('.theme button');
            for (var i = 0; i < bs.length; i++) bs[i].className = bs[i].getAttribute('data-pref') === p ? 'on' : '';
          };
          var dark = p === 'dark' || (p !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches);
          document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
          matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function () { window.srvApplyTheme(p); });
          document.addEventListener('DOMContentLoaded', function () { window.srvApplyTheme(p); });
        })();
        </script>
        <style>
        :root, :root[data-theme="light"] {
          color-scheme: light;
          --bg:#f4f5f7; --surface:#fff; --surface-2:#f1f3f5; --surface-3:#e6e9ed; --border:#e3e6ea; --seg-on:#fff;
          --text:#15181e; --text-2:#3a404b; --muted:#646b78; --faint:#9aa1ad; --accent:#2563eb;
          --danger:#d1343a; --danger-row:rgba(209,52,58,.05); --away:rgba(100,112,130,.12); --grid:#eceef1; --axis:#cdd2d9;
          --c-read:#257de0; --c-write:#f47230; --c-cpu:#257de0; --c-mem:#f47230; --c-gpu:#00b894; --c-net:#6a4ce2;
        }
        :root[data-theme="dark"] {
          color-scheme: dark;
          --bg:#0e1014; --surface:#16191f; --surface-2:#1d2027; --surface-3:#272b33; --border:#252930; --seg-on:#2c313a;
          --text:#e9ebef; --text-2:#c5cad3; --muted:#8f97a5; --faint:#5f6774; --accent:#4b8bff;
          --danger:#f2646a; --danger-row:rgba(242,100,106,.07); --away:rgba(150,162,182,.1); --grid:#22262d; --axis:#3a404a;
          --c-read:#338ced; --c-write:#e76624; --c-cpu:#338ced; --c-mem:#e76624; --c-gpu:#00a888; --c-net:#9887ef;
        }
        * { box-sizing:border-box; }
        body { margin:0; background:var(--bg); color:var(--text); font:14px/1.6 "Segoe UI Variable Text","Segoe UI","Microsoft YaHei UI","PingFang SC",system-ui,sans-serif; -webkit-font-smoothing:antialiased; }
        .wrap { max-width:1080px; margin:0 auto; padding:24px 24px 40px; }
        header { display:flex; align-items:flex-start; gap:14px; margin-bottom:18px; }
        .logo { flex:none; display:block; width:36px; height:36px; }
        .logo svg { display:block; width:100%; height:100%; }
        .head { flex:1; min-width:0; }
        h1 { font-size:20px; font-weight:600; margin:2px 0 4px; line-height:1.35; }
        .meta { color:var(--muted); font-size:12.5px; margin:0; }
        .theme { flex:none; display:inline-flex; gap:2px; padding:3px; background:var(--surface-2); border-radius:10px; }
        .theme button { font:inherit; font-size:12.5px; height:26px; padding:0 10px; border:0; border-radius:7px; background:transparent; color:var(--muted); cursor:pointer; }
        .theme button:hover { color:var(--text); }
        .theme button.on { background:var(--seg-on); color:var(--text); box-shadow:inset 0 0 0 1px var(--border); }
        .card { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:18px 20px 20px; margin:0 0 16px; }
        h2 { font-size:15px; font-weight:600; margin:0 0 12px; }
        h3 { font-size:14px; font-weight:600; margin:14px 0 4px; }
        p { margin:6px 0; }
        ul, ol { margin:6px 0; padding-left:1.4em; }
        li { margin:2px 0; } li::marker { color:var(--faint); }
        .note { color:var(--muted); font-size:12.5px; }
        .kpis { display:grid; grid-template-columns:repeat(6, minmax(0, 1fr)); gap:1px; background:var(--border); border:1px solid var(--border); border-radius:10px; overflow:hidden; margin-bottom:14px; }
        .kpi { background:var(--surface); padding:12px 14px 13px; min-width:0; }
        .kpi-label { display:flex; align-items:center; gap:7px; color:var(--muted); font-size:12px; }
        .kpi-label i, .legend i { display:inline-block; width:8px; height:8px; border-radius:2px; flex:none; }
        .kpi-value { font-size:20px; font-weight:600; margin-top:4px; white-space:nowrap; }
        .kpi-value small { font-size:12px; font-weight:500; color:var(--muted); margin-left:3px; }
        .kpi-sub { font-size:11.5px; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
        .scroll { overflow-x:auto; border:1px solid var(--border); border-radius:8px; }
        table { width:100%; border-collapse:collapse; font-size:12.5px; }
        th, td { text-align:left; padding:8px 12px; border-bottom:1px solid var(--border); vertical-align:top; overflow-wrap:break-word; }
        th { color:var(--muted); font-weight:500; white-space:nowrap; background:var(--surface-2); font-size:12px; }
        tbody tr:last-child td { border-bottom:0; }
        td.path { color:var(--muted); font-family:"Cascadia Mono",Consolas,ui-monospace,monospace; font-size:11.5px; word-break:break-all; }
        tr.suspicious td { background:var(--danger-row); color:var(--danger); font-weight:600; }
        tr.suspicious td:first-child { box-shadow:inset 3px 0 0 var(--danger); }
        details { margin:10px 0 0; color:var(--muted); font-size:12.5px; }
        summary { cursor:pointer; }
        .ai { background:var(--surface-2); border-radius:8px; padding:4px 16px 12px; line-height:1.75; }
        code { font-family:"Cascadia Mono",Consolas,ui-monospace,monospace; font-size:12px; background:var(--surface-3); padding:1px 5px; border-radius:4px; }
        figure.chart { margin:4px 0 14px; }
        .legend { display:flex; flex-wrap:wrap; justify-content:flex-end; gap:6px 16px; font-size:12px; color:var(--muted); }
        .legend span { display:inline-flex; align-items:center; gap:6px; }
        figure.chart svg { display:block; width:100%; height:auto; font-size:11px; }
        svg text { fill:var(--muted); }
        svg .grid { stroke:var(--grid); } svg .axis { stroke:var(--axis); }
        svg .away { fill:var(--away); }
        svg .line { fill:none; stroke-width:1.5; stroke-linejoin:round; }
        svg .area { opacity:.13; }
        footer { color:var(--faint); font-size:12px; text-align:center; margin-top:8px; }
        @media (max-width:760px) { .kpis { grid-template-columns:repeat(3, minmax(0, 1fr)); } header { flex-wrap:wrap; } }
        @media (max-width:480px) { .wrap { padding:16px; } .kpis { grid-template-columns:repeat(2, minmax(0, 1fr)); } .card { padding:16px; } }
        @media print {
          :root, :root[data-theme] { color-scheme:light; --bg:#fff; --surface:#fff; --surface-2:#f4f5f7; --surface-3:#e6e9ed; --border:#d9dde3; --text:#000; --text-2:#222; --muted:#555; --grid:#e6e8eb; --axis:#bbb;
            --c-read:#257de0; --c-write:#f47230; --c-cpu:#257de0; --c-mem:#f47230; --c-gpu:#00b894; --c-net:#6a4ce2; --away:rgba(100,112,130,.12); --danger:#c0262d; --danger-row:rgba(209,52,58,.06); }
          .theme { display:none; } .wrap { padding:0; max-width:none; } .card { break-inside:avoid; } .scroll { overflow:visible; }
        }
        </style>
        </head>
        <body>
        <div class="wrap">
        <header>
        <span class="logo" aria-hidden="true"><svg viewBox="0 0 256 256"><defs><linearGradient id="srv-logo-bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2a2f5c"/><stop offset="1" stop-color="#141733"/></linearGradient></defs><rect width="256" height="256" rx="56" fill="url(#srv-logo-bg)"/><circle cx="128" cy="128" r="84" fill="none" stroke="#f3e7c4" stroke-width="26"/><polyline points="20,136 84,136 110,80 146,184 172,136 236,136" fill="none" stroke="#338ced" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
        <div class="head"><h1>{{E(title)}}</h1>{{_meta}}</div>
        <div class="theme" role="group" aria-label="主题"><button data-pref="system" onclick="srvApplyTheme('system')">跟随系统</button><button data-pref="light" onclick="srvApplyTheme('light')">浅色</button><button data-pref="dark" onclick="srvApplyTheme('dark')">深色</button></div>
        </header>
        {{Sb}}
        <footer>由系统资源查看器生成</footer>
        </div>
        </body>
        </html>
        """;
    }
}
