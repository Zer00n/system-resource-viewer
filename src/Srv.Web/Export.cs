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
            programs.List(from, to).Where(p => !p.Baseline && p.FirstSeenUtc >= from && p.FirstSeenUtc < to).ToList());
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
        IReadOnlyList<ProgramProfile> NewPrograms);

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

            if (p.Signature is SignatureStatus.Unsigned or SignatureStatus.Invalid or SignatureStatus.Untrusted)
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
                    ("写入 MB/s", "#e07b39", m.Series.Select(p => (double?)(p.DiskWriteBytes / Math.Max(1, p.CoveredSeconds) / 1048576)).ToList()),
                    ("读取 MB/s", "#3b82c4", m.Series.Select(p => (double?)(p.DiskReadBytes / Math.Max(1, p.CoveredSeconds) / 1048576)).ToList()),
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
                        ("CPU %", "#2e9d5b", m.ResourceSeries.Select(p => p.CpuAvg).ToList()),
                        ("内存 %", "#8a63d2", m.ResourceSeries.Select(p => (double?)(100.0 * p.MemoryUsedAvg / total)).ToList()),
                        ("GPU %", "#c24a3a", m.ResourceSeries.Select(p => p.GpuAvg).ToList()),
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

    public abstract void Table(IReadOnlyList<string> headers, IReadOnlyList<TableRow> rows);

    public abstract void Collapsed(string summary, IReadOnlyList<string> items);

    /// <summary>Model output, which is Markdown.</summary>
    public abstract void Markdown(string md);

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

internal sealed class HtmlWriter : DocWriter
{
    private static string E(string s) => WebUtility.HtmlEncode(s);

    public override void Heading(string text) => Sb.Append("<h2>").Append(E(text)).AppendLine("</h2>");

    public override void Para(string text) => Sb.Append("<p>").Append(E(text)).AppendLine("</p>");

    public override void Note(string text) => Sb.Append("<p class=\"note\">").Append(E(text)).AppendLine("</p>");

    public override void Bullets(IReadOnlyList<string> items) =>
        Sb.Append("<ul>").AppendJoin(string.Empty, items.Select(i => "<li>" + E(i) + "</li>")).AppendLine("</ul>");

    public override void Table(IReadOnlyList<string> headers, IReadOnlyList<TableRow> rows)
    {
        if (rows.Count == 0)
        {
            Note("（无）");
            return;
        }

        Sb.Append("<div class=\"scroll\"><table><thead><tr>").AppendJoin(string.Empty, headers.Select(h => "<th>" + E(h) + "</th>")).Append("</tr></thead><tbody>");
        foreach (var r in rows)
        {
            Sb.Append(r.Class is null ? "<tr>" : $"<tr class=\"{r.Class}\">")
                .AppendJoin(string.Empty, r.Cells.Select(c => "<td>" + E(c) + "</td>"))
                .Append("</tr>");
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
        const double W = 760, H = 200, L = 46, R = 10, T = 22, B = 24;
        var inv = CultureInfo.InvariantCulture;
        var t0 = x[0].Ticks;
        var t1 = Math.Max(t0 + 1, x[^1].Ticks);
        var max = series.SelectMany(s => s.Values).Where(v => v.HasValue).Select(v => v!.Value).DefaultIfEmpty(0).Max();
        max = max <= 0 ? 1 : max * 1.1;
        double X(long ticks) => L + (W - L - R) * (ticks - t0) / (double)(t1 - t0);
        double Y(double v) => T + (H - T - B) * (1 - v / max);

        Sb.Append(inv, $"<svg class=\"chart\" viewBox=\"0 0 {W} {H}\" role=\"img\" xmlns=\"http://www.w3.org/2000/svg\">");
        foreach (var (from, to) in shaded)
        {
            var a = X(Math.Clamp(from.Ticks, t0, t1));
            var b = X(Math.Clamp(to.Ticks, t0, t1));
            if (b > a)
            {
                Sb.Append(inv, $"<rect x=\"{a:0.#}\" y=\"{T}\" width=\"{b - a:0.#}\" height=\"{H - T - B}\" class=\"away\"/>");
            }
        }

        for (var i = 0; i <= 4; i++)
        {
            var v = max * i / 4;
            Sb.Append(inv, $"<line x1=\"{L}\" x2=\"{W - R}\" y1=\"{Y(v):0.#}\" y2=\"{Y(v):0.#}\" class=\"grid\"/><text x=\"{L - 4}\" y=\"{Y(v) + 4:0.#}\" text-anchor=\"end\">{v:0.##}</text>");
        }

        for (var i = 0; i <= 4; i++)
        {
            var ticks = t0 + (t1 - t0) * i / 4;
            Sb.Append(inv, $"<text x=\"{X(ticks):0.#}\" y=\"{H - 6}\" text-anchor=\"middle\">{toLocal(new DateTime(ticks, DateTimeKind.Utc)):HH:mm}</text>");
        }

        var lx = L;
        foreach (var (name, color, values) in series)
        {
            var pts = new StringBuilder();
            for (var i = 0; i < x.Count && i < values.Count; i++)
            {
                if (values[i] is { } v)
                {
                    pts.Append(inv, $"{X(x[i].Ticks):0.#},{Y(v):0.#} ");
                }
            }

            Sb.Append(inv, $"<polyline fill=\"none\" stroke=\"{color}\" stroke-width=\"1.3\" points=\"{pts}\"/>");
            Sb.Append(inv, $"<rect x=\"{lx}\" y=\"6\" width=\"10\" height=\"10\" fill=\"{color}\"/><text x=\"{lx + 14}\" y=\"15\">{E(name)}</text>");
            lx += 24 + name.Length * 9;
        }

        Sb.AppendLine("</svg>");
    }

    public override string Finish(string title) => $$"""
        <!doctype html>
        <html lang="zh-CN">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{{E(title)}}</title>
        <style>
        :root { --bg:#fff; --text:#1d2330; --muted:#6b7280; --line:#e3e6eb; --away:rgba(120,130,150,.14); --bad:#c24a3a; }
        @media (prefers-color-scheme: dark) { :root { --bg:#14171c; --text:#e6e8ec; --muted:#9aa3b2; --line:#2c313a; --away:rgba(160,170,190,.12); --bad:#e0705f; } }
        body { margin:0 auto; max-width:1000px; padding:16px; background:var(--bg); color:var(--text); font:14px/1.6 "Segoe UI","Microsoft YaHei UI","PingFang SC",system-ui,sans-serif; }
        h1 { font-size:20px; margin:8px 0; } h2 { font-size:16px; margin:24px 0 8px; border-bottom:1px solid var(--line); padding-bottom:4px; } h3 { font-size:14px; margin:12px 0 4px; }
        .note { color:var(--muted); font-size:12.5px; }
        .scroll { overflow-x:auto; }
        table { width:100%; border-collapse:collapse; font-size:12.5px; }
        th, td { text-align:left; padding:4px 6px; border-bottom:1px solid var(--line); vertical-align:top; word-break:break-all; }
        th { color:var(--muted); font-weight:500; white-space:nowrap; }
        tr.suspicious td { color:var(--bad); font-weight:600; } tr.suspicious td:first-child { border-left:3px solid var(--bad); }
        details { margin:6px 0; color:var(--muted); font-size:12.5px; }
        .ai { border-left:3px solid var(--line); padding-left:12px; }
        code { background:var(--away); padding:0 3px; border-radius:3px; }
        svg.chart { width:100%; height:auto; font-size:10px; } svg.chart text { fill:var(--muted); } svg.chart .grid { stroke:var(--line); } svg.chart .away { fill:var(--away); }
        </style>
        </head>
        <body>
        <h1>{{E(title)}}</h1>
        {{Sb}}
        </body>
        </html>
        """;
}
