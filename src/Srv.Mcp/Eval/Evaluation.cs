using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Srv.Core.Scoring;

namespace Srv.Mcp.Eval;

/// <summary>Rules one planted item must hit (task book §9.2 scenarios).</summary>
/// <param name="Match">Wildcard (<c>*</c>, <c>?</c>) on "path name persistence-keys" of a scored item, case-insensitive.</param>
/// <param name="MinLevel">Lowest level the item must reach: hint, suspect or high.</param>
/// <param name="Optional">Counted only when an item matches (e.g. a Defender exclusion the runner refused).</param>
public sealed record Expectation(string Match, IReadOnlyList<string> Rules, string? MinLevel = null, bool Optional = false, string? Note = null);

/// <summary>A labelled scenario: what was planted and what the rules must find.</summary>
/// <param name="Planted">Regex on the same text; matching items are planted, all others are the clean background.</param>
public sealed record Scenario(string Name, string? Description, string? Planted, IReadOnlyList<Expectation> Expect)
{
    public static Scenario Load(string path) =>
        JsonSerializer.Deserialize<Scenario>(File.ReadAllText(path), McpJson.Options) ?? throw new InvalidDataException($"empty scenario '{path}'");

    /// <summary>No expectations: everything is background (a clean baseline).</summary>
    public static readonly Scenario Clean = new("clean", "Every scored item counts as background.", null, []);
}

public sealed record RuleCheck(string Rule, bool Hit);

public sealed record ExpectationResult(
    string Match,
    bool Optional,
    int Items,
    IReadOnlyList<RuleCheck> Rules,
    string? MinLevel,
    string? Level,
    int? Score,
    bool Ok,
    string? Note);

/// <summary>Per rule: how often it was expected and hit on planted items, and how often it fired on the background.</summary>
/// <param name="Examples">A few background items the rule fired on, with the evidence it used, to see why.</param>
public sealed record RuleStats(string Rule, int Weight, int Expected, int Hit, double? Recall, int BackgroundItems, int BackgroundAtSuspect, IReadOnlyList<string> Examples);

public sealed record LevelCounts(int Hint, int Suspect, int High);

/// <summary>One scored item, compact, for comparing runs and for review.</summary>
/// <param name="Whitelisted">The user whitelisted it; the evaluation scores it anyway, to measure the rules themselves.</param>
public sealed record ItemRow(string Id, string Name, string? Path, int Score, string Level, bool Planted, bool Whitelisted, IReadOnlyList<string> Rules, IReadOnlyList<string> Reductions);

/// <summary>Where the thresholds sit between the background and the planted items.</summary>
/// <param name="BackgroundMax">Highest background score.</param>
/// <param name="PlantedHighMin">Lowest score among planted items expected to be high.</param>
public sealed record Margins(int? BackgroundMax, int? PlantedHighMin, int? PlantedSuspectMin, int HighAt, int SuspectAt, int HintAt);

/// <summary>The outcome of one scenario on one data set (task book §9.3: per-rule recall, false positives on a clean machine).</summary>
public sealed record EvalResult(
    string Scenario,
    string Source,
    string ScoredAt,
    int FilesChecked,
    int Scored,
    IReadOnlyList<ExpectationResult> Expectations,
    int ExpectedPairs,
    int HitPairs,
    IReadOnlyList<RuleStats> Rules,
    LevelCounts Background,
    LevelCounts Planted,
    Margins Margins,
    IReadOnlyDictionary<string, int>? Weights,
    IReadOnlyList<ItemRow> Items)
{
    public double Recall => ExpectedPairs == 0 ? 1 : (double)HitPairs / ExpectedPairs;

    public bool AllHit => Expectations.All(e => e.Ok);
}

/// <summary>
/// Scores a scenario against a scoring run: which expected rules each planted item hit, recall per
/// rule, how many background items reach each level, and the same with other weights (what-if).
/// The user's whitelist is ignored: the evaluation measures the rules, not the user's choices.
/// </summary>
public static class Evaluator
{
    public static EvalResult Run(Scenario scenario, IReadOnlyList<Suspect> scored, string source, string scoredAt, int filesChecked, IReadOnlyDictionary<string, int>? weights = null)
    {
        var planted = scenario.Planted is { Length: > 0 } pat ? new Regex(pat, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant) : null;
        var none = new Dictionary<string, int>();
        var items = scored
            .Select(s => (S: s, Text: Text(s), Score: Rescore(s with { Whitelisted = null }, weights ?? none)))
            .ToList();
        bool IsPlanted(string text) => planted?.IsMatch(text) ?? false;

        var expectations = new List<ExpectationResult>();
        var expected = new Dictionary<string, (int Expected, int Hit)>(StringComparer.Ordinal);
        foreach (var e in scenario.Expect)
        {
            var like = Wildcard(e.Match);
            var matched = items.Where(i => like.IsMatch(i.Text)).ToList();
            if (matched.Count == 0 && e.Optional)
            {
                expectations.Add(new ExpectationResult(e.Match, true, 0, e.Rules.Select(r => new RuleCheck(r, false)).ToList(), e.MinLevel, null, null, true, (e.Note is null ? string.Empty : e.Note + " ") + "(skipped: nothing matched)"));
                continue;
            }

            var got = matched.SelectMany(i => i.S.Hits.Select(h => h.Rule)).ToHashSet(StringComparer.Ordinal);
            var checks = e.Rules.Select(r => new RuleCheck(r, got.Contains(r))).ToList();
            foreach (var c in checks)
            {
                var (n, h) = expected.GetValueOrDefault(c.Rule);
                expected[c.Rule] = (n + 1, h + (c.Hit ? 1 : 0));
            }

            var best = matched.OrderByDescending(i => i.Score).FirstOrDefault();
            var level = best.S is null ? null : SuspectLevel.Of(best.Score);
            var levelOk = e.MinLevel is null || (level is not null && Rank(level) >= Rank(e.MinLevel));
            expectations.Add(new ExpectationResult(e.Match, e.Optional, matched.Count, checks, e.MinLevel, level, best.S is null ? null : best.Score,
                matched.Count > 0 && checks.All(c => c.Hit) && levelOk, e.Note));
        }

        var background = items.Where(i => !IsPlanted(i.Text)).ToList();
        var plantedItems = items.Where(i => IsPlanted(i.Text)).ToList();
        var rules = SuspectRules.All.Select(r =>
        {
            var (n, h) = expected.GetValueOrDefault(r.Id);
            var bg = background.Where(i => i.S.Hits.Any(x => x.Rule == r.Id)).ToList();
            var examples = bg.OrderByDescending(i => i.Score).Take(5)
                .Select(i => (i.S.Path ?? i.S.Name) + " — " + string.Join("; ", i.S.Hits.Where(x => x.Rule == r.Id).SelectMany(x => x.Evidence).Take(3).Select(e => e.Field + "=" + e.Value)))
                .ToList();
            return new RuleStats(r.Id, weights?.GetValueOrDefault(r.Id, r.Weight) ?? r.Weight, n, h, n == 0 ? null : (double)h / n,
                bg.Count, bg.Count(i => i.Score >= SuspectLevel.SuspectAt), examples);
        }).ToList();

        var expectHigh = scenario.Expect.Where(e => e.MinLevel == SuspectLevel.High).Select(e => Wildcard(e.Match)).ToList();
        var expectSuspect = scenario.Expect.Where(e => e.MinLevel is SuspectLevel.Suspect).Select(e => Wildcard(e.Match)).ToList();
        int? MinOf(List<Regex> likes) => likes.Count == 0 ? null
            : likes.Select(l => items.Where(i => l.IsMatch(i.Text)).Select(i => (int?)i.Score).Max()).Where(x => x is not null).Min();

        var margins = new Margins(background.Count == 0 ? null : background.Max(i => i.Score), MinOf(expectHigh), MinOf(expectSuspect),
            SuspectLevel.HighAt, SuspectLevel.SuspectAt, SuspectLevel.HintAt);

        return new EvalResult(
            scenario.Name,
            source,
            scoredAt,
            filesChecked,
            items.Count,
            expectations,
            expected.Values.Sum(v => v.Expected),
            expected.Values.Sum(v => v.Hit),
            rules,
            Count(background.Select(i => i.Score)),
            Count(plantedItems.Select(i => i.Score)),
            margins,
            weights,
            items.OrderByDescending(i => i.Score).ThenBy(i => i.S.Id, StringComparer.Ordinal)
                .Select(i => new ItemRow(i.S.Id, i.S.Name, i.S.Path, i.Score, SuspectLevel.Of(i.Score), IsPlanted(i.Text), i.S.Whitelisted is not null,
                    i.S.Hits.Select(h => h.Rule + "+" + (weights is null ? h.Weight : Weigh(h, weights)).ToString(CultureInfo.InvariantCulture)).ToList(),
                    i.S.Reductions.Select(r => r.Reason + "-" + r.Points.ToString(CultureInfo.InvariantCulture)).ToList()))
                .ToList());
    }

    /// <summary>The text a scenario matches: path, name and persistence keys, like the CI checks.</summary>
    public static string Text(Suspect s) => $"{s.Path} {s.Name} {string.Join(' ', s.Persistence.Select(p => p.Key))}";

    /// <summary>The score with other weights: the same hits, context reductions and unreducible floor.</summary>
    public static int Rescore(Suspect s, IReadOnlyDictionary<string, int> weights)
    {
        if (s.Whitelisted is not null)
        {
            return 0;
        }

        var hits = s.Hits.Select(h => (h, W: Weigh(h, weights))).ToList();
        var sum = hits.Sum(x => x.W);
        var floor = hits.Where(x => !x.h.Reducible).Sum(x => x.W);
        return Math.Max(0, Math.Max(floor, sum - s.Reductions.Sum(r => r.Points)));
    }

    // Rules with a weight that depends on the case (location 15-35, Defender exclusion half when old) scale with the new base.
    private static int Weigh(RuleHit h, IReadOnlyDictionary<string, int> weights)
    {
        if (!weights.TryGetValue(h.Rule, out var w))
        {
            return h.Weight;
        }

        var baseWeight = SuspectRules.Weight(h.Rule);
        return baseWeight == 0 || h.Weight == baseWeight ? w : (int)Math.Round((double)h.Weight * w / baseWeight);
    }

    public static IReadOnlyDictionary<string, int> LoadWeights(string path)
    {
        var raw = JsonSerializer.Deserialize<Dictionary<string, int>>(File.ReadAllText(path)) ?? [];
        foreach (var k in raw.Keys.Where(k => !SuspectRules.All.Any(r => r.Id == k)))
        {
            throw new InvalidDataException($"unknown rule '{k}' in {path}");
        }

        return raw;
    }

    public static int Rank(string level) => level switch
    {
        SuspectLevel.High => 3,
        SuspectLevel.Suspect => 2,
        SuspectLevel.Hint => 1,
        _ => 0,
    };

    private static LevelCounts Count(IEnumerable<int> scores)
    {
        var list = scores.ToList();
        return new LevelCounts(
            list.Count(s => SuspectLevel.Of(s) == SuspectLevel.Hint),
            list.Count(s => SuspectLevel.Of(s) == SuspectLevel.Suspect),
            list.Count(s => SuspectLevel.Of(s) == SuspectLevel.High));
    }

    private static Regex Wildcard(string pattern) =>
        new("^" + Regex.Escape(pattern).Replace(@"\*", ".*", StringComparison.Ordinal).Replace(@"\?", ".", StringComparison.Ordinal) + "$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline);

    /// <summary>A Markdown section for docs/eval-report.md.</summary>
    public static string Markdown(EvalResult r, int backgroundRows = 30)
    {
        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"### 场景 `{r.Scenario}`");
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"数据：{r.Source}；打分时间 {r.ScoredAt}；检查文件 {r.FilesChecked} 个，命中规则的对象 {r.Scored} 个{(r.Weights is null ? string.Empty : "；**按试算权重重新计分**")}。");
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"- 预期命中：{r.HitPairs} / {r.ExpectedPairs}（召回 {r.Recall:P0}），预期项全部达标：{(r.AllHit ? "是" : "否")}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- 背景（非植入）对象：提示 {r.Background.Hint}、疑似 {r.Background.Suspect}、高危 {r.Background.High}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- 植入对象：提示 {r.Planted.Hint}、疑似 {r.Planted.Suspect}、高危 {r.Planted.High}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- 分数间隔：背景最高 {Num(r.Margins.BackgroundMax)}；预期高危的植入项最低 {Num(r.Margins.PlantedHighMin)}；阈值 提示 {r.Margins.HintAt} / 疑似 {r.Margins.SuspectAt} / 高危 {r.Margins.HighAt}");
        sb.AppendLine();
        if (r.Expectations.Count > 0)
        {
            sb.AppendLine("| 植入项 | 预期规则 | 结果 | 等级（要求） | 分数 |");
            sb.AppendLine("|---|---|---|---|---|");
            foreach (var e in r.Expectations)
            {
                var rules = string.Join("<br>", e.Rules.Select(c => (c.Hit ? "✓ " : "✗ ") + c.Rule));
                sb.AppendLine(CultureInfo.InvariantCulture, $"| `{Cell(e.Match)}`{(e.Optional ? "（可选）" : string.Empty)} | {rules} | {(e.Ok ? "达标" : "未达标")}{(e.Note is null ? string.Empty : "，" + Cell(e.Note))} | {e.Level ?? "—"}（{e.MinLevel ?? "不限"}） | {Num(e.Score)} |");
            }

            sb.AppendLine();
        }

        sb.AppendLine("| 规则 | 权重 | 预期 | 命中 | 召回 | 背景命中对象 | 其中 ≥ 疑似 |");
        sb.AppendLine("|---|---|---|---|---|---|---|");
        foreach (var x in r.Rules)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"| `{x.Rule}` | {x.Weight} | {x.Expected} | {x.Hit} | {(x.Recall is { } v ? v.ToString("P0", CultureInfo.InvariantCulture) : "—")} | {x.BackgroundItems} | {x.BackgroundAtSuspect} |");
        }

        var noisy = r.Rules.Where(x => x.BackgroundItems > 0).OrderByDescending(x => x.BackgroundItems).ToList();
        if (noisy.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("背景里命中的规则和例子（看规则为什么在干净机器上触发）：");
            sb.AppendLine();
            foreach (var x in noisy)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"- `{x.Rule}`：{x.BackgroundItems} 个对象");
                foreach (var e in x.Examples)
                {
                    sb.AppendLine(CultureInfo.InvariantCulture, $"  - `{Cell(e)}`");
                }
            }
        }

        var bg = r.Items.Where(i => !i.Planted && i.Score >= SuspectLevel.HintAt).Take(backgroundRows).ToList();
        if (bg.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine(CultureInfo.InvariantCulture, $"背景中 ≥ 提示的对象（前 {bg.Count} 个）：");
            sb.AppendLine();
            sb.AppendLine("| 分数 | 等级 | 对象 | 规则 | 减分 |");
            sb.AppendLine("|---|---|---|---|---|");
            foreach (var i in bg)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"| {i.Score} | {i.Level} | `{Cell(i.Path ?? i.Name)}` | {string.Join(" ", i.Rules)} | {string.Join(" ", i.Reductions)} |");
            }
        }

        return sb.ToString();
    }

    private static string Num(int? v) => v?.ToString(CultureInfo.InvariantCulture) ?? "—";

    private static string Cell(string s) => s.Replace("|", "\\|", StringComparison.Ordinal).Replace("‮", "[U+202E]", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);
}
