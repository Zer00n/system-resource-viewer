using Srv.Core.Pe;

namespace Srv.Core.Scoring;

/// <summary>Levels of a score (task book §6.1; initial thresholds, tuned with the evaluation set in M6).</summary>
public static class SuspectLevel
{
    public const string None = "none";

    /// <summary>提示, 20 or more.</summary>
    public const string Hint = "hint";

    /// <summary>疑似, 40 or more.</summary>
    public const string Suspect = "suspect";

    /// <summary>高危, 70 or more.</summary>
    public const string High = "high";

    public const int HintAt = 20;
    public const int SuspectAt = 40;
    public const int HighAt = 70;

    public static string Of(int score) => score >= HighAt ? High : score >= SuspectAt ? Suspect : score >= HintAt ? Hint : None;
}

/// <summary>One fact a rule used: the field it read and the value it saw.</summary>
/// <param name="Field">Where the value comes from, e.g. <c>file.signature</c>, <c>persistence.task:\X.flags</c>.</param>
public sealed record Evidence(string Field, string Value);

/// <summary>A rule that matched.</summary>
/// <param name="Reducible">False for rules whose weight context (a trusted signer, a protected folder) must not lower.</param>
public sealed record RuleHit(string Rule, int Weight, bool Reducible, IReadOnlyList<Evidence> Evidence);

/// <summary>Points taken off for context (trusted signer common on this PC, protected folder, installed application).</summary>
public sealed record Reduction(string Reason, int Points, string Text);

/// <summary>A persistence point that led to a suspect.</summary>
public sealed record SuspectRef(string Kind, string Key, string Name);

/// <summary>A scored file or persistence point.</summary>
/// <param name="Id">"file:&lt;path&gt;", "item:&lt;kind&gt;|&lt;key&gt;" or "proc:&lt;process key&gt;".</param>
/// <param name="Subject">"file", "persistence" (a persistence point with no program file, such as a Defender exclusion) or "process" (one run of a program).</param>
/// <param name="Whitelisted">"thumbprint" or "sha256" when the user's whitelist matched; the score is then 0.</param>
public sealed record Suspect(
    string Id,
    string Subject,
    string Name,
    string? Path,
    int Score,
    string Level,
    IReadOnlyList<RuleHit> Hits,
    IReadOnlyList<Reduction> Reductions,
    IReadOnlyList<SuspectRef> Persistence,
    string? App,
    string? Signer,
    string? Signature,
    string? Whitelisted)
{
    /// <summary>When the process started, for process subjects.</summary>
    public DateTime? TimeUtc { get; init; }

    /// <summary>Signing certificate thumbprint of the file, for a whitelist entry.</summary>
    public string? Thumbprint { get; init; }

    /// <summary>SHA-256 of the file, for a whitelist entry.</summary>
    public string? Sha256 { get; init; }
}

/// <summary>What is known about one program file. Every value from the file itself is untrusted.</summary>
public sealed record FileEvidence(
    string Path,
    bool Exists,
    string? Signature,
    string? Signer,
    string? Thumbprint,
    DateTime? SignedUtc,
    string? Sha256,
    string? Company,
    string? Product,
    string? Description,
    string? OriginalName,
    DateTime? ModifiedUtc,
    PeInfo? Pe);

/// <summary>A persistence point as stored, with whether it appeared after watching started.</summary>
public sealed record PersistenceFact(InventoryItem Item, DateTime FirstSeenUtc, bool New);

/// <summary>The user's whitelist: signing certificate thumbprints and file SHA-256 hashes only, never names (§6.1).</summary>
public sealed record SuspectWhitelist(IReadOnlySet<string> Thumbprints, IReadOnlySet<string> Hashes)
{
    public static readonly SuspectWhitelist Empty = new(new HashSet<string>(), new HashSet<string>());

    public static SuspectWhitelist Of(IEnumerable<string> thumbprints, IEnumerable<string> hashes) => new(
        thumbprints.ToHashSet(StringComparer.OrdinalIgnoreCase),
        hashes.ToHashSet(StringComparer.OrdinalIgnoreCase));
}

/// <summary>Everything the rules look at.</summary>
/// <param name="Files">Program files by path (case-insensitive).</param>
/// <param name="AppOf">Installed application name by program path, for programs that belong to one.</param>
/// <param name="Orphans">Ids (<c>kind|key</c>) of persistence points that belong to no application.</param>
/// <param name="SignerCounts">How many program files on this PC carry each signer, for "common here".</param>
public sealed record ScoringInput(
    IReadOnlyDictionary<string, FileEvidence> Files,
    IReadOnlyList<PersistenceFact> Persistence,
    IReadOnlyDictionary<string, string> AppOf,
    IReadOnlySet<string> Orphans,
    IReadOnlyDictionary<string, int> SignerCounts,
    SuspectWhitelist Whitelist,
    DateTime NowUtc,
    string SystemRoot = @"C:\Windows")
{
    /// <summary>Recent activity for the process, command-line, network and side-load rules.</summary>
    public ActivityInput Activity { get; init; } = ActivityInput.Empty;
}

/// <summary>A process start (or one already running when collection began) from the event store.</summary>
public sealed record ProcessFact(DateTime TimeUtc, string Kind, long Key, long? ParentKey, string? Image, string? CommandLine);

/// <summary>Outbound traffic of one program to one remote end, summed over the scoring window.</summary>
public sealed record NetFact(string? Image, string Remote, int Port, int Connections);

/// <summary>A DNS lookup by one program; <paramref name="Answers"/> are the addresses returned.</summary>
public sealed record DnsFact(string? Image, string Name, IReadOnlyList<string> Answers);

/// <summary>Spacing of one program's connections to one remote end within an hour.</summary>
public sealed record BeaconFact(DateTime HourUtc, string? Image, string Remote, int Port, int Connections, double MeanSeconds, double StdDevSeconds);

/// <summary>A program that loaded a DLL from its own folder with the name of a System32 DLL (side-load candidate).</summary>
public sealed record LoadFact(DateTime TimeUtc, string Image, string Dll);

/// <summary>What happened recently: processes, network and DNS, DLL loads (M4-3 rules).</summary>
public sealed record ActivityInput(
    IReadOnlyList<ProcessFact> Processes,
    IReadOnlyList<NetFact> Flows,
    IReadOnlyList<DnsFact> Dns,
    IReadOnlyList<BeaconFact> Beacons,
    IReadOnlyList<LoadFact> Loads)
{
    public static readonly ActivityInput Empty = new([], [], [], [], []);
}
