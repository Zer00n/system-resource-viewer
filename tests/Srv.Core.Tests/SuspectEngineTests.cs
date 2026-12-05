using Srv.Core.Pe;
using Srv.Core.Scoring;
using R = Srv.Core.Scoring.SuspectRules;

namespace Srv.Core.Tests;

public class SuspectEngineTests
{
    private static readonly DateTime Now = new(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);

    private static FileEvidence File(string path, string? sig = "unsigned", string? signer = null, string? company = null, string? original = null, PeInfo? pe = null, string? thumb = null, string? sha = null) =>
        new(path, true, sig, signer, thumb, null, sha, company, null, null, original, Now.AddDays(-30), pe);

    private static ScoringInput Input(IEnumerable<FileEvidence>? files = null, IEnumerable<PersistenceFact>? persistence = null, IEnumerable<string>? orphans = null,
        Dictionary<string, int>? signers = null, SuspectWhitelist? whitelist = null, Dictionary<string, string>? apps = null) =>
        new((files ?? []).ToDictionary(f => f.Path, StringComparer.OrdinalIgnoreCase),
            (persistence ?? []).ToList(),
            apps ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            (orphans ?? []).ToHashSet(StringComparer.OrdinalIgnoreCase),
            signers ?? new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase),
            whitelist ?? SuspectWhitelist.Empty,
            Now);

    private static PersistenceFact Fact(string kind, string key, string? path, string? target = null, string? flags = null, bool isNew = false, bool? enabled = true, string? detail = null) =>
        new(new InventoryItem(kind, key, key, path, detail, null, null) { Target = target, Flags = flags, Enabled = enabled }, Now.AddHours(-1), isNew);

    private static Suspect One(ScoringInput input, string? path = null)
    {
        var all = SuspectEngine.Score(input);
        return path is null ? Assert.Single(all) : all.Single(s => s.Path == path);
    }

    private static string[] Rules(Suspect s) => s.Hits.Select(h => h.Rule).Order().ToArray();

    [Theory]
    [InlineData(@"C:\Users\Public\svchost.exe", true)]
    [InlineData(@"C:\Windows\System32\svchost.exe", false)]
    [InlineData(@"C:\Windows\SysWOW64\svchost.exe", false)]
    [InlineData(@"C:\Windows\explorer.exe", false)]
    [InlineData(@"C:\Windows\lsass.exe", true)]
    [InlineData(@"D:\Games\csrss.exe", true)]
    public void System_process_name_outside_System32(string path, bool hit) =>
        Assert.Equal(hit, SuspectEngine.Score(Input([File(path, "valid", "Microsoft Windows")])).Any(s => s.Hits.Any(h => h.Rule == R.MasqSysprocPath)));

    [Theory]
    [InlineData("scvhost", "svchost")]
    [InlineData("svch0st", "svchost")]
    [InlineData("svсhost", "svchost")] // Cyrillic с
    [InlineData("expl0rer", "explorer")]
    [InlineData("lsasss", "lsass")]
    [InlineData("svchost", null)]
    [InlineData("service", null)]
    [InlineData("taskhost", null)]
    [InlineData("notepad", null)]
    [InlineData("chrome", null)]
    [InlineData("svc", null)]
    [InlineData("wininet", null)]
    public void Lookalike_names(string stem, string? like) => Assert.Equal(like, SuspectEngine.Lookalike(stem));

    [Theory]
    [InlineData("invoice.pdf.exe", true)]
    [InlineData("photo.JPG.scr", true)]
    [InlineData("report.docx      .exe", true)]
    [InlineData("setup.exe", false)]
    [InlineData("node.v18.exe", false)]
    public void Double_extensions(string name, bool hit) =>
        Assert.Equal(hit, SuspectEngine.Score(Input([File(@"C:\Users\bob\Downloads\" + name)])).Any(s => s.Hits.Any(h => h.Rule == R.MasqDoubleExt)));

    [Fact]
    public void Right_to_left_override_is_high_and_not_reduced()
    {
        var path = "C:\\Program Files\\X\\report\u202Etxt.exe";
        var s = One(Input([File(path, "valid", "X Corp")], signers: new() { ["X Corp"] = 10 }));
        Assert.Contains(R.MasqRtlo, Rules(s));
        Assert.True(s.Score >= 60);
        Assert.Contains("[U+202E]", s.Hits.Single(h => h.Rule == R.MasqRtlo).Evidence[0].Value);
    }

    [Fact]
    public void Renamed_system_tool()
    {
        var s = One(Input([File(@"C:\Tools\update.exe", "valid", "Microsoft Windows", "Microsoft Corporation", "Cmd.Exe")]));
        Assert.Equal([R.PeOrignameMismatch], Rules(s));
        Assert.Empty(SuspectEngine.Score(Input([File(@"C:\Windows\System32\cmd.exe", "valid", "Microsoft Windows", "Microsoft Corporation", "Cmd.Exe")])));
        Assert.DoesNotContain(SuspectEngine.Score(Input([File(@"C:\Windows\System32\en-US\cmd.exe.mui", "valid", "Microsoft Windows", "Microsoft Corporation", "cmd.exe.mui")])), x => x.Hits.Any(h => h.Rule == R.PeOrignameMismatch));
    }

    [Theory]
    [InlineData("Microsoft Corporation", "unsigned", null, true)]
    [InlineData("Microsoft Corporation", "valid", "Microsoft Windows", false)]
    [InlineData("Microsoft Corporation", "valid", "Totally Legit LLC", true)]
    [InlineData("Intel Corporation", "valid", "Microsoft Windows Hardware Compatibility Publisher", false)]
    [InlineData("腾讯科技(深圳)有限公司", "valid", "Tencent Technology (Shenzhen) Company Limited", false)]
    [InlineData("腾讯科技(深圳)有限公司", "unsigned", null, true)]
    [InlineData("Acme", "unsigned", null, false)]
    [InlineData("Microsoft Corporation", "unknown", null, false)]
    [InlineData("Microsoft Corporation", "valid", ".NET", false)]
    [InlineData("Microsoft Corporation", "valid", ".NET Foundation Fake", true)]
    public void Vendor_claims(string company, string sig, string? signer, bool hit) =>
        Assert.Equal(hit, SuspectEngine.Score(Input([File(@"C:\Tools\x.exe", sig, signer, company)])).Any(s => s.Hits.Any(h => h.Rule == R.SigVendorClaimUnsigned)));

    [Theory]
    [InlineData("invalid", R.SigInvalid)]
    [InlineData("revoked", R.SigInvalid)]
    [InlineData("expired", R.SigExpired)]
    public void Bad_signatures(string sig, string rule) =>
        Assert.Equal([rule], Rules(One(Input([File(@"C:\Tools\x.exe", sig, "Someone")]))));

    private static PeInfo Pe(IReadOnlyList<PeSection> sections, int imports, DateTime? compiled = null, bool dotnet = false) =>
        new("x64", true, false, false, 2, dotnet, 0, false, compiled, 0x1000, ".text", sections, ["kernel32.dll"], imports, false, 0, null, null, []);

    [Fact]
    public void Packed_programs()
    {
        var upx = Pe([new("UPX0", 0x1000, 0, 0, true, true), new("UPX1", 0x1000, 0x800, 7.9, true, true)], 6);
        Assert.Equal([R.PePacked], Rules(One(Input([File(@"C:\Tools\x.exe", "valid", "A", pe: upx)]))));
        var dense = Pe([new(".text", 0x1000, 0x1000, 7.6, true, false)], 3);
        Assert.Equal([R.PePacked], Rules(One(Input([File(@"C:\Tools\y.exe", "valid", "A", pe: dense)]))));
        var normal = Pe([new(".text", 0x1000, 0x1000, 6.2, true, false), new(".rsrc", 0x1000, 0x1000, 7.9, false, false)], 120);
        Assert.Empty(SuspectEngine.Score(Input([File(@"C:\Tools\z.exe", "valid", "A", pe: normal)])));
    }

    [Fact]
    public void Compile_time_in_the_future()
    {
        var pe = Pe([new(".text", 0x1000, 0x1000, 6, true, false)], 100, Now.AddYears(3));
        Assert.Equal([R.PeTimestampAnomaly], Rules(One(Input([File(@"C:\Tools\x.exe", "valid", "A", pe: pe)]))));
    }

    [Theory]
    [InlineData(@"C:\Users\bob\AppData\Local\Temp\a.exe", 35)]
    [InlineData(@"C:\Windows\Temp\a.exe", 35)]
    [InlineData(@"C:\$Recycle.Bin\S-1-5-21\a.exe", 35)]
    [InlineData(@"C:\Users\bob\AppData\Roaming\x.txt:evil.exe", 35)]
    [InlineData(@"C:\Users\Public\a.exe", 30)]
    [InlineData(@"C:\ProgramData\a8f3k2x9q7\a.exe", 25)]
    [InlineData(@"C:\ProgramData\{0D4C1F3A-0000-4C1E-9A3B-0D2C4E6F8A10}\a.exe", 25)]
    [InlineData(@"C:\ProgramData\Vendor\a.exe", 15)]
    [InlineData(@"C:\Users\bob\Downloads\a.exe", 25)]
    [InlineData(@"C:\Users\bob\AppData\Local\Programs\App\a.exe", 15)]
    [InlineData(@"D:\Tools\a.exe", 15)]
    [InlineData(@"C:\Program Files\App\a.exe", 0)]
    [InlineData(@"C:\Windows\System32\a.exe", 0)]
    public void Places_users_can_change(string path, int weight) => Assert.Equal(weight, SuspectEngine.Writable(path)?.Weight ?? 0);

    [Fact]
    public void Startup_item_in_temp_folder()
    {
        var path = @"C:\Users\bob\AppData\Local\Temp\x.exe";
        var s = One(Input([File(path)], [Fact("startup", @"HKU\S\Run\x", path, path)], orphans: [@"startup|HKU\S\Run\x"]));
        Assert.Equal([R.LocPersistUserWritable, R.OrphanPersistence], Rules(s));
        Assert.Equal(50, s.Score);
        Assert.Equal(SuspectLevel.Suspect, s.Level);
        Assert.Equal("startup", Assert.Single(s.Persistence).Kind);
    }

    [Fact]
    public void Disabled_startup_item_is_not_scored_for_its_place()
    {
        var path = @"C:\Users\bob\AppData\Local\Temp\x.exe";
        Assert.Empty(SuspectEngine.Score(Input([File(path, "valid", "A")], [Fact("startup", "k", path, path, enabled: false)], orphans: ["startup|k"])));
    }

    [Fact]
    public void Services()
    {
        var svc = Fact("service", "Evil", @"C:\Program Files\Srv Ci\svc.exe -k ci", @"C:\Program Files\Srv Ci\svc.exe", "unquoted_path", isNew: true);
        Assert.Equal([R.PathUnquotedService, R.SvcNew], Rules(One(Input(persistence: [svc]))));
        var user = Fact("service", "U", @"C:\Users\bob\AppData\Roaming\u.exe", @"C:\Users\bob\AppData\Roaming\u.exe");
        Assert.Equal([R.LocServiceUserWritable], Rules(One(Input(persistence: [user]))));
    }

    [Fact]
    public void Unsigned_driver()
    {
        var path = @"C:\Windows\System32\drivers\evil.sys";
        Assert.Equal([R.DrvUnsigned], Rules(One(Input([File(path)], [Fact("driver", "evil", path, path)]))));
        Assert.Empty(SuspectEngine.Score(Input([File(path, "valid", "Microsoft Windows")], [Fact("driver", "evil", path, path)])));
    }

    [Fact]
    public void Persistence_structure_rules()
    {
        var all = SuspectEngine.Score(Input(persistence:
        [
            Fact("task", @"\Hidden", @"C:\Windows\System32\cmd.exe /c x", @"C:\Windows\System32\cmd.exe", "no_sd"),
            Fact("ifeo", @"IFEO\sethc.exe\Debugger", @"C:\Windows\System32\cmd.exe"),
            Fact("wmi", "Consumer", null, flags: "script", detail: "ActiveScriptEventConsumer"),
            Fact("defender_exclusion", @"Paths\C:\Evil", null, isNew: true),
            Fact("defender_exclusion", @"Paths\C:\Dev", null, isNew: false),
            Fact("startup", @"HKU\S\Run\blob", "powershell -enc " + new string('A', 200), null, "encoded_command"),
        ]));
        var cmd = all.Single(s => s.Path == @"C:\Windows\System32\cmd.exe");
        Assert.Equal([R.PersistHiddenTask, R.PersistIfeoDebugger], Rules(cmd));
        Assert.Equal(115, cmd.Score);
        Assert.Equal(SuspectLevel.High, cmd.Level);
        Assert.Equal([R.PersistWmiSubscription], Rules(all.Single(s => s.Name == "Consumer")));
        Assert.Equal(60, all.Single(s => s.Name == @"Paths\C:\Evil").Score);
        Assert.Equal(30, all.Single(s => s.Name == @"Paths\C:\Dev").Score);
        Assert.Contains(R.PersistRegScriptBlob, Rules(all.Single(s => s.Name == @"HKU\S\Run\blob")));
    }

    [Fact]
    public void Default_file_associations_and_Windows_own_wmi_subscription_are_not_scored()
    {
        Assert.Empty(SuspectEngine.Score(Input(persistence:
        [
            Fact("ifeo", @"Assoc\exefile", null),
            Fact("ifeo", @"Assoc\txtfile", @"C:\Windows\System32\notepad.exe %1", @"C:\Windows\System32\notepad.exe"),
            Fact("wmi", "SCM Event Log Consumer", null),
        ])));
        var hijack = SuspectEngine.Score(Input(persistence: [Fact("ifeo", @"Assoc\exefile", @"C:\x\evil.exe ""%1""", @"C:\x\evil.exe", "non_default")]));
        Assert.Contains(hijack.Single().Hits, h => h.Rule == R.PersistIfeoDebugger);
    }

    [Fact]
    public void Trusted_common_signer_and_protected_folder_take_points_off()
    {
        var path = @"C:\Program Files\Vendor\app.exe";
        var f = File(path, "valid", "Vendor Inc", original: "cmd.exe");
        var s = One(Input([f], signers: new() { ["Vendor Inc"] = 5 }, apps: new(StringComparer.OrdinalIgnoreCase) { [path] = "Vendor App" }));
        Assert.Equal(40, s.Hits.Sum(h => h.Weight));
        Assert.Equal([SuspectEngine.TrustedCommon, SuspectEngine.ProtectedDir, SuspectEngine.KnownApp], s.Reductions.Select(r => r.Reason).ToArray());
        Assert.Equal(0, s.Score);
        Assert.Equal("Vendor App", s.App);
        var rare = One(Input([f], signers: new() { ["Vendor Inc"] = 1 }));
        Assert.Equal(25, rare.Score);
    }

    [Fact]
    public void Hidden_task_is_not_reduced_by_a_trusted_program()
    {
        var cmd = @"C:\Windows\System32\cmd.exe";
        var s = One(Input([File(cmd, "valid", "Microsoft Windows", "Microsoft Corporation", "Cmd.Exe")], [Fact("task", @"\H", cmd + " /c x", cmd, "no_sd")],
            signers: new() { ["Microsoft Windows"] = 900 }));
        Assert.Equal(70, s.Score);
    }

    [Fact]
    public void Whitelist_by_thumbprint_or_hash_only()
    {
        var path = @"C:\Users\Public\svchost.exe";
        var f = File(path, "valid", "X", thumb: "AABB", sha: "CCDD");
        Assert.Equal("thumbprint", One(Input([f], whitelist: SuspectWhitelist.Of(["aabb"], []))).Whitelisted);
        var byHash = One(Input([f], whitelist: SuspectWhitelist.Of([], ["ccdd"])));
        Assert.Equal(("sha256", 0, SuspectLevel.None), (byHash.Whitelisted, byHash.Score, byHash.Level));
        Assert.Null(One(Input([f])).Whitelisted);
    }

    [Fact]
    public void Remote_control_tools_are_marked_without_points()
    {
        var s = One(Input([File(@"C:\Program Files (x86)\AnyDesk\AnyDesk.exe", "valid", "philandro Software GmbH")]));
        Assert.Equal([R.RmmTool], Rules(s));
        Assert.Equal(0, s.Score);
    }

    [Theory]
    [InlineData(20, SuspectLevel.Hint)]
    [InlineData(39, SuspectLevel.Hint)]
    [InlineData(40, SuspectLevel.Suspect)]
    [InlineData(70, SuspectLevel.High)]
    [InlineData(19, SuspectLevel.None)]
    public void Levels(int score, string level) => Assert.Equal(level, SuspectLevel.Of(score));

    [Fact]
    public void Every_rule_has_words_and_no_virus_wording()
    {
        Assert.Equal(29, R.All.Count);
        Assert.All(R.All, r => Assert.False(string.IsNullOrWhiteSpace(r.Title) || string.IsNullOrWhiteSpace(r.Explain)));
        Assert.All(R.All, r => Assert.DoesNotContain("病毒", r.Title + r.Explain));
    }

    [Theory]
    [InlineData("a8f3k2x9q7", true)]
    [InlineData("0123456789abcdef", true)]
    [InlineData("Microsoft", false)]
    [InlineData("Package Cache", false)]
    [InlineData("Vendor2024", false)]
    public void Random_folder_names(string name, bool random) => Assert.Equal(random, SuspectEngine.LooksRandom(name));
}
