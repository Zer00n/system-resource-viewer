using System.Text.RegularExpressions;
using Srv.Core.Apps;
using Srv.Core.CommandLines;
using R = Srv.Core.Scoring.SuspectRules;

namespace Srv.Core.Scoring;

/// <summary>
/// Scores program files and persistence points (task book §6.1): every matching rule adds its weight
/// with the evidence it used, context takes points off, and the total picks the level. Rules that
/// read processes, command lines and the network come in with M4-3.
/// </summary>
public static partial class SuspectEngine
{
    public const string TrustedCommon = "trusted_common";
    public const string ProtectedDir = "protected_dir";
    public const string KnownApp = "known_app";

    /// <summary>A signer on at least this many program files counts as common on this PC.</summary>
    public const int CommonSignerFiles = 3;

    private static readonly HashSet<string> SystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "lsass", "csrss", "wininit", "winlogon", "services", "smss", "spoolsv", "taskhostw", "dwm",
        "conhost", "lsm", "dllhost", "sihost", "fontdrvhost", "explorer", "lsaiso", "ctfmon",
    };

    // Names a lookalike is measured against; short names are left out because one letter away is too common.
    private static readonly string[] LookalikeTargets =
    [
        "svchost", "lsass", "csrss", "wininit", "winlogon", "services", "spoolsv", "taskhostw", "explorer", "conhost",
        "dllhost", "rundll32", "regsvr32", "powershell", "sihost", "fontdrvhost", "ctfmon", "taskmgr",
    ];

    // Real Windows names one letter away from another real name.
    private static readonly HashSet<string> RealNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "service", "taskhost", "taskhostex", "explore", "rundll", "conhost2", "wininet",
    };

    // Microsoft signs .NET binaries (MSBuild, VBCSCompiler, dotnet) with a certificate whose subject CN is ".NET".
    private static readonly HashSet<string> MicrosoftSignerNames = new(StringComparer.OrdinalIgnoreCase) { ".NET" };

    private static readonly HashSet<string> SystemTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe",
        "bitsadmin.exe", "wscript.exe", "cscript.exe", "psexec.exe", "psexesvc.exe", "net.exe", "net1.exe", "schtasks.exe",
        "sc.exe", "reg.exe", "wmic.exe", "msiexec.exe", "svchost.exe", "lsass.exe", "notepad.exe", "explorer.exe",
        "taskkill.exe", "vssadmin.exe", "bcdedit.exe", "wevtutil.exe", "nltest.exe", "procdump.exe", "installutil.exe",
        "msbuild.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe", "forfiles.exe", "conhost.exe", "winlogon.exe", "csrss.exe",
        "curl.exe", "ftp.exe", "tftp.exe", "netsh.exe", "at.exe", "whoami.exe", "mstsc.exe",
    };

    // Company names in version info → words one of which the signer must contain.
    private static readonly (string Claim, string[] Signers)[] Vendors =
    [
        ("Microsoft", ["Microsoft"]), ("Google", ["Google"]), ("Adobe", ["Adobe"]), ("Intel", ["Intel"]),
        ("NVIDIA", ["NVIDIA"]), ("Apple", ["Apple"]), ("Mozilla", ["Mozilla"]), ("Oracle", ["Oracle"]),
        ("Tencent", ["Tencent"]), ("腾讯", ["Tencent"]), ("Alibaba", ["Alibaba", "Alipay", "Taobao"]), ("阿里巴巴", ["Alibaba", "Alipay", "Taobao"]),
        ("Baidu", ["Baidu"]), ("百度", ["Baidu"]), ("Kingsoft", ["Kingsoft"]), ("金山", ["Kingsoft"]),
        ("Qihoo", ["Qihoo", "360"]), ("Huawei", ["Huawei"]), ("华为", ["Huawei"]), ("ByteDance", ["ByteDance", "Beijing Douyin", "Lark"]),
    ];

    private static readonly (string Pattern, string Name)[] RemoteTools =
    [
        ("anydesk", "AnyDesk"), ("todesk", "ToDesk"), ("sunlogin", "向日葵"), ("向日葵", "向日葵"), ("oray", "向日葵（Oray）"),
        ("teamviewer", "TeamViewer"), ("rustdesk", "RustDesk"), ("screenconnect", "ScreenConnect"), ("splashtop", "Splashtop"),
        ("radmin", "Radmin"), ("ultraviewer", "UltraViewer"), ("aeroadmin", "AeroAdmin"), ("tvnserver", "TightVNC"),
        ("winvnc", "VNC"), ("vncserver", "VNC"), ("logmein", "LogMeIn"), ("ateraagent", "Atera"), ("ninjarmm", "NinjaRMM"),
        ("remoting_host", "Chrome 远程桌面"), ("gotoassist", "GoToAssist"), ("dwagent", "DWService"), ("meshagent", "MeshCentral"),
    ];

    // Kinds whose program runs by itself (for the location rule); services and drivers have their own rule.
    private static readonly HashSet<string> SelfStarting = new(StringComparer.Ordinal)
    {
        InventoryKind.Startup, InventoryKind.Task, InventoryKind.Winlogon, InventoryKind.Ifeo, InventoryKind.Wmi,
        InventoryKind.ShellExtension, InventoryKind.Com, InventoryKind.SystemHook,
    };

    private static readonly HashSet<string> RegistryKinds = new(StringComparer.Ordinal)
    {
        InventoryKind.Startup, InventoryKind.Winlogon, InventoryKind.Ifeo, InventoryKind.Service, InventoryKind.Com,
        InventoryKind.ShellExtension, InventoryKind.UrlProtocol, InventoryKind.SystemHook,
    };

    // Subscriptions Windows itself creates.
    private static readonly HashSet<string> DefaultWmi = new(StringComparer.OrdinalIgnoreCase) { "SCM Event Log Consumer", "BVTConsumer" };

    private static readonly HashSet<string> Unreducible = new(StringComparer.Ordinal)
    {
        R.MasqRtlo, R.SigInvalid, R.PersistHiddenTask, R.PersistDefenderExclusion, R.PersistIfeoDebugger,
        R.PersistWmiSubscription, R.PersistRegScriptBlob,
    };

    public static IReadOnlyList<Suspect> Score(ScoringInput input)
    {
        var subjects = new Dictionary<string, Builder>(StringComparer.OrdinalIgnoreCase);
        Builder For(string id, Func<Builder> make) => subjects.TryGetValue(id, out var b) ? b : subjects[id] = make();

        foreach (var (path, file) in input.Files)
        {
            var b = For(FileId(path), () => new Builder(FileId(path), "file", FileName(path), path));
            b.File = file;
            FileRules(b, file, input);
        }

        foreach (var fact in input.Persistence)
        {
            var item = fact.Item;
            var path = ProgramPath(item);
            var b = path is null
                ? For("item:" + InventoryDiff.Id(item), () => new Builder("item:" + InventoryDiff.Id(item), "persistence", item.Name, item.Path))
                : For(FileId(path), () => new Builder(FileId(path), "file", FileName(path), path));
            b.Refs.Add(new SuspectRef(item.Kind, item.Key, item.Name));
            if (path is not null && b.File is null && input.Files.TryGetValue(path, out var f))
            {
                b.File = f;
                FileRules(b, f, input);
            }

            PersistenceRules(b, fact, path, input);
        }

        ActivityRules(input, For);

        return subjects.Values
            .Where(b => b.Hits.Count > 0)
            .Select(b => b.Build(input))
            .OrderByDescending(s => s.Score)
            .ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static string FileId(string path) => "file:" + path;

    /// <summary>The file a persistence point runs, when it names one.</summary>
    public static string? ProgramPath(InventoryItem item)
    {
        if (item.Kind is InventoryKind.DefenderExclusion or InventoryKind.PathDir or InventoryKind.AppxStartup or InventoryKind.Software)
        {
            return null;
        }

        // The parser's resolved target; a bare path (no quotes, no arguments) when there is none.
        var p = item.Target ?? (item.Path is { } raw && !raw.Contains('"') && !raw.Contains(" /", StringComparison.Ordinal) && !raw.Contains(" -", StringComparison.Ordinal) ? raw : null);
        return p is { Length: > 3 } && p[1] == ':' && p[2] == '\\' && FileName(p).IndexOf('.') > 0 ? p : null;
    }

    private static string FileName(string path)
    {
        var i = path.LastIndexOfAny(['\\', '/']);
        return i < 0 ? path : path[(i + 1)..];
    }

    private static void FileRules(Builder b, FileEvidence f, ScoringInput input)
    {
        var name = FileName(f.Path);
        var stem = name.LastIndexOf('.') is var dot and > 0 ? name[..dot] : name;
        var cut = f.Path.LastIndexOfAny(['\\', '/']);
        var dir = cut < 0 ? string.Empty : f.Path[..cut];
        var windows = input.SystemRoot.TrimEnd('\\');

        if (f.Path.Contains('\u202E'))
        {
            b.Hit(R.MasqRtlo, R.Weight(R.MasqRtlo), new Evidence("file.path", Visible(f.Path)));
        }

        if (DoubleExtension().IsMatch(name) || SpacedExtension().IsMatch(name))
        {
            b.Hit(R.MasqDoubleExt, R.Weight(R.MasqDoubleExt), new Evidence("file.name", Visible(name)));
        }

        if (SystemProcesses.Contains(stem) && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !ExpectedSystemPlace(stem, dir, windows))
        {
            b.Hit(R.MasqSysprocPath, R.Weight(R.MasqSysprocPath), new Evidence("file.path", f.Path), new Evidence("expected", windows + @"\System32"));
        }

        if (Lookalike(stem) is { } like)
        {
            b.Hit(R.MasqNameLookalike, R.Weight(R.MasqNameLookalike), new Evidence("file.name", Visible(name)), new Evidence("looks_like", like + ".exe"));
        }

        var original = (f.OriginalName ?? f.Pe?.Version?.OriginalFilename)?.Trim();
        if (original is { Length: > 0 })
        {
            if (original.EndsWith(".mui", StringComparison.OrdinalIgnoreCase))
            {
                original = original[..^4];
            }

            var plain = name.EndsWith(".mui", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
            if (SystemTools.Contains(original) && !string.Equals(original, plain, StringComparison.OrdinalIgnoreCase))
            {
                b.Hit(R.PeOrignameMismatch, R.Weight(R.PeOrignameMismatch), new Evidence("file.original_name", original), new Evidence("file.name", name));
            }
        }

        if (f.Company is { Length: > 0 } company && f.Signature is { } sig && sig != "unknown")
        {
            var vendor = Vendors.FirstOrDefault(v => company.Contains(v.Claim, StringComparison.OrdinalIgnoreCase));
            if (vendor.Claim is not null)
            {
                var signed = sig == "valid";
                var signerOk = signed && f.Signer is { } s
                    && (s.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) || MicrosoftSignerNames.Contains(s.Trim())
                        || vendor.Signers.Any(w => s.Contains(w, StringComparison.OrdinalIgnoreCase)));
                if (!signerOk && sig is not "expired")
                {
                    b.Hit(R.SigVendorClaimUnsigned, R.Weight(R.SigVendorClaimUnsigned),
                        new Evidence("file.company", company), new Evidence("file.signature", sig), new Evidence("file.signer", f.Signer ?? "无"));
                }
            }
        }

        if (f.Signature is "invalid" or "revoked")
        {
            b.Hit(R.SigInvalid, R.Weight(R.SigInvalid), new Evidence("file.signature", f.Signature), new Evidence("file.signer", f.Signer ?? "无"));
        }
        else if (f.Signature == "expired")
        {
            b.Hit(R.SigExpired, R.Weight(R.SigExpired), new Evidence("file.signature", f.Signature), new Evidence("file.signer", f.Signer ?? "无"));
        }

        if (f.Pe is { } pe)
        {
            var packerSection = pe.Sections.FirstOrDefault(s => PackerSections.Contains(s.Name.TrimEnd('\0')));
            var hot = pe.Sections.Where(s => s.Executable && s.Entropy > 7.2).OrderByDescending(s => s.Entropy).FirstOrDefault();
            if (!pe.IsDotNet && (packerSection is not null || (hot is not null && pe.ImportedFunctions < 20)))
            {
                b.Hit(R.PePacked, R.Weight(R.PePacked),
                    packerSection is not null
                        ? new Evidence("pe.section", packerSection.Name.TrimEnd('\0'))
                        : new Evidence("pe.section_entropy", $"{hot!.Name.TrimEnd('\0')} {hot.Entropy:0.00}"),
                    new Evidence("pe.imported_functions", pe.ImportedFunctions.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            }

            if (pe.CompileTimeUtc is { } compiled)
            {
                string? why = compiled > input.NowUtc.AddDays(1) ? "晚于现在"
                    : f.SignedUtc is { } signedAt && compiled > signedAt.AddDays(1) ? "晚于签名时间 " + Iso(signedAt)
                    : f.ModifiedUtc is { } modified && compiled > modified.AddDays(2) ? "晚于文件修改时间 " + Iso(modified)
                    : null;
                if (why is not null)
                {
                    b.Hit(R.PeTimestampAnomaly, R.Weight(R.PeTimestampAnomaly), new Evidence("pe.compile_time", Iso(compiled)), new Evidence("conflict", why));
                }
            }
        }

        RemoteTool(b, f.Path, f.Product, f.Description);
    }

    private static void PersistenceRules(Builder b, PersistenceFact fact, string? path, ScoringInput input)
    {
        var item = fact.Item;
        var id = InventoryDiff.Id(item);
        var at = "persistence." + id;
        var flags = (item.Flags ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var on = item.Enabled != false;
        input.Files.TryGetValue(path ?? string.Empty, out var file);

        switch (item.Kind)
        {
            case InventoryKind.DefenderExclusion:
                var w = R.Weight(R.PersistDefenderExclusion);
                b.Hit(R.PersistDefenderExclusion, fact.New ? w : w / 2, new Evidence(at, item.Name), new Evidence("first_seen", fact.New ? Iso(fact.FirstSeenUtc) + "（新增）" : "盘点开始前就有"));
                break;
            case InventoryKind.Task when flags.Contains("no_sd"):
                b.Hit(R.PersistHiddenTask, R.Weight(R.PersistHiddenTask), new Evidence(at + ".flags", "no_sd"), new Evidence("task", item.Key));
                break;
            case InventoryKind.Ifeo when !item.Key.StartsWith(@"Assoc\", StringComparison.OrdinalIgnoreCase) || flags.Contains("non_default"):
                b.Hit(R.PersistIfeoDebugger, R.Weight(R.PersistIfeoDebugger), new Evidence(at, item.Key), new Evidence("runs", item.Path ?? item.Target ?? string.Empty));
                break;
            case InventoryKind.Wmi when !DefaultWmi.Contains(item.Name):
                b.Hit(R.PersistWmiSubscription, R.Weight(R.PersistWmiSubscription), new Evidence(at, item.Name), new Evidence("runs", Clip(item.Path ?? item.Detail ?? string.Empty)));
                break;
            case InventoryKind.Service:
                if (fact.New)
                {
                    b.Hit(R.SvcNew, R.Weight(R.SvcNew), new Evidence(at, item.Name), new Evidence("first_seen", Iso(fact.FirstSeenUtc)));
                }

                if (flags.Contains(CommandFlag.UnquotedPath))
                {
                    b.Hit(R.PathUnquotedService, R.Weight(R.PathUnquotedService), new Evidence(at + ".path", item.Path ?? string.Empty));
                }

                break;
        }

        if (item.Kind is InventoryKind.Service or InventoryKind.Driver && path is not null && AppClustering.IsUserWritable(path, input.SystemRoot)
            && !path.StartsWith(@"\", StringComparison.Ordinal))
        {
            b.Hit(R.LocServiceUserWritable, R.Weight(R.LocServiceUserWritable), new Evidence(at, item.Name), new Evidence("file.path", path));
        }

        if (item.Kind == InventoryKind.Driver && file is { Exists: true, Signature: "unsigned" })
        {
            b.Hit(R.DrvUnsigned, R.Weight(R.DrvUnsigned), new Evidence(at, item.Name), new Evidence("file.signature", "unsigned"));
        }

        if (on && SelfStarting.Contains(item.Kind) && path is not null && Writable(path, input.SystemRoot) is { } place)
        {
            b.Hit(R.LocPersistUserWritable, place.Weight, new Evidence(at, item.Name), new Evidence("file.path", path), new Evidence("place", place.Label));
        }

        if (RegistryKinds.Contains(item.Kind) && ScriptBlob(item, flags) is { } blob)
        {
            b.Hit(R.PersistRegScriptBlob, R.Weight(R.PersistRegScriptBlob), new Evidence(at, item.Name), new Evidence("value", blob));
        }

        if (SuspiciousCommand(item.Path) is { Count: > 0 } found)
        {
            b.Hit(R.CmdSuspicious, R.Weight(R.CmdSuspicious), new Evidence(at + ".command", Clip(item.Path!)), new Evidence("matched", string.Join("、", found)));
        }

        if (on && input.Orphans.Contains(id))
        {
            b.Hit(R.OrphanPersistence, R.Weight(R.OrphanPersistence), new Evidence(at, item.Name), new Evidence("program", path ?? item.Path ?? "无"));
        }

        if (path is not null)
        {
            RemoteTool(b, path, null, null);
        }
    }

    private static void RemoteTool(Builder b, string path, string? product, string? description)
    {
        var text = FileName(path) + " " + product + " " + description;
        foreach (var (pattern, name) in RemoteTools)
        {
            if (text.Contains(pattern, StringComparison.OrdinalIgnoreCase))
            {
                b.Hit(R.RmmTool, 0, new Evidence("tool", name), new Evidence("file.path", path));
                return;
            }
        }
    }

    private static bool ExpectedSystemPlace(string stem, string dir, string windows) =>
        dir.Equals(windows + @"\System32", StringComparison.OrdinalIgnoreCase)
        || dir.Equals(windows + @"\SysWOW64", StringComparison.OrdinalIgnoreCase)
        || dir.StartsWith(windows + @"\WinSxS\", StringComparison.OrdinalIgnoreCase)
        || (stem.Equals("explorer", StringComparison.OrdinalIgnoreCase) && dir.Equals(windows, StringComparison.OrdinalIgnoreCase));

    /// <summary>The system name a file name imitates, or null.</summary>
    public static string? Lookalike(string stem)
    {
        var lower = stem.ToLowerInvariant();
        if (SystemProcesses.Contains(lower) || RealNames.Contains(lower) || LookalikeTargets.Contains(lower))
        {
            return null;
        }

        var folded = Fold(lower);
        if (folded != lower && (LookalikeTargets.Contains(folded) || SystemProcesses.Contains(folded)))
        {
            return folded;
        }

        if (lower.Length < 5)
        {
            return null;
        }

        return LookalikeTargets.FirstOrDefault(t => OneEditApart(lower, t));
    }

    // Digits and foreign letters that look like Latin ones.
    private static string Fold(string s)
    {
        var chars = s.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = chars[i] switch
            {
                '0' => 'o', '1' => 'l', '3' => 'e', '5' => 's',
                'а' => 'a', 'е' => 'e', 'о' => 'o', 'р' => 'p', 'с' => 'c', 'х' => 'x', 'і' => 'i', 'ѕ' => 's', 'у' => 'y', 'ӏ' => 'l', 'һ' => 'h', 'ԁ' => 'd', 'ν' => 'v', 'ο' => 'o', 'α' => 'a', 'ε' => 'e', 'ι' => 'i', 'κ' => 'k',
                _ => chars[i],
            };
        }

        return new string(chars);
    }

    /// <summary>One substitution, insertion, deletion or swap of neighbours.</summary>
    public static bool OneEditApart(string a, string b)
    {
        if (a == b || Math.Abs(a.Length - b.Length) > 1)
        {
            return false;
        }

        if (a.Length == b.Length)
        {
            var diff = Enumerable.Range(0, a.Length).Where(i => a[i] != b[i]).ToList();
            return diff.Count == 1 || (diff.Count == 2 && diff[1] == diff[0] + 1 && a[diff[0]] == b[diff[1]] && a[diff[1]] == b[diff[0]]);
        }

        var (s, l) = a.Length < b.Length ? (a, b) : (b, a);
        var i2 = 0;
        while (i2 < s.Length && s[i2] == l[i2])
        {
            i2++;
        }

        return s.AsSpan(i2).SequenceEqual(l.AsSpan(i2 + 1));
    }

    /// <summary>How risky a user-writable place is (§6.3: 15 to 35), or null for protected folders.</summary>
    public static (int Weight, string Label)? Writable(string path, string systemRoot = @"C:\Windows")
    {
        var p = path.Replace('/', '\\');
        if (p.IndexOf(':', 2) > 0)
        {
            return (35, "备用数据流");
        }

        if (p.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase))
        {
            return (35, "回收站");
        }

        if (p.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) || p.StartsWith(systemRoot.TrimEnd('\\') + @"\Temp\", StringComparison.OrdinalIgnoreCase)
            || p.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) && AppClustering.IsUserWritable(p, systemRoot))
        {
            return (35, "临时目录");
        }

        if (!AppClustering.IsUserWritable(p, systemRoot))
        {
            return null;
        }

        if (p.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase))
        {
            return (30, "公共用户目录");
        }

        var pd = p.IndexOf(@":\ProgramData\", StringComparison.OrdinalIgnoreCase);
        if (pd > 0)
        {
            var rest = p[(pd + 14)..];
            var folder = rest.Contains('\\') ? rest[..rest.IndexOf('\\')] : string.Empty;
            return LooksRandom(folder) || folder.Length == 0 ? (25, "ProgramData 下的随机目录") : (15, "ProgramData");
        }

        if (p.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) || p.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase))
        {
            return (25, "下载或桌面");
        }

        return p.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase) ? (15, "用户配置目录 AppData") : (15, "用户可写目录");
    }

    /// <summary>A GUID, a long hex run, or letters with no vowels mixed with digits.</summary>
    public static bool LooksRandom(string folder)
    {
        if (folder.Length < 6)
        {
            return false;
        }

        var core = folder.Trim('{', '}');
        if (Guid.TryParse(core, out _) || HexRun().IsMatch(core))
        {
            return true;
        }

        var letters = core.Count(char.IsAsciiLetter);
        var digits = core.Count(char.IsAsciiDigit);
        var vowels = core.Count(c => "aeiouAEIOU".Contains(c));
        return core.All(char.IsAsciiLetterOrDigit) && letters > 0 && digits >= 2 && vowels * 3 < letters;
    }

    private static string? ScriptBlob(InventoryItem item, string[] flags)
    {
        if (flags.Contains(CommandFlag.EncodedCommand))
        {
            return "powershell -EncodedCommand";
        }

        var text = (item.Path ?? string.Empty) + " " + (item.Detail ?? string.Empty);
        if (Base64Run().Match(text) is { Success: true } m)
        {
            return "Base64 " + m.Length + " 字符: " + m.Value[..40] + "…";
        }

        foreach (var s in new[] { "javascript:", "vbscript:", "<script", "ActiveXObject", "-command \"&", "iex(" })
        {
            var i = text.IndexOf(s, StringComparison.OrdinalIgnoreCase);
            if (i >= 0)
            {
                return Clip(text[i..]);
            }
        }

        return null;
    }

    private static readonly HashSet<string> PackerSections = new(StringComparer.OrdinalIgnoreCase)
    {
        "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".enigma1", ".petite", ".MPRESS1", ".MPRESS2", ".nsp0", ".nsp1",
    };

    private static string Visible(string s) => s.Replace("\u202E", "[U+202E]", StringComparison.Ordinal);

    private static string Clip(string s) => s.Length > 160 ? s[..160] + "…" : s;

    private static string Iso(DateTime t) => t.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);

    [GeneratedRegex(@"\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|bmp|zip|rar|7z|mp3|mp4|avi|mkv|html?)\.(exe|scr|com|bat|cmd|pif|js|jse|vbs|vbe|wsf|hta|ps1|lnk|msi|cpl)$", RegexOptions.IgnoreCase)]
    private static partial Regex DoubleExtension();

    [GeneratedRegex(@"(\s{3,}\.[A-Za-z0-9]{2,4}$)|(\.[A-Za-z0-9]{2,4}\s+$)")]
    private static partial Regex SpacedExtension();

    [GeneratedRegex(@"[A-Za-z0-9+/]{100,}={0,2}")]
    private static partial Regex Base64Run();

    [GeneratedRegex(@"^[0-9A-Fa-f]{12,}$")]
    private static partial Regex HexRun();

    private sealed class Builder(string id, string subject, string name, string? path)
    {
        public FileEvidence? File { get; set; }

        public DateTime? TimeUtc { get; init; }

        public List<RuleHit> Hits { get; } = [];

        public List<SuspectRef> Refs { get; } = [];

        public void Hit(string rule, int weight, params Evidence[] evidence)
        {
            var old = Hits.FindIndex(h => h.Rule == rule);
            if (old >= 0)
            {
                // Several persistence points with the same finding: keep the highest weight, merge a little evidence.
                var h = Hits[old];
                var merged = h.Evidence.Concat(evidence).Distinct().Take(8).ToList();
                Hits[old] = h with { Weight = Math.Max(h.Weight, weight), Evidence = merged };
                return;
            }

            Hits.Add(new RuleHit(rule, weight, !Unreducible.Contains(rule), evidence));
        }

        public Suspect Build(ScoringInput input)
        {
            string? whitelisted = null;
            if (File?.Thumbprint is { } tp && input.Whitelist.Thumbprints.Contains(tp))
            {
                whitelisted = "thumbprint";
            }
            else if (File?.Sha256 is { } h && input.Whitelist.Hashes.Contains(h))
            {
                whitelisted = "sha256";
            }

            var reductions = new List<Reduction>();
            string? app = null;
            if (path is not null && subject == "file")
            {
                if (File is { Signature: "valid", Signer: { } signer } && input.SignerCounts.TryGetValue(signer, out var n) && n >= CommonSignerFiles)
                {
                    reductions.Add(new Reduction(TrustedCommon, 25, $"有效签名（{signer}），本机有 {n} 个程序是同一签名者"));
                }

                if (!AppClustering.IsUserWritable(path, input.SystemRoot))
                {
                    reductions.Add(new Reduction(ProtectedDir, 15, "位于需要管理员权限才能改动的目录"));
                }

                if (input.AppOf.TryGetValue(path, out var a))
                {
                    app = a;
                    reductions.Add(new Reduction(KnownApp, 10, $"属于已安装的应用 {a}"));
                }
            }

            var sum = Hits.Sum(h => h.Weight);
            var floor = Hits.Where(h => !h.Reducible).Sum(h => h.Weight);
            var score = whitelisted is not null ? 0 : Math.Max(0, Math.Max(floor, sum - reductions.Sum(r => r.Points)));
            return new Suspect(
                id,
                subject,
                name,
                path,
                score,
                SuspectLevel.Of(score),
                Hits.OrderByDescending(h => h.Weight).ToList(),
                reductions,
                Refs.DistinctBy(r => r.Kind + "|" + r.Key).ToList(),
                app,
                File?.Signer,
                File?.Signature,
                whitelisted)
            {
                TimeUtc = TimeUtc,
                Thumbprint = File?.Thumbprint,
                Sha256 = File?.Sha256,
            };
        }
    }
}
