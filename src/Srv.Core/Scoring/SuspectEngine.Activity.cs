using System.Net;
using System.Text.RegularExpressions;
using R = Srv.Core.Scoring.SuspectRules;

namespace Srv.Core.Scoring;

/// <summary>M4-3: rules over what happened (processes, command lines, network, DLL loads).</summary>
public static partial class SuspectEngine
{
    /// <summary>A beacon needs at least this many connections in an hour.</summary>
    public const int BeaconMinConnections = 6;

    /// <summary>... spaced at least this far apart on average.</summary>
    public const double BeaconMinMeanSeconds = 10;

    /// <summary>... with the spread of the spacing below this share of the mean.</summary>
    public const double BeaconMaxSpread = 0.1;

    private static readonly HashSet<string> DocumentHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe", "visio.exe",
        "wps.exe", "et.exe", "wpp.exe", "wpspdf.exe", "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe", "foxitreader.exe", "sumatrapdf.exe",
        "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "opera.exe", "brave.exe", "360se.exe", "qqbrowser.exe", "sogouexplorer.exe",
    };

    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    };

    private static readonly (Regex Pattern, string Name)[] CommandPatterns =
    [
        (new(@"(^|\s)[-/]e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{8,}", RegexOptions.IgnoreCase), "-enc"),
        (new(@"[-/]w(indowstyle)?\s+h(idden)?\b", RegexOptions.IgnoreCase), "-w hidden"),
        (new(@"DownloadString|DownloadFile|DownloadData", RegexOptions.IgnoreCase), "DownloadString"),
        (new(@"\bIEX\b|Invoke-Expression", RegexOptions.IgnoreCase), "IEX"),
        (new(@"FromBase64String", RegexOptions.IgnoreCase), "FromBase64String"),
        (new(@"certutil(\.exe)?\b.*-urlcache", RegexOptions.IgnoreCase), "certutil -urlcache"),
        (new(@"bitsadmin(\.exe)?\b.*/transfer", RegexOptions.IgnoreCase), "bitsadmin /transfer"),
        (new(@"mshta(\.exe)?\W+https?:", RegexOptions.IgnoreCase), "mshta http"),
        (new(@"regsvr32(\.exe)?\b.*/i:\s*https?:", RegexOptions.IgnoreCase), "regsvr32 /i:http"),
    ];

    private static readonly string[] SecondLevelSuffixes = ["com", "net", "org", "gov", "edu", "co", "ac"];

    /// <summary>The names of what a command line does that the CMD_SUSPICIOUS rule looks for.</summary>
    public static IReadOnlyList<string> SuspiciousCommand(string? command) =>
        string.IsNullOrEmpty(command) ? [] : CommandPatterns.Where(p => p.Pattern.IsMatch(command)).Select(p => p.Name).ToList();

    private static void ActivityRules(ScoringInput input, Func<string, Func<Builder>, Builder> forId)
    {
        var a = input.Activity;
        var byKey = new Dictionary<long, ProcessFact>();
        foreach (var p in a.Processes.Where(p => p.Kind is "start" or "running"))
        {
            byKey.TryAdd(p.Key, p);
        }

        Builder Proc(ProcessFact p, string name) => forId("proc:" + p.Key, () => new Builder("proc:" + p.Key, "process", name, p.Image) { TimeUtc = p.TimeUtc });

        foreach (var p in a.Processes.Where(p => p.Kind == "start"))
        {
            var child = FileName(p.Image ?? string.Empty);
            var parent = p.ParentKey is { } pk && byKey.TryGetValue(pk, out var pp) ? pp : null;
            var parentName = parent?.Image is { } pi ? FileName(pi) : null;

            if (Shells.Contains(child) && parentName is not null && DocumentHosts.Contains(parentName))
            {
                Proc(p, parentName + " → " + child).Hit(R.ProcOfficeSpawnShell, R.Weight(R.ProcOfficeSpawnShell),
                    new Evidence("process.parent", parent!.Image!), new Evidence("process.image", p.Image!), new Evidence("process.command", Clip(p.CommandLine ?? string.Empty)));
            }

            if (SuspiciousCommand(p.CommandLine) is { Count: > 0 } found)
            {
                Proc(p, child).Hit(R.CmdSuspicious, R.Weight(R.CmdSuspicious),
                    new Evidence("process.command", Clip(p.CommandLine!)), new Evidence("matched", string.Join("、", found)));
            }

            if (parentName is not null)
            {
                var wrong = child.ToLowerInvariant() switch
                {
                    "lsass.exe" when !parentName.Equals("wininit.exe", StringComparison.OrdinalIgnoreCase) => "lsass 应由 wininit 启动",
                    "svchost.exe" when !parentName.Equals("services.exe", StringComparison.OrdinalIgnoreCase) && !parentName.Equals("MsMpEng.exe", StringComparison.OrdinalIgnoreCase)
                        => "svchost 应由 services.exe 启动",
                    "svchost.exe" when !(p.CommandLine ?? string.Empty).Contains("-k", StringComparison.OrdinalIgnoreCase) => "svchost 应带 -k 参数",
                    _ => null,
                };
                if (wrong is not null)
                {
                    Proc(p, parentName + " → " + child).Hit(R.MasqSysprocParent, R.Weight(R.MasqSysprocParent),
                        new Evidence("process.parent", parent!.Image!), new Evidence("process.command", Clip(p.CommandLine ?? string.Empty)), new Evidence("expected", wrong));
                }
            }
        }

        // More than one lsass alive at once.
        var stopped = a.Processes.Where(p => p.Kind == "stop").Select(p => p.Key).ToHashSet();
        var lsass = byKey.Values.Where(p => FileName(p.Image ?? string.Empty).Equals("lsass.exe", StringComparison.OrdinalIgnoreCase) && !stopped.Contains(p.Key)).ToList();
        if (lsass.Count > 1)
        {
            // Flag the ones not started by wininit; when every one claims wininit, all of them.
            bool Proper(ProcessFact p) => p.ParentKey is { } k && byKey.TryGetValue(k, out var parent) && FileName(parent.Image ?? string.Empty).Equals("wininit.exe", StringComparison.OrdinalIgnoreCase);
            var odd = lsass.Where(p => !Proper(p)).ToList();
            foreach (var p in odd.Count > 0 ? odd : lsass)
            {
                Proc(p, "lsass.exe").Hit(R.MasqSysprocParent, R.Weight(R.MasqSysprocParent),
                    new Evidence("process.image", p.Image ?? "lsass.exe"), new Evidence("instances", lsass.Count.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            }
        }

        Builder FileOf(string path) => forId(FileId(path), () =>
        {
            var b = new Builder(FileId(path), "file", FileName(path), path);
            if (input.Files.TryGetValue(path, out var f))
            {
                b.File = f;
            }

            return b;
        });

        foreach (var b in a.Beacons.Where(b => b.Image is { Length: > 3 } && b.Connections >= BeaconMinConnections && b.MeanSeconds >= BeaconMinMeanSeconds
            && b.StdDevSeconds <= b.MeanSeconds * BeaconMaxSpread && IsPublic(b.Remote)))
        {
            FileOf(b.Image!).Hit(R.NetBeacon, R.Weight(R.NetBeacon),
                new Evidence("beacon.remote", $"{b.Remote}:{b.Port}"),
                new Evidence("beacon.interval", $"{b.Connections} 次，平均 {b.MeanSeconds:0} 秒，偏差 {b.StdDevSeconds:0.0} 秒（{b.HourUtc:yyyy-MM-dd HH}:00 UTC）"));
        }

        // A "lookup" of an IP literal (some clients pass the address through the resolver) is not a name.
        var resolved = a.Dns.Where(d => !IPAddress.TryParse(d.Name, out _)).SelectMany(d => d.Answers).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var g in a.Flows.Where(f => f.Image is { Length: > 3 } && IsPublic(f.Remote) && !resolved.Contains(f.Remote)).GroupBy(f => f.Image!, StringComparer.OrdinalIgnoreCase))
        {
            var ips = g.Select(f => $"{f.Remote}:{f.Port}").Distinct().ToList();
            FileOf(g.Key).Hit(R.NetDirectIp, R.Weight(R.NetDirectIp),
                new Evidence("net.remote", string.Join(", ", ips.Take(5)) + (ips.Count > 5 ? $" 等 {ips.Count} 个" : string.Empty)));
        }

        foreach (var g in a.Dns.Where(d => d.Image is { Length: > 3 } && DgaLike(d.Name)).GroupBy(d => d.Image!, StringComparer.OrdinalIgnoreCase))
        {
            var names = g.Select(d => d.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            FileOf(g.Key).Hit(R.NetDgaLike, R.Weight(R.NetDgaLike),
                new Evidence("dns.name", string.Join(", ", names.Take(5)) + (names.Count > 5 ? $" 等 {names.Count} 个" : string.Empty)));
        }

        foreach (var l in a.Loads)
        {
            if (!input.Files.TryGetValue(l.Image, out var host) || host.Signature != "valid"
                || !input.Files.TryGetValue(l.Dll, out var dll) || dll.Signature is not ("unsigned" or "invalid"))
            {
                continue;
            }

            FileOf(l.Dll).Hit(R.SideloadUnsignedSysdll, R.Weight(R.SideloadUnsignedSysdll),
                new Evidence("load.process", l.Image), new Evidence("load.process_signer", host.Signer ?? string.Empty),
                new Evidence("load.dll", l.Dll), new Evidence("file.signature", dll.Signature!));
        }
    }

    /// <summary>Not private, loopback, link-local, multicast or unspecified.</summary>
    public static bool IsPublic(string address)
    {
        if (!IPAddress.TryParse(address, out var ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return !(b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || b[0] >= 224 || b[0] == 0);
        }

        return !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal);
    }

    /// <summary>
    /// The registrable label (example in a.example.com, b in b.com.cn) is long and random-looking:
    /// high character entropy, few vowels or many digits.
    /// </summary>
    public static bool DgaLike(string name)
    {
        var labels = name.TrimEnd('.').ToLowerInvariant().Split('.');
        if (labels.Length < 2 || name.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var i = labels.Length - 2;
        if (labels.Length >= 3 && labels[^1].Length == 2 && SecondLevelSuffixes.Contains(labels[^2]))
        {
            i--;
        }

        var label = labels[i];
        if (label.Length < 12 || label.StartsWith("xn--", StringComparison.Ordinal))
        {
            return false;
        }

        var letters = label.Count(char.IsAsciiLetter);
        var digits = label.Count(char.IsAsciiDigit);
        var vowels = label.Count(c => "aeiouy".Contains(c));
        var entropy = label.GroupBy(c => c).Sum(g =>
        {
            var p = (double)g.Count() / label.Length;
            return -p * Math.Log2(p);
        });
        return entropy >= 3.3 && ((letters > 0 && vowels * 5 < letters) || digits * 3 >= label.Length);
    }
}
