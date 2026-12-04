using System.Globalization;
using System.Xml.Linq;

namespace Srv.Core.Sessions;

/// <summary>What a boundary event says about the machine.</summary>
public enum PowerEventKind
{
    /// <summary>Kernel-General 12: the operating system started (cold boot or fast startup).</summary>
    Boot,

    /// <summary>Kernel-Boot 27: how this boot happened; <see cref="PowerEvent.Detail"/> is cold, fast or hibernate.</summary>
    BootType,

    /// <summary>Kernel-General 13: orderly shutdown or restart.</summary>
    Shutdown,

    /// <summary>Kernel-Power 41, logged at the next boot: the last session ended without a shutdown (crash, power loss, held button).</summary>
    Unexpected,

    /// <summary>Kernel-Power 42: entering sleep or hibernation; <see cref="PowerEvent.Detail"/> is sleep or hibernate.</summary>
    Sleep,

    /// <summary>Power-Troubleshooter 1: back from sleep or hibernation; times in <see cref="PowerEvent.SleepUtc"/> and <see cref="PowerEvent.TimeUtc"/>.</summary>
    Resume,

    /// <summary>Kernel-Power 506: entering modern standby (screen off on S0 low-power idle machines).</summary>
    StandbyEnter,

    /// <summary>Kernel-Power 507: leaving modern standby.</summary>
    StandbyExit,

    /// <summary>Winlogon 7001: a user signed in; <see cref="PowerEvent.Detail"/> is the user's SID.</summary>
    Logon,

    /// <summary>Winlogon 7002: a user signed out; <see cref="PowerEvent.Detail"/> is the user's SID.</summary>
    Logoff,
}

/// <summary>
/// One session-boundary event from the System log. <see cref="TimeUtc"/> is when it happened, which
/// for boot, shutdown and resume comes from the event's own fields rather than when it was logged.
/// </summary>
public sealed record PowerEvent(long RecordId, PowerEventKind Kind, DateTime TimeUtc, string? Detail = null, DateTime? SleepUtc = null, int? TerminalSession = null);

/// <summary>Turns System-log event XML into <see cref="PowerEvent"/>s; see docs/verified-sources.md for the IDs and fields.</summary>
public static class PowerEventParser
{
    public const string KernelGeneral = "Microsoft-Windows-Kernel-General";
    public const string KernelBoot = "Microsoft-Windows-Kernel-Boot";
    public const string KernelPower = "Microsoft-Windows-Kernel-Power";
    public const string PowerTroubleshooter = "Microsoft-Windows-Power-Troubleshooter";
    public const string Winlogon = "Microsoft-Windows-Winlogon";

    /// <summary>XPath for the System log that selects exactly the events this parser understands.</summary>
    public static string Query(long afterRecordId, TimeSpan? maxAge = null)
    {
        var filter =
            $"(Provider[@Name='{KernelGeneral}'] and (EventID=12 or EventID=13))"
            + $" or (Provider[@Name='{KernelBoot}'] and EventID=27)"
            + $" or (Provider[@Name='{KernelPower}'] and (EventID=41 or EventID=42 or EventID=506 or EventID=507))"
            + $" or (Provider[@Name='{PowerTroubleshooter}'] and EventID=1)"
            + $" or (Provider[@Name='{Winlogon}'] and (EventID=7001 or EventID=7002))";
        var range = afterRecordId > 0 ? $" and EventRecordID > {afterRecordId.ToString(CultureInfo.InvariantCulture)}" : string.Empty;
        var age = maxAge is { } a ? $" and TimeCreated[timediff(@SystemTime) <= {(long)a.TotalMilliseconds}]" : string.Empty;
        return $"*[System[({filter}){range}{age}]]";
    }

    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    public static PowerEvent? Parse(string xml)
    {
        XElement? root;
        try
        {
            root = XDocument.Parse(xml).Root;
        }
        catch (System.Xml.XmlException)
        {
            return null;
        }

        var system = root?.Element(Ns + "System");
        if (root is null || system is null)
        {
            return null;
        }

        var provider = system.Element(Ns + "Provider")?.Attribute("Name")?.Value;
        if (!int.TryParse(system.Element(Ns + "EventID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id)
            || Time(system.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value) is not { } logged)
        {
            return null;
        }

        _ = long.TryParse(system.Element(Ns + "EventRecordID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var record);
        var data = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var d in root.Element(Ns + "EventData")?.Elements(Ns + "Data") ?? [])
        {
            if (d.Attribute("Name")?.Value is { } name)
            {
                data[name] = d.Value;
            }
        }

        string? Get(string name) => data.TryGetValue(name, out var v) && v.Length > 0 ? v : null;
        int? Int(string name) => long.TryParse(Get(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? (int)n
            : Get(name) is { } hex && hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(hex.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var h) ? h : null;

        return (provider, id) switch
        {
            (KernelGeneral, 12) => new PowerEvent(record, PowerEventKind.Boot, Time(Get("StartTime")) ?? logged),
            (KernelGeneral, 13) => new PowerEvent(record, PowerEventKind.Shutdown, Time(Get("StopTime")) ?? logged),
            (KernelBoot, 27) => new PowerEvent(record, PowerEventKind.BootType, logged, Int("BootType") switch
            {
                0 => "cold",
                1 => "fast",
                2 => "hibernate",
                _ => null,
            }),
            (KernelPower, 41) => new PowerEvent(record, PowerEventKind.Unexpected, logged, Int("BugcheckCode") is > 0 and var code ? $"bugcheck 0x{code:x}" : null),
            (KernelPower, 42) => new PowerEvent(record, PowerEventKind.Sleep, logged, Int("TargetState") switch
            {
                5 => "hibernate",
                2 or 3 or 4 => "sleep",
                _ => null,
            }),
            (KernelPower, 506) => new PowerEvent(record, PowerEventKind.StandbyEnter, logged),
            (KernelPower, 507) => new PowerEvent(record, PowerEventKind.StandbyExit, logged),
            (PowerTroubleshooter, 1) => new PowerEvent(record, PowerEventKind.Resume, Time(Get("WakeTime")) ?? logged, null, Time(Get("SleepTime"))),
            (Winlogon, 7001) => new PowerEvent(record, PowerEventKind.Logon, logged, Get("UserSid"), null, Int("TSId")),
            (Winlogon, 7002) => new PowerEvent(record, PowerEventKind.Logoff, logged, Get("UserSid"), null, Int("TSId")),
            _ => null,
        };
    }

    /// <summary>Event times are UTC ISO 8601 ("2026-12-04T01:02:03.4567890Z"); a missing or zero time gives null.</summary>
    private static DateTime? Time(string? text) =>
        DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t) && t.Year > 1601
            ? t
            : null;
}
