using System.Globalization;
using System.Xml.Linq;

namespace Srv.Core;

/// <summary>A Sysmon event reduced to its ID, time and named EventData fields.</summary>
public sealed record SysmonEvent(int EventId, DateTime TimestampUtc, IReadOnlyDictionary<string, string> Data)
{
    public string? Get(string name) => Data.TryGetValue(name, out var v) && v.Length > 0 ? v : null;

    /// <summary>Builds a process start from an event ID 1, or returns null for other events.</summary>
    public SysmonProcessStart? AsProcessStart()
    {
        if (EventId != 1)
        {
            return null;
        }

        _ = int.TryParse(Get("ProcessId"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var pid);
        return new SysmonProcessStart(
            TimestampUtc,
            pid,
            Get("Image") ?? "?",
            Get("CommandLine"),
            Get("ParentImage"),
            Get("User"));
    }
}

/// <summary>
/// Parses the XML of a Windows event record (as returned by EventRecord.ToXml()).
/// Field names are read from <c>&lt;Data Name="..."&gt;</c>, so the parser does not depend on
/// field positions, which differ between Sysmon schema versions.
/// </summary>
public static class SysmonEventParser
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    public static SysmonEvent? Parse(string xml)
    {
        XDocument doc;
        try
        {
            doc = XDocument.Parse(xml);
        }
        catch (System.Xml.XmlException)
        {
            return null;
        }

        var root = doc.Root;
        var system = root?.Element(Ns + "System");
        if (system is null)
        {
            return null;
        }

        if (!int.TryParse(system.Element(Ns + "EventID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id))
        {
            return null;
        }

        var timeText = system.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value;
        var time = DateTime.TryParse(
            timeText,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal,
            out var t)
            ? t
            : DateTime.UtcNow;

        var data = new Dictionary<string, string>(StringComparer.Ordinal);
        var eventData = root!.Element(Ns + "EventData");
        if (eventData is not null)
        {
            foreach (var d in eventData.Elements(Ns + "Data"))
            {
                var name = d.Attribute("Name")?.Value;
                if (name is not null)
                {
                    data[name] = d.Value;
                }
            }
        }

        return new SysmonEvent(id, time, data);
    }
}
