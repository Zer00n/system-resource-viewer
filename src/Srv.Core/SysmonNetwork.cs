using System.Globalization;
using System.Net;

namespace Srv.Core;

/// <summary>A network connection seen by Sysmon (event ID 3), seen from this PC.</summary>
/// <param name="Image">Full path of the program.</param>
/// <param name="Protocol">"tcp" or "udp".</param>
/// <param name="Outbound">True when this PC opened the connection.</param>
/// <param name="RemoteIp">The other end: destination for outbound, source for inbound.</param>
/// <param name="Port">The service port: the remote port when outbound, this PC's listening port when inbound.</param>
/// <param name="RemoteHost">Host name, from Sysmon or from an earlier DNS answer; null when unknown.</param>
public sealed record SysmonConnection(
    DateTime TimestampUtc,
    string Image,
    string Protocol,
    bool Outbound,
    string RemoteIp,
    int Port,
    string? RemoteHost);

/// <summary>A DNS query seen by Sysmon (event ID 22).</summary>
/// <param name="Status">0 for success, else the Windows error code (9003 = name does not exist).</param>
/// <param name="Addresses">IP addresses in the answer.</param>
public sealed record SysmonDnsQuery(
    DateTime TimestampUtc,
    string Image,
    string QueryName,
    int Status,
    IReadOnlyList<string> Addresses);

/// <summary>Connections of one program to one remote end within a window, counted.</summary>
public sealed record NetworkFlow(
    string Image,
    string Protocol,
    bool Outbound,
    string RemoteIp,
    int Port,
    string? RemoteHost,
    int Count,
    DateTime FirstUtc,
    DateTime LastUtc);

/// <summary>DNS queries of one program for one name within a window, counted.</summary>
public sealed record DnsLookup(
    string Image,
    string QueryName,
    int Status,
    string? Addresses,
    int Count,
    DateTime FirstUtc,
    DateTime LastUtc);

/// <summary>Parsing helpers for Sysmon network fields.</summary>
public static class SysmonNetwork
{
    /// <summary>
    /// The IP addresses in a DNS answer such as <c>type:  5 edge.example.net;::ffff:1.2.3.4;2606:4700::1;</c>.
    /// CNAME entries ("type: 5 name") and anything else that is not an address are skipped.
    /// </summary>
    public static IReadOnlyList<string> ParseQueryResults(string? results)
    {
        if (string.IsNullOrWhiteSpace(results))
        {
            return [];
        }

        var list = new List<string>();
        foreach (var part in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (NormalizeIp(part) is { } ip && !list.Contains(ip))
            {
                list.Add(ip);
            }
        }

        return list;
    }

    /// <summary>Canonical text of an IP address; IPv4-mapped IPv6 becomes plain IPv4. Null if not an address.</summary>
    public static string? NormalizeIp(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || !IPAddress.TryParse(text.Trim(), out var ip))
        {
            return null;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        else if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && ip.ScopeId != 0)
        {
            ip.ScopeId = 0;
        }

        return ip.ToString();
    }

    internal static int Int(string? s) =>
        int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : 0;
}
