using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using ModelContextProtocol;

namespace Srv.Mcp;

/// <summary>Limits every tool keeps (task book §8.1).</summary>
public static class McpLimits
{
    /// <summary>Hard cap on rows in one answer, whatever the caller asks for.</summary>
    public const int MaxRows = 200;

    public const int DefaultRows = 50;

    /// <summary>Longest text value returned; longer ones are cut and marked.</summary>
    public const int MaxText = 2_000;

    public static int Rows(int? asked, int fallback = DefaultRows) => Math.Clamp(asked ?? fallback, 1, MaxRows);

    public static string? Cut(string? s) => s is { Length: > MaxText } ? s[..MaxText] + "…[cut]" : s;
}

/// <summary>JSON written to the agent: snake_case names, no nulls, readable non-ASCII.</summary>
public static class McpJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DictionaryKeyPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        NumberHandling = JsonNumberHandling.AllowNamedFloatingPointLiterals,
    };
}

/// <summary>Times in and out: ISO 8601 with an offset (task book §8.1).</summary>
public sealed class McpTime(TimeZoneInfo? zone = null)
{
    private readonly TimeZoneInfo _zone = zone ?? TimeZoneInfo.Local;

    /// <summary>A UTC time as local time with its offset, e.g. 2026-12-04T20:10:00+08:00.</summary>
    public string Out(DateTime utc)
    {
        var u = DateTime.SpecifyKind(utc.Kind == DateTimeKind.Local ? utc.ToUniversalTime() : utc, DateTimeKind.Utc);
        var offset = _zone.GetUtcOffset(u);
        return new DateTimeOffset(u.Ticks + offset.Ticks, offset).ToString("yyyy-MM-ddTHH:mm:sszzz", CultureInfo.InvariantCulture);
    }

    public string? Out(DateTime? utc) => utc is { } u ? Out(u) : null;

    /// <summary>Parses an ISO 8601 time that carries an offset or Z. Null input gives <paramref name="fallback"/>.</summary>
    public static DateTime In(string? value, DateTime fallback, string name)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        var v = value.Trim();
        var hasZone = v.EndsWith('Z') || v.EndsWith('z') || (v.Length > 6 && (v[^6] is '+' or '-') && v[^3] == ':') || (v.Length > 5 && (v[^5] is '+' or '-') && v.IndexOf('T') > 0 && char.IsDigit(v[^1]));
        if (!hasZone || !DateTimeOffset.TryParse(v, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t))
        {
            throw new McpException($"{name} must be an ISO 8601 time with a time zone, e.g. 2026-12-04T09:00:00+08:00 or 2026-12-04T01:00:00Z (got '{value}').");
        }

        return t.UtcDateTime;
    }
}

/// <summary>One page of a longer list, with the cursor for the next page.</summary>
public sealed record Page<T>(IReadOnlyList<T> Items, int Total, string? NextCursor)
{
    public bool Truncated => NextCursor is not null;
}

/// <summary>
/// Opaque cursors: the scope (tool and arguments) and the offset. A cursor from another call is
/// refused, so a page never silently comes from a different list.
/// </summary>
public static class Paging
{
    public static Page<T> Of<T>(IReadOnlyList<T> all, string? cursor, int? limit, string scope, int fallback = McpLimits.DefaultRows)
    {
        var take = McpLimits.Rows(limit, fallback);
        var skip = Offset(cursor, scope);
        var items = all.Skip(skip).Take(take).ToList();
        var next = skip + items.Count < all.Count ? Cursor(scope, skip + items.Count) : null;
        return new Page<T>(items, all.Count, next);
    }

    public static string Cursor(string scope, int offset) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Hash(scope)}:{offset.ToString(CultureInfo.InvariantCulture)}")).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static int Offset(string? cursor, string scope)
    {
        if (string.IsNullOrEmpty(cursor))
        {
            return 0;
        }

        try
        {
            var b64 = cursor.Replace('-', '+').Replace('_', '/');
            b64 += new string('=', (4 - (b64.Length % 4)) % 4);
            var text = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
            var parts = text.Split(':');
            if (parts.Length == 2 && parts[0] == Hash(scope) && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var n))
            {
                return n;
            }
        }
        catch (FormatException)
        {
        }

        throw new McpException("cursor does not belong to this query; repeat the call with the same arguments and the next_cursor it returned.");
    }

    private static string Hash(string scope)
    {
        var h = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(scope));
        return Convert.ToHexStringLower(h, 0, 6);
    }
}
