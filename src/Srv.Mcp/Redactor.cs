using System.Text.RegularExpressions;

namespace Srv.Mcp;

/// <summary>
/// Masks secrets in text handed to the agent (task book §8.1): passwords, tokens, API keys and
/// Authorization headers in command lines, credentials in URLs, well-known token formats; and, when
/// asked, the user name in profile paths. Conservative: only patterns that name a secret are masked.
/// </summary>
public sealed partial class Redactor(bool redact = true, bool hideUserName = false)
{
    public const string Mask = "***";
    public const string UserPlaceholder = "<user>";

    public static readonly Redactor None = new(false, false);

    public bool Redacts => redact;

    public bool HidesUserName => hideUserName;

    public string? Text(string? s)
    {
        if (string.IsNullOrEmpty(s))
        {
            return s;
        }

        if (redact)
        {
            s = AuthHeader().Replace(s, m => m.Groups["k"].Value + (m.Groups["scheme"].Success ? m.Groups["scheme"].Value + " " : string.Empty) + Mask);
            s = Bearer().Replace(s, "Bearer " + Mask);
            s = UrlCredentials().Replace(s, Mask + ":" + Mask + "@");
            s = Flag().Replace(s, m => m.Groups["k"].Value + Mask);
            s = Assignment().Replace(s, m => m.Groups["k"].Value + Mask);
            s = SecureString().Replace(s, m => m.Groups["k"].Value + Mask);
            s = NetUse().Replace(s, m => m.Groups["k"].Value + Mask);
            s = KnownToken().Replace(s, Mask);
        }

        if (hideUserName)
        {
            s = ProfilePath().Replace(s, m => IsSharedProfile(m.Groups["name"].Value) ? m.Value : m.Groups["k"].Value + UserPlaceholder);
        }

        return s;
    }

    private static bool IsSharedProfile(string name) =>
        name.Equals("Public", StringComparison.OrdinalIgnoreCase) || name.Equals("Default", StringComparison.OrdinalIgnoreCase)
        || name.Equals("All Users", StringComparison.OrdinalIgnoreCase) || name.Equals("Default User", StringComparison.OrdinalIgnoreCase);

    // Authorization: Bearer xyz / Authorization: Basic xyz / Proxy-Authorization: xyz
    [GeneratedRegex(@"(?<k>(?:proxy-)?authorization\s*[:=]\s*)(?:(?<scheme>bearer|basic|digest|token|negotiate|ntlm)\s+)?(?<v>""[^""]*""|'[^']*'|[^\s""',;]+)", RegexOptions.IgnoreCase)]
    private static partial Regex AuthHeader();

    [GeneratedRegex(@"\bBearer\s+(?!\*\*\*)[A-Za-z0-9\-._~+/]{8,}=*", RegexOptions.IgnoreCase)]
    private static partial Regex Bearer();

    // scheme://user:password@host
    [GeneratedRegex(@"(?<=[a-z][a-z0-9+.\-]*://)[^\s/:@""']+:[^\s/@""']+@", RegexOptions.IgnoreCase)]
    private static partial Regex UrlCredentials();

    // --password x, -Password x, /password:x, --token=x, -ApiKey x
    [GeneratedRegex(@"(?<k>(?:^|\s)(?:--?|/)(?:password|passwd|pwd|pass|passphrase|secret|client-?secret|token|access-?token|auth-?token|api-?key|apikey|private-?key)(?:\s+|[=:]))(?<v>""[^""]*""|'[^']*'|[^\s""']+)", RegexOptions.IgnoreCase)]
    private static partial Regex Flag();

    // password=x, api_key: x, "token":"x", PASSWORD=x in environment-style text
    [GeneratedRegex(@"(?<k>[""']?\b(?:password|passwd|pwd|passphrase|secret|client_secret|token|access_token|refresh_token|auth_token|api_key|apikey|api-key|private_key|sig|signature)[""']?\s*[=:]\s*)(?<v>""[^""]*""|'[^']*'|[^\s&;,""'}]+)", RegexOptions.IgnoreCase)]
    private static partial Regex Assignment();

    // ConvertTo-SecureString "x" -AsPlainText
    [GeneratedRegex(@"(?<k>ConvertTo-SecureString\s+(?:-String\s+)?)(?<v>""[^""]*""|'[^']*'|[^\s""']+)", RegexOptions.IgnoreCase)]
    private static partial Regex SecureString();

    // net use \\host\share password /user:name
    [GeneratedRegex(@"(?<k>\bnet(?:\.exe)?\s+use\s+\S+\s+)(?<v>(?!/)[^\s""]+|""[^""]*"")", RegexOptions.IgnoreCase)]
    private static partial Regex NetUse();

    // GitHub, OpenAI-style, Slack, AWS access key ids, JSON web tokens
    [GeneratedRegex(@"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_\-]{20,}|xox[abprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})")]
    private static partial Regex KnownToken();

    [GeneratedRegex(@"(?<k>\b[A-Za-z]:\\Users\\)(?<name>[^\\/""'\s:*?<>|]+(?: [^\\/""'\s:*?<>|]+)?)(?=\\|""|'|\s|$)", RegexOptions.IgnoreCase)]
    private static partial Regex ProfilePath();
}
