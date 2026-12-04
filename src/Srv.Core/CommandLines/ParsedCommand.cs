namespace Srv.Core.CommandLines;

/// <summary>What a <see cref="CommandTarget"/> is.</summary>
public static class TargetKind
{
    /// <summary>A program (.exe, .com, .scr, .pif).</summary>
    public const string Executable = "exe";

    /// <summary>A library loaded by a host (rundll32, regsvr32, svchost ServiceDll, .cpl, .ocx).</summary>
    public const string Library = "dll";

    /// <summary>A kernel driver (.sys).</summary>
    public const string Driver = "driver";

    /// <summary>A script file run by an interpreter (.ps1, .bat, .cmd, .vbs, .js, .wsf, .hta).</summary>
    public const string Script = "script";

    /// <summary>Script text on the command line itself (powershell -Command / -EncodedCommand, mshta vbscript:, rundll32 javascript:).</summary>
    public const string Inline = "inline";

    /// <summary>A remote resource (mshta http://…, regsvr32 /i:http://…).</summary>
    public const string Url = "url";

    /// <summary>Installer package (.msi).</summary>
    public const string Installer = "msi";

    /// <summary>Shortcut (.lnk). Resolving it needs the shell, which this parser does not do.</summary>
    public const string Shortcut = "lnk";

    /// <summary>Any other file.</summary>
    public const string File = "file";
}

/// <summary>Risk and parsing markers on a <see cref="ParsedCommand"/>.</summary>
public static class CommandFlag
{
    /// <summary>The program path has spaces and no quotes, so Windows tries shorter prefixes first.</summary>
    public const string UnquotedPath = "unquoted_path";

    /// <summary>A shorter prefix of the unquoted path exists, so Windows runs that file instead of the intended one.</summary>
    public const string UnquotedPathHijacked = "unquoted_path_hijacked";

    /// <summary>powershell -EncodedCommand.</summary>
    public const string EncodedCommand = "encoded_command";

    /// <summary>The encoded command is not valid Base64 / UTF-16.</summary>
    public const string DecodeFailed = "decode_failed";

    /// <summary>powershell -WindowStyle Hidden.</summary>
    public const string HiddenWindow = "hidden_window";

    /// <summary>powershell -ExecutionPolicy Bypass / Unrestricted.</summary>
    public const string ExecutionPolicyBypass = "execution_policy_bypass";

    /// <summary>A target is a URL or a UNC path.</summary>
    public const string RemoteTarget = "remote_target";

    /// <summary>An %ENV% variable could not be expanded for the target user.</summary>
    public const string UnexpandedVariable = "unexpanded_variable";

    /// <summary>A target was read from the command line but no such file exists.</summary>
    public const string TargetMissing = "target_missing";

    /// <summary>svchost without its ServiceDll: the real target is in the service's registry key.</summary>
    public const string SvchostWithoutServiceDll = "svchost_without_servicedll";
}

/// <summary>A file (or script text) a command line really runs.</summary>
/// <param name="Kind">One of <see cref="TargetKind"/>.</param>
/// <param name="Path">Full path when it could be determined, otherwise null (see <see cref="Name"/>).</param>
/// <param name="Name">The target as written on the command line, after variable expansion.</param>
/// <param name="Exists">Whether the file exists. Null for inline script and URLs.</param>
/// <param name="Via">Host chain that leads to it, e.g. "cmd.exe > powershell.exe". Empty when run directly.</param>
/// <param name="EntryPoint">rundll32 entry point.</param>
/// <param name="Script">Inline script text (decoded for -EncodedCommand).</param>
public sealed record CommandTarget(
    string Kind,
    string? Path,
    string Name,
    bool? Exists,
    string Via,
    string? EntryPoint = null,
    string? Script = null);

/// <summary>The result of <see cref="CommandLineParser.Parse"/>.</summary>
/// <param name="Raw">The command line as given.</param>
/// <param name="Image">Full path of the program Windows starts (the host, e.g. rundll32.exe), or null.</param>
/// <param name="Arguments">Arguments after the program, split as the C runtime does.</param>
/// <param name="Targets">What really runs, with hosts unwrapped (cmd /c, powershell, rundll32, regsvr32, wscript, mshta, svchost).</param>
/// <param name="Flags">Values from <see cref="CommandFlag"/>.</param>
/// <param name="HijackCandidates">For an unquoted path with spaces: the shorter paths Windows would try first.</param>
/// <param name="Unresolved">True when the real target could not be determined. Nothing is guessed in that case.</param>
/// <param name="Reason">Why it is unresolved.</param>
public sealed record ParsedCommand(
    string Raw,
    string? Image,
    IReadOnlyList<string> Arguments,
    IReadOnlyList<CommandTarget> Targets,
    IReadOnlyCollection<string> Flags,
    IReadOnlyList<string> HijackCandidates,
    bool Unresolved,
    string? Reason)
{
    public bool Has(string flag) => Flags.Contains(flag);
}
