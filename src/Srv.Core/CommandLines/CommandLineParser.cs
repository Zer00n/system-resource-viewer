using System.Text;

namespace Srv.Core.CommandLines;

/// <summary>
/// Turns the command line of a persistence entry or a process into the files it really runs:
/// unwraps cmd /c, powershell, rundll32, regsvr32, wscript / cscript, mshta and svchost; resolves
/// unquoted paths the way CreateProcess does; expands variables for the target user; searches the
/// system folders for bare names. When the target cannot be determined it says so
/// (<see cref="ParsedCommand.Unresolved"/>) and keeps the raw text instead of guessing.
/// </summary>
public static class CommandLineParser
{
    private const int MaxDepth = 6;

    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".com", ".scr", ".pif", ".bat", ".cmd", ".dll", ".ocx", ".cpl", ".sys", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".lnk",
    };

    private static readonly HashSet<string> CmdBuiltins = new(StringComparer.OrdinalIgnoreCase)
    {
        "assoc", "break", "cd", "chdir", "cls", "color", "copy", "date", "del", "dir", "echo", "endlocal", "erase", "exit",
        "for", "ftype", "goto", "if", "md", "mkdir", "mklink", "move", "path", "pause", "popd", "prompt", "pushd", "rd",
        "rem", "ren", "rename", "rmdir", "set", "setlocal", "shift", "time", "title", "type", "ver", "verify", "vol",
    };

    /// <summary>Parses <paramref name="commandLine"/> for the user and system described by <paramref name="context"/>.</summary>
    /// <param name="serviceDll">For a svchost service: the Parameters\ServiceDll value, which is the real target.</param>
    public static ParsedCommand Parse(string commandLine, ResolveContext context, string? serviceDll = null)
    {
        var state = new State(context, serviceDll);
        var head = ParseOne(commandLine ?? string.Empty, state, via: string.Empty, depth: 0);
        if (head is null)
        {
            return new ParsedCommand(commandLine ?? string.Empty, null, [], [], state.Flags, [], true, state.Reason ?? "no program found");
        }

        var unresolved = state.Reason is not null || state.Targets.Count == 0
            || state.Targets.Any(t => t.Path is null && t.Kind is not (TargetKind.Inline or TargetKind.Url));
        var reason = state.Reason;
        if (unresolved && reason is null)
        {
            reason = state.Targets.FirstOrDefault(t => t.Path is null && t.Kind is not (TargetKind.Inline or TargetKind.Url)) is { } t
                ? $"'{t.Name}' not found"
                : "no target";
        }

        return new ParsedCommand(
            commandLine ?? string.Empty,
            head.Value.Image,
            head.Value.Arguments,
            state.Targets,
            state.Flags,
            head.Value.Hijack,
            unresolved,
            reason);
    }

    /// <summary>Splits arguments the way the Microsoft C runtime (CommandLineToArgvW) does.</summary>
    public static IReadOnlyList<string> SplitArguments(string text)
    {
        var result = new List<string>();
        var sb = new StringBuilder();
        var inQuotes = false;
        var any = false;
        var i = 0;
        while (i < text.Length)
        {
            var c = text[i];
            if (c == '\\')
            {
                var n = 0;
                while (i < text.Length && text[i] == '\\')
                {
                    n++;
                    i++;
                }

                if (i < text.Length && text[i] == '"')
                {
                    sb.Append('\\', n / 2);
                    if (n % 2 == 1)
                    {
                        sb.Append('"');
                        i++;
                    }
                }
                else
                {
                    sb.Append('\\', n);
                }

                any = true;
                continue;
            }

            if (c == '"')
            {
                if (inQuotes && i + 1 < text.Length && text[i + 1] == '"')
                {
                    sb.Append('"');
                    i += 2;
                    continue;
                }

                inQuotes = !inQuotes;
                any = true;
                i++;
                continue;
            }

            if (!inQuotes && char.IsWhiteSpace(c))
            {
                if (any)
                {
                    result.Add(sb.ToString());
                    sb.Clear();
                    any = false;
                }

                i++;
                continue;
            }

            sb.Append(c);
            any = true;
            i++;
        }

        if (any)
        {
            result.Add(sb.ToString());
        }

        return result;
    }

    private sealed class State(ResolveContext context, string? serviceDll)
    {
        public ResolveContext Context { get; } = context;

        public string? ServiceDll { get; } = serviceDll;

        public List<CommandTarget> Targets { get; } = [];

        public HashSet<string> Flags { get; } = new(StringComparer.Ordinal);

        public string? Reason { get; set; }

        public void Fail(string reason) => Reason ??= reason;
    }

    private readonly record struct Head(string? Image, string Name, IReadOnlyList<string> Arguments, string Rest, IReadOnlyList<string> Hijack);

    /// <summary>Resolves the program of one command and unwraps it if it is a known host. Returns null if there is no program.</summary>
    private static Head? ParseOne(string commandLine, State state, string via, int depth)
    {
        var ctx = state.Context;
        var text = ctx.Expand(commandLine.Trim(), out var complete);
        if (!complete)
        {
            state.Flags.Add(CommandFlag.UnexpandedVariable);
        }

        if (text.Length == 0)
        {
            return null;
        }

        var head = ResolveImage(text, state);
        if (head is null)
        {
            return null;
        }

        var h = head.Value;
        if (depth >= MaxDepth)
        {
            state.Fail("nested too deep");
            return h;
        }

        var hostName = WinPath.FileName(h.Image ?? h.Name).ToLowerInvariant();
        if (!hostName.Contains('.'))
        {
            hostName += ".exe";
        }

        var next = via.Length == 0 ? hostName : via + " > " + hostName;
        var before = state.Targets.Count;
        switch (hostName)
        {
            case "cmd.exe":
                UnwrapCmd(h.Rest, state, next, depth);
                break;
            case "powershell.exe" or "pwsh.exe" or "powershell_ise.exe":
                UnwrapPowerShell(h.Arguments, state, next, depth, isPwsh: hostName == "pwsh.exe");
                break;
            case "rundll32.exe":
                UnwrapRundll32(h.Rest, state, next);
                break;
            case "regsvr32.exe":
                UnwrapRegsvr32(h.Arguments, state, next);
                break;
            case "wscript.exe" or "cscript.exe":
                UnwrapWscript(h.Arguments, state, next);
                break;
            case "mshta.exe":
                UnwrapMshta(h.Rest, state, next);
                break;
            case "svchost.exe":
                UnwrapSvchost(state, next);
                break;
        }

        // Not a host, or a host with nothing inside (interactive cmd, "cmd /c echo"): the program itself runs.
        if (state.Targets.Count == before && hostName != "svchost.exe")
        {
            AddFile(state, h.Image, h.Name, via);
        }

        return h;
    }

    /// <summary>
    /// Finds the program at the start of <paramref name="text"/>. Quoted: the quoted text. Unquoted:
    /// CreateProcess tries each prefix that ends at a space, shortest first, so the shortest that
    /// exists wins; that order is also what makes an unquoted path hijackable.
    /// </summary>
    private static Head? ResolveImage(string text, State state)
    {
        var ctx = state.Context;
        string candidate;
        string rest;
        var hijack = new List<string>();
        if (text[0] == '"')
        {
            var close = text.IndexOf('"', 1);
            candidate = close < 0 ? text[1..] : text[1..close];
            rest = close < 0 ? string.Empty : text[(close + 1)..];
            if (candidate.Trim().Length == 0)
            {
                state.Fail("empty program name");
                return null;
            }

            Locate(candidate.Trim(), ctx, out var full);
            return new Head(full, candidate.Trim(), SplitArguments(rest), rest, hijack);
        }

        // Prefixes ending at each run of whitespace, plus the whole text.
        var ends = new List<int>();
        for (var i = 1; i < text.Length; i++)
        {
            if (char.IsWhiteSpace(text[i]) && !char.IsWhiteSpace(text[i - 1]))
            {
                ends.Add(i);
            }
        }

        ends.Add(text.Length);
        var firstToken = text[..ends[0]];

        // A bare first word ("rundll32", "notepad.exe") is never part of a path with spaces.
        if (!WinPath.HasDirectory(firstToken))
        {
            Locate(firstToken, ctx, out var bare);
            rest = text[ends[0]..];
            return new Head(bare, firstToken, SplitArguments(rest), rest, hijack);
        }

        string? picked = null;
        var pickedEnd = -1;
        foreach (var end in ends)
        {
            var prefix = text[..end];
            if (Locate(prefix, ctx, out var full) && full is not null)
            {
                picked = full;
                pickedEnd = end;
                break;
            }
        }

        if (picked is null)
        {
            // Nothing exists: the first prefix whose file name has a program extension is what the
            // text says, even if the file is gone. Without one, the split is unknown.
            foreach (var end in ends)
            {
                var prefix = text[..end];
                if (ExecutableExtensions.Contains(WinPath.Extension(prefix)))
                {
                    picked = WinPath.Normalize(prefix, ctx.SystemRoot);
                    if (!WinPath.IsAbsolute(picked))
                    {
                        picked = WinPath.Combine(ctx.SystemRoot, picked);
                    }

                    pickedEnd = end;
                    break;
                }
            }
        }

        if (picked is null)
        {
            if (ends.Count == 1)
            {
                // One token with a folder but no extension and no file: report it as written.
                Locate(firstToken, ctx, out var guess);
                return new Head(guess, firstToken, [], string.Empty, hijack);
            }

            state.Fail("program path with spaces and no quotes, and no matching file");
            return null;
        }

        // The path the text means is the first prefix ending in a program extension. If Windows picks
        // something shorter, a file planted at a space boundary is run instead.
        var intendedEnd = ends.FirstOrDefault(e => ExecutableExtensions.Contains(WinPath.Extension(text[..e])));
        if (intendedEnd == 0)
        {
            intendedEnd = pickedEnd;
        }

        var name = text[..pickedEnd];
        if (text[..intendedEnd].Any(char.IsWhiteSpace))
        {
            state.Flags.Add(CommandFlag.UnquotedPath);
            foreach (var end in ends)
            {
                if (end >= intendedEnd)
                {
                    break;
                }

                var prefix = text[..end];
                hijack.Add(WinPath.Extension(prefix).Length == 0 ? prefix + ".exe" : prefix);
            }

            if (pickedEnd < intendedEnd)
            {
                state.Flags.Add(CommandFlag.UnquotedPathHijacked);
            }
        }

        rest = text[pickedEnd..];
        return new Head(picked, name, SplitArguments(rest), rest, hijack);
    }

    /// <summary>
    /// Resolves a program or file name to a full path. Returns true if it exists. <paramref name="full"/>
    /// is the best full path even when it does not exist (null for a bare name found nowhere).
    /// </summary>
    private static bool Locate(string name, ResolveContext ctx, out string? full, string defaultExtension = ".exe")
    {
        var n = WinPath.Normalize(name, ctx.SystemRoot);
        var addExt = WinPath.Extension(n).Length == 0;
        if (WinPath.IsAbsolute(n))
        {
            if (ctx.FileExists(n))
            {
                full = n;
                return true;
            }

            if (addExt && ctx.FileExists(n + defaultExtension))
            {
                full = n + defaultExtension;
                return true;
            }

            full = n;
            return false;
        }

        // Relative with a folder ("System32\drivers\x.sys" in a service key) is relative to %SystemRoot%.
        if (WinPath.HasDirectory(n))
        {
            var combined = WinPath.Combine(ctx.SystemRoot, n);
            if (ctx.FileExists(combined))
            {
                full = combined;
                return true;
            }

            if (addExt && ctx.FileExists(combined + defaultExtension))
            {
                full = combined + defaultExtension;
                return true;
            }

            full = combined;
            return false;
        }

        foreach (var dir in ctx.SearchPaths)
        {
            var p = WinPath.Combine(dir, n);
            if (ctx.FileExists(p))
            {
                full = p;
                return true;
            }

            if (addExt && ctx.FileExists(p + defaultExtension))
            {
                full = p + defaultExtension;
                return true;
            }
        }

        full = null;
        return false;
    }

    private static void AddFile(State state, string? path, string name, string via, string? entryPoint = null, string defaultExtension = ".exe")
    {
        var ctx = state.Context;
        if (WinPath.IsUrl(name))
        {
            state.Flags.Add(CommandFlag.RemoteTarget);
            state.Targets.Add(new CommandTarget(TargetKind.Url, null, name, null, via, entryPoint));
            return;
        }

        var exists = false;
        if (path is null)
        {
            exists = Locate(name, ctx, out path, defaultExtension);
        }
        else
        {
            exists = ctx.FileExists(path);
        }

        if (path is not null && WinPath.IsUnc(path))
        {
            state.Flags.Add(CommandFlag.RemoteTarget);
        }

        if (path is not null && !exists)
        {
            state.Flags.Add(CommandFlag.TargetMissing);
        }

        if (path is not null && path.Contains('%'))
        {
            // An unexpanded variable left in the path: the file cannot be checked.
            state.Fail($"variable in '{name}' could not be expanded");
        }

        state.Targets.Add(new CommandTarget(KindOf(path ?? name, defaultExtension), path, name, path is null ? false : exists, via, entryPoint));
    }

    private static string KindOf(string path, string defaultExtension)
    {
        var ext = WinPath.Extension(path);
        if (ext.Length == 0)
        {
            ext = defaultExtension;
        }

        return ext switch
        {
            ".exe" or ".com" or ".scr" or ".pif" => TargetKind.Executable,
            ".dll" or ".ocx" or ".cpl" or ".drv" or ".ax" => TargetKind.Library,
            ".sys" => TargetKind.Driver,
            ".bat" or ".cmd" or ".ps1" or ".psm1" or ".vbs" or ".vbe" or ".js" or ".jse" or ".wsf" or ".wsh" or ".hta" => TargetKind.Script,
            ".msi" => TargetKind.Installer,
            ".lnk" => TargetKind.Shortcut,
            _ => TargetKind.File,
        };
    }

    // ---- cmd ----------------------------------------------------------------------------------

    private static void UnwrapCmd(string rest, State state, string via, int depth)
    {
        // Switches before /c, /k or /r: /q /d /a /u /s /v:on /e:off /t:0a ... possibly glued ("/q/c").
        var i = 0;
        string? command = null;
        while (i < rest.Length)
        {
            if (char.IsWhiteSpace(rest[i]))
            {
                i++;
                continue;
            }

            if (rest[i] != '/')
            {
                break;
            }

            if (i + 1 < rest.Length && char.ToLowerInvariant(rest[i + 1]) is 'c' or 'k' or 'r')
            {
                command = rest[(i + 2)..];
                break;
            }

            i++;
            while (i < rest.Length && !char.IsWhiteSpace(rest[i]) && rest[i] != '/')
            {
                i++;
            }
        }

        if (command is null)
        {
            return;
        }

        command = command.Trim();

        // cmd keeps the quotes only when there are exactly two and they enclose an existing program;
        // otherwise it strips the first and last quote: cmd /c ""C:\a b\x.exe" arg", cmd /c "x.exe arg".
        if (command.Length >= 2 && command[0] == '"' && command[^1] == '"'
            && (command.Count(c => c == '"') > 2 || !Locate(command[1..^1], state.Context, out _)))
        {
            command = command[1..^1];
        }

        foreach (var segment in SplitCmdChain(command))
        {
            ParseCmdSegment(segment, state, via, depth);
        }
    }

    /// <summary>Splits "a & b && c || d | e" outside quotes, honouring ^ escapes.</summary>
    private static IEnumerable<string> SplitCmdChain(string command)
    {
        var sb = new StringBuilder();
        var inQuotes = false;
        for (var i = 0; i < command.Length; i++)
        {
            var c = command[i];
            if (c == '^' && !inQuotes && i + 1 < command.Length)
            {
                sb.Append(command[i + 1]);
                i++;
                continue;
            }

            if (c == '"')
            {
                inQuotes = !inQuotes;
            }

            // "2>&1" and "<&3" are redirections, not command separators.
            if (!inQuotes && c == '&' && sb.Length > 0 && sb[^1] is '>' or '<')
            {
                sb.Append(c);
                continue;
            }

            if (!inQuotes && c is '&' or '|')
            {
                if (sb.ToString().Trim().Length > 0)
                {
                    yield return sb.ToString();
                }

                sb.Clear();
                if (i + 1 < command.Length && command[i + 1] == c)
                {
                    i++;
                }

                continue;
            }

            sb.Append(c);
        }

        if (sb.ToString().Trim().Length > 0)
        {
            yield return sb.ToString();
        }
    }

    private static void ParseCmdSegment(string segment, State state, string via, int depth)
    {
        var s = StripRedirection(segment).Trim().TrimStart('@').Trim();
        if (s.Length == 0)
        {
            return;
        }

        var words = SplitArguments(s);
        if (words.Count == 0)
        {
            return;
        }

        var first = words[0];
        if (CmdBuiltins.Contains(first) || (first.Length > 4 && first.StartsWith("echo", StringComparison.OrdinalIgnoreCase) && !char.IsLetterOrDigit(first[4])))
        {
            return;
        }

        if (first.Equals("call", StringComparison.OrdinalIgnoreCase))
        {
            ParseOne(s[4..], state, via, depth + 1);
            return;
        }

        if (first.Equals("start", StringComparison.OrdinalIgnoreCase))
        {
            ParseOne(StartCommand(s[5..]), state, via, depth + 1);
            return;
        }

        ParseOne(s, state, via, depth + 1);
    }

    /// <summary>Removes "> file", "2>&1", "< file" so a redirect target is not taken for a program argument.</summary>
    private static string StripRedirection(string segment)
    {
        var sb = new StringBuilder();
        var inQuotes = false;
        for (var i = 0; i < segment.Length; i++)
        {
            var c = segment[i];
            if (c == '"')
            {
                inQuotes = !inQuotes;
            }

            if (!inQuotes && c is '>' or '<')
            {
                // Drop a stream number just before (2>), then the operator, then its target word.
                if (sb.Length > 0 && char.IsDigit(sb[^1]) && (sb.Length == 1 || char.IsWhiteSpace(sb[^2])))
                {
                    sb.Length--;
                }

                i++;
                while (i < segment.Length && segment[i] is '>' or '&')
                {
                    i++;
                }

                while (i < segment.Length && char.IsWhiteSpace(segment[i]))
                {
                    i++;
                }

                var q = false;
                while (i < segment.Length && (q || !char.IsWhiteSpace(segment[i])))
                {
                    if (segment[i] == '"')
                    {
                        q = !q;
                    }

                    i++;
                }

                i--;
                continue;
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    /// <summary>start ["title"] [/d path] [/min /b /wait /high …] command → command.</summary>
    private static string StartCommand(string text)
    {
        var s = text.TrimStart();
        if (s.StartsWith('"'))
        {
            // The first quoted argument of start is always the window title.
            var close = s.IndexOf('"', 1);
            s = close < 0 ? string.Empty : s[(close + 1)..].TrimStart();
        }

        while (s.StartsWith('/'))
        {
            var end = 1;
            while (end < s.Length && !char.IsWhiteSpace(s[end]))
            {
                end++;
            }

            var sw = s[..end];
            s = s[end..].TrimStart();
            if (sw.Equals("/d", StringComparison.OrdinalIgnoreCase) || sw.Equals("/node", StringComparison.OrdinalIgnoreCase)
                || sw.Equals("/affinity", StringComparison.OrdinalIgnoreCase))
            {
                // Takes a value: skip it (quoted or not).
                if (s.StartsWith('"'))
                {
                    var close = s.IndexOf('"', 1);
                    s = close < 0 ? string.Empty : s[(close + 1)..].TrimStart();
                }
                else
                {
                    var sp = s.IndexOfAny([' ', '\t']);
                    s = sp < 0 ? string.Empty : s[sp..].TrimStart();
                }
            }
        }

        return s;
    }

    // ---- PowerShell ----------------------------------------------------------------------------

    private enum PsParam
    {
        File,
        Command,
        EncodedCommand,
        WindowStyle,
        ExecutionPolicy,
        Value,
        Switch,
        CommandWithArgs,
    }

    // Full name, shortest accepted prefix, meaning. Longer prefixes first where they overlap.
    private static readonly (string Full, string Min, PsParam Kind)[] PsParams =
    [
        ("encodedarguments", "encodeda", PsParam.Value),
        ("encodedcommand", "e", PsParam.EncodedCommand),
        ("executionpolicy", "ex", PsParam.ExecutionPolicy),
        ("configurationname", "conf", PsParam.Value),
        ("configurationfile", "configurationf", PsParam.Value),
        ("commandwithargs", "commandw", PsParam.CommandWithArgs),
        ("command", "c", PsParam.Command),
        ("custompipename", "cu", PsParam.Value),
        ("file", "f", PsParam.File),
        ("windowstyle", "w", PsParam.WindowStyle),
        ("workingdirectory", "wo", PsParam.Value),
        ("noprofile", "nop", PsParam.Switch),
        ("noninteractive", "noni", PsParam.Switch),
        ("nologo", "nol", PsParam.Switch),
        ("noexit", "noe", PsParam.Switch),
        ("noprofileloadtime", "noprofilel", PsParam.Switch),
        ("version", "v", PsParam.Value),
        ("inputformat", "in", PsParam.Value),
        ("outputformat", "o", PsParam.Value),
        ("settingsfile", "settings", PsParam.Value),
        ("sta", "sta", PsParam.Switch),
        ("mta", "mta", PsParam.Switch),
        ("login", "l", PsParam.Switch),
        ("interactive", "i", PsParam.Switch),
        ("help", "h", PsParam.Switch),
    ];

    private static readonly Dictionary<string, PsParam> PsAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ec"] = PsParam.EncodedCommand,
        ["enc"] = PsParam.EncodedCommand,
        ["ep"] = PsParam.ExecutionPolicy,
        ["exec"] = PsParam.ExecutionPolicy,
        ["ea"] = PsParam.Value,
        ["wd"] = PsParam.Value,
        ["if"] = PsParam.Value,
        ["of"] = PsParam.Value,
        ["cwa"] = PsParam.CommandWithArgs,
    };

    private static PsParam? MatchPs(string name)
    {
        var n = name.ToLowerInvariant();
        if (PsAliases.TryGetValue(n, out var alias))
        {
            return alias;
        }

        if (n.Length == 0)
        {
            return null;
        }

        // "-ex" is ExecutionPolicy and "-e" alone is EncodedCommand, as Windows PowerShell treats them.
        if (n.StartsWith("ex", StringComparison.Ordinal) && "executionpolicy".StartsWith(n, StringComparison.Ordinal))
        {
            return PsParam.ExecutionPolicy;
        }

        foreach (var (full, min, kind) in PsParams)
        {
            if (n.StartsWith(min, StringComparison.Ordinal) && full.StartsWith(n, StringComparison.Ordinal))
            {
                return kind;
            }
        }

        return null;
    }

    private static void UnwrapPowerShell(IReadOnlyList<string> args, State state, string via, int depth, bool isPwsh)
    {
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            // PowerShell also accepts en dash, em dash and horizontal bar as the parameter dash.
            if (a.Length > 1 && a[0] is '-' or '/' or '\u2013' or '\u2014' or '\u2015')
            {
                var name = a[1..];
                string? inlineValue = null;
                var colon = name.IndexOf(':');
                if (colon > 0)
                {
                    inlineValue = name[(colon + 1)..];
                    name = name[..colon];
                }

                var kind = MatchPs(name);
                string? Value()
                {
                    if (inlineValue is not null)
                    {
                        return inlineValue;
                    }

                    return i + 1 < args.Count ? args[++i] : null;
                }

                switch (kind)
                {
                    case PsParam.File:
                        if (Value() is { } file)
                        {
                            AddFile(state, null, file, via, defaultExtension: ".ps1");
                        }
                        else
                        {
                            state.Fail("powershell -File without a file");
                        }

                        return;
                    case PsParam.Command or PsParam.CommandWithArgs:
                        AddInline(state, string.Join(' ', args.Skip(i + 1)), via, depth);
                        return;
                    case PsParam.EncodedCommand:
                        AddEncoded(state, Value(), via);
                        return;
                    case PsParam.WindowStyle:
                        if (Value() is { } style && style.Equals("hidden", StringComparison.OrdinalIgnoreCase))
                        {
                            state.Flags.Add(CommandFlag.HiddenWindow);
                        }

                        break;
                    case PsParam.ExecutionPolicy:
                        if (Value() is { } policy && (policy.Equals("bypass", StringComparison.OrdinalIgnoreCase) || policy.Equals("unrestricted", StringComparison.OrdinalIgnoreCase)))
                        {
                            state.Flags.Add(CommandFlag.ExecutionPolicyBypass);
                        }

                        break;
                    case PsParam.Value:
                        Value();
                        break;
                    case PsParam.Switch:
                        break;
                    case null:
                        // Unknown parameter: PowerShell would refuse to start. Treat it as the start of the command.
                        AddInline(state, string.Join(' ', args.Skip(i)), via, depth);
                        return;
                }

                continue;
            }

            // First positional argument: pwsh treats it as -File, Windows PowerShell as -Command.
            if (isPwsh)
            {
                AddFile(state, null, a, via, defaultExtension: ".ps1");
            }
            else
            {
                AddInline(state, string.Join(' ', args.Skip(i)), via, depth);
            }

            return;
        }
    }

    /// <summary>Inline PowerShell. A command that only runs a script file ("&amp; 'C:\x.ps1'", "C:\x.ps1 -a") is recorded as that file.</summary>
    private static void AddInline(State state, string script, string via, int depth)
    {
        var s = script.Trim();
        if (s.Length == 0)
        {
            state.Fail("empty PowerShell command");
            return;
        }

        var call = s;
        if (call.StartsWith("& ", StringComparison.Ordinal) || call.StartsWith(". ", StringComparison.Ordinal))
        {
            call = call[2..].TrimStart();
        }

        string? path = null;
        if (call.Length > 2 && call[0] is '\'' or '"')
        {
            var close = call.IndexOf(call[0], 1);
            if (close > 0)
            {
                path = call[1..close];
            }
        }
        else
        {
            var sp = call.IndexOf(' ');
            path = sp < 0 ? call : call[..sp];
        }

        if (path is not null && WinPath.Extension(path) is ".ps1" or ".bat" or ".cmd" or ".exe" or ".vbs" or ".js"
            && !path.Contains(';') && !path.Contains('('))
        {
            AddFile(state, null, path, via);
            return;
        }

        state.Targets.Add(new CommandTarget(TargetKind.Inline, null, s.Length > 200 ? s[..200] : s, null, via, Script: s));
    }

    private static void AddEncoded(State state, string? encoded, string via)
    {
        state.Flags.Add(CommandFlag.EncodedCommand);
        if (string.IsNullOrWhiteSpace(encoded))
        {
            state.Flags.Add(CommandFlag.DecodeFailed);
            state.Fail("powershell -EncodedCommand without a value");
            return;
        }

        string? decoded = null;
        try
        {
            var bytes = Convert.FromBase64String(encoded.Trim());
            if (bytes.Length % 2 == 0)
            {
                decoded = Encoding.Unicode.GetString(bytes);
                if (decoded.Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t')))
                {
                    decoded = null;
                }
            }
        }
        catch (FormatException)
        {
        }

        if (decoded is null)
        {
            state.Flags.Add(CommandFlag.DecodeFailed);
            state.Fail("encoded command is not Base64 UTF-16");
            state.Targets.Add(new CommandTarget(TargetKind.Inline, null, encoded.Length > 200 ? encoded[..200] : encoded, null, via));
            return;
        }

        state.Targets.Add(new CommandTarget(TargetKind.Inline, null, decoded.Length > 200 ? decoded[..200] : decoded, null, via, Script: decoded));
    }

    // ---- rundll32, regsvr32, wscript, mshta, svchost -------------------------------------------

    private static void UnwrapRundll32(string rest, State state, string via)
    {
        var s = rest.Trim();
        if (s.Length == 0)
        {
            return;
        }

        if (s.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) || s.StartsWith("vbscript:", StringComparison.OrdinalIgnoreCase))
        {
            state.Targets.Add(new CommandTarget(TargetKind.Inline, null, s.Length > 200 ? s[..200] : s, null, via, Script: s));
            return;
        }

        string dll;
        string after;
        if (s[0] == '"')
        {
            var close = s.IndexOf('"', 1);
            dll = close < 0 ? s[1..] : s[1..close];
            after = close < 0 ? string.Empty : s[(close + 1)..];
        }
        else
        {
            // rundll32 takes the DLL name up to the first comma or space.
            var end = s.IndexOfAny([',', ' ', '\t']);
            dll = end < 0 ? s : s[..end];
            after = end < 0 ? string.Empty : s[end..];
        }

        after = after.TrimStart();
        if (after.StartsWith(','))
        {
            after = after[1..].TrimStart();
        }

        var entryEnd = after.IndexOfAny([' ', '\t']);
        var entry = entryEnd < 0 ? after : after[..entryEnd];
        var entryArgs = entryEnd < 0 ? string.Empty : after[entryEnd..].Trim();
        AddFile(state, null, dll, via, entry.Length == 0 ? null : entry, defaultExtension: ".dll");

        // shell32.dll,Control_RunDLL x.cpl: the control panel item is the real target.
        if (entry.StartsWith("Control_RunDLL", StringComparison.OrdinalIgnoreCase) && entryArgs.Length > 0)
        {
            var cpl = SplitArguments(entryArgs)[0].Split(',')[0];
            if (WinPath.Extension(cpl) == ".cpl")
            {
                AddFile(state, null, cpl, via, defaultExtension: ".cpl");
            }
        }
    }

    private static void UnwrapRegsvr32(IReadOnlyList<string> args, State state, string via)
    {
        var any = false;
        foreach (var a in args)
        {
            if (a.Length > 1 && a[0] is '/' or '-')
            {
                // /i:<cmdline> passes text to DllInstall; with scrobj.dll it is a scriptlet that may be remote.
                if (a.Length > 3 && char.ToLowerInvariant(a[1]) == 'i' && a[2] == ':')
                {
                    var value = a[3..].Trim('"');
                    if (WinPath.IsUrl(value) || WinPath.IsUnc(value))
                    {
                        state.Flags.Add(CommandFlag.RemoteTarget);
                        state.Targets.Add(new CommandTarget(TargetKind.Url, null, value, null, via));
                    }
                    else if (WinPath.Extension(value) is ".sct" or ".wsc")
                    {
                        AddFile(state, null, value, via, defaultExtension: ".sct");
                    }
                }

                continue;
            }

            AddFile(state, null, a, via, defaultExtension: ".dll");
            any = true;
        }

        if (!any && state.Targets.Count == 0)
        {
            state.Fail("regsvr32 without a DLL");
        }
    }

    private static void UnwrapWscript(IReadOnlyList<string> args, State state, string via)
    {
        foreach (var a in args)
        {
            if (a.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            AddFile(state, null, a, via, defaultExtension: ".vbs");
            return;
        }
    }

    private static void UnwrapMshta(string rest, State state, string via)
    {
        var s = rest.Trim();
        if (s.Length == 0)
        {
            return;
        }

        var unquoted = s.Trim('"');
        if (unquoted.StartsWith("vbscript:", StringComparison.OrdinalIgnoreCase) || unquoted.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase)
            || unquoted.StartsWith("about:", StringComparison.OrdinalIgnoreCase))
        {
            state.Targets.Add(new CommandTarget(TargetKind.Inline, null, s.Length > 200 ? s[..200] : s, null, via, Script: s));
            return;
        }

        var first = SplitArguments(s)[0];
        AddFile(state, null, first, via, defaultExtension: ".hta");
    }

    private static void UnwrapSvchost(State state, string via)
    {
        if (string.IsNullOrWhiteSpace(state.ServiceDll))
        {
            state.Flags.Add(CommandFlag.SvchostWithoutServiceDll);
            state.Fail("svchost service: ServiceDll not given");
            return;
        }

        var dll = state.Context.Expand(state.ServiceDll.Trim().Trim('"'), out var complete);
        if (!complete)
        {
            state.Flags.Add(CommandFlag.UnexpandedVariable);
        }

        AddFile(state, null, dll, via, defaultExtension: ".dll");
    }
}
