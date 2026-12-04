namespace Srv.Core.Sessions;

/// <summary>How a session began: cold boot, fast startup, back from hibernation / sleep / modern standby, or unknown (the log starts mid-session).</summary>
public static class SessionStart
{
    public const string Cold = "cold";
    public const string Fast = "fast";
    public const string Boot = "boot";
    public const string Hibernate = "hibernate";
    public const string Sleep = "sleep";
    public const string Standby = "standby";
    public const string Unknown = "unknown";
}

/// <summary>How a session ended. <see cref="Unexpected"/>: crash or power loss (Kernel-Power 41 at the next boot); <see cref="Open"/>: still running.</summary>
public static class SessionEnd
{
    public const string Shutdown = "shutdown";
    public const string Sleep = "sleep";
    public const string Hibernate = "hibernate";
    public const string Standby = "standby";
    public const string Unexpected = "unexpected";
    public const string Unknown = "unknown";
    public const string Open = "open";
}

/// <summary>A stretch of time the machine was awake. <see cref="EndUtc"/> is null while it is still running.</summary>
/// <param name="LastSeenUtc">The last boundary event seen inside it; for an unexpected end it is the latest time known to be alive.</param>
public sealed record Session(DateTime StartUtc, DateTime? EndUtc, string StartKind, string EndKind, DateTime LastSeenUtc, string? EndDetail = null);

/// <summary>A user signed in, from a 7001 to the matching 7002 (same SID and terminal session), or to the end of the machine session.</summary>
public sealed record LogonSpan(string UserSid, int? TerminalSession, DateTime StartUtc, DateTime? EndUtc);

/// <summary>
/// Rebuilds sessions from boundary events. Robust to gaps: a start without the previous end closes
/// the previous session as unknown, and events before the first start open an unknown session.
/// </summary>
public static class SessionBuilder
{
    /// <summary>A boot-type event belongs to the boot or resume this close before it.</summary>
    private static readonly TimeSpan BootTypeWindow = TimeSpan.FromMinutes(5);

    public static IReadOnlyList<Session> Build(IEnumerable<PowerEvent> events)
    {
        var sessions = new List<Session>();
        Session? open = null;
        PowerEvent? lastStart = null;

        void Close(DateTime end, string kind, string? detail = null)
        {
            if (open is not null)
            {
                sessions.Add(open with { EndUtc = end < open.StartUtc ? open.StartUtc : end, EndKind = kind, EndDetail = detail });
                open = null;
            }
        }

        void Start(PowerEvent e, string kind, DateTime at)
        {
            if (open is not null)
            {
                Close(open.LastSeenUtc, SessionEnd.Unknown);
            }

            open = new Session(at, null, kind, SessionEnd.Open, at);
            lastStart = e;
        }

        foreach (var e in Order(events))
        {
            switch (e.Kind)
            {
                case PowerEventKind.Boot:
                    Start(e, SessionStart.Boot, e.TimeUtc);
                    break;
                case PowerEventKind.BootType when open is not null && lastStart is not null && e.TimeUtc - lastStart.TimeUtc <= BootTypeWindow && e.Detail is { } type:
                    // Refines a boot (cold vs fast startup) or marks a hibernate resume that logged a boot.
                    if (open.StartKind is SessionStart.Boot or SessionStart.Unknown || type == SessionStart.Hibernate)
                    {
                        open = open with { StartKind = type };
                    }

                    break;
                case PowerEventKind.Unexpected:
                    // Logged during the boot after the crash: the crashed session is the one before the current boot.
                    if (open is not null && lastStart?.Kind == PowerEventKind.Boot && sessions.Count > 0 && sessions[^1].EndKind == SessionEnd.Unknown)
                    {
                        sessions[^1] = sessions[^1] with { EndKind = SessionEnd.Unexpected, EndDetail = e.Detail };
                    }
                    else if (open is not null && lastStart?.Kind != PowerEventKind.Boot)
                    {
                        Close(open.LastSeenUtc, SessionEnd.Unexpected, e.Detail);
                    }

                    break;
                case PowerEventKind.Shutdown:
                    open ??= Unknown(e);
                    Close(e.TimeUtc, SessionEnd.Shutdown);
                    break;
                case PowerEventKind.Sleep:
                    open ??= Unknown(e);
                    Close(e.TimeUtc, e.Detail == "hibernate" ? SessionEnd.Hibernate : SessionEnd.Sleep);
                    break;
                case PowerEventKind.StandbyEnter:
                    open ??= Unknown(e);
                    Close(e.TimeUtc, SessionEnd.Standby);
                    break;
                case PowerEventKind.Resume:
                    if (open is not null && e.SleepUtc is { } slept && slept >= open.StartUtc)
                    {
                        // No sleep event was logged (or it was lost): the resume says when it went down.
                        Close(slept, SessionEnd.Sleep);
                    }
                    else if (open is not null && open.StartKind == SessionStart.Hibernate && e.TimeUtc - open.StartUtc <= BootTypeWindow)
                    {
                        // Hibernate resume that already started a session through a boot event.
                        break;
                    }

                    var previous = sessions.Count > 0 ? sessions[^1] : null;
                    Start(e, previous?.EndKind == SessionEnd.Hibernate ? SessionStart.Hibernate : SessionStart.Sleep, e.TimeUtc);
                    break;
                case PowerEventKind.StandbyExit:
                    Start(e, SessionStart.Standby, e.TimeUtc);
                    break;
            }

            if (open is not null && e.TimeUtc > open.LastSeenUtc)
            {
                open = open with { LastSeenUtc = e.TimeUtc };
            }
        }

        if (open is not null)
        {
            sessions.Add(open);
        }

        return sessions;

        Session Unknown(PowerEvent e)
        {
            var s = new Session(e.TimeUtc, null, SessionStart.Unknown, SessionEnd.Open, e.TimeUtc);
            lastStart = e;
            return s;
        }
    }

    /// <summary>Sign-ins paired with sign-outs; a sign-in left open ends with the machine session it fell in.</summary>
    public static IReadOnlyList<LogonSpan> Logons(IEnumerable<PowerEvent> events, IReadOnlyList<Session> sessions)
    {
        var spans = new List<LogonSpan>();
        var open = new Dictionary<(string, int?), LogonSpan>();
        foreach (var e in Order(events))
        {
            if (e.Detail is not { } sid)
            {
                continue;
            }

            var key = (sid, e.TerminalSession);
            if (e.Kind == PowerEventKind.Logon)
            {
                if (open.Remove(key, out var stale))
                {
                    spans.Add(stale with { EndUtc = EndOf(stale.StartUtc) });
                }

                open[key] = new LogonSpan(sid, e.TerminalSession, e.TimeUtc, null);
            }
            else if (e.Kind == PowerEventKind.Logoff && open.Remove(key, out var span))
            {
                spans.Add(span with { EndUtc = e.TimeUtc });
            }
        }

        spans.AddRange(open.Values.Select(s => s with { EndUtc = EndOf(s.StartUtc) }));
        return spans.OrderBy(s => s.StartUtc).ToList();

        DateTime? EndOf(DateTime start) =>
            sessions.FirstOrDefault(s => s.StartUtc <= start && (s.EndUtc is null || s.EndUtc >= start))?.EndUtc;
    }

    /// <summary>By time, then by record number (events in the same instant keep the log's order).</summary>
    private static IEnumerable<PowerEvent> Order(IEnumerable<PowerEvent> events) =>
        events.DistinctBy(e => (e.RecordId, e.Kind)).OrderBy(e => e.TimeUtc).ThenBy(e => e.RecordId);
}
