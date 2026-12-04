using Srv.Core.Sessions;

namespace Srv.Core.Tests;

public sealed class SessionTests
{
    private static readonly DateTime T0 = new(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc);
    private static long _record;

    private static string Xml(string provider, int id, DateTime logged, params (string Name, string Value)[] data) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="{provider}" />
            <EventID>{id}</EventID>
            <TimeCreated SystemTime="{logged:yyyy-MM-ddTHH:mm:ss.fffffff}Z" />
            <EventRecordID>{Interlocked.Increment(ref _record)}</EventRecordID>
          </System>
          <EventData>{string.Concat(data.Select(d => $"<Data Name=\"{d.Name}\">{d.Value}</Data>"))}</EventData>
        </Event>
        """;

    private static string Iso(DateTime t) => t.ToString("yyyy-MM-ddTHH:mm:ss.fffffff") + "Z";

    private static PowerEvent P(string xml) => PowerEventParser.Parse(xml) ?? throw new InvalidOperationException("not parsed");

    private static PowerEvent Boot(DateTime at) => P(Xml(PowerEventParser.KernelGeneral, 12, at.AddSeconds(20), ("StartTime", Iso(at))));

    private static PowerEvent BootType(DateTime logged, int type) => P(Xml(PowerEventParser.KernelBoot, 27, logged, ("BootType", type.ToString())));

    private static PowerEvent Shutdown(DateTime at) => P(Xml(PowerEventParser.KernelGeneral, 13, at, ("StopTime", Iso(at))));

    private static PowerEvent Sleep(DateTime at, int target = 4) => P(Xml(PowerEventParser.KernelPower, 42, at, ("TargetState", target.ToString())));

    private static PowerEvent Resume(DateTime slept, DateTime woke) =>
        P(Xml(PowerEventParser.PowerTroubleshooter, 1, woke.AddSeconds(5), ("SleepTime", Iso(slept)), ("WakeTime", Iso(woke))));

    [Fact]
    public void Parses_each_kind_with_its_real_time()
    {
        var boot = Boot(T0);
        Assert.Equal(PowerEventKind.Boot, boot.Kind);
        Assert.Equal(T0, boot.TimeUtc);
        Assert.Equal("fast", BootType(T0, 1).Detail);
        Assert.Equal("cold", BootType(T0, 0).Detail);
        Assert.Equal("hibernate", BootType(T0, 2).Detail);
        Assert.Equal("hibernate", Sleep(T0, 5).Detail);
        Assert.Equal("sleep", Sleep(T0, 4).Detail);
        var resume = Resume(T0, T0.AddHours(1));
        Assert.Equal(T0, resume.SleepUtc);
        Assert.Equal(T0.AddHours(1), resume.TimeUtc);
        var crash = P(Xml(PowerEventParser.KernelPower, 41, T0, ("BugcheckCode", "209")));
        Assert.Equal("bugcheck 0xd1", crash.Detail);
        var logon = P(Xml(PowerEventParser.Winlogon, 7001, T0, ("TSId", "1"), ("UserSid", "S-1-5-21-1-2-3-1001")));
        Assert.Equal((PowerEventKind.Logon, "S-1-5-21-1-2-3-1001", (int?)1), (logon.Kind, logon.Detail, logon.TerminalSession));
        Assert.Equal(PowerEventKind.StandbyEnter, P(Xml(PowerEventParser.KernelPower, 506, T0)).Kind);
    }

    [Fact]
    public void Unknown_events_and_bad_xml_are_ignored()
    {
        Assert.Null(PowerEventParser.Parse(Xml(PowerEventParser.KernelPower, 109, T0)));
        Assert.Null(PowerEventParser.Parse(Xml("Some-Other-Provider", 12, T0)));
        Assert.Null(PowerEventParser.Parse("<not xml"));
    }

    [Fact]
    public void Query_selects_the_parsed_ids_after_a_record()
    {
        var q = PowerEventParser.Query(500, TimeSpan.FromDays(7));
        Assert.Contains("EventRecordID > 500", q);
        Assert.Contains("timediff(@SystemTime) <= 604800000", q);
        foreach (var id in new[] { "EventID=12", "EventID=13", "EventID=27", "EventID=41", "EventID=42", "EventID=506", "EventID=507", "EventID=1)", "EventID=7001", "EventID=7002" })
        {
            Assert.Contains(id, q);
        }

        Assert.DoesNotContain("EventRecordID", PowerEventParser.Query(0));
    }

    [Fact]
    public void Cold_boot_to_shutdown_then_fast_startup()
    {
        var s = SessionBuilder.Build([
            Boot(T0), BootType(T0.AddSeconds(30), 0), Shutdown(T0.AddHours(2)),
            Boot(T0.AddHours(10)), BootType(T0.AddHours(10).AddSeconds(30), 1),
        ]);
        Assert.Equal(2, s.Count);
        Assert.Equal((SessionStart.Cold, SessionEnd.Shutdown, (DateTime?)T0.AddHours(2)), (s[0].StartKind, s[0].EndKind, s[0].EndUtc));
        Assert.Equal((SessionStart.Fast, SessionEnd.Open, (DateTime?)null), (s[1].StartKind, s[1].EndKind, s[1].EndUtc));
    }

    [Fact]
    public void Sleep_and_resume_split_sessions()
    {
        var s = SessionBuilder.Build([
            Boot(T0), Sleep(T0.AddHours(1)), Resume(T0.AddHours(1), T0.AddHours(3)),
            Sleep(T0.AddHours(4), 5), Resume(T0.AddHours(4), T0.AddHours(9)), BootType(T0.AddHours(9).AddSeconds(10), 2),
        ]);
        Assert.Equal(3, s.Count);
        Assert.Equal(SessionEnd.Sleep, s[0].EndKind);
        Assert.Equal((SessionStart.Sleep, T0.AddHours(3), SessionEnd.Hibernate), (s[1].StartKind, s[1].StartUtc, s[1].EndKind));
        Assert.Equal((SessionStart.Hibernate, T0.AddHours(9)), (s[2].StartKind, s[2].StartUtc));
    }

    [Fact]
    public void A_resume_without_a_sleep_event_closes_at_the_sleep_time()
    {
        var s = SessionBuilder.Build([Boot(T0), Resume(T0.AddHours(1), T0.AddHours(2))]);
        Assert.Equal(2, s.Count);
        Assert.Equal((T0.AddHours(1), SessionEnd.Sleep), (s[0].EndUtc!.Value, s[0].EndKind));
    }

    [Fact]
    public void Kernel_power_41_marks_the_previous_session_as_unexpected()
    {
        var logon = P(Xml(PowerEventParser.Winlogon, 7001, T0.AddMinutes(1), ("TSId", "1"), ("UserSid", "S-1-5-21-9")));
        var s = SessionBuilder.Build([
            Boot(T0), logon,
            Boot(T0.AddHours(5)), P(Xml(PowerEventParser.KernelPower, 41, T0.AddHours(5).AddSeconds(40), ("BugcheckCode", "0"))),
        ]);
        Assert.Equal(2, s.Count);
        Assert.Equal(SessionEnd.Unexpected, s[0].EndKind);
        Assert.Equal(T0.AddMinutes(1), s[0].EndUtc); // last time it was known to be alive
        Assert.Null(s[0].EndDetail);
        Assert.Equal(SessionEnd.Open, s[1].EndKind);
    }

    [Fact]
    public void Events_before_the_first_start_open_an_unknown_session()
    {
        var s = SessionBuilder.Build([Shutdown(T0), Boot(T0.AddHours(1))]);
        Assert.Equal((SessionStart.Unknown, SessionEnd.Shutdown), (s[0].StartKind, s[0].EndKind));
        Assert.Equal(SessionStart.Boot, s[1].StartKind);
    }

    [Fact]
    public void Modern_standby_counts_as_its_own_boundary()
    {
        var s = SessionBuilder.Build([
            Boot(T0), P(Xml(PowerEventParser.KernelPower, 506, T0.AddHours(1))), P(Xml(PowerEventParser.KernelPower, 507, T0.AddHours(2))),
        ]);
        Assert.Equal(2, s.Count);
        Assert.Equal(SessionEnd.Standby, s[0].EndKind);
        Assert.Equal(SessionStart.Standby, s[1].StartKind);
    }

    [Fact]
    public void Duplicates_from_overlapping_reads_are_dropped()
    {
        var boot = Boot(T0);
        var down = Shutdown(T0.AddHours(1));
        Assert.Single(SessionBuilder.Build([boot, down, boot, down]));
    }

    [Fact]
    public void Logons_pair_by_user_and_terminal_session_and_close_with_the_machine()
    {
        const string Me = "S-1-5-21-1-2-3-1001";
        var events = new[]
        {
            Boot(T0),
            P(Xml(PowerEventParser.Winlogon, 7001, T0.AddMinutes(1), ("TSId", "1"), ("UserSid", Me))),
            P(Xml(PowerEventParser.Winlogon, 7002, T0.AddMinutes(30), ("TSId", "1"), ("UserSid", Me))),
            P(Xml(PowerEventParser.Winlogon, 7001, T0.AddMinutes(40), ("TSId", "2"), ("UserSid", Me))),
            Shutdown(T0.AddHours(1)),
        };
        var logons = SessionBuilder.Logons(events, SessionBuilder.Build(events));
        Assert.Equal(2, logons.Count);
        Assert.Equal(T0.AddMinutes(30), logons[0].EndUtc);
        Assert.Equal(T0.AddHours(1), logons[1].EndUtc);
    }
}
