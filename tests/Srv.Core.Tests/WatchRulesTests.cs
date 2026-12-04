using Srv.Core.Watch;

namespace Srv.Core.Tests;

public sealed class WatchRulesTests
{
    private static readonly DateTime T0 = new(2026, 12, 4, 6, 0, 0, DateTimeKind.Utc);

    private static string Xml(string provider, int id, long record, string data) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="{provider}" />
            <EventID>{id}</EventID>
            <TimeCreated SystemTime="2026-12-04T06:00:00.0000000Z" />
            <EventRecordID>{record}</EventRecordID>
          </System>
          <EventData>{data}</EventData>
        </Event>
        """;

    [Fact]
    public void New_service_event_names_the_service_and_its_program()
    {
        var (record, c) = LogEventMapper.Parse(Xml("Service Control Manager", 7045, 812,
            """<Data Name="ServiceName">SrvCiProbe</Data><Data Name="ImagePath">C:\Windows\System32\cmd.exe /c exit</Data><Data Name="ServiceType">user mode service</Data><Data Name="StartType">demand start</Data><Data Name="AccountName">LocalSystem</Data>"""));
        Assert.Equal(812, record);
        Assert.Equal(new WatchChange(T0, "service", "install", "SrvCiProbe", @"C:\Windows\System32\cmd.exe /c exit", "user mode service | demand start | LocalSystem"), c);
    }

    [Theory]
    [InlineData(106, "register", "UserContext")]
    [InlineData(140, "update", "UserName")]
    [InlineData(141, "delete", "UserName")]
    public void Scheduled_task_events(int id, string operation, string userField)
    {
        var (_, c) = LogEventMapper.Parse(Xml("Microsoft-Windows-TaskScheduler", id, 5,
            $"""<Data Name="TaskName">\SrvCi</Data><Data Name="{userField}">CI\runner</Data>"""));
        Assert.Equal(("task", operation, @"\SrvCi", @"CI\runner"), (c!.Area, c.Operation, c.Target, c.Detail));
    }

    [Fact]
    public void Msi_events_use_the_product_from_unnamed_data()
    {
        var (_, install) = LogEventMapper.Parse(Xml("MsiInstaller", 11707, 9, "<Data>Product: Contoso Tool -- Installation completed successfully.</Data><Data>(NULL)</Data><Data></Data>"));
        Assert.Equal(("msi", "install", "Contoso Tool"), (install!.Area, install.Operation, install.Target));
        var (_, removal) = LogEventMapper.Parse(Xml("MsiInstaller", 1034, 10, "<Data>Contoso Tool</Data><Data>1.2.3</Data><Data>1033</Data><Data>0</Data><Data>Contoso</Data>"));
        Assert.Equal(("uninstall", "Contoso Tool", "1.2.3 | 1033 | 0 | Contoso"), (removal!.Operation, removal.Target, removal.Detail));
    }

    [Fact]
    public void Defender_exclusion_change_and_detection()
    {
        var (_, config) = LogEventMapper.Parse(Xml("Microsoft-Windows-Windows Defender", 5007, 1,
            """<Data Name="Old Value"></Data><Data Name="New Value">HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp = 0x0</Data>"""));
        Assert.Equal(("defender", "config"), (config!.Area, config.Operation));
        Assert.Contains(@"Exclusions\Paths\C:\Temp", config.Target);
        Assert.Null(config.Detail);

        var (_, detect) = LogEventMapper.Parse(Xml("Microsoft-Windows-Windows Defender", 1116, 2,
            """<Data Name="Threat Name">Virus:DOS/EICAR_Test_File</Data><Data Name="Path">file:_C:\Users\Public\eicar.com</Data><Data Name="Process Name">C:\Windows\explorer.exe</Data><Data Name="Severity Name">Severe</Data>"""));
        Assert.Equal(("detect", "Virus:DOS/EICAR_Test_File", @"C:\Windows\explorer.exe"), (detect!.Operation, detect.Target, detect.Image));
    }

    [Fact]
    public void Other_events_and_bad_xml_are_ignored()
    {
        Assert.Null(LogEventMapper.Parse(Xml("Service Control Manager", 7036, 3, "<Data Name=\"param1\">x</Data>")).Change);
        Assert.Equal(3, LogEventMapper.Parse(Xml("Service Control Manager", 7036, 3, "")).RecordId);
        Assert.Equal((0L, (WatchChange?)null), LogEventMapper.Parse("<not xml"));
    }

    [Fact]
    public void Log_query_continues_after_the_bookmark_or_reads_recent_days()
    {
        var scm = LogSource.Default[0];
        Assert.Equal("*[System[(EventID=7045) and Provider[@Name='Service Control Manager'] and EventRecordID > 42]]", scm.Query(42, TimeSpan.FromDays(3)));
        Assert.Equal("*[System[(EventID=106 or EventID=140 or EventID=141) and TimeCreated[timediff(@SystemTime) <= 259200000]]]", LogSource.Default[1].Query(0, TimeSpan.FromDays(3)));
    }

    [Fact]
    public void Registry_diff_reports_added_changed_and_removed_values()
    {
        var before = new Dictionary<string, string> { [@"HKLM\Run\A"] = "a.exe", [@"HKLM\Run\B"] = "b.exe" };
        var after = new Dictionary<string, string> { [@"HKLM\Run\A"] = "a2.exe", [@"HKLM\Run\C"] = "c.exe" };
        var changes = RegistryDiff.Compare(before, after, T0);
        Assert.Equal(
            [("set", @"HKLM\Run\A", "a2.exe (was: a.exe)"), ("add", @"HKLM\Run\C", "c.exe"), ("delete", @"HKLM\Run\B", "was: b.exe")],
            changes.Select(c => (c.Operation, c.Target, c.Detail)));
        Assert.Empty(RegistryDiff.Compare(after, new Dictionary<string, string>(after), T0));
    }

    [Theory]
    [InlineData(@"C:\Users\alice\AppData\Local\Temp\x.ps1", true)]
    [InlineData(@"C:\Users\alice\Downloads\setup.exe", true)]
    [InlineData(@"C:\Users\Public\run.bat", true)]
    [InlineData(@"C:\Users\alice\Documents\notes.exe", false)]
    [InlineData(@"C:\Users\alice\AppData\Local\cache.dat", false)]
    [InlineData(@"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\notes.txt", true)]
    [InlineData(@"C:\Windows\System32\Tasks\Contoso\Update", true)]
    [InlineData(@"C:\Program Files\Contoso\tool.dll", true)]
    [InlineData(@"C:\ProgramData\Contoso\log.txt", false)]
    [InlineData(@"C:\Windows\Temp\a.HTA", true)]
    public void File_rules(string path, bool interesting) => Assert.Equal(interesting, FileWatchRules.IsInteresting(path));
}
