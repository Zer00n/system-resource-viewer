using Srv.Core;

namespace Srv.Core.Tests;

public class SysmonTests
{
    private const string ProcessCreateXml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}" />
            <EventID>1</EventID>
            <TimeCreated SystemTime="2026-12-03T14:01:02.3456789Z" />
            <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
          </System>
          <EventData>
            <Data Name="RuleName">-</Data>
            <Data Name="UtcTime">2026-12-03 14:01:02.345</Data>
            <Data Name="ProcessId">4242</Data>
            <Data Name="Image">C:\Windows\System32\SearchProtocolHost.exe</Data>
            <Data Name="CommandLine">"C:\Windows\system32\SearchProtocolHost.exe" Global\UsGthrFltPipeMssGthrPipe1</Data>
            <Data Name="User">NT AUTHORITY\SYSTEM</Data>
            <Data Name="ParentImage">C:\Windows\System32\SearchIndexer.exe</Data>
          </EventData>
        </Event>
        """;

    [Fact]
    public void Parses_process_create()
    {
        var e = SysmonEventParser.Parse(ProcessCreateXml);
        Assert.NotNull(e);
        Assert.Equal(1, e!.EventId);
        Assert.Equal(new DateTime(2026, 12, 3, 14, 1, 2, DateTimeKind.Utc), e.TimestampUtc.AddTicks(-(e.TimestampUtc.Ticks % TimeSpan.TicksPerSecond)));
        Assert.Equal(DateTimeKind.Utc, e.TimestampUtc.Kind);

        var start = e.AsProcessStart();
        Assert.NotNull(start);
        Assert.Equal(4242, start!.ProcessId);
        Assert.Equal(@"C:\Windows\System32\SearchProtocolHost.exe", start.Image);
        Assert.Equal(@"C:\Windows\System32\SearchIndexer.exe", start.ParentImage);
        Assert.Equal(@"NT AUTHORITY\SYSTEM", start.User);
    }

    [Fact]
    public void Non_process_events_have_no_process_start()
    {
        var xml = ProcessCreateXml.Replace("<EventID>1</EventID>", "<EventID>22</EventID>");
        var e = SysmonEventParser.Parse(xml);
        Assert.Equal(22, e!.EventId);
        Assert.Null(e.AsProcessStart());
    }

    [Theory]
    [InlineData("")]
    [InlineData("<not-xml")]
    [InlineData("<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System /></Event>")]
    public void Bad_input_returns_null(string xml)
    {
        Assert.Null(SysmonEventParser.Parse(xml));
    }

    [Fact]
    public void Window_counts_and_caps_process_starts()
    {
        var w = new SysmonWindow(maxProcessStarts: 2);
        for (var i = 0; i < 5; i++)
        {
            w.AddProcessStart(new SysmonProcessStart(DateTime.UtcNow, i, "a.exe", null, null, null));
        }

        w.Count(3);
        w.Count(3);

        var s = w.Flush();
        Assert.Equal(5, s.CountsByEventId[1]);
        Assert.Equal(2, s.CountsByEventId[3]);
        Assert.Equal(2, s.ProcessStarts.Count);

        Assert.Empty(w.Flush().CountsByEventId);
    }
}
