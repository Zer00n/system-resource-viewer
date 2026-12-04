using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Srv.Core.Sessions;
using Srv.Storage;
using Srv.Web;

namespace Srv.Core.Tests;

public sealed class SessionStoreTests : IAsyncDisposable
{
    private static readonly DateTime T0 = DateTime.UtcNow.Date.AddDays(-1).AddHours(8);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-sess-" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static PowerEvent[] Day() =>
    [
        new(10, PowerEventKind.Boot, T0),
        new(11, PowerEventKind.BootType, T0.AddSeconds(30), "fast"),
        new(12, PowerEventKind.Logon, T0.AddMinutes(1), "S-1-5-21-1-1001", null, 1),
        new(13, PowerEventKind.Sleep, T0.AddHours(2), "sleep"),
        new(14, PowerEventKind.Resume, T0.AddHours(5), null, T0.AddHours(2)),
    ];

    [Fact]
    public void Stores_events_once_and_rebuilds_sessions()
    {
        var store = new SessionStore(_dir);
        Assert.Equal(0, store.LastRecordId());
        Assert.Equal(5, store.AddEvents(Day(), DateTime.UtcNow));
        Assert.Equal(0, store.AddEvents(Day(), DateTime.UtcNow));
        Assert.Equal(14, store.LastRecordId());

        var r = store.Read(T0.AddHours(-1), T0.AddHours(6));
        Assert.Equal(2, r.Sessions.Count);
        Assert.Equal((SessionStart.Fast, SessionEnd.Sleep), (r.Sessions[0].StartKind, r.Sessions[0].EndKind));
        Assert.Equal(SessionStart.Sleep, r.Sessions[1].StartKind);
        Assert.Single(r.Logons);
        Assert.Equal(T0.AddHours(2), r.Logons[0].EndUtc);

        // A range inside the second session still finds it.
        Assert.Single(store.Read(T0.AddHours(5.5), T0.AddHours(6)).Sessions);
    }

    [Fact]
    public void Old_events_are_dropped_and_backfill_is_deduplicated()
    {
        var store = new SessionStore(_dir);
        store.AddEvents([new PowerEvent(1, PowerEventKind.Boot, DateTime.UtcNow.AddDays(-SessionStore.RetainDays - 1))], DateTime.UtcNow);
        Assert.Empty(store.Read(DateTime.UtcNow.AddDays(-200), DateTime.UtcNow).Sessions);

        var start = new BackfilledStart(T0.AddMinutes(2), 1234, "OneDrive.exe", @"C:\Users\u\AppData\Local\Microsoft\OneDrive\OneDrive.exe", "/background", @"C:\Windows\explorer.exe", null, "running");
        Assert.Equal(1, store.AddBackfill([start, start], DateTime.UtcNow));
        var b = Assert.Single(store.Read(T0, T0.AddHours(1)).Backfilled);
        Assert.Equal(("OneDrive.exe", "running"), (b.ProcessName, b.Source));
    }

    [Fact]
    public void Missing_database_reads_as_empty()
    {
        var r = new SessionStore(_dir).Read(T0, T0.AddHours(1));
        Assert.Empty(r.Sessions);
        Assert.False(File.Exists(Path.Combine(_dir, SessionStore.FileName)));
    }

    [Fact]
    public async Task Sessions_api_returns_the_rebuilt_sessions()
    {
        Directory.CreateDirectory(_dir);
        new SessionStore(_dir).AddEvents(Day(), DateTime.UtcNow);
        const string Token = "session-token-0123456789";
        _app = WebServer.Build(new WebOptions(_dir, 0, Token, _dir), b => b.WebHost.UseTestServer());
        await _app.StartAsync();
        var c = _app.GetTestClient();
        c.DefaultRequestHeaders.Add(WebServer.HeaderName, Token);
        var from = T0.AddHours(-1).ToString("o");
        var to = T0.AddHours(6).ToString("o");
        var res = await c.GetAsync($"http://127.0.0.1/api/sessions?from={Uri.EscapeDataString(from)}&to={Uri.EscapeDataString(to)}");
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var json = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal(2, json.GetProperty("sessions").GetArrayLength());
        Assert.Equal("fast", json.GetProperty("sessions")[0].GetProperty("startKind").GetString());
    }
}
