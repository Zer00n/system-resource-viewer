using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Srv.Core.Processes;
using Srv.Storage.Events;
using Srv.Web;

namespace Srv.Core.Tests;

public sealed class ProcessTrackerTests
{
    private static readonly DateTime T0 = new(2026, 12, 4, 6, 0, 0, DateTimeKind.Utc);
    private static readonly Dictionary<string, string> Volumes = new(StringComparer.OrdinalIgnoreCase) { ["HarddiskVolume3"] = "C:", ["HarddiskVolume5"] = "D:" };

    private static ProcessLifecycle Start(int pid, int parent, DateTime t, string image = @"\Device\HarddiskVolume3\Windows\System32\cmd.exe") =>
        new(true, t, pid, parent, image, Path.GetFileName(image), "cmd /c exit 7", 1, null);

    private static ProcessLifecycle Stop(int pid, DateTime t, int code) => new(false, t, pid, 0, null, "cmd.exe", null, 1, code);

    [Theory]
    [InlineData(@"\Device\HarddiskVolume3\Windows\System32\cmd.exe", @"C:\Windows\System32\cmd.exe")]
    [InlineData(@"\Device\HarddiskVolume5\Tools\a.exe", @"D:\Tools\a.exe")]
    [InlineData(@"\Device\HarddiskVolume9\x.exe", @"\Device\HarddiskVolume9\x.exe")]
    [InlineData(@"\??\C:\Windows\x.exe", @"C:\Windows\x.exe")]
    [InlineData(@"C:\already\dos.exe", @"C:\already\dos.exe")]
    [InlineData(null, null)]
    public void Kernel_paths_become_drive_paths(string? kernel, string? expected) =>
        Assert.Equal(expected, ProcessTracker.ToDosPath(kernel, Volumes));

    [Fact]
    public void A_short_run_gets_a_start_and_a_stop_with_the_same_key_and_its_parent()
    {
        var tracker = new ProcessTracker(Volumes);
        tracker.Seed(500, T0.AddHours(-1), @"C:\Windows\explorer.exe");
        var start = tracker.On(Start(900, 500, T0))!;
        var stop = tracker.On(Stop(900, T0.AddSeconds(1), 7))!;

        Assert.Equal(("start", @"C:\Windows\System32\cmd.exe", "cmd /c exit 7"), (start.Kind, start.Image, start.CommandLine));
        Assert.Equal(ProcessKey.Of(500, T0.AddHours(-1)), start.ParentKey);
        Assert.Equal(start.ProcessKey, stop.ProcessKey);
        Assert.Equal(("stop", 7, @"C:\Windows\System32\cmd.exe"), (stop.Kind, stop.ExitCode, stop.Image));
        Assert.Equal(0, tracker.Running - 1); // only the seeded parent is left
    }

    [Fact]
    public void A_reused_parent_pid_is_not_mistaken_for_the_parent()
    {
        var tracker = new ProcessTracker(Volumes);
        tracker.On(Start(600, 4, T0.AddMinutes(5))); // pid 600 started after the child below
        var child = tracker.On(Start(901, 600, T0))!;
        Assert.Null(child.ParentKey);
    }

    [Fact]
    public void A_pid_reused_after_exit_gets_a_new_key()
    {
        var tracker = new ProcessTracker(Volumes);
        var first = tracker.On(Start(700, 4, T0))!;
        tracker.On(Stop(700, T0.AddSeconds(2), 0));
        var second = tracker.On(Start(700, 4, T0.AddSeconds(3)))!;
        Assert.NotEqual(first.ProcessKey, second.ProcessKey);
    }

    [Fact]
    public void A_stop_without_a_known_start_is_dropped() =>
        Assert.Null(new ProcessTracker(Volumes).On(Stop(800, T0, 1)));

    [Fact]
    public async Task Process_events_api_filters_by_image()
    {
        var dir = Path.Combine(Path.GetTempPath(), "srv-pe-" + Guid.NewGuid().ToString("N"));
        try
        {
            var t = DateTime.UtcNow.AddMinutes(-5);
            await using (var store = new EventStore(dir))
            {
                store.Add(new ProcessEventRow(t, "start", 11, null, 1, 4, @"C:\Windows\System32\cmd.exe", "cmd /c exit 7", null, 1, null, "Cmd.Exe", null, null, null, "etw"));
                store.Add(new ProcessEventRow(t, "start", 12, null, 2, 4, @"C:\Windows\notepad.exe", null, null, 1, null, null, null, null, null, "etw"));
            }

            const string Token = "events-token-0123456789";
            await using var app = WebServer.Build(new WebOptions(dir, 0, Token, dir), b => b.WebHost.UseTestServer());
            await app.StartAsync();
            var c = app.GetTestClient();
            c.DefaultRequestHeaders.Add(WebServer.HeaderName, Token);
            var res = await c.GetAsync("http://127.0.0.1/api/events/processes?hours=1&image=cmd.exe");
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            var rows = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;
            Assert.Equal(1, rows.GetArrayLength());
            Assert.Equal("Cmd.Exe", rows[0].GetProperty("originalFileName").GetString());
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData("\"C:\\Windows\\system32\\cmd.exe\" /c \"exit 7\"", "cmd.exe", "C:\\Windows\\system32\\cmd.exe")]
    [InlineData("C:\\Windows\\System32\\svchost.exe -k netsvcs", "svchost.exe", "C:\\Windows\\System32\\svchost.exe")]
    [InlineData("cmd /c dir", "cmd.exe", null)]
    [InlineData("\"C:\\Temp\\evil.exe\" x", "cmd.exe", null)]
    [InlineData("\"C:\\unterminated", "x.exe", null)]
    [InlineData(null, "x.exe", null)]
    public void Path_from_command_line_only_when_it_names_the_image(string? commandLine, string image, string? expected) =>
        Assert.Equal(expected, ProcessTracker.PathFromCommandLine(commandLine, image));

    [Fact]
    public void A_bare_name_in_the_kernel_path_field_does_not_hide_the_command_line_path()
    {
        var tracker = new ProcessTracker(Volumes);
        var e = tracker.On(new ProcessLifecycle(true, T0, 50, 4, "cmd.exe", "cmd.exe", "\"C:\\Windows\\system32\\cmd.exe\" /c \"exit 7\"", 1, null))!;
        Assert.Equal(@"C:\Windows\system32\cmd.exe", e.Image);
    }
}
