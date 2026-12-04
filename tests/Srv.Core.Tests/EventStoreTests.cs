using Srv.Storage.Events;

namespace Srv.Core.Tests;

public sealed class EventStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-events-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static DateTime LocalNoon(DateOnly day) => day.ToDateTime(new TimeOnly(12, 0), DateTimeKind.Local).ToUniversalTime();

    private static ProcessEventRow Start(DateTime t, int pid, string image, string cmd) =>
        new(t, "start", ProcessKey.Of(pid, t), ProcessKey.Of(4, t.AddHours(-1)), pid, 4, image, cmd, @"NT AUTHORITY\SYSTEM", 0, "system",
            Path.GetFileName(image), null, "Microsoft Windows", "valid", "etw");

    [Fact]
    public void Process_key_depends_on_pid_and_start_time()
    {
        var t = new DateTime(2026, 12, 4, 1, 2, 3, DateTimeKind.Utc);
        Assert.Equal(ProcessKey.Of(100, t), ProcessKey.Of(100, t));
        Assert.NotEqual(ProcessKey.Of(100, t), ProcessKey.Of(100, t.AddTicks(1)));
        Assert.NotEqual(ProcessKey.Of(100, t), ProcessKey.Of(101, t));
        Assert.True(ProcessKey.Of(int.MaxValue, DateTime.MaxValue.ToUniversalTime()) >= 0);
    }

    [Fact]
    public async Task Rows_round_trip_with_strings_stored_once()
    {
        var day = DateOnly.FromDateTime(DateTime.Now);
        var t = LocalNoon(day);
        await using (var store = new EventStore(_dir))
        {
            for (var i = 0; i < 1200; i++)
            {
                store.Add(Start(t.AddSeconds(i), 1000 + i, @"C:\Windows\System32\svchost.exe", "svchost.exe -k netsvcs -p"));
            }

            store.Add(new NetFlowRow(t, @"C:\Program Files\App\app.exe", "203.0.113.7", 443, "tcp", true, 3, 1000, 5000));
            store.Add(new DnsRow(t, @"C:\Program Files\App\app.exe", "example.com", 0, 12));
            store.Add(new WatchEventRow(t, "registry", "set", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\App", null, null, "\"C:\\App\\app.exe\""));
            store.Add(new MinuteMetricRow(t, @"C:\Program Files\App\app.exe", 1.5, 7.0, 100_000_000, 10, 20));
            await store.FlushAsync();
            Assert.Equal(1204, store.Written);
            Assert.Null(store.LastError);
        }

        var reader = new EventReader(_dir);
        var processes = reader.ProcessEvents(t.AddMinutes(-1), t.AddHours(1));
        Assert.Equal(1200, processes.Count);
        Assert.Equal(@"C:\Windows\System32\svchost.exe", processes[0].Image);
        Assert.Equal("svchost.exe -k netsvcs -p", processes[^1].CommandLine);
        Assert.Equal(ProcessKey.Of(1000, t), processes[0].ProcessKey);
        Assert.Equal(("203.0.113.7", 443, 5000L), (reader.NetFlows(t, t.AddMinutes(1))[0].RemoteAddress, reader.NetFlows(t, t.AddMinutes(1))[0].RemotePort, reader.NetFlows(t, t.AddMinutes(1))[0].BytesReceived));
        Assert.Equal(12, Assert.Single(reader.Dns(t, t.AddMinutes(1))).Count);
        Assert.Equal("set", Assert.Single(reader.WatchEvents(t, t.AddMinutes(1))).Operation);

        using var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Path.Combine(_dir, $"events-{day:yyyy-MM-dd}.db")};Mode=ReadOnly;Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM strings;";
        Assert.True((long)cmd.ExecuteScalar()! < 15); // a dozen distinct strings, not 1200 copies
    }

    [Fact]
    public async Task Rows_go_to_the_file_of_their_local_day()
    {
        var today = DateOnly.FromDateTime(DateTime.Now);
        await using (var store = new EventStore(_dir))
        {
            store.Add(Start(LocalNoon(today.AddDays(-1)), 1, @"C:\a.exe", "a"));
            store.Add(Start(LocalNoon(today), 2, @"C:\b.exe", "b"));
        }

        Assert.Equal([today.AddDays(-1), today], EventStore.DaysOnDisk(_dir));
    }

    [Fact]
    public async Task Old_day_files_are_deleted_whole()
    {
        var today = DateOnly.FromDateTime(DateTime.Now);
        await using (var old = new EventStore(_dir, retainDays: 100))
        {
            foreach (var back in new[] { 20, 14, 13, 0 })
            {
                old.Add(Start(LocalNoon(today.AddDays(-back)), back + 1, @"C:\x.exe", "x"));
            }
        }

        Assert.Equal(4, EventStore.DaysOnDisk(_dir).Count);
        await using (var store = new EventStore(_dir, retainDays: 14))
        {
            await store.FlushAsync();
        }

        Assert.Equal([today.AddDays(-13), today], EventStore.DaysOnDisk(_dir));
    }

    [Fact]
    public async Task A_full_batch_is_committed_without_waiting_for_the_timer()
    {
        var t = LocalNoon(DateOnly.FromDateTime(DateTime.Now));
        await using var store = new EventStore(_dir);
        store.Start();
        for (var i = 0; i < EventStore.BatchSize; i++)
        {
            store.Add(Start(t.AddSeconds(i), i + 10, @"C:\y.exe", "y"));
        }

        for (var i = 0; i < 50 && store.Written < EventStore.BatchSize; i++)
        {
            await Task.Delay(20);
        }

        Assert.Equal(EventStore.BatchSize, store.Written);
    }

    [Fact]
    public async Task Minute_metrics_roll_up_per_hour_into_the_month_file()
    {
        var today = DateOnly.FromDateTime(DateTime.Now);
        var day = today.AddDays(-1);
        var t = day.ToDateTime(new TimeOnly(10, 0), DateTimeKind.Local).ToUniversalTime();
        await using (var store = new EventStore(_dir))
        {
            for (var m = 0; m < 90; m++)
            {
                store.Add(new MinuteMetricRow(t.AddMinutes(m), @"C:\app.exe", m < 60 ? 1 : 3, m < 60 ? 2 : 9, 1000 + m, 10, 1));
            }

            store.Add(new MinuteMetricRow(LocalNoon(today), @"C:\app.exe", 50, 50, 1, 1, 1)); // today: not finished, not rolled
        }

        var metrics = new MetricsStore(_dir);
        Assert.Equal([day], metrics.RollUpPending(DateTime.UtcNow));
        Assert.Empty(metrics.RollUpPending(DateTime.UtcNow)); // done once
        metrics.RollUp(day); // and again without doubling

        var hours = metrics.Hours(t.AddHours(-1), t.AddHours(3));
        Assert.Equal(2, hours.Count);
        Assert.Equal((1.0, 2.0, 60, 600L), (hours[0].CpuAvg, hours[0].CpuMax, hours[0].Minutes, hours[0].ReadBytes));
        Assert.Equal((3.0, 9.0, 30, 1089L), (hours[1].CpuAvg, hours[1].CpuMax, hours[1].Minutes, hours[1].MemoryMax));
    }

    [Fact]
    public void Old_month_files_are_deleted()
    {
        Directory.CreateDirectory(_dir);
        var old = DateTime.Now.AddDays(-200);
        File.WriteAllText(Path.Combine(_dir, MetricsStore.FileName(old.Year, old.Month)), string.Empty);
        new MetricsStore(_dir).RollUpPending(DateTime.UtcNow);
        Assert.False(File.Exists(Path.Combine(_dir, MetricsStore.FileName(old.Year, old.Month))));
    }

    [Fact]
    public async Task Size_stays_small_for_a_busy_day()
    {
        // 10,000 process starts across 300 programs with repeated command lines, as in the task book's estimate.
        var t = LocalNoon(DateOnly.FromDateTime(DateTime.Now)).AddHours(-6);
        await using (var store = new EventStore(_dir))
        {
            for (var i = 0; i < 10_000; i++)
            {
                var program = i % 300;
                store.Add(Start(t.AddSeconds(i * 2), 2000 + i, $@"C:\Program Files\Vendor{program}\app{program}.exe", $"app{program}.exe --mode {i % 7}"));
            }
        }

        var bytes = new DirectoryInfo(_dir).EnumerateFiles("events-*").Sum(f => f.Length);
        Assert.True(bytes < 2_500_000, $"{bytes:N0} bytes");
    }
}
