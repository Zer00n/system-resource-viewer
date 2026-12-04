using Srv.Core.Metrics;
using Srv.Storage.Events;

namespace Srv.Core.Tests;

public sealed class MetricRingTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 4, 6, 0, 0, DateTimeKind.Utc);
    private const string App = @"C:\Program Files\App\app.exe";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-ring-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static MetricFrame Frame(DateTime t, params ProcessMetric[] p) => new(t, 10, 1_000, p);

    [Fact]
    public void Ring_keeps_the_newest_frames_in_order()
    {
        var ring = new MetricRing(3);
        for (var i = 0; i < 5; i++)
        {
            ring.Add(Frame(T0.AddSeconds(2 * i)));
        }

        Assert.Equal(3, ring.Count);
        Assert.Equal([T0.AddSeconds(4), T0.AddSeconds(6), T0.AddSeconds(8)], ring.All().Select(f => f.TimeUtc));
        Assert.Equal([T0.AddSeconds(6), T0.AddSeconds(8)], ring.Since(T0.AddSeconds(5)).Select(f => f.TimeUtc));
    }

    [Fact]
    public void Default_ring_holds_thirty_minutes_at_two_seconds() =>
        Assert.Equal(TimeSpan.FromMinutes(30), MetricRing.DefaultStep * MetricRing.DefaultCapacity);

    [Fact]
    public void Frame_cpu_comes_from_the_difference_in_process_time()
    {
        var builder = new FrameBuilder(processorCount: 2);
        var created = T0.AddHours(-1).ToFileTimeUtc();
        SystemSample S(DateTime t, long cpu, params ProcessCpuSample[] extra) =>
            new(t, 0, 0, 0, 8_000, 3_000, [new ProcessCpuSample(10, "app.exe", created, cpu, 500, 600), .. extra], null);

        Assert.Null(builder.Next(S(T0, 0), new Dictionary<int, (long, long)>(), (_, n) => n));

        // 2 s on 2 cores = 4 s of capacity; 1 s used = 25 %. A process born in between counts from zero.
        var newborn = new ProcessCpuSample(11, "new.exe", T0.AddSeconds(1).ToFileTimeUtc(), TimeSpan.FromSeconds(0.4).Ticks, 100, 100);
        var frame = builder.Next(
            S(T0.AddSeconds(2), TimeSpan.FromSeconds(1).Ticks, newborn),
            new Dictionary<int, (long, long)> { [10] = (4096, 8192) },
            (pid, n) => pid == 10 ? App : n)!;

        Assert.Equal(5_000, frame.MemoryUsedBytes);
        var app = frame.Processes.Single(p => p.ProcessId == 10);
        Assert.Equal(App, app.Image);
        Assert.Equal(25, app.CpuPercent, 3);
        Assert.Equal((4096L, 8192L), (app.ReadBytes, app.WriteBytes));
        Assert.Equal(10, frame.Processes.Single(p => p.ProcessId == 11).CpuPercent, 3);
    }

    [Fact]
    public void Minutes_average_per_program_and_skip_idle_small_ones()
    {
        var rollup = new MinuteRollup();
        for (var i = 0; i < 30; i++)
        {
            // Two processes of one program: 2 % + 1 % in half of the frames, nothing in the other half.
            var cpu = i % 2 == 0 ? 2f : 0f;
            rollup.Add(Frame(T0.AddSeconds(2 * i),
                new ProcessMetric(10, App, cpu, 50 << 20, 0, i == 0 ? 100 : 0, 0),
                new ProcessMetric(11, App, cpu / 2, 60 << 20, 0, 0, i == 1 ? 200 : 0),
                new ProcessMetric(12, @"C:\Windows\idle-helper.exe", 0, 1 << 20, 0, 0, 0)));
        }

        Assert.Empty(rollup.TakeFinished(T0.AddSeconds(59)));
        rollup.Add(Frame(T0.AddMinutes(1), new ProcessMetric(10, App, 5, 50 << 20, 0, 0, 0)));

        var m = Assert.Single(rollup.TakeFinished(T0.AddMinutes(1).AddSeconds(1)));
        Assert.Equal((T0, App), (m.MinuteUtc, m.Image));
        Assert.Equal(1.5, m.CpuAvg, 3);
        Assert.Equal(3, m.CpuMax, 3);
        Assert.Equal(110L << 20, m.MemoryMax);
        Assert.Equal((100L, 200L), (m.ReadBytes, m.WriteBytes));

        Assert.Single(rollup.TakeFinished(T0.AddMinutes(1), all: true));
    }

    [Fact]
    public void Top_keeps_busiest_and_every_process_doing_io()
    {
        var frame = Frame(T0,
            new ProcessMetric(1, "a.exe", 9, 0, 0, 0, 0),
            new ProcessMetric(2, "b.exe", 5, 0, 0, 0, 0),
            new ProcessMetric(3, "c.exe", 0, 0, 0, 0, 4096),
            new ProcessMetric(4, "d.exe", 1, 0, 0, 0, 0));

        var cut = MetricFrames.Top([frame], 2).Single();
        Assert.Equal([1, 2, 3], cut.Processes.Select(p => p.ProcessId).Order());
    }

    [Fact]
    public async Task Freeze_writes_every_process_of_every_frame_and_reads_back()
    {
        var taken = DateTime.UtcNow;
        var frames = Enumerable.Range(0, 900).Select(i => new MetricFrame(taken.AddSeconds(-1800 + 2 * i), i % 100, 4_000_000_000,
            Enumerable.Range(0, 50).Select(p => new ProcessMetric(1000 + p, $@"C:\Apps\p{p}.exe", p == 0 ? 50 : 0.5f, 10 << 20, 12 << 20, p, 0)).ToList())).ToList();

        await using (var store = new EventStore(_dir))
        {
            var row = await store.WriteSnapshotAsync(taken, "test", frames);
            Assert.Equal(900, row.Frames);
        }

        var reader = new EventReader(_dir);
        var snap = Assert.Single(reader.Snapshots(taken.AddMinutes(-1), taken.AddMinutes(1)));
        Assert.Equal(("test", 900), (snap.Reason, snap.Frames));
        Assert.Equal(frames[0].TimeUtc, snap.FirstUtc!.Value, TimeSpan.FromMilliseconds(1));

        var back = reader.SnapshotFrames(snap.TakenUtc);
        Assert.Equal(900, back.Count);
        Assert.All(back, f => Assert.Equal(50, f.Processes.Count));
        Assert.Equal(50, back[0].Processes.Single(p => p.ProcessId == 1000).CpuPercent);
        Assert.Equal(@"C:\Apps\p7.exe", back[^1].Processes.Single(p => p.ProcessId == 1007).Image);
    }
}
