using System.Buffers.Binary;
using System.Text;
using Microsoft.Data.Sqlite;
using Srv.Core.Apps;
using Srv.Storage;

namespace Srv.Core.Tests;

/// <summary>M3-2: the program list as a union, install times by source, BAM and Prefetch.</summary>
public sealed class AppCatalogTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-apps-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public void Install_time_takes_the_most_trusted_source()
    {
        Assert.Equal(new InstallTime(T0, InstallTimeSource.FirstSeen), InstallTime.Pick(T0, T0.AddDays(-1), T0.AddDays(-2), null, null));
        var msi = InstallTime.Pick(null, T0.AddDays(-1), T0.AddDays(-2), null, null)!;
        Assert.Equal((InstallTimeSource.MsiEvent, "high"), (msi.Source, msi.Confidence));
        Assert.Equal("medium", InstallTime.Pick(null, null, null, T0, T0)!.Confidence);
        Assert.Equal((InstallTimeSource.DirCreated, "low"), (InstallTime.Pick(null, null, null, null, T0)!.Source, InstallTime.Pick(null, null, null, null, T0)!.Confidence));
        Assert.Null(InstallTime.Pick(null, null, new DateTime(1601, 1, 1), null, null));
    }

    private static AppEntry App(string key, string name, string? dir) =>
        new(key, name, "1.0", "Acme", "uninstall", dir, null, T0, null);

    private static InventoryItem Svc(string key, string target) =>
        new(InventoryKind.Service, key, key, target, null, null, null) { Target = target, Enabled = true };

    [Fact]
    public void Catalog_is_the_union_with_an_origin_for_each_program()
    {
        var apps = new[] { App("HKLM\\acme", "Acme", @"C:\Program Files\Acme"), App("HKLM\\sub", "Acme Tools", @"C:\Program Files\Acme\Tools"), App("HKLM\\bad", "Root", @"C:\") };
        var dirs = new Dictionary<string, string?> { ["HKLM\\other"] = null };
        var persistence = new[]
        {
            Svc("acmesvc", @"C:\Program Files\Acme\svc.exe"),
            Svc("tool", @"C:\Program Files\Acme\Tools\t.exe"),
            Svc("wu", @"C:\Windows\System32\wuaueng.dll"),
            Svc("green", @"D:\Green\agent.exe"),
            new InventoryItem(InventoryKind.Startup, "run", "run", @"C:\Users\a\AppData\Local\Temp\x.exe", null, null, null) { Target = @"C:\Users\a\AppData\Local\Temp\x.exe" },
            new InventoryItem(InventoryKind.Startup, "unres", "unres", "x", null, null, null) { Target = "x.exe" },
        };
        var runs = new[]
        {
            new ExecutionTrace(@"D:\Green\agent.exe", ExecutionSource.Bam, T0, T0.AddHours(1), 2, "S-1"),
            new ExecutionTrace(@"d:\green\AGENT.exe", ExecutionSource.Etw, T0.AddMinutes(-5), T0, 3),
            new ExecutionTrace(@"E:\gone\old.exe", ExecutionSource.Prefetch, T0, T0, 7),
        };

        var list = ProgramCatalog.Build(apps, dirs, persistence, runs, fileExists: p => !p.StartsWith("E:", StringComparison.Ordinal));
        string Origin(string path) => list.Single(p => p.Path.Equals(path, StringComparison.OrdinalIgnoreCase)).Origin;

        Assert.Equal(6, list.Count);
        Assert.Equal(ProgramOrigin.Installed, Origin(@"C:\Program Files\Acme\svc.exe"));
        Assert.Equal("Acme Tools", list.Single(p => p.Path.EndsWith(@"\Tools\t.exe", StringComparison.Ordinal)).AppName);
        Assert.Equal(ProgramOrigin.System, Origin(@"C:\Windows\System32\wuaueng.dll"));
        Assert.Equal(ProgramOrigin.Unknown, Origin(@"C:\Users\a\AppData\Local\Temp\x.exe"));
        Assert.Equal(ProgramOrigin.Unknown, Origin(@"E:\gone\old.exe"));

        var green = list.Single(p => p.Path.Equals(@"D:\Green\agent.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(ProgramOrigin.Portable, green.Origin);
        Assert.Equal(["bam", "etw"], green.RunSources);
        Assert.Equal((T0.AddMinutes(-5), T0.AddHours(1), 5), (green.FirstRunUtc, green.LastRunUtc, green.Runs));
        Assert.Equal("green", Assert.Single(green.Persistence).Key);
    }

    [Fact]
    public void Bam_values_and_device_paths()
    {
        var data = new byte[24];
        BinaryPrimitives.WriteInt64LittleEndian(data, T0.ToFileTimeUtc());
        var bam = RunTraces.Bam(@"\Device\HarddiskVolume3\Tools\a.exe", data);
        Assert.Equal((@"\Device\HarddiskVolume3\Tools\a.exe", T0), bam);
        Assert.Null(RunTraces.Bam("Microsoft.Windows.Explorer", data));
        Assert.Null(RunTraces.Bam(@"\Device\HarddiskVolume3\x.exe", new byte[4]));

        var volumes = new Dictionary<string, string> { ["HarddiskVolume3"] = "C:" };
        Assert.Equal(@"C:\Tools\a.exe", RunTraces.FromDevicePath(@"\Device\HarddiskVolume3\Tools\a.exe", volumes));
        Assert.Null(RunTraces.FromDevicePath(@"\Device\HarddiskVolume9\x.exe", volumes));
    }

    private static byte[] Scca(int version, string exe, string path, int runCount, params DateTime[] runs)
    {
        var strings = Encoding.Unicode.GetBytes(@"\VOLUME{01D9A1B2C3D4E5F6-1A2B3C4D}\WINDOWS\SYSTEM32\NTDLL.DLL" + "\0" + path + "\0");
        var buf = new byte[0x130 + strings.Length];
        BinaryPrimitives.WriteInt32LittleEndian(buf, version);
        Encoding.ASCII.GetBytes("SCCA").CopyTo(buf, 4);
        Encoding.Unicode.GetBytes(exe).CopyTo(buf, 0x10);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0x64), 0x130);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0x68), strings.Length);
        for (var i = 0; i < runs.Length; i++)
        {
            BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(0x80 + (i * 8)), runs[i].ToFileTimeUtc());
        }

        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0xD0), runCount);
        strings.CopyTo(buf, 0x130);
        return buf;
    }

    [Fact]
    public void Prefetch_file_gives_the_program_and_its_runs()
    {
        var pf = RunTraces.Prefetch(Scca(30, "AGENT.EXE", @"\VOLUME{01D9A1B2C3D4E5F6-1A2B3C4D}\GREEN\AGENT.EXE", 12, T0, T0.AddHours(-2)))!;
        Assert.Equal(("AGENT.EXE", 12), (pf.ExeName, pf.RunCount));
        Assert.Equal([T0, T0.AddHours(-2)], pf.RunsUtc);
        Assert.Equal(@"D:\GREEN\AGENT.EXE", RunTraces.FromVolumePath(pf.Path!, new Dictionary<uint, string> { [0x1A2B3C4D] = "D:" }));
        Assert.Null(RunTraces.FromVolumePath(pf.Path!, new Dictionary<uint, string>()));

        Assert.Null(RunTraces.Prefetch(new byte[0x200]));
        Assert.Null(RunTraces.Prefetch(Scca(17, "A.EXE", "x", 1, T0)));
    }

    private static InventoryItem Sw(string key, string name) =>
        new(InventoryKind.Software, key, name, null, "版本 2.1", "Acme", new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc));

    [Fact]
    public void Store_gives_install_times_by_source_and_merges_runs()
    {
        var store = new InventoryStore(_dir);
        string[] kinds = [InventoryKind.Software, InventoryKind.Service];
        store.Record(new InventorySnapshot(T0, [Sw("old", "Old"), Sw("msi", "Msi")], kinds)
        {
            Apps = [new AppFacts("old", "uninstall", @"C:\Program Files\Old", null, T0.AddDays(-3), null, null), new AppFacts("msi", "uninstall", null, null, null, null, T0.AddDays(-2))],
            Runs = [new ExecutionTrace(@"C:\Program Files\Old\old.exe", ExecutionSource.Bam, T0.AddHours(-1), T0.AddHours(-1), 1, "S-1")],
        });
        store.Record(new InventorySnapshot(T0.AddHours(1), [Sw("old", "Old"), Sw("msi", "Msi"), Sw("new", "New")], kinds)
        {
            Apps = [new AppFacts("new", "msix", @"C:\Program Files\WindowsApps\New_1.0", null, T0, null, null)],
            Runs =
            [
                new ExecutionTrace(@"C:\Program Files\Old\old.exe", ExecutionSource.Bam, T0.AddMinutes(30), T0.AddMinutes(30), 1, "S-1"),
                new ExecutionTrace(@"C:\Program Files\Old\old.exe", ExecutionSource.Etw, T0, T0.AddMinutes(40), 4),
                new ExecutionTrace(@"C:\Program Files\Old\old.exe", ExecutionSource.Etw, T0.AddMinutes(50), T0.AddMinutes(55), 2),
            ],
        });

        var apps = store.Apps().ToDictionary(a => a.Key);
        Assert.Equal((InstallTimeSource.FirstSeen, T0.AddHours(1)), (apps["new"].Installed!.Source, apps["new"].Installed!.Utc));
        Assert.Equal("msix", apps["new"].Source);
        Assert.Equal(InstallTimeSource.InstallDate, apps["old"].Installed!.Source); // facts are replaced by the latest scan
        Assert.Equal("2.1", apps["old"].Version);

        var runs = store.Runs();
        var bam = runs.Single(r => r.Source == "bam");
        Assert.Equal((T0.AddHours(-1), T0.AddMinutes(30), 2, "S-1"), (bam.FirstRunUtc, bam.LastRunUtc, bam.Runs, bam.User));
        var etw = runs.Single(r => r.Source == "etw");
        Assert.Equal((T0, T0.AddMinutes(55), 6), (etw.FirstRunUtc, etw.LastRunUtc, etw.Runs));

        var program = Assert.Single(store.Catalog());
        Assert.Equal((ProgramOrigin.Portable, 8), (program.Origin, program.Runs)); // "old" lost its folder with the second scan's facts

        Assert.Equal("x", store.GetMeta("y") ?? "x");
        store.SetMeta("y", "z");
        Assert.Equal("z", store.GetMeta("y"));
    }
}
