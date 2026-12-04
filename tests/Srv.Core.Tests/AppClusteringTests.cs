using Srv.Core.Apps;

namespace Srv.Core.Tests;

/// <summary>M3-3: programs grouped into applications, user-writable folders, orphans.</summary>
public sealed class AppClusteringTests
{
    [Theory]
    [InlineData(@"C:\Program Files\Acme\bin\a.exe", @"C:\Program Files\Acme")]
    [InlineData(@"C:\Program Files (x86)\Acme\a.exe", @"C:\Program Files (x86)\Acme")]
    [InlineData(@"C:\ProgramData\Acme\Updater\u.exe", @"C:\ProgramData\Acme")]
    [InlineData(@"C:\Users\a\AppData\Local\Programs\Tool\t.exe", @"C:\Users\a\AppData\Local\Programs\Tool")]
    [InlineData(@"C:\Users\a\AppData\Local\Microsoft\Teams\current\t.exe", @"C:\Users\a\AppData\Local\Microsoft\Teams")]
    [InlineData(@"C:\Users\a\AppData\Roaming\Zoom\bin\z.exe", @"C:\Users\a\AppData\Roaming\Zoom")]
    [InlineData(@"D:\Green\Agent\bin\agent.exe", @"D:\Green")]
    [InlineData(@"D:\agent.exe", @"D:")]
    [InlineData(@"C:\Users\a\Desktop\tools\x.exe", @"C:\Users\a\Desktop\tools")]
    public void Application_root(string path, string root) => Assert.Equal(root, AppClustering.Root(path));

    [Theory]
    [InlineData(@"C:\Program Files\Acme\a.exe", false)]
    [InlineData(@"C:\Program Files (x86)\Acme\a.exe", false)]
    [InlineData(@"C:\Windows\System32\a.exe", false)]
    [InlineData(@"C:\ProgramData\Acme\a.exe", true)]
    [InlineData(@"C:\Users\a\AppData\Roaming\x.exe", true)]
    [InlineData(@"D:\Green\a.exe", true)]
    public void User_writable(string path, bool writable) => Assert.Equal(writable, AppClustering.IsUserWritable(path));

    private static ProgramEntry P(string path, string origin, string? appKey = null, params PersistenceRef[] refs) =>
        new(path, origin, appKey, null, refs, [], null, null, 0);

    private static PersistenceRef Ref(string kind, string key) => new(kind, key, key, true);

    [Fact]
    public void Groups_programs_and_finds_orphans()
    {
        var apps = new[]
        {
            new AppEntry("acme", "Acme Suite", "3.0", "Acme Inc", "uninstall", @"C:\Program Files\Acme", new InstallTime(DateTime.UnixEpoch, InstallTimeSource.KeyWriteTime), DateTime.UnixEpoch, null),
            new AppEntry("lonely", "Lonely", null, null, "uninstall", null, null, DateTime.UnixEpoch, null),
        };
        var programs = new[]
        {
            P(@"C:\Program Files\Acme\acme.exe", ProgramOrigin.Installed, "acme", Ref("startup", "run-acme")),
            P(@"C:\ProgramData\AcmeUpdate\upd.exe", ProgramOrigin.Portable, null, Ref("service", "acmeupd")),
            P(@"D:\Green\agent.exe", ProgramOrigin.Portable, null, Ref("service", "green")),
            P(@"D:\Green\helper\h.exe", ProgramOrigin.Portable, null, Ref("task", @"\GreenTask")),
            P(@"C:\Windows\System32\svchost.exe", ProgramOrigin.System),
            P(@"C:\Users\a\Downloads\x.exe", ProgramOrigin.Unknown),
        };
        var ids = new Dictionary<string, FileIdentity>(StringComparer.OrdinalIgnoreCase)
        {
            [@"C:\Program Files\Acme\acme.exe"] = new("Acme Inc", "Acme Suite", "Acme Inc"),
            [@"C:\ProgramData\AcmeUpdate\upd.exe"] = new("ACME INC", "acme suite", null),
            [@"D:\Green\agent.exe"] = new("Green Ltd", "Green Agent", null),
        };
        var persistence = new[]
        {
            new InventoryItem(InventoryKind.Startup, "gone", "gone", @"C:\Old\gone.exe", null, null, null) { Target = @"C:\Old\gone.exe" },
            new InventoryItem(InventoryKind.Startup, "unres", "unres", "foo bar", null, null, null),
            new InventoryItem(InventoryKind.Driver, "Null", "Null", null, null, null, null),
            new InventoryItem(InventoryKind.Task, @"\Com", "Com", "COM {x}", null, null, null) { Flags = "com_handler,unresolved" },
            new InventoryItem(InventoryKind.Startup, "tmp", "tmp", "x", null, null, null) { Target = @"C:\Users\a\AppData\Local\Temp\x.exe" },
            new InventoryItem(InventoryKind.Service, "ok", "ok", "x", null, null, null) { Target = @"C:\Program Files\Acme\acme.exe" },
        };

        var (clusters, orphans) = AppClustering.Build(programs, apps, persistence, ids, fileExists: p => !p.StartsWith(@"C:\Old", StringComparison.Ordinal));

        var acme = clusters.Single(c => c.Id == "app:acme");
        Assert.Equal(2, acme.Programs.Count); // the updater joined by maker and product
        Assert.Equal(["run-acme", "acmeupd"], acme.Persistence.Select(r => r.Key));
        Assert.True(acme.UserWritable); // its updater lives in ProgramData
        Assert.Equal(InstallTimeSource.KeyWriteTime, acme.Installed!.Source);

        var green = clusters.Single(c => c.Root == @"D:\Green");
        Assert.Equal(("Green Agent", ProgramOrigin.Portable, true, 2), (green.Name, green.Origin, green.UserWritable, green.Persistence.Count));

        Assert.Equal(("Windows", false), (clusters.Single(c => c.Origin == ProgramOrigin.System).Name, clusters.Single(c => c.Origin == ProgramOrigin.System).UserWritable));
        Assert.Equal(ProgramOrigin.Unknown, clusters.Single(c => c.Root == @"C:\Users\a\Downloads").Origin);
        Assert.Empty(clusters.Single(c => c.Id == "app:lonely").Programs);
        Assert.Equal(ProgramOrigin.System, clusters[^1].Origin);

        Assert.Equal(
            [("gone", "missing"), ("unres", "unresolved"), ("tmp", "loose")],
            orphans.Select(o => (o.Key, o.Reason)));
    }
}
