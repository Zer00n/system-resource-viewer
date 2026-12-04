using Microsoft.Data.Sqlite;
using Srv.Core.Scoring;
using Srv.Storage;
using Srv.Web;

namespace Srv.Core.Tests;

public class SuspectServiceTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-sus-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(_dir, true);
        }
        catch (IOException)
        {
        }
    }

    private sealed class Inspector(Func<string, ProgramFacts> facts) : IProgramInspector
    {
        public int Calls { get; private set; }

        public Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult<IReadOnlyList<ProgramFacts>>(paths.Select(facts).ToList());
        }
    }

    [Fact]
    public async Task Scores_new_and_old_persistence_with_file_facts_and_whitelist()
    {
        var inventory = new InventoryStore(_dir);
        string[] kinds = [InventoryKind.Startup, InventoryKind.Service, InventoryKind.DefenderExclusion];
        var exclusion = new InventoryItem(InventoryKind.DefenderExclusion, @"Paths\C:\Dev", @"C:\Dev", null, null, null, null);
        inventory.Record(new InventorySnapshot(T0, [exclusion], kinds));
        var masq = @"C:\Users\Public\svchost.exe";
        var run = new InventoryItem(InventoryKind.Startup, @"HKU\S-1\Run\x", "x", masq, null, null, null) { Target = masq, Enabled = true };
        var svc = new InventoryItem(InventoryKind.Service, "NewSvc", "NewSvc", @"C:\Program Files\A B\s.exe", null, null, null) { Target = @"C:\Program Files\A B\s.exe", Flags = "unquoted_path" };
        inventory.Record(new InventorySnapshot(T0.AddHours(1), [exclusion, run, svc], kinds));

        var programs = new ProgramStore(_dir, () => T0);
        var inspector = new Inspector(p => new ProgramFacts(p, p == masq ? SignatureStatus.Unsigned : SignatureStatus.Valid, p == masq ? null : "Acme",
            p == masq ? "Microsoft Corporation" : "Acme", null, null, null, new SignatureDetail(p == masq ? null : "AA", null, false, false, p == masq ? "BEEF" : "CAFE", null)));
        var service = new SuspectService(inventory, programs, inspector, _ => null, @"C:\Windows", p => p != @"C:\Gone\x.exe", () => T0.AddHours(2));

        var report = await service.RunAsync(CancellationToken.None);
        var s = report.Suspects.Single(x => x.Path == masq);
        Assert.Contains(s.Hits, h => h.Rule == SuspectRules.MasqSysprocPath);
        Assert.Contains(s.Hits, h => h.Rule == SuspectRules.SigVendorClaimUnsigned);
        Assert.Contains(s.Hits, h => h.Rule == SuspectRules.LocPersistUserWritable);
        Assert.Equal(SuspectLevel.High, s.Level);
        var newSvc = report.Suspects.Single(x => x.Path == @"C:\Program Files\A B\s.exe");
        Assert.Equal([SuspectRules.PathUnquotedService, SuspectRules.SvcNew], newSvc.Hits.Select(h => h.Rule).Order().ToArray());
        Assert.Equal(30, report.Suspects.Single(x => x.Subject == "persistence").Score);

        programs.AddWhitelist("sha256", "beef".PadLeft(64, '0').Replace("0000beef", "0000BEEF"), "test");
        Assert.Throws<ArgumentException>(() => programs.AddWhitelist("name", "svchost.exe", null));
        Assert.Throws<ArgumentException>(() => programs.AddWhitelist("thumbprint", "xyz", null));
        programs.RemoveWhitelist("sha256", programs.Whitelist().Single().Value);
        Assert.Empty(programs.Whitelist());

        var calls = inspector.Calls;
        await service.RunAsync(CancellationToken.None);
        Assert.Equal(calls, inspector.Calls);
    }
}
