using Srv.Core.Apps;
using Srv.Core.CommandLines;

namespace Srv.Core.Tests;

/// <summary>M3-4: parsing for the P1 persistence points.</summary>
public sealed class PersistenceP1Tests
{
    [Fact]
    public void Firewall_rule_fields()
    {
        var r = InventoryParsing.FirewallRule(@"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8080|LPort=8081|App=%ProgramFiles%\Acme\a.exe|Name=@{Acme}|Desc=x=y|");
        Assert.Equal(("Allow", "TRUE", "8080", @"%ProgramFiles%\Acme\a.exe", "x=y"), (r["Action"], r["Active"], r["LPort"], r["App"], r["Desc"]));
        Assert.False(r.ContainsKey("v2.31"));
    }

    [Theory]
    [InlineData(2, true)]
    [InlineData(4, true)]
    [InlineData(0, false)]
    [InlineData(1, false)]
    [InlineData(3, false)]
    [InlineData(null, false)]
    public void Appx_startup_state(int? state, bool enabled) => Assert.Equal(enabled, InventoryParsing.AppxStartupState(state).Enabled);

    [Fact]
    public void Path_entries()
    {
        Assert.Equal([@"%SystemRoot%\system32", @"C:\Tools", @"C:\Program Files\X"],
            InventoryParsing.PathEntries(@"%SystemRoot%\system32;;C:\Tools\; c:\tools ;""C:\Program Files\X"""));
        Assert.Empty(InventoryParsing.PathEntries(null));
    }

    [Fact]
    public void Folders_and_packages_are_not_programs()
    {
        var ctx = new ResolveContext(new Dictionary<string, string>(), _ => false);
        var dir = new InventoryItem(InventoryKind.PathDir, @"HKLM\PATH\C:\Tools", @"C:\Tools", @"C:\Tools", null, null, null) { Target = @"C:\Tools", Flags = "user_writable" };
        Assert.Same(dir, InventoryTargets.Annotate(dir, ctx));

        var appx = new InventoryItem(InventoryKind.AppxStartup, "k", "App (Task)", "App_8wekyb3d8bbwe", null, null, null) { Enabled = true };
        var fw = new InventoryItem(InventoryKind.Firewall, "{r}", "Rule", @"D:\Green\a.exe", null, null, null) { Target = @"D:\Green\a.exe", Enabled = true };
        var list = ProgramCatalog.Build([], new Dictionary<string, string?>(), [dir, appx, fw], []);
        Assert.Equal(@"D:\Green\a.exe", Assert.Single(list).Path);

        var (_, orphans) = AppClustering.Build(list, [], [dir, appx, fw], new Dictionary<string, FileIdentity>(), fileExists: _ => false);
        Assert.Equal("{r}", Assert.Single(orphans).Key);
    }

    [Fact]
    public void Every_kind_has_a_place()
    {
        Assert.Equal(InventoryKind.All.Count - 1, InventoryKind.Persistence.Count);
        Assert.All(InventoryKind.WithoutProgram, k => Assert.Contains(k, InventoryKind.Persistence));
        Assert.All(InventoryKind.Persistence, k => Assert.NotEqual(k, Srv.Web.LlmPrompt.KindName(k)));
    }
}
