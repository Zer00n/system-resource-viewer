using Microsoft.Data.Sqlite;
using Srv.Core.CommandLines;
using Srv.Storage;

namespace Srv.Core.Tests;

/// <summary>M3-1: persistence points, their real targets and state.db.</summary>
public sealed class PersistenceTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-persist-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static readonly Dictionary<string, string> Env = new(StringComparer.OrdinalIgnoreCase)
    {
        ["SystemRoot"] = @"C:\Windows",
        ["USERPROFILE"] = @"C:\Users\alice",
        ["APPDATA"] = @"C:\Users\alice\AppData\Roaming",
        ["ProgramFiles"] = @"C:\Program Files",
        ["PATH"] = @"%SystemRoot%\system32;%SystemRoot%",
    };

    private static readonly HashSet<string> Files = new(StringComparer.OrdinalIgnoreCase)
    {
        @"C:\Windows\System32\svchost.exe",
        @"C:\Windows\System32\rundll32.exe",
        @"C:\Windows\System32\wuaueng.dll",
        @"C:\Program Files\Acme\agent.exe",
        @"C:\Users\alice\AppData\Roaming\evil\x.dll",
    };

    private static ResolveContext Ctx() => new(Env, Files.Contains);

    [Theory]
    [InlineData(null, true)]
    [InlineData(new byte[0], true)]
    [InlineData(new byte[] { 2, 0, 0, 0 }, true)]
    [InlineData(new byte[] { 6, 0 }, true)]
    [InlineData(new byte[] { 3, 0, 0, 0 }, false)]
    [InlineData(new byte[] { 7 }, false)]
    public void Startup_approved_state(byte[]? value, bool enabled) => Assert.Equal(enabled, InventoryParsing.StartupApproved(value));

    [Fact]
    public void Task_detail_names_hidden_triggers_and_account()
    {
        const string xml = """
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers><LogonTrigger /><BootTrigger /><LogonTrigger /></Triggers>
              <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
              <Settings><Enabled>true</Enabled><Hidden>true</Hidden></Settings>
              <Actions><Exec><Command>C:\Program Files\Acme\agent.exe</Command></Exec></Actions>
            </Task>
            """;
        var t = InventoryParsing.Task(@"\SrvCi", xml, null)!;
        Assert.Equal("已启用 | 隐藏 | 触发：登录时、开机时 | 以 SYSTEM 最高权限 运行", t.Detail);
        Assert.Equal((true, "hidden"), (t.Enabled, t.Flags));
    }

    [Theory]
    [InlineData("LocalSystem", "SYSTEM")]
    [InlineData(@"NT AUTHORITY\LocalService", "LOCALSERVICE")]
    [InlineData("S-1-5-32-544", "Administrators")]
    [InlineData(@"CI\runner", @"CI\runner")]
    public void Accounts(string raw, string shown) => Assert.Equal(shown, InventoryParsing.Account(raw));

    [Theory]
    [InlineData("Shell", "explorer.exe", true)]
    [InlineData("Shell", @"C:\Windows\explorer.exe", true)]
    [InlineData("Shell", "explorer.exe, evil.exe", false)]
    [InlineData("Userinit", @"C:\Windows\system32\userinit.exe,", true)]
    [InlineData("Userinit", @"C:\Windows\system32\userinit.exe, C:\x\y.exe,", false)]
    [InlineData("Other", "explorer.exe", false)]
    public void Winlogon_defaults(string name, string value, bool isDefault) => Assert.Equal(isDefault, InventoryParsing.IsDefaultWinlogon(name, value));

    [Fact]
    public void Annotate_finds_the_real_target()
    {
        var run = new InventoryItem(InventoryKind.Startup, @"HKU\S-1-5-21-1\Run\x", "x", @"rundll32.exe %APPDATA%\evil\x.dll,Start", null, null, null);
        Assert.Equal(@"C:\Users\alice\AppData\Roaming\evil\x.dll", InventoryTargets.Annotate(run, Ctx()).Target);

        var svc = new InventoryItem(InventoryKind.Service, "wuauserv", "wuauserv", @"%SystemRoot%\System32\svchost.exe -k netsvcs → %SystemRoot%\System32\wuaueng.dll", null, null, null);
        Assert.Equal(@"C:\Windows\System32\wuaueng.dll", InventoryTargets.Annotate(svc, Ctx()).Target);

        var unquoted = new InventoryItem(InventoryKind.Service, "acme", "acme", @"C:\Program Files\Acme\agent.exe -k", null, null, null);
        var a = InventoryTargets.Annotate(unquoted, Ctx());
        Assert.Equal(@"C:\Program Files\Acme\agent.exe", a.Target);
        Assert.Contains(CommandFlag.UnquotedPath, a.Flags!.Split(','));

        var com = new InventoryItem(InventoryKind.Task, @"\T", "T", "COM {0F87369F-A4E5-4CFC-BD3E-73E6154572DD}", null, null, null) { Flags = "hidden" };
        Assert.Equal("hidden,com_handler,unresolved", InventoryTargets.Annotate(com, Ctx()).Flags);
        var resolved = InventoryTargets.Annotate(com with { Path = @"COM {0F87369F-A4E5-4CFC-BD3E-73E6154572DD} = %SystemRoot%\System32\wuaueng.dll" }, Ctx());
        Assert.Equal((@"C:\Windows\System32\wuaueng.dll", "hidden,com_handler"), (resolved.Target, resolved.Flags));

        var missing = new InventoryItem(InventoryKind.Startup, "k", "k", "nothere.exe /x", null, null, null);
        Assert.Contains("unresolved", InventoryTargets.Annotate(missing, Ctx()).Flags!.Split(','));

        var userinit = new InventoryItem(InventoryKind.Winlogon, @"HKLM\Winlogon\Userinit", "Userinit", @"C:\Windows\System32\svchost.exe, C:\x\y.exe,", null, null, null);
        Assert.Equal(@"C:\Windows\System32\svchost.exe", InventoryTargets.Annotate(userinit, Ctx()).Target);

        var excl = new InventoryItem(InventoryKind.DefenderExclusion, "Paths|C:\\Temp", @"C:\Temp", @"C:\Temp", null, null, null);
        Assert.Same(excl, InventoryTargets.Annotate(excl, Ctx()));
    }

    private static InventoryItem Run(string key, string path, bool enabled = true) =>
        new(InventoryKind.Startup, key, key, path, enabled ? null : "已禁用", null, null) { Enabled = enabled, Target = path, Flags = enabled ? null : "x" };

    private static InventorySnapshot Snap(DateTime t, params InventoryItem[] items) => new(t, items, [InventoryKind.Startup]);

    [Fact]
    public void State_keeps_removed_items_and_their_first_sighting()
    {
        var store = new InventoryStore(_dir);
        store.Record(Snap(T0, Run("a", @"C:\a.exe"), Run("b", @"C:\b.exe", enabled: false)));
        Assert.True(File.Exists(Path.Combine(_dir, InventoryStore.FileName)));

        var r = store.Record(Snap(T0.AddMinutes(15), Run("a", @"C:\a.exe")));
        Assert.Equal(InventoryDiff.Removed, Assert.Single(r.Changes).Change);

        var present = Assert.Single(store.Items(InventoryKind.Startup));
        Assert.Equal(("a", T0, T0.AddMinutes(15)), (present.Item.Key, present.FirstSeenUtc, present.LastSeenUtc));
        var gone = store.Items(includeRemoved: true).Single(i => i.Item.Key == "b");
        Assert.Equal((T0.AddMinutes(15), false, "x"), (gone.RemovedUtc, gone.Item.Enabled, gone.Item.Flags));

        // It comes back: present again, first seen unchanged.
        store.Record(Snap(T0.AddMinutes(30), Run("a", @"C:\a.exe"), Run("b", @"C:\b.exe")));
        var back = store.Items().Single(i => i.Item.Key == "b");
        Assert.Equal((T0, (DateTime?)null, true), (back.FirstSeenUtc, back.RemovedUtc, back.Item.Enabled));
        Assert.Equal(2, store.Kinds().Single().Count);
    }

    [Fact]
    public void Changes_carry_the_boot_session()
    {
        var store = new InventoryStore(_dir);
        store.Record(Snap(T0, Run("a", @"C:\a.exe")));
        store.Record(Snap(T0.AddMinutes(1), Run("a", @"C:\a.exe"), Run("c", @"C:\c.exe")));
        Assert.Matches(@"^boot:\d{4}-\d\d-\d\dT\d\d:\d\dZ$", InventoryStore.CurrentSession());

        SqliteConnection.ClearAllPools();
        using var c = new SqliteConnection("Data Source=" + Path.Combine(_dir, InventoryStore.FileName));
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT session FROM changes;";
        Assert.StartsWith("boot:", (string)cmd.ExecuteScalar()!);
    }

    [Fact]
    public void Old_inventory_is_backed_up_imported_and_rebaselined()
    {
        Directory.CreateDirectory(_dir);
        var old = Path.Combine(_dir, InventoryStore.OldFileName);
        using (var c = new SqliteConnection("Data Source=" + old + ";Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE kinds (kind TEXT PRIMARY KEY, first_scan_utc TEXT NOT NULL, last_scan_utc TEXT NOT NULL);
                CREATE TABLE items (kind TEXT NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, path TEXT, detail TEXT, publisher TEXT, date_utc TEXT, first_seen_utc TEXT NOT NULL, PRIMARY KEY (kind, key));
                CREATE TABLE changes (id INTEGER PRIMARY KEY, time_utc TEXT NOT NULL, change TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, path TEXT, detail TEXT, publisher TEXT, date_utc TEXT, old_path TEXT, old_detail TEXT);
                INSERT INTO kinds VALUES ('startup', '2026-11-01T00:00:00.0000000Z', '2026-12-01T00:00:00.0000000Z');
                INSERT INTO items VALUES ('startup', 'a', 'a', 'C:\a.exe', NULL, NULL, NULL, '2026-11-01T00:00:00.0000000Z');
                INSERT INTO changes (time_utc, change, kind, key, name) VALUES ('2026-11-20T00:00:00.0000000Z', 'added', 'startup', 'a', 'a');
                """;
            cmd.ExecuteNonQuery();
        }

        var store = new InventoryStore(_dir);
        // The new reader fills detail differently: the first scan after import must log nothing.
        var r = store.Record(Snap(T0, Run("a", @"C:\a.exe") with { Detail = "新格式" }, Run("z", @"C:\z.exe")));
        Assert.Empty(r.Changes);
        Assert.Contains(InventoryKind.Startup, r.BaselineKinds);

        Assert.Equal(new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc), store.Items().Single(i => i.Item.Key == "a").FirstSeenUtc);
        Assert.Single(store.Changes(new DateTime(2026, 11, 1), T0));
        Assert.Single(Directory.GetDirectories(_dir, "backup-*"));

        // After that, changes are logged again.
        Assert.Single(store.Record(Snap(T0.AddMinutes(15), Run("a", @"C:\a.exe") with { Detail = "新格式" })).Changes);
    }

    [Fact]
    public void Reading_a_missing_state_creates_nothing()
    {
        var store = new InventoryStore(_dir);
        Assert.Empty(store.Items());
        Assert.False(File.Exists(Path.Combine(_dir, InventoryStore.FileName)));
    }
}
