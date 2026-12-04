using Microsoft.Data.Sqlite;
using Srv.Storage;
using Srv.Web;

namespace Srv.Core.Tests;

public class SignatureDetailTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 4, 8, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-sig-" + Guid.NewGuid().ToString("N"));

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

    [Fact]
    public void Detail_round_trips_and_is_null_before_inspection()
    {
        var store = new ProgramStore(_dir, () => T0);
        store.Observe([new SeenProgram(@"C:\a.exe", "a.exe", T0, T0), new SeenProgram(@"C:\b.exe", "b.exe", T0, T0)], T0);
        Assert.Null(store.Get([@"C:\b.exe"]).Values.Single().Detail);

        var detail = new SignatureDetail("ABCDEF", T0.AddYears(-1), true, true, "00FF", "orig.exe");
        store.SaveFacts([new ProgramFacts(@"C:\a.exe", SignatureStatus.Expired, "Acme", null, null, null, null, detail)]);
        var a = store.Get([@"C:\a.exe"]).Values.Single();
        Assert.Equal(SignatureStatus.Expired, a.Signature);
        Assert.Equal(detail, a.Detail);
    }

    [Fact]
    public void Old_database_gets_the_new_columns()
    {
        Directory.CreateDirectory(_dir);
        using (var c = new SqliteConnection($"Data Source={Path.Combine(_dir, ProgramStore.FileName)};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE programs (path TEXT PRIMARY KEY COLLATE NOCASE, name TEXT NOT NULL, first_seen_utc TEXT NOT NULL,
                    last_seen_utc TEXT NOT NULL, baseline INTEGER NOT NULL DEFAULT 0, alerted INTEGER NOT NULL DEFAULT 0,
                    inspected_utc TEXT, signature TEXT, signer TEXT, company TEXT, product TEXT, description TEXT, version TEXT,
                    mark TEXT, note TEXT, mark_utc TEXT);
                INSERT INTO programs (path, name, first_seen_utc, last_seen_utc, signature) VALUES ('C:\old.exe', 'old.exe', '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z', 'valid');
                """;
            cmd.ExecuteNonQuery();
        }

        var store = new ProgramStore(_dir, () => T0);
        var old = store.Get([@"C:\old.exe"]).Values.Single();
        Assert.Equal((SignatureStatus.Valid, (SignatureDetail?)null), (old.Signature, old.Detail));
        store.SaveFacts([new ProgramFacts(@"C:\old.exe", SignatureStatus.Valid, "M", null, null, null, null, new SignatureDetail("11", null, false, false, "22", null))]);
        Assert.Equal("11", store.Get([@"C:\old.exe"]).Values.Single().Detail?.Thumbprint);
    }

    [Theory]
    [InlineData(SignatureStatus.Revoked, "签名证书已被吊销（Acme）")]
    [InlineData(SignatureStatus.Expired, "签名证书已过期（Acme）")]
    public void New_statuses_have_words(string status, string text) =>
        Assert.Equal(text, ProgramProfiler.SignatureText(status, "Acme"));
}
