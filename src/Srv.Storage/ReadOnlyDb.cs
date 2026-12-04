using Microsoft.Data.Sqlite;

namespace Srv.Storage;

/// <summary>
/// Opens a database for reading only: the file is opened read-only and the connection refuses any
/// statement that would change it (<c>PRAGMA query_only</c>). Used by the page in service mode and by
/// the MCP server, which must never write (task book §3.1).
/// </summary>
public static class ReadOnlyDb
{
    public static SqliteConnection Open(string path)
    {
        var c = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        }.ToString());
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "PRAGMA query_only = ON;";
        cmd.ExecuteNonQuery();
        return c;
    }
}
