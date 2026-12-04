namespace Srv.Core;

/// <summary>
/// Where files go inside the data folder. The collector writes the daily databases at the top. The
/// page's own files (token, settings, the inventory and program databases) go there too, unless a
/// <see cref="UserFolder"/> subfolder exists: installing the service creates it, moves those files
/// into it and leaves the top read-only for the user, so only the service can change what it
/// recorded.
/// </summary>
public static class DataLayout
{
    public const string UserFolder = "user";

    /// <summary>The page's files, each with its SQLite side files where it has them.</summary>
    public static readonly IReadOnlyList<string> UserFiles =
    [
        "web-token.txt",
        "settings.json",
        "llm.json",
        "inventory.db", "inventory.db-wal", "inventory.db-shm", "inventory.db-journal",
        "programs.db", "programs.db-wal", "programs.db-shm", "programs.db-journal",
    ];

    /// <summary>The folder for the page's own files under <paramref name="dataDir"/>.</summary>
    public static string UserDir(string dataDir)
    {
        var sub = Path.Combine(dataDir, UserFolder);
        return Directory.Exists(sub) ? sub : dataDir;
    }
}
