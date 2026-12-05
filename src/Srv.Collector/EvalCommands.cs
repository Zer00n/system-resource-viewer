using System.Reflection;
using Srv.Core.Pe;
using Srv.Engine;
using Srv.Mcp;
using Srv.Mcp.Eval;
using Srv.Storage.Fixtures;

namespace Srv.Collector;

/// <summary>
/// M6 commands on this PC: <c>fixture export</c> reads the real files (signatures, PE headers, Mark of
/// the Web) while exporting; <c>eval</c> and <c>capacity</c> only read databases.
/// </summary>
internal static class EvalCommands
{
    private static string Version =>
        typeof(EvalCommands).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "dev";

    /// <summary>The service's data folder when installed, else the default.</summary>
    public static string DefaultDataDir() =>
        (OperatingSystem.IsWindows() && WindowsServiceManager.Query() is { Installed: true, DataDir: { } serviceDir } ? serviceDir : null)
        ?? Options.DefaultDataDir();

    private static string SystemRoot =>
        OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : @"C:\Windows";

    public static Task<int> FixtureAsync(string[] args) =>
        EvalCli.FixtureAsync(args, DefaultDataDir(), Live, SystemRoot, "SystemResourceViewer " + Version, CancellationToken.None);

    public static Task<int> EvalAsync(string[] args) =>
        EvalCli.EvalAsync(args, dir => new McpContext(dir, inspector: OperatingSystem.IsWindows() ? new WindowsProgramInspector() : null), CancellationToken.None);

    public static int Capacity(string[] args) => EvalCli.Capacity(args, DefaultDataDir());

    private static FixtureRecorder.LiveFiles Live() => new(
        File.Exists,
        p =>
        {
            try
            {
                var i = new FileInfo(p);
                return i.Exists ? new FileStat(i.Length, i.CreationTimeUtc, i.LastWriteTimeUtc) : null;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                return null;
            }
        },
        p => OperatingSystem.IsWindows() ? PeReader.TryRead(p) : null,
        MarkOfTheWeb.TryRead,
        OperatingSystem.IsWindows() ? new WindowsProgramInspector() : null);
}
