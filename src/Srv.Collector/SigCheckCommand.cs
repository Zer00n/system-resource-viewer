using System.Diagnostics;
using System.Text.Json;
using Srv.Engine;

namespace Srv.Collector;

/// <summary>
/// <c>SystemResourceViewer sigcheck [--json] &lt;file|folder&gt;...</c>: the native signature check on files, or on the
/// .exe/.dll/.sys files directly in a folder. A diagnostic and a CI check (no files are changed).
/// </summary>
internal static class SigCheckCommand
{
    public const string Usage = "usage: SystemResourceViewer sigcheck [--json] <file|folder>...";

    private static readonly string[] Extensions = [".exe", ".dll", ".sys"];

    public static int Run(string[] args)
    {
        var json = args.Contains("--json");
        var targets = args.Where(a => a != "--json").ToList();
        if (targets.Count == 0)
        {
            Console.Error.WriteLine(Usage);
            return 2;
        }

        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("sigcheck only runs on Windows.");
            return 1;
        }

        var files = new List<string>();
        foreach (var t in targets)
        {
            if (Directory.Exists(t))
            {
                files.AddRange(Directory.EnumerateFiles(t)
                    .Where(f => Extensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))
                    .Order(StringComparer.OrdinalIgnoreCase));
            }
            else
            {
                files.Add(t);
            }
        }

        var watch = Stopwatch.StartNew();
        var rows = files.Select(f =>
        {
            var s = Authenticode.Verify(f);
            return new { path = f, status = s.Status, signer = s.Signer, thumbprint = s.Thumbprint, signedUtc = s.SignedUtc, certExpired = s.CertExpired, catalog = s.Catalog, code = s.Code.ToString("X8") };
        }).ToList();

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(rows));
        }
        else
        {
            foreach (var r in rows)
            {
                Console.WriteLine($"{r.status}\t{(r.catalog ? "catalog" : "embedded")}\t{r.signer}\t{r.thumbprint}\t{r.path}");
            }

            Console.Error.WriteLine($"{rows.Count} files in {watch.Elapsed.TotalSeconds:0.0} s: " +
                string.Join(", ", rows.GroupBy(r => r.status).OrderBy(g => g.Key).Select(g => $"{g.Key} {g.Count()}")));
        }

        return 0;
    }
}
