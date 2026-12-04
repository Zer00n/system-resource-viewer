using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Srv.Storage;
using Srv.Web;

namespace Srv.Collector;

/// <summary>
/// Signature and version info of program files. Version info comes from the file itself; signatures
/// come from PowerShell's Get-AuthenticodeSignature, one call per batch, because most Windows files are
/// signed through catalogs, which a plain embedded-signature check would report as unsigned.
/// </summary>
internal sealed class WindowsProgramInspector : IProgramInspector
{
    // Paths come in and results go out through UTF-8 files, so no console encoding is involved.
    private const string Script = """
        param([string] $In, [string] $Out)
        $paths = [IO.File]::ReadAllLines($In, [Text.Encoding]::UTF8) | Where-Object { $_ }
        $list = New-Object System.Collections.ArrayList
        foreach ($p in $paths) {
          try {
            $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            $n = ''
            if ($s.SignerCertificate) { $n = $s.SignerCertificate.Subject }
            [void]$list.Add([pscustomobject]@{ p = $p; s = [string]$s.Status; n = $n })
          } catch {
            [void]$list.Add([pscustomobject]@{ p = $p; s = 'Error'; n = '' + $_.Exception.Message })
          }
        }
        [IO.File]::WriteAllText($Out, (ConvertTo-Json -InputObject $list.ToArray() -Compress), (New-Object System.Text.UTF8Encoding $false))
        """;

    public async Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct)
    {
        var existing = paths.Where(p => SafeExists(p)).ToList();
        var signatures = existing.Count == 0 ? new Dictionary<string, (string, string?)>() : await SignaturesAsync(existing, ct);
        var result = new List<ProgramFacts>();
        foreach (var path in existing)
        {
            FileVersionInfo? v = null;
            try
            {
                v = FileVersionInfo.GetVersionInfo(path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
            }

            var (status, signer) = signatures.TryGetValue(path, out var sig) ? sig : (SignatureStatus.Unknown, null);
            result.Add(new ProgramFacts(
                path,
                status,
                signer,
                Clean(v?.CompanyName),
                Clean(v?.ProductName),
                Clean(v?.FileDescription),
                Clean(v?.ProductVersion ?? v?.FileVersion)));
        }

        return result;
    }

    private static bool SafeExists(string path)
    {
        try
        {
            return File.Exists(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    private static string? Clean(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private static async Task<Dictionary<string, (string Status, string? Signer)>> SignaturesAsync(IReadOnlyList<string> paths, CancellationToken ct)
    {
        var result = new Dictionary<string, (string, string?)>(StringComparer.OrdinalIgnoreCase);
        var dir = Path.Combine(Path.GetTempPath(), "srv-sig-" + Guid.NewGuid().ToString("N"));
        var script = Path.Combine(dir, "check.ps1");
        var input = Path.Combine(dir, "paths.txt");
        var output = Path.Combine(dir, "result.json");
        try
        {
            Directory.CreateDirectory(dir);
            await File.WriteAllTextAsync(script, Script, new UTF8Encoding(true), ct);
            await File.WriteAllLinesAsync(input, paths, new UTF8Encoding(false), ct);

            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };

            // Started from PowerShell 7, the inherited PSModulePath points Windows PowerShell at PowerShell 7's
            // modules, and Get-AuthenticodeSignature then fails to load. Let it use its own default.
            psi.Environment.Remove("PSModulePath");
            foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-In", input, "-Out", output })
            {
                psi.ArgumentList.Add(a);
            }

            using var p = Process.Start(psi);
            if (p is null)
            {
                return result;
            }

            _ = p.StandardOutput.ReadToEndAsync(ct);
            var stderr = p.StandardError.ReadToEndAsync(ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(120));
            try
            {
                await p.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                p.Kill(entireProcessTree: true);
                Console.Error.WriteLine("Signature check timed out.");
                return result;
            }

            if (!File.Exists(output))
            {
                var err = (await stderr).Trim();
                Console.Error.WriteLine($"Signature check wrote no result (exit {p.ExitCode}): {(err.Length > 500 ? err[..500] : err)}");
                return result;
            }

            var json = (await File.ReadAllTextAsync(output, ct)).Trim();
            if (json.Length == 0)
            {
                return result;
            }

            using var doc = JsonDocument.Parse(json);
            var reported = false;
            var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : [doc.RootElement];
            foreach (var e in items)
            {
                if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty("p", out var pp))
                {
                    continue;
                }

                var status = e.TryGetProperty("s", out var s) ? s.GetString() : null;
                var subject = e.TryGetProperty("n", out var n) ? n.GetString() : null;
                if (status == "Error")
                {
                    if (!reported)
                    {
                        Console.Error.WriteLine($"Signature check failed for {pp.GetString()}: {subject}");
                        reported = true;
                    }

                    subject = null;
                }

                result[pp.GetString() ?? string.Empty] = (Map(status), Signer(subject));
            }
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or JsonException or IOException or InvalidOperationException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Signature check failed: {e.Message}");
        }
        finally
        {
            try
            {
                Directory.Delete(dir, recursive: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
        }

        return result;
    }

    /// <summary>Get-AuthenticodeSignature's Status to <see cref="SignatureStatus"/>.</summary>
    public static string Map(string? status) => status switch
    {
        "Valid" => SignatureStatus.Valid,
        "NotSigned" => SignatureStatus.Unsigned,
        "HashMismatch" => SignatureStatus.Invalid,
        "NotTrusted" or "UnknownError" => SignatureStatus.Untrusted,
        _ => SignatureStatus.Unknown,
    };

    /// <summary>"CN=Microsoft Windows, O=Microsoft Corporation, ..." → "Microsoft Windows".</summary>
    public static string? Signer(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
        {
            return null;
        }

        foreach (var part in subject.Split(','))
        {
            var kv = part.Trim();
            if (kv.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return kv[3..].Trim('"', ' ');
            }
        }

        return subject.Trim();
    }
}
