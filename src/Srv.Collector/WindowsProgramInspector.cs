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
    private const string Script = """
        $ErrorActionPreference = 'SilentlyContinue'
        [Console]::InputEncoding = [Text.Encoding]::UTF8
        [Console]::OutputEncoding = [Text.Encoding]::UTF8
        $paths = [Console]::In.ReadToEnd() -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }
        $out = foreach ($p in $paths) {
          $s = Get-AuthenticodeSignature -LiteralPath $p
          if ($s) {
            [pscustomobject]@{ p = $p; s = "$($s.Status)"; n = $(if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' }) }
          }
        }
        ConvertTo-Json -InputObject @($out) -Compress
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
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardInputEncoding = new UTF8Encoding(false),
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(Script)) })
        {
            psi.ArgumentList.Add(a);
        }

        try
        {
            using var p = Process.Start(psi);
            if (p is null)
            {
                return result;
            }

            await p.StandardInput.WriteAsync(string.Join("\n", paths));
            p.StandardInput.Close();
            var stdout = p.StandardOutput.ReadToEndAsync(ct);
            _ = p.StandardError.ReadToEndAsync(ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(120));
            try
            {
                await p.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                p.Kill(entireProcessTree: true);
                return result;
            }

            var json = (await stdout).Trim();
            if (json.Length == 0)
            {
                return result;
            }

            using var doc = JsonDocument.Parse(json);
            var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : [doc.RootElement];
            foreach (var e in items)
            {
                if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty("p", out var pp))
                {
                    continue;
                }

                var status = e.TryGetProperty("s", out var s) ? s.GetString() : null;
                var subject = e.TryGetProperty("n", out var n) ? n.GetString() : null;
                result[pp.GetString() ?? string.Empty] = (Map(status), Signer(subject));
            }
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or JsonException or IOException or InvalidOperationException)
        {
            Console.Error.WriteLine($"Signature check failed: {e.Message}");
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
