using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Srv.Storage;

namespace Srv.Engine;

/// <summary>
/// Signature, version info and hash of program files. Signatures are checked natively
/// (<see cref="Authenticode"/>: WinVerifyTrust, then the Windows catalog), so system files signed only
/// through catalogs read as signed and no PowerShell process is started.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsProgramInspector : IProgramInspector
{
    /// <summary>Files larger than this are not hashed (installers, game data); 128 MB.</summary>
    public const long MaxHashBytes = 128L * 1024 * 1024;

    public Task<IReadOnlyList<ProgramFacts>> InspectAsync(IReadOnlyList<string> paths, CancellationToken ct) =>
        Task.Run<IReadOnlyList<ProgramFacts>>(() => paths.Where(SafeExists).Select(p =>
        {
            ct.ThrowIfCancellationRequested();
            return Inspect(p);
        }).ToList(), ct);

    public static ProgramFacts Inspect(string path)
    {
        FileVersionInfo? v = null;
        try
        {
            v = FileVersionInfo.GetVersionInfo(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
        }

        var sig = Authenticode.Verify(path);
        return new ProgramFacts(
            path,
            sig.Status,
            sig.Signer,
            Clean(v?.CompanyName),
            Clean(v?.ProductName),
            Clean(v?.FileDescription),
            Clean(v?.ProductVersion ?? v?.FileVersion),
            new SignatureDetail(sig.Thumbprint, sig.SignedUtc, sig.CertExpired, sig.Catalog, Sha256(path), Clean(v?.OriginalFilename)));
    }

    public static string? Sha256(string path)
    {
        try
        {
            using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
            return s.Length > MaxHashBytes ? null : Convert.ToHexString(SHA256.HashData(s));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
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
}
