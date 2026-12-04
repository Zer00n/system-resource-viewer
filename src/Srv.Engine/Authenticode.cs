using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using Srv.Storage;

namespace Srv.Engine;

/// <summary>What verifying one file's signature found (task book §6.2).</summary>
/// <param name="Status">One of <see cref="SignatureStatus"/>.</param>
/// <param name="Thumbprint">SHA-1 thumbprint of the signing certificate.</param>
/// <param name="SignedUtc">Time of the countersignature (timestamp), when the signature has one.</param>
/// <param name="CertExpired">The signing certificate's validity has ended (harmless when timestamped).</param>
/// <param name="Catalog">Signed through a Windows catalog rather than inside the file.</param>
internal sealed record SignatureInfo(string Status, string? Signer, string? Thumbprint, DateTime? SignedUtc, bool? CertExpired, bool Catalog, int Code = 0);

/// <summary>
/// Native Authenticode check: WinVerifyTrust on the file's own signature, and when it has none, on the
/// Windows catalog that lists its hash (CryptCATAdmin*). Without the catalog step most Windows system
/// files would read as unsigned. Revocation uses only cached lists, so no network is touched.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class Authenticode
{
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdRevokeWholeChain = 1;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x1000;

    private const int TrustENoSignature = unchecked((int)0x800B0100);
    private const int TrustESubjectFormUnknown = unchecked((int)0x800B0003);
    private const int TrustEProviderUnknown = unchecked((int)0x800B0001);
    private const int TrustEBadDigest = unchecked((int)0x80096010);
    private const int CertERevoked = unchecked((int)0x800B010C);
    private const int CertEExpired = unchecked((int)0x800B0101);
    private const int CryptENoRevocationCheck = unchecked((int)0x80092012);
    private const int CryptERevocationOffline = unchecked((int)0x80092013);
    private const int CertERevocationFailure = unchecked((int)0x800B010E);

    private static Guid _genericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static SignatureInfo Verify(string path)
    {
        try
        {
            using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var embedded = VerifyEmbedded(path, file);
            if (embedded.Code is TrustENoSignature or TrustESubjectFormUnknown or TrustEProviderUnknown)
            {
                return VerifyCatalog(path, file) ?? new SignatureInfo(SignatureStatus.Unsigned, null, null, null, null, false);
            }

            return embedded.Info;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new SignatureInfo(SignatureStatus.Unknown, null, null, null, null, false);
        }
    }

    /// <summary>WinVerifyTrust result to a status; revocation that could not be checked offline counts as valid.</summary>
    public static string Map(int code) => code switch
    {
        0 or CryptENoRevocationCheck or CryptERevocationOffline or CertERevocationFailure => SignatureStatus.Valid,
        TrustENoSignature or TrustESubjectFormUnknown or TrustEProviderUnknown => SignatureStatus.Unsigned,
        TrustEBadDigest => SignatureStatus.Invalid,
        CertERevoked => SignatureStatus.Revoked,
        CertEExpired => SignatureStatus.Expired,
        _ => SignatureStatus.Untrusted,
    };

    private static (int Code, SignatureInfo Info) VerifyEmbedded(string path, SafeFileHandle file)
    {
        var pathPtr = Marshal.StringToHGlobalUni(path);
        var info = new WinTrustFileInfo
        {
            CbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            PcwszFilePath = pathPtr,
            HFile = file.DangerousGetHandle(),
        };
        var infoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(info, infoPtr, false);
            return Run(WtdChoiceFile, infoPtr, catalog: false);
        }
        finally
        {
            Marshal.FreeHGlobal(infoPtr);
            Marshal.FreeHGlobal(pathPtr);
        }
    }

    private static SignatureInfo? VerifyCatalog(string path, SafeFileHandle file)
    {
        // SHA-256 catalogs first (current Windows), then SHA-1 (older catalogs and drivers).
        foreach (var algorithm in new[] { "SHA256", null })
        {
            if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0))
            {
                continue;
            }

            try
            {
                uint size = 0;
                CryptCATAdminCalcHashFromFileHandle2(admin, file.DangerousGetHandle(), ref size, null, 0);
                if (size == 0 || size > 256)
                {
                    continue;
                }

                var hash = new byte[size];
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, file.DangerousGetHandle(), ref size, hash, 0))
                {
                    continue;
                }

                var catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
                if (catInfo == IntPtr.Zero)
                {
                    continue;
                }

                try
                {
                    var ci = new CatalogInfo { CbStruct = (uint)Marshal.SizeOf<CatalogInfo>() };
                    if (!CryptCATCatalogInfoFromContext(catInfo, ref ci, 0))
                    {
                        continue;
                    }

                    var tag = Marshal.StringToHGlobalUni(Convert.ToHexString(hash));
                    var catPath = Marshal.StringToHGlobalUni(ci.WszCatalogFile);
                    var member = Marshal.StringToHGlobalUni(path);
                    var hashPtr = Marshal.AllocHGlobal(hash.Length);
                    var wci = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustCatalogInfo>());
                    try
                    {
                        Marshal.Copy(hash, 0, hashPtr, hash.Length);
                        Marshal.StructureToPtr(new WinTrustCatalogInfo
                        {
                            CbStruct = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
                            PcwszCatalogFilePath = catPath,
                            PcwszMemberTag = tag,
                            PcwszMemberFilePath = member,
                            HMemberFile = file.DangerousGetHandle(),
                            PbCalculatedFileHash = hashPtr,
                            CbCalculatedFileHash = (uint)hash.Length,
                            HCatAdmin = admin,
                        }, wci, false);
                        return Run(WtdChoiceCatalog, wci, catalog: true).Info;
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(wci);
                        Marshal.FreeHGlobal(hashPtr);
                        Marshal.FreeHGlobal(member);
                        Marshal.FreeHGlobal(catPath);
                        Marshal.FreeHGlobal(tag);
                    }
                }
                finally
                {
                    CryptCATAdminReleaseCatalogContext(admin, catInfo, 0);
                }
            }
            finally
            {
                CryptCATAdminReleaseContext(admin, 0);
            }
        }

        return null;
    }

    private static (int Code, SignatureInfo Info) Run(uint choice, IntPtr union, bool catalog)
    {
        var code = Verify(choice, union, WtdRevokeWholeChain, WtdCacheOnlyUrlRetrieval, out var details);
        if (code is CryptENoRevocationCheck or CryptERevocationOffline or CertERevocationFailure)
        {
            // No cached revocation list: check the rest without it.
            code = Verify(choice, union, WtdRevokeNone, WtdCacheOnlyUrlRetrieval, out details);
        }

        if (Map(code) == SignatureStatus.Untrusted)
        {
            // Usually an intermediate certificate that is not on this PC yet: let Windows fetch it from
            // the address in the certificate, as it does when it runs the file (revocation still off).
            var again = Verify(choice, union, WtdRevokeNone, 0, out var more);
            if (Map(again) != SignatureStatus.Untrusted)
            {
                (code, details) = (again, more);
            }
        }

        var status = Map(code);
        return (code, new SignatureInfo(status, details.Signer, details.Thumbprint, details.SignedUtc, details.Expired, catalog, code));
    }

    private static int Verify(uint choice, IntPtr union, uint revocation, uint provFlags, out (string? Signer, string? Thumbprint, DateTime? SignedUtc, bool? Expired) details)
    {
        details = default;
        var data = new WinTrustData
        {
            CbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
            DwUIChoice = WtdUiNone,
            FdwRevocationChecks = revocation,
            DwUnionChoice = choice,
            PUnion = union,
            DwStateAction = WtdStateActionVerify,
            DwProvFlags = provFlags,
        };
        var code = WinVerifyTrust(new IntPtr(-1), ref _genericVerifyV2, ref data);
        try
        {
            details = Signer(data.HWVTStateData);
        }
        finally
        {
            data.DwStateAction = WtdStateActionClose;
            WinVerifyTrust(new IntPtr(-1), ref _genericVerifyV2, ref data);
        }

        return code;
    }

    private static (string? Signer, string? Thumbprint, DateTime? SignedUtc, bool? Expired) Signer(IntPtr state)
    {
        if (state == IntPtr.Zero)
        {
            return default;
        }

        var prov = WTHelperProvDataFromStateData(state);
        var sgnrPtr = prov == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if (sgnrPtr == IntPtr.Zero)
        {
            return default;
        }

        var sgnr = Marshal.PtrToStructure<CryptProviderSgnr>(sgnrPtr);
        if (sgnr.CsCertChain == 0 || sgnr.PasCertChain == IntPtr.Zero)
        {
            return default;
        }

        // CRYPT_PROVIDER_CERT starts with a DWORD size, then the certificate context pointer.
        var certContext = Marshal.ReadIntPtr(sgnr.PasCertChain, IntPtr.Size);
        if (certContext == IntPtr.Zero)
        {
            return default;
        }

        using var cert = new X509Certificate2(certContext);
        var ft = ((long)sgnr.SftVerifyAsOf.dwHighDateTime << 32) | (uint)sgnr.SftVerifyAsOf.dwLowDateTime;
        DateTime? signed = sgnr.CsCounterSigners > 0 && ft > 0 ? DateTime.FromFileTimeUtc(ft) : null;
        return (cert.GetNameInfo(X509NameType.SimpleName, false), cert.Thumbprint, signed, cert.NotAfter.ToUniversalTime() < DateTime.UtcNow);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint CbStruct;
        public IntPtr PcwszFilePath;
        public IntPtr HFile;
        public IntPtr PgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustCatalogInfo
    {
        public uint CbStruct;
        public uint DwCatalogVersion;
        public IntPtr PcwszCatalogFilePath;
        public IntPtr PcwszMemberTag;
        public IntPtr PcwszMemberFilePath;
        public IntPtr HMemberFile;
        public IntPtr PbCalculatedFileHash;
        public uint CbCalculatedFileHash;
        public IntPtr PcCatalogContext;
        public IntPtr HCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint CbStruct;
        public IntPtr PPolicyCallbackData;
        public IntPtr PSIPClientData;
        public uint DwUIChoice;
        public uint FdwRevocationChecks;
        public uint DwUnionChoice;
        public IntPtr PUnion;
        public uint DwStateAction;
        public IntPtr HWVTStateData;
        public IntPtr PwszURLReference;
        public uint DwProvFlags;
        public uint DwUIContext;
        public IntPtr PSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint CbStruct;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string WszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptProviderSgnr
    {
        public uint CbStruct;
        public FILETIME SftVerifyAsOf;
        public uint CsCertChain;
        public IntPtr PasCertChain;
        public uint DwSignerType;
        public IntPtr PsSigner;
        public uint DwError;
        public uint CsCounterSigners;
        public IntPtr PasCounterSigners;
        public IntPtr PChainContext;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WinTrustData data);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provData, uint idxSigner, [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint idxCounterSigner);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr catAdmin, IntPtr subsystem, string? hashAlgorithm, IntPtr strongHashPolicy, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr catAdmin, IntPtr file, ref uint hashSize, byte[]? hash, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr catAdmin, byte[] hash, uint hashSize, uint flags, IntPtr prevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr catInfo, ref CatalogInfo info, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr catAdmin, IntPtr catInfo, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr catAdmin, uint flags);
}
