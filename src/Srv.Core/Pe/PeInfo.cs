namespace Srv.Core.Pe;

/// <summary>One section of a PE file.</summary>
/// <param name="Entropy">Shannon entropy of the section's raw bytes, 0-8 bits per byte. Packed or encrypted code is usually above 7.2.</param>
public sealed record PeSection(string Name, uint VirtualSize, uint RawSize, double Entropy, bool Executable, bool Writable);

/// <summary>The version resource (what the file says about itself). Every value comes from the file and is untrusted.</summary>
public sealed record PeVersionInfo(
    string? CompanyName,
    string? FileDescription,
    string? FileVersion,
    string? InternalName,
    string? LegalCopyright,
    string? OriginalFilename,
    string? ProductName,
    string? ProductVersion);

/// <summary>Facts read from a PE file's headers. Parsing never runs code from the file.</summary>
/// <param name="Machine">"x86", "x64", "arm64", "arm" or the hex machine id.</param>
/// <param name="IsDll">IMAGE_FILE_DLL is set.</param>
/// <param name="IsNative">Subsystem 1 (native): drivers and a few boot-time programs.</param>
/// <param name="Subsystem">IMAGE_SUBSYSTEM_* value (2 GUI, 3 console, 1 native).</param>
/// <param name="IsDotNet">Has a CLR header.</param>
/// <param name="RawTimestamp">COFF TimeDateStamp as stored.</param>
/// <param name="Reproducible">
/// The debug directory has a REPRO entry: the timestamp is a hash of the content, not a time, and
/// must not be judged as a compile time.
/// </param>
/// <param name="CompileTimeUtc">The timestamp as a time, or null when <paramref name="Reproducible"/> or zero.</param>
/// <param name="EntryPointSection">Name of the section holding the entry point, or null when outside every section.</param>
/// <param name="ImportedDlls">DLL names from the import table (at most 256).</param>
/// <param name="ImportedFunctions">Number of functions imported by name or ordinal.</param>
/// <param name="HasEmbeddedSignature">The security directory holds an Authenticode blob (not checked here).</param>
/// <param name="OverlayBytes">Bytes after the last section, not counting a signature at the end.</param>
/// <param name="PdbPath">CodeView PDB path written by the linker, untrusted.</param>
/// <param name="Problems">Structural oddities found while reading (truncated sections, bad offsets).</param>
public sealed record PeInfo(
    string Machine,
    bool Is64Bit,
    bool IsDll,
    bool IsNative,
    ushort Subsystem,
    bool IsDotNet,
    uint RawTimestamp,
    bool Reproducible,
    DateTime? CompileTimeUtc,
    uint EntryPointRva,
    string? EntryPointSection,
    IReadOnlyList<PeSection> Sections,
    IReadOnlyList<string> ImportedDlls,
    int ImportedFunctions,
    bool HasEmbeddedSignature,
    long OverlayBytes,
    string? PdbPath,
    PeVersionInfo? Version,
    IReadOnlyList<string> Problems)
{
    /// <summary>Highest section entropy, 0 when there are no sections with data.</summary>
    public double MaxEntropy => Sections.Count == 0 ? 0 : Sections.Max(s => s.Entropy);
}
