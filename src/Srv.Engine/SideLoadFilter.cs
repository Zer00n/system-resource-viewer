using System.Collections.Concurrent;

namespace Srv.Engine;

/// <summary>
/// Picks side-load candidates out of the DLL load stream: a DLL outside the Windows folder, in the
/// same folder as the program that loads it, with the file name of a DLL in System32. Each program
/// and DLL pair is passed on once.
/// </summary>
internal sealed class SideLoadFilter
{
    private readonly string _windows;
    private readonly HashSet<string> _systemDlls;
    private readonly ConcurrentDictionary<string, byte> _seen = new(StringComparer.OrdinalIgnoreCase);

    private readonly IReadOnlyDictionary<string, string> _volumes;

    public SideLoadFilter(string windowsDir, IEnumerable<string>? systemDllNames = null, IReadOnlyDictionary<string, string>? volumes = null)
    {
        _volumes = volumes ?? new Dictionary<string, string>();
        _windows = windowsDir.TrimEnd('\\') + "\\";
        _systemDlls = new HashSet<string>(systemDllNames ?? ReadSystemDlls(windowsDir), StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>The program path when this load is a new candidate, otherwise null.</summary>
    public string? Candidate(string? dll, string? image) => Check(Srv.Core.Processes.ProcessTracker.ToDosPath(dll, _volumes) ?? dll, image);

    /// <summary>The DLL path as a drive path (the kernel may report \Device\HarddiskVolumeN\...).</summary>
    public string Dos(string dll) => Srv.Core.Processes.ProcessTracker.ToDosPath(dll, _volumes) ?? dll;

    private string? Check(string? dll, string? image)
    {
        if (string.IsNullOrEmpty(dll) || string.IsNullOrEmpty(image) || dll.StartsWith(_windows, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var cut = dll.LastIndexOf('\\');
        var imageCut = image.LastIndexOf('\\');
        if (cut <= 0 || imageCut <= 0 || cut != imageCut || string.Compare(dll, 0, image, 0, cut, StringComparison.OrdinalIgnoreCase) != 0)
        {
            return null;
        }

        if (!_systemDlls.Contains(dll[(cut + 1)..]) || _seen.Count > 100_000 || !_seen.TryAdd(image + "|" + dll, 0))
        {
            return null;
        }

        return image;
    }

    private static IEnumerable<string> ReadSystemDlls(string windowsDir)
    {
        try
        {
            return Directory.EnumerateFiles(Path.Combine(windowsDir, "System32"), "*.dll").Select(Path.GetFileName).OfType<string>().ToList();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }
}
