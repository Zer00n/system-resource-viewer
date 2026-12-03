using System.Runtime.InteropServices;

namespace Srv.Collector;

/// <summary>Maps kernel volume device names (HarddiskVolume3) to drive letters (C:).</summary>
/// <remarks>
/// Volumes without a drive letter (EFI, recovery) stay as \Device\HarddiskVolumeN in reports.
/// </remarks>
internal static unsafe partial class VolumeMap
{
    private const string DevicePrefix = @"\Device\";

    public static Dictionary<string, string> Read()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var buffer = new char[1024];
        for (var letter = 'A'; letter <= 'Z'; letter++)
        {
            var drive = letter + ":";
            uint n;
            fixed (char* p = buffer)
            {
                n = QueryDosDeviceW(drive, p, (uint)buffer.Length);
            }

            if (n == 0)
            {
                continue;
            }

            // The buffer holds one or more NUL-terminated strings; the first is the current target.
            var target = new string(buffer, 0, Array.IndexOf(buffer, '\0') is var end and >= 0 ? end : (int)n);
            if (target.StartsWith(DevicePrefix, StringComparison.OrdinalIgnoreCase))
            {
                map.TryAdd(target[DevicePrefix.Length..], drive);
            }
        }

        return map;
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint QueryDosDeviceW(string deviceName, char* targetPath, uint max);
}
