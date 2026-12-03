using System.Runtime.InteropServices;

namespace Srv.Collector;

/// <summary>Time since the last keyboard or mouse input in the current session.</summary>
/// <remarks>
/// GetLastInputInfo only sees the caller's session. That is fine for this console prototype;
/// once the collector runs as a service (session 0) a small per-user helper will have to report it.
/// </remarks>
internal static partial class IdleDetector
{
    [StructLayout(LayoutKind.Sequential)]
    private struct LastInputInfo
    {
        public uint CbSize;
        public uint DwTime;
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetLastInputInfo(ref LastInputInfo info);

    public static TimeSpan? UserIdle()
    {
        var info = new LastInputInfo { CbSize = (uint)Marshal.SizeOf<LastInputInfo>() };
        if (!GetLastInputInfo(ref info))
        {
            return null;
        }

        // Both values are 32-bit tick counts; unsigned subtraction handles the 49.7-day wrap.
        var idleMs = unchecked((uint)Environment.TickCount - info.DwTime);
        return TimeSpan.FromMilliseconds(idleMs);
    }
}
