namespace Srv.Core;

/// <summary>
/// Identifies one process run: process IDs are reused, (PID, start time) is not. Stored as a
/// positive 64-bit number so it fits an SQLite integer and sorts and joins cheaply.
/// </summary>
public static class ProcessKey
{
    /// <summary>The key of the process <paramref name="pid"/> started at <paramref name="startUtc"/> (rounded to 100 ns ticks).</summary>
    public static long Of(int pid, DateTime startUtc)
    {
        var ticks = (ulong)startUtc.ToUniversalTime().Ticks;
        var x = ticks ^ ((ulong)(uint)pid * 0x9E3779B97F4A7C15UL);
        return (long)(Mix(x) & long.MaxValue);
    }

    /// <summary>SplitMix64 finalizer: spreads nearby inputs over the whole range.</summary>
    private static ulong Mix(ulong z)
    {
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }
}
