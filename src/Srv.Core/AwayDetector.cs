namespace Srv.Core;

/// <summary>The minimum a window needs to say about itself for away detection.</summary>
public readonly record struct WindowIdle(DateTime StartUtc, DateTime EndUtc, double? UserIdleSeconds);

/// <summary>A stretch of time the user was not at the computer.</summary>
public readonly record struct AwayPeriod(DateTime StartUtc, DateTime EndUtc)
{
    public TimeSpan Duration => EndUtc - StartUtc;
}

/// <summary>
/// Finds away periods in a sequence of windows: runs of windows whose user-idle time is at least
/// the threshold. The period starts when the user's last input happened (window end minus idle
/// time), not when the threshold was crossed, so the first minutes away are included.
/// </summary>
public static class AwayDetector
{
    /// <param name="windows">Windows in any order.</param>
    /// <param name="threshold">Idle time that counts as away, e.g. 5 minutes.</param>
    /// <param name="maxGap">A gap between windows longer than this (collector stopped) ends a period.</param>
    public static IReadOnlyList<AwayPeriod> Find(IEnumerable<WindowIdle> windows, TimeSpan threshold, TimeSpan maxGap)
    {
        var result = new List<AwayPeriod>();
        DateTime? start = null;
        DateTime end = default;
        DateTime? previousEnd = null;

        foreach (var w in windows.OrderBy(w => w.StartUtc))
        {
            var gap = previousEnd is { } pe && w.StartUtc - pe > maxGap;
            if (gap && start is not null)
            {
                result.Add(new AwayPeriod(start.Value, end));
                start = null;
            }

            var idle = w.UserIdleSeconds is { } s ? TimeSpan.FromSeconds(s) : (TimeSpan?)null;
            if (idle is { } i && i >= threshold)
            {
                if (start is null)
                {
                    start = w.EndUtc - i;
                }

                end = w.EndUtc;
            }
            else if (start is not null)
            {
                result.Add(new AwayPeriod(start.Value, end));
                start = null;
            }

            previousEnd = w.EndUtc;
        }

        if (start is not null)
        {
            result.Add(new AwayPeriod(start.Value, end));
        }

        return result;
    }
}
