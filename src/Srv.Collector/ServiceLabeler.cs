using System.Management;
using Srv.Core;

namespace Srv.Collector;

/// <summary>
/// Labels a process with the Windows services it hosts, so "svchost.exe (pid 1234)" becomes
/// "svchost.exe [wuauserv]". The service table is re-read at most every <c>refresh</c>.
/// </summary>
internal sealed class ServiceLabeler(TimeSpan refresh) : IProcessLabeler
{
    private const int MaxNamesShown = 3;

    private Dictionary<int, string> _labels = new();
    private DateTime _loadedUtc = DateTime.MinValue;

    public string? Label(int processId, string processName)
    {
        if (DateTime.UtcNow - _loadedUtc > refresh)
        {
            Reload();
        }

        return _labels.GetValueOrDefault(processId);
    }

    private void Reload()
    {
        _loadedUtc = DateTime.UtcNow;
        var byPid = new Dictionary<int, List<string>>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT Name, ProcessId FROM Win32_Service WHERE ProcessId > 0");
            foreach (var obj in searcher.Get())
            {
                using (obj)
                {
                    var pid = Convert.ToInt32(obj["ProcessId"], System.Globalization.CultureInfo.InvariantCulture);
                    var name = obj["Name"] as string;
                    if (name is null)
                    {
                        continue;
                    }

                    if (!byPid.TryGetValue(pid, out var list))
                    {
                        list = new List<string>();
                        byPid[pid] = list;
                    }

                    list.Add(name);
                }
            }
        }
        catch (ManagementException)
        {
            // WMI unavailable: keep the previous table.
            return;
        }

        _labels = byPid.ToDictionary(
            kv => kv.Key,
            kv =>
            {
                var names = kv.Value.Order(StringComparer.OrdinalIgnoreCase).ToList();
                var shown = string.Join(", ", names.Take(MaxNamesShown));
                return names.Count > MaxNamesShown ? $"{shown} +{names.Count - MaxNamesShown}" : shown;
            });
    }
}
