using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Srv.Core.Watch;
using Srv.Storage;

namespace Srv.Engine;

/// <summary>
/// Task book §4.5 and §4.6: persistence registry keys (change notifications), startup and task folders
/// and new executables in the usual drop places (file notifications), and the service / task / MSI /
/// Defender events of the event logs (read incrementally every few seconds). Only these places are
/// watched; nothing else in the registry or file system is recorded.
/// </summary>
internal sealed partial class TargetedWatchers : IDisposable
{
    private static readonly TimeSpan LogPollEvery = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan FullRescanEvery = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan FirstLogRead = TimeSpan.FromDays(3);

    private readonly Action<WatchChange> _emit;
    private readonly SessionStore? _bookmarks;
    private readonly List<RegistryWatch> _registry = [];
    private readonly List<FileSystemWatcher> _files = [];
    private readonly Dictionary<string, DateTime> _recentFiles = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _stop = new();
    private Task? _loop;

    public TargetedWatchers(Action<WatchChange> emit, SessionStore? bookmarks)
    {
        _emit = emit;
        _bookmarks = bookmarks;
    }

    private readonly List<string> _problems = [];
    private long _seen;
    private readonly object _emitGate = new();
    private bool _closed;

    /// <summary>Places that could not be watched or read (each reported once); empty when all is well.</summary>
    public IReadOnlyList<string> Problems
    {
        get
        {
            lock (_problems)
            {
                return [.. _problems];
            }
        }
    }

    /// <summary>Changes reported so far.</summary>
    public long Seen => Interlocked.Read(ref _seen);

    private void Problem(string text)
    {
        lock (_problems)
        {
            if (_problems.Count < 50 && !_problems.Contains(text))
            {
                _problems.Add(text);
            }
        }
    }

    public void Start()
    {
        StartRegistry();
        StartFiles();
        _loop = Task.Run(() => LoopAsync(_stop.Token));
    }

    // ---- registry -----------------------------------------------------------------------------

    private void StartRegistry()
    {
        const string Cv = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
        const string Nt = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        var hklm = Registry.LocalMachine;
        Add(hklm, "HKLM", Cv + @"\Run", ReadMode.Values);
        Add(hklm, "HKLM", Cv + @"\RunOnce", ReadMode.Values);
        Add(hklm, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", ReadMode.Values);
        Add(hklm, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", ReadMode.Values);
        Add(hklm, "HKLM", Cv + @"\Explorer\StartupApproved\Run", ReadMode.Values);
        Add(hklm, "HKLM", Cv + @"\Explorer\StartupApproved\Run32", ReadMode.Values);
        Add(hklm, "HKLM", Cv + @"\Explorer\StartupApproved\StartupFolder", ReadMode.Values);
        Add(hklm, "HKLM", Nt + @"\Winlogon", ReadMode.Values, ["Shell", "Userinit"]);
        Add(hklm, "HKLM", Nt + @"\Image File Execution Options", ReadMode.Subkeys, ["Debugger", "GlobalFlag"]);
        Add(hklm, "HKLM", Nt + @"\SilentProcessExit", ReadMode.Subkeys);
        Add(hklm, "HKLM", @"SOFTWARE\Microsoft\Windows Defender\Exclusions", ReadMode.Subkeys);
        Add(hklm, "HKLM", @"SYSTEM\CurrentControlSet\Services", ReadMode.Services);

        // Every signed-in user's own hive (HKCU of a service is SYSTEM's, so go through HKEY_USERS).
        foreach (var sid in Registry.Users.GetSubKeyNames().Where(n => n.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !n.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)))
        {
            var root = @"HKU\" + sid;
            Add(Registry.Users, root, sid + @"\Software\Microsoft\Windows\CurrentVersion\Run", ReadMode.Values);
            Add(Registry.Users, root, sid + @"\Software\Microsoft\Windows\CurrentVersion\RunOnce", ReadMode.Values);
            Add(Registry.Users, root, sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", ReadMode.Values);
            Add(Registry.Users, root, sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32", ReadMode.Values);
            Add(Registry.Users, root, sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder", ReadMode.Values);
            Add(Registry.Users, root, sid + @"\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", ReadMode.Values, ["Shell"]);
        }

        foreach (var w in _registry)
        {
            w.Arm();
        }
    }

    private void Add(RegistryKey hive, string hiveName, string subKey, ReadMode mode, string[]? only = null)
    {
        // Under HKEY_USERS the subkey starts with the SID, which the display name already holds.
        var display = hive == Registry.Users ? hiveName + subKey[subKey.IndexOf('\\')..] : hiveName + "\\" + subKey;
        _registry.Add(new RegistryWatch(this, hive, subKey, display, mode, only));
    }

    private enum ReadMode
    {
        /// <summary>The key's own values.</summary>
        Values,

        /// <summary>Values of the key and of its direct subkeys (IFEO, SilentProcessExit, Defender exclusions).</summary>
        Subkeys,

        /// <summary>ImagePath, Start, Type, ObjectName and Parameters\ServiceDll of every service.</summary>
        Services,
    }

    private sealed class RegistryWatch(TargetedWatchers owner, RegistryKey hive, string subKey, string display, ReadMode mode, string[]? only) : IDisposable
    {
        private const int RegNotifyChangeName = 0x1;
        private const int RegNotifyChangeLastSet = 0x4;
        private const int RegNotifyThreadAgnostic = 0x10000000;

        private readonly AutoResetEvent _signal = new(false);
        private RegistryKey? _key;
        private RegisteredWaitHandle? _wait;
        private Dictionary<string, string> _last = new(StringComparer.OrdinalIgnoreCase);
        private int _busy;

        /// <summary>The key did not exist at the last look.</summary>
        public bool Missing => _key is null;

        /// <summary>Takes the first reading and asks for a notification. A missing key is retried at the next full rescan.</summary>
        public void Arm()
        {
            try
            {
                _key ??= hive.OpenSubKey(subKey, writable: false);
                if (_key is null)
                {
                    return;
                }

                _last = Read(_key);
                Notify();
                _wait ??= ThreadPool.RegisterWaitForSingleObject(_signal, (_, _) => Changed(), null, Timeout.Infinite, executeOnlyOnce: false);
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
                owner.Problem($"{display}: {e.Message}");
            }
        }

        private void Notify()
        {
            var filter = RegNotifyChangeName | RegNotifyChangeLastSet | RegNotifyThreadAgnostic;
            var subtree = mode != ReadMode.Values;
            var rc = RegNotifyChangeKeyValue(_key!.Handle, subtree, filter, _signal.SafeWaitHandle, true);
            if (rc != 0)
            {
                owner.Problem($"{display}: RegNotifyChangeKeyValue failed ({rc})");
            }
        }

        private void Changed()
        {
            if (Interlocked.Exchange(ref _busy, 1) == 1)
            {
                return;
            }

            try
            {
                Thread.Sleep(300); // let a burst of writes finish
                Rescan();
                if (_key is not null)
                {
                    Notify();
                }
            }
            finally
            {
                Volatile.Write(ref _busy, 0);
            }
        }

        /// <summary>Reads again and reports the differences; opens the key if it has appeared since.</summary>
        public void Rescan()
        {
            lock (_signal)
            {
                RescanLocked();
            }
        }

        private void RescanLocked()
        {
            try
            {
                var created = false;
                if (_key is null)
                {
                    _key = hive.OpenSubKey(subKey, writable: false);
                    if (_key is null)
                    {
                        return;
                    }

                    created = true;
                }

                var now = Read(_key);
                foreach (var change in RegistryDiff.Compare(_last, now, DateTime.UtcNow))
                {
                    owner.Emit(change);
                }

                _last = now;
                if (created)
                {
                    Notify();
                    _wait ??= ThreadPool.RegisterWaitForSingleObject(_signal, (_, _) => Changed(), null, Timeout.Infinite, executeOnlyOnce: false);
                }
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException or ObjectDisposedException)
            {
                // A key deleted under us: start over at the next rescan, reporting its values as deleted.
                foreach (var change in RegistryDiff.Compare(_last, new Dictionary<string, string>(), DateTime.UtcNow))
                {
                    owner.Emit(change);
                }

                _last = new(StringComparer.OrdinalIgnoreCase);
                _key?.Dispose();
                _key = null;
            }
        }

        private Dictionary<string, string> Read(RegistryKey key)
        {
            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            switch (mode)
            {
                case ReadMode.Values:
                    ReadValues(key, display, values, only);
                    break;
                case ReadMode.Subkeys:
                    ReadValues(key, display, values, only);
                    foreach (var name in key.GetSubKeyNames())
                    {
                        using var sub = TryOpen(key, name);
                        if (sub is not null)
                        {
                            ReadValues(sub, display + "\\" + name, values, only);
                        }
                    }

                    break;
                case ReadMode.Services:
                    foreach (var name in key.GetSubKeyNames())
                    {
                        using var sub = TryOpen(key, name);
                        if (sub is null)
                        {
                            continue;
                        }

                        ReadValues(sub, display + "\\" + name, values, ["ImagePath", "Start", "Type", "ObjectName"]);
                        using var parameters = TryOpen(sub, "Parameters");
                        if (parameters is not null)
                        {
                            ReadValues(parameters, display + "\\" + name + "\\Parameters", values, ["ServiceDll"]);
                        }
                    }

                    break;
            }

            return values;
        }

        private static RegistryKey? TryOpen(RegistryKey parent, string name)
        {
            try
            {
                return parent.OpenSubKey(name, writable: false);
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
                return null;
            }
        }

        private static void ReadValues(RegistryKey key, string path, Dictionary<string, string> into, string[]? only)
        {
            foreach (var name in only ?? key.GetValueNames())
            {
                var value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (value is null)
                {
                    continue;
                }

                into[path + "\\" + (name.Length == 0 ? "(Default)" : name)] = value switch
                {
                    byte[] b => Convert.ToHexString(b.AsSpan(0, Math.Min(b.Length, 64))),
                    string[] m => string.Join("; ", m),
                    IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
                    _ => value.ToString() ?? string.Empty,
                };
            }
        }

        public void Dispose()
        {
            _wait?.Unregister(null);
            _key?.Dispose();
            _signal.Dispose();
        }
    }

    // ---- files --------------------------------------------------------------------------------

    private void StartFiles()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var drive = Path.GetPathRoot(windows) ?? @"C:\";
        var places = new[]
        {
            Path.Combine(drive, "Users"),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Path.Combine(windows, "Temp"),
            Path.Combine(windows, "System32", "Tasks"),
        };

        foreach (var dir in places.Where(d => !string.IsNullOrEmpty(d)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(dir))
            {
                continue;
            }

            try
            {
                var w = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName,
                    InternalBufferSize = 64 * 1024,
                };
                w.Created += (_, e) => OnFile("create", e.FullPath, null);
                w.Renamed += (_, e) => OnFile("rename", e.FullPath, e.OldFullPath);
                w.Deleted += (_, e) =>
                {
                    if (FileWatchRules.IsStartupOrTasks(e.FullPath))
                    {
                        OnFile("delete", e.FullPath, null);
                    }
                };
                w.Error += (_, e) => Problem($"{dir}: {e.GetException().Message}");
                w.EnableRaisingEvents = true;
                _files.Add(w);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
                Problem($"{dir}: {e.Message}");
            }
        }
    }

    private void OnFile(string operation, string path, string? oldPath)
    {
        if (!FileWatchRules.IsInteresting(path))
        {
            return;
        }

        var now = DateTime.UtcNow;
        lock (_recentFiles)
        {
            // Installers create, rename and touch the same file in a burst: one record per path and second.
            if (_recentFiles.TryGetValue(operation + path, out var at) && now - at < TimeSpan.FromSeconds(2))
            {
                return;
            }

            _recentFiles[operation + path] = now;
            if (_recentFiles.Count > 10_000)
            {
                _recentFiles.Clear();
            }
        }

        string? detail = oldPath is null ? null : "from: " + oldPath;
        try
        {
            var info = new FileInfo(path);
            if (info.Exists)
            {
                var size = info.Length.ToString(CultureInfo.InvariantCulture) + " bytes";
                detail = detail is null ? size : detail + " | " + size;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }

        Emit(new WatchChange(now, "file", operation, path, null, detail));
    }

    // ---- event logs and the periodic pass -----------------------------------------------------

    private async Task LoopAsync(CancellationToken ct)
    {
        var lastFull = DateTime.UtcNow;
        PollLogs();
        using var timer = new PeriodicTimer(LogPollEvery);
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                PollLogs();

                // A key that did not exist (no Run key yet for a new account) is looked for every poll, so a
                // value written into a freshly created key is seen within seconds.
                foreach (var w in _registry.Where(w => w.Missing))
                {
                    w.Rescan();
                }

                if (DateTime.UtcNow - lastFull >= FullRescanEvery)
                {
                    lastFull = DateTime.UtcNow;
                    foreach (var w in _registry)
                    {
                        w.Rescan();
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>Reads each source's records after the last one read (bookmark in sessions.db); the first time, the last 3 days.</summary>
    public void PollLogs()
    {
        foreach (var source in LogSource.Default)
        {
            var key = "watch_log:" + source.Channel;
            var after = long.TryParse(_bookmarks?.GetMeta(key), NumberStyles.Integer, CultureInfo.InvariantCulture, out var b) ? b : 0;
            var last = after;
            try
            {
                using var reader = new EventLogReader(new EventLogQuery(source.Channel, PathType.LogName, source.Query(after, FirstLogRead)));
                for (var record = reader.ReadEvent(); record is not null; record = reader.ReadEvent())
                {
                    using (record)
                    {
                        var (id, change) = LogEventMapper.Parse(record.ToXml());
                        last = Math.Max(last, id);
                        if (change is not null)
                        {
                            Emit(change);
                        }
                    }
                }
            }
            catch (EventLogNotFoundException)
            {
                continue; // e.g. no Defender on this machine
            }
            catch (Exception e) when (e is EventLogException or UnauthorizedAccessException or IOException)
            {
                Problem(source.Channel + ": " + e.Message);

                continue;
            }

            if (last > after)
            {
                try
                {
                    _bookmarks?.SetMeta(key, last.ToString(CultureInfo.InvariantCulture));
                }
                catch (Microsoft.Data.Sqlite.SqliteException)
                {
                }
            }
        }
    }

    // Callbacks of the registry and file watchers can still run while they are being disposed; once
    // closed, nothing more reaches the store (which is disposed right after).
    private void Emit(WatchChange change)
    {
        lock (_emitGate)
        {
            if (_closed)
            {
                return;
            }

            Interlocked.Increment(ref _seen);
            _emit(change);
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        try
        {
            _loop?.Wait(TimeSpan.FromSeconds(3));
        }
        catch (AggregateException)
        {
        }

        PollLogs(); // events logged since the last poll
        lock (_emitGate)
        {
            _closed = true;
        }

        foreach (var w in _files)
        {
            w.Dispose();
        }

        foreach (var w in _registry)
        {
            w.Dispose();
        }

        _stop.Dispose();
    }

    [LibraryImport("advapi32.dll")]
    private static partial int RegNotifyChangeKeyValue(SafeRegistryHandle hKey, [MarshalAs(UnmanagedType.Bool)] bool watchSubtree, int notifyFilter, SafeWaitHandle hEvent, [MarshalAs(UnmanagedType.Bool)] bool asynchronous);
}
