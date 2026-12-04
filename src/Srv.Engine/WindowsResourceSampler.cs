using System.Runtime.InteropServices;
using Srv.Core;

namespace Srv.Engine;

/// <summary>
/// Takes a <see cref="SystemSample"/>: every process's CPU time and memory in one
/// NtQuerySystemInformation call, whole-machine CPU and memory, and GPU use from PDH.
/// </summary>
/// <param name="gpu">Read the GPU counters too (PDH, the costly part); off for the 2-second ring buffer.</param>
internal sealed partial class WindowsResourceSampler(bool gpu = true) : IDisposable
{
    private const int SystemProcessInformation = 5;
    private const uint StatusInfoLengthMismatch = 0xC0000004;

    private readonly GpuReader? _gpu = gpu ? new() : null;
    private IntPtr _buffer;
    private int _bufferSize;

    public string? GpuProblem => _gpu?.Problem;

    public SystemSample Sample()
    {
        var now = DateTime.UtcNow;
        var processes = ReadProcesses();
        GetSystemTimes(out var idle, out var kernel, out var user);
        var mem = new MemoryStatusEx { Length = (uint)Marshal.SizeOf<MemoryStatusEx>() };
        GlobalMemoryStatusEx(ref mem);
        return new SystemSample(
            now,
            idle,
            kernel,
            user,
            (long)mem.TotalPhys,
            (long)mem.AvailPhys,
            processes,
            _gpu?.Read());
    }

    private unsafe List<ProcessCpuSample> ReadProcesses()
    {
        if (_buffer == IntPtr.Zero)
        {
            _bufferSize = 1 << 20;
            _buffer = Marshal.AllocHGlobal(_bufferSize);
        }

        uint status;
        while ((status = NtQuerySystemInformation(SystemProcessInformation, _buffer, (uint)_bufferSize, out var needed)) == StatusInfoLengthMismatch)
        {
            Marshal.FreeHGlobal(_buffer);
            _bufferSize = Math.Max(_bufferSize * 2, (int)needed + (64 << 10));
            _buffer = Marshal.AllocHGlobal(_bufferSize);
        }

        var list = new List<ProcessCpuSample>(400);
        if (status != 0)
        {
            return list;
        }

        var p = (byte*)_buffer;
        while (true)
        {
            var info = (SystemProcessInfo*)p;
            var name = info->ImageNameLength > 0 && info->ImageNameBuffer != IntPtr.Zero
                ? new string((char*)info->ImageNameBuffer, 0, info->ImageNameLength / 2)
                : info->UniqueProcessId == IntPtr.Zero ? "Idle" : "System";
            list.Add(new ProcessCpuSample(
                (int)info->UniqueProcessId,
                name,
                info->CreateTime,
                info->UserTime + info->KernelTime,
                info->WorkingSetPrivateSize,
                (long)info->PrivatePageCount));
            if (info->NextEntryOffset == 0)
            {
                break;
            }

            p += info->NextEntryOffset;
        }

        return list;
    }

    public void Dispose()
    {
        _gpu?.Dispose();
        if (_buffer != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_buffer);
            _buffer = IntPtr.Zero;
        }
    }

    /// <summary>SYSTEM_PROCESS_INFORMATION up to PrivatePageCount (64-bit layout comes from the field types).</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct SystemProcessInfo
    {
        public uint NextEntryOffset;
        public uint NumberOfThreads;
        public long WorkingSetPrivateSize;
        public uint HardFaultCount;
        public uint NumberOfThreadsHighWatermark;
        public ulong CycleTime;
        public long CreateTime;
        public long UserTime;
        public long KernelTime;
        public ushort ImageNameLength;
        public ushort ImageNameMaximumLength;
        public IntPtr ImageNameBuffer;
        public int BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
        public uint HandleCount;
        public uint SessionId;
        public UIntPtr UniqueProcessKey;
        public UIntPtr PeakVirtualSize;
        public UIntPtr VirtualSize;
        public uint PageFaultCount;
        public UIntPtr PeakWorkingSetSize;
        public UIntPtr WorkingSetSize;
        public UIntPtr QuotaPeakPagedPoolUsage;
        public UIntPtr QuotaPagedPoolUsage;
        public UIntPtr QuotaPeakNonPagedPoolUsage;
        public UIntPtr QuotaNonPagedPoolUsage;
        public UIntPtr PagefileUsage;
        public UIntPtr PeakPagefileUsage;
        public UIntPtr PrivatePageCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhys;
        public ulong AvailPhys;
        public ulong TotalPageFile;
        public ulong AvailPageFile;
        public ulong TotalVirtual;
        public ulong AvailVirtual;
        public ulong AvailExtendedVirtual;
    }

    [LibraryImport("ntdll.dll")]
    private static partial uint NtQuerySystemInformation(int infoClass, IntPtr info, uint length, out uint returnLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemTimes(out long idle, out long kernel, out long user);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalMemoryStatusEx(ref MemoryStatusEx buffer);

    /// <summary>
    /// GPU utilization per engine and dedicated memory per process through PDH wildcard counters.
    /// Machines without these counters (no GPU driver, some VMs) give null.
    /// </summary>
    private sealed partial class GpuReader : IDisposable
    {
        private const uint PdhFmtDouble = 0x00000200;
        private const uint PdhFmtLarge = 0x00000400;
        private const uint PdhFmtNoCap100 = 0x00008000;
        private const uint PdhMoreData = 0x800007D2;

        private IntPtr _query;
        private IntPtr _engine;
        private IntPtr _memory;
        private DateTime _openedUtc;
        private bool _primed;
        private bool _disabled;

        public string? Problem { get; private set; }

        public GpuSample? Read()
        {
            if (_disabled)
            {
                return null;
            }

            try
            {
                // New processes only appear in a wildcard counter after re-opening the query.
                if (_query == IntPtr.Zero || DateTime.UtcNow - _openedUtc > TimeSpan.FromMinutes(5))
                {
                    Open();
                }

                if (PdhCollectQueryData(_query) != 0)
                {
                    return null;
                }

                if (!_primed)
                {
                    _primed = true;
                    return null; // utilization is a rate: needs two collections
                }

                var (perPid, total) = GpuCounters.Utilization(ReadArray(_engine, PdhFmtDouble | PdhFmtNoCap100).Select(v => (v.Name, v.Double)));
                var memory = _memory == IntPtr.Zero
                    ? new Dictionary<int, long>()
                    : GpuCounters.Memory(ReadArray(_memory, PdhFmtLarge).Select(v => (v.Name, v.Large)));
                return new GpuSample(perPid, memory, total);
            }
            catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or InvalidOperationException)
            {
                Problem = e.Message;
                _disabled = true;
                return null;
            }
        }

        private void Open()
        {
            Close();
            if (PdhOpenQueryW(null, IntPtr.Zero, out _query) != 0)
            {
                throw new InvalidOperationException("PdhOpenQuery failed");
            }

            var rc = PdhAddEnglishCounterW(_query, @"\GPU Engine(*)\Utilization Percentage", IntPtr.Zero, out _engine);
            if (rc != 0)
            {
                throw new InvalidOperationException($"no GPU Engine counters (0x{rc:X8})");
            }

            if (PdhAddEnglishCounterW(_query, @"\GPU Process Memory(*)\Dedicated Usage", IntPtr.Zero, out _memory) != 0)
            {
                _memory = IntPtr.Zero;
            }

            _openedUtc = DateTime.UtcNow;
            _primed = false;
        }

        private static unsafe List<(string Name, double Double, long Large)> ReadArray(IntPtr counter, uint format)
        {
            var result = new List<(string, double, long)>();
            uint size = 0;
            var rc = PdhGetFormattedCounterArrayW(counter, format, ref size, out _, IntPtr.Zero);
            if (rc != PdhMoreData || size == 0)
            {
                return result;
            }

            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                rc = PdhGetFormattedCounterArrayW(counter, format, ref size, out var count, buffer);
                if (rc != 0)
                {
                    return result;
                }

                var item = (CounterItem*)buffer;
                for (var i = 0; i < count; i++, item++)
                {
                    if (item->Status is 0 or 1 && item->Name != IntPtr.Zero)
                    {
                        result.Add((new string((char*)item->Name), item->DoubleValue, item->LargeValue));
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }

            return result;
        }

        private void Close()
        {
            if (_query != IntPtr.Zero)
            {
                PdhCloseQuery(_query);
                _query = IntPtr.Zero;
            }
        }

        public void Dispose() => Close();

        /// <summary>PDH_FMT_COUNTERVALUE_ITEM_W: name pointer, then status and an 8-byte union.</summary>
        [StructLayout(LayoutKind.Explicit)]
        private struct CounterItem
        {
            [FieldOffset(0)]
            public IntPtr Name;

            [FieldOffset(8)]
            public uint Status;

            [FieldOffset(16)]
            public double DoubleValue;

            [FieldOffset(16)]
            public long LargeValue;
        }

        [LibraryImport("pdh.dll", StringMarshalling = StringMarshalling.Utf16)]
        private static partial uint PdhOpenQueryW(string? dataSource, IntPtr userData, out IntPtr query);

        [LibraryImport("pdh.dll", StringMarshalling = StringMarshalling.Utf16)]
        private static partial uint PdhAddEnglishCounterW(IntPtr query, string path, IntPtr userData, out IntPtr counter);

        [LibraryImport("pdh.dll")]
        private static partial uint PdhCollectQueryData(IntPtr query);

        [LibraryImport("pdh.dll")]
        private static partial uint PdhGetFormattedCounterArrayW(IntPtr counter, uint format, ref uint bufferSize, out uint itemCount, IntPtr itemBuffer);

        [LibraryImport("pdh.dll")]
        private static partial uint PdhCloseQuery(IntPtr query);
    }
}
