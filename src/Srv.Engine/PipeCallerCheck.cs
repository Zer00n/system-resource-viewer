using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Srv.Engine;

/// <summary>
/// Lets only this program talk to the service: the connecting process must run the same exe as the
/// service, either the installed copy itself or a file with the same contents (the portable exe the
/// service was installed from). The pipe's access list already limits who may connect; this keeps
/// other programs of those users out.
/// </summary>
/// <remarks>
/// The check reads the file the process was started from, so it can be fooled by a program that
/// swaps its own file after starting. It is a second fence behind the access list, not a sandbox.
/// </remarks>
[SupportedOSPlatform("windows")]
internal sealed partial class PipeCallerCheck(string ownExe)
{
    public const string Mismatch = "这个程序和已安装的服务不是同一个版本。请在设置里重新安装服务（会换成这个版本），或运行 Program Files 里的那份。";

    private readonly Lazy<byte[]?> _ownHash = new(() => Hash(ownExe));
    private readonly Dictionary<(string Path, long Length, DateTime Written), bool> _known = new();

    /// <summary>Null when the client runs this program, else the reason it is refused.</summary>
    public string? Refuse(NamedPipeServerStream pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid))
        {
            return "无法确定调用方进程。";
        }

        var path = ImagePath(pid);
        if (path is null)
        {
            return "无法确定调用方程序。";
        }

        return IsSameProgram(path) ? null : Mismatch;
    }

    internal bool IsSameProgram(string path)
    {
        if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(ownExe), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        FileInfo info;
        try
        {
            info = new FileInfo(path);
            if (!info.Exists)
            {
                return false;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }

        var key = (info.FullName.ToUpperInvariant(), info.Length, info.LastWriteTimeUtc);
        lock (_known)
        {
            if (_known.TryGetValue(key, out var same))
            {
                return same;
            }
        }

        var own = _ownHash.Value;
        var result = own is not null && info.Length == new FileInfo(ownExe).Length && Hash(path) is { } h && CryptographicOperations.FixedTimeEquals(h, own);
        lock (_known)
        {
            if (_known.Count > 64)
            {
                _known.Clear();
            }

            _known[key] = result;
        }

        return result;
    }

    private static byte[]? Hash(string path)
    {
        try
        {
            using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return SHA256.HashData(f);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string? ImagePath(uint pid)
    {
        using var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process.IsInvalid)
        {
            return null;
        }

        const int Capacity = 32_768;
        var size = Capacity;
        unsafe
        {
            fixed (char* p = new char[Capacity])
            {
                return QueryFullProcessImageNameW(process, 0, p, ref size) ? new string(p, 0, size) : null;
            }
        }
    }

    private const uint ProcessQueryLimitedInformation = 0x1000;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial Microsoft.Win32.SafeHandles.SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageNameW(Microsoft.Win32.SafeHandles.SafeProcessHandle process, uint flags, char* name, ref int size);
}
