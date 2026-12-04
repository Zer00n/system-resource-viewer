using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace Srv.Engine;

/// <summary>
/// Microsoft-Windows-DNS-Client in its own real-time ETW session: event 3008 (query completed) in the
/// process that asked, with the name and status. Feeds lookups to <c>found</c> on the ETW thread.
/// </summary>
internal sealed class DnsWatcher(ProcessInfoCache processes, Action<DateTime, string?, string, int, IReadOnlyList<string>> found) : IDisposable
{
    public const string SessionName = "SystemResourceViewer-Dns";
    public static readonly Guid Provider = new("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");
    private const int QueryCompleted = 3008;

    private TraceEventSession? _session;
    private Thread? _thread;

    /// <summary>Starts the session; returns why it could not, or null.</summary>
    public string? Start()
    {
        try
        {
            _session = new TraceEventSession(SessionName) { StopOnDispose = true };
            _session.EnableProvider(Provider, TraceEventLevel.Informational);
            var parser = new RegisteredTraceEventParser(_session.Source);
            parser.All += OnEvent;
            _thread = new Thread(() => _session.Source.Process()) { IsBackground = true, Name = "etw-dns" };
            _thread.Start();
            return null;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            _session?.Dispose();
            _session = null;
            return "DNS-Client 事件会话启动失败：" + e.Message;
        }
    }

    private void OnEvent(TraceEvent e)
    {
        if ((int)e.ID != QueryCompleted || e.PayloadByName("QueryName") is not string name || name.Length == 0)
        {
            return;
        }

        var status = e.PayloadByName("QueryStatus") switch
        {
            int i => i,
            uint u => (int)u,
            long l => (int)l,
            _ => -1,
        };
        var answers = Srv.Core.SysmonNetwork.ParseQueryResults(e.PayloadByName("QueryResults") as string);
        found(e.TimeStamp.ToUniversalTime(), processes.Get(e.ProcessID, e.ProcessName).Path ?? e.ProcessName, name, status, answers);
    }

    public void Dispose()
    {
        _session?.Dispose();
        _thread?.Join(TimeSpan.FromSeconds(5));
    }
}
