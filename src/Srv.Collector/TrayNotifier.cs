using System.Drawing;
using System.Windows.Forms;
using Srv.Core;

namespace Srv.Collector;

/// <summary>
/// A tray icon on its own UI thread. Its balloon tips are what Windows 10/11 show as notifications,
/// which needs no app registration, shortcut or registry entry, so the program stays portable.
/// Clicking the icon or a notification opens the page.
/// The icon shows the state: plain while browsing, a green dot while collecting, a purple dot in
/// service mode, and an amber dot after an alert until the page is opened.
/// </summary>
internal sealed class TrayNotifier : INotifier, IDisposable
{
    private readonly ManualResetEventSlim _ready = new();
    private readonly string _url;
    private readonly Action _quit;
    private readonly Func<CollectorStatus>? _status;
    private readonly Dictionary<string, Icon> _icons = [];
    private System.Threading.Timer? _poll;
    private volatile CollectorStatus? _lastStatus;
    private volatile bool _alert;
    private string? _shown;
    private Thread? _thread;
    private NotifyIcon? _icon;
    private Control? _invoker;

    /// <param name="status">Polled every few seconds for the icon's state; null keeps the plain icon.</param>
    public TrayNotifier(string url, Action quit, Func<CollectorStatus>? status = null)
    {
        _url = url;
        _quit = quit;
        _status = status;
    }

    public bool Available => _icon is not null;

    public void Start()
    {
        _thread = new Thread(Run) { IsBackground = true, Name = "tray" };
        _thread.SetApartmentState(ApartmentState.STA);
        _thread.Start();
        _ready.Wait(TimeSpan.FromSeconds(10));
    }

    private void Run()
    {
        try
        {
            Application.EnableVisualStyles();
            _invoker = new Control();
            _invoker.CreateControl();
            var menu = new ContextMenuStrip();
            menu.Items.Add("打开页面", null, (_, _) => Open());
            menu.Items.Add("退出", null, (_, _) => _quit());
            _icon = new NotifyIcon
            {
                Icon = Load("browse") ?? SystemIcons.Information,
                Text = "系统资源查看器",
                ContextMenuStrip = menu,
                Visible = true,
            };
            _shown = "browse";
            if (_status is not null)
            {
                // Off the tray thread: in service mode reading the status is a pipe call.
                _poll = new System.Threading.Timer(_ => Poll(), null, TimeSpan.Zero, Timeout.InfiniteTimeSpan);
            }
            _icon.MouseClick += (_, e) =>
            {
                if (e.Button == MouseButtons.Left)
                {
                    Open();
                }
            };
            _icon.BalloonTipClicked += (_, _) => Open();
            _ready.Set();
            Application.Run();
        }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.ExternalException or ArgumentException)
        {
            Console.Error.WriteLine($"Tray icon unavailable, alerts will only show on the page: {e.Message}");
            _icon = null;
            _ready.Set();
        }
    }

    public void Show(string title, string text)
    {
        var icon = _icon ?? throw new InvalidOperationException("tray icon not running");
        void Pop()
        {
            // Balloon text is limited to about 255 characters.
            icon.ShowBalloonTip(10_000, Clip(title, 63), Clip(text, 250), ToolTipIcon.Info);
            _alert = true;
            Refresh();
        }

        if (_invoker is { IsHandleCreated: true } c && c.InvokeRequired)
        {
            c.BeginInvoke(Pop);
        }
        else
        {
            Pop();
        }
    }

    private static string Clip(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    private void Poll()
    {
        try
        {
            _lastStatus = _status!();
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or TimeoutException)
        {
            // Keep the last known state.
        }

        if (_invoker is { IsHandleCreated: true } c)
        {
            try
            {
                c.BeginInvoke(Refresh);
            }
            catch (InvalidOperationException)
            {
                // Shutting down.
            }
        }

        // Re-armed only now, so a slow pipe call never stacks up polls.
        try
        {
            _poll?.Change(TimeSpan.FromSeconds(3), Timeout.InfiniteTimeSpan);
        }
        catch (ObjectDisposedException)
        {
        }
    }

    /// <summary>Runs on the tray thread: swaps the icon and its tooltip when the state changed.</summary>
    private void Refresh()
    {
        if (_icon is null)
        {
            return;
        }

        var status = _lastStatus;
        var (state, text) = _alert ? ("alert", "系统资源查看器 · 有新提醒")
            : status is { Mode: "service" } ? ("service", "系统资源查看器 · 服务模式")
            : status is { Running: true } ? ("collecting", "系统资源查看器 · 采集中")
            : ("browse", status is null ? "系统资源查看器" : "系统资源查看器 · 浏览模式");
        _icon.Text = text;
        if (state != _shown && Load(state) is { } icon)
        {
            _icon.Icon = icon;
            _shown = state;
        }
    }

    /// <summary>The embedded tray-&lt;state&gt;.ico at the size Windows draws tray icons (16 px at 100 % scaling).</summary>
    private Icon? Load(string state)
    {
        if (_icons.TryGetValue(state, out var cached))
        {
            return cached;
        }

        using var stream = typeof(TrayNotifier).Assembly.GetManifestResourceStream($"tray-{state}.ico");
        if (stream is null)
        {
            return null;
        }

        var icon = new Icon(stream, SystemInformation.SmallIconSize);
        _icons[state] = icon;
        return icon;
    }

    private void Open()
    {
        // Runs on the tray thread (icon, menu or notification click).
        if (_alert)
        {
            _alert = false;
            Refresh();
        }

        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(_url) { UseShellExecute = true })?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception)
        {
        }
    }

    public void Dispose()
    {
        if (_invoker is { IsHandleCreated: true } c)
        {
            try
            {
                c.Invoke(() =>
                {
                    _poll?.Dispose();
                    if (_icon is not null)
                    {
                        _icon.Visible = false;
                        _icon.Dispose();
                    }

                    foreach (var icon in _icons.Values)
                    {
                        icon.Dispose();
                    }

                    Application.ExitThread();
                });
            }
            catch (InvalidOperationException)
            {
            }
        }

        _thread?.Join(TimeSpan.FromSeconds(2));
        _ready.Dispose();
    }
}
