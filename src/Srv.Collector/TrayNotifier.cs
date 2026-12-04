using System.Drawing;
using System.Windows.Forms;
using Srv.Core;

namespace Srv.Collector;

/// <summary>
/// A tray icon on its own UI thread. Its balloon tips are what Windows 10/11 show as notifications,
/// which needs no app registration, shortcut or registry entry, so the program stays portable.
/// Clicking the icon or a notification opens the page.
/// </summary>
internal sealed class TrayNotifier : INotifier, IDisposable
{
    private readonly ManualResetEventSlim _ready = new();
    private readonly string _url;
    private readonly Action _quit;
    private Thread? _thread;
    private NotifyIcon? _icon;
    private Control? _invoker;

    public TrayNotifier(string url, Action quit)
    {
        _url = url;
        _quit = quit;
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
            var icon = Environment.ProcessPath is { } exe ? Icon.ExtractAssociatedIcon(exe) : null;
            _icon = new NotifyIcon
            {
                Icon = icon ?? SystemIcons.Information,
                Text = "系统资源查看器",
                ContextMenuStrip = menu,
                Visible = true,
            };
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

    private void Open()
    {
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
                    if (_icon is not null)
                    {
                        _icon.Visible = false;
                        _icon.Dispose();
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
