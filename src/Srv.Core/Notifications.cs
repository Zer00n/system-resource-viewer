namespace Srv.Core;

/// <summary>Shows a Windows notification; implemented by the Windows app (tray icon).</summary>
public interface INotifier
{
    bool Available { get; }

    void Show(string title, string text);
}

/// <summary>Alert kinds, as stored in the alert log.</summary>
public static class AlertKind
{
    public const string AwayWrite = "away-write";
    public const string AwayNet = "away-net";
    public const string NewProgram = "new-program";
    public const string SystemChange = "system-change";
    public const string Test = "test";
}
