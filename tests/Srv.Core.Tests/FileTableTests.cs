using Srv.Core;

namespace Srv.Core.Tests;

public class FileTableTests
{
    private static readonly DateTime T = new(2026, 12, 3, 15, 0, 0, DateTimeKind.Utc);
    private static readonly ProcessRef System4 = new(4, "System", null);
    private static readonly ProcessRef Firefox = new(40300, "firefox.exe", @"C:\Program Files\Mozilla Firefox\firefox.exe");

    [Fact]
    public void Names_survive_one_rotation_and_drop_after_two()
    {
        var t = new FileTable();
        t.SetName(1, @"C:\a.txt");
        t.Rotate();
        Assert.Equal(@"C:\a.txt", t.GetName(1));

        // GetName promoted it into the current generation, so it survives the next rotation too.
        t.Rotate();
        Assert.Equal(@"C:\a.txt", t.GetName(1));

        t.Rotate();
        t.Rotate();
        Assert.Null(t.GetName(1));
    }

    [Fact]
    public void Ignores_zero_keys_and_empty_names()
    {
        var t = new FileTable();
        t.SetName(0, @"C:\a.txt");
        t.SetName(2, "");
        Assert.Null(t.GetName(0));
        Assert.Null(t.GetName(2));
        Assert.Equal(0, t.NameCount);
    }

    [Fact]
    public void Kernel_processes_are_never_recorded_as_accessors()
    {
        var t = new FileTable();
        t.RecordAccess(5, System4);
        t.RecordAccess(5, new ProcessRef(-1, "[unattributed]", null));
        Assert.Null(t.GetAccessor(5));

        t.RecordAccess(5, Firefox);
        Assert.Equal(Firefox, t.GetAccessor(5));
    }

    [Fact]
    public void Kernel_file_io_on_a_file_a_process_used_is_not_counted_again()
    {
        var r = new IoResolver(new FileTable());
        Assert.NotNull(r.File(T, Firefox, 42, @"C:\Users\a\AppData\Roaming\Mozilla\x.sqlite", 0, 4096));

        // The lazy writer flushing the same bytes shows up as a System write on the file layer.
        Assert.Null(r.File(T, System4, 42, null, 0, 4096));

        // System I/O on a file no process was seen using stays with System.
        var s = r.File(T, System4, 43, @"C:\Windows\System32\config\SOFTWARE", 0, 8192);
        Assert.NotNull(s);
        Assert.Equal("System", s.Value.ProcessName);
    }

    [Fact]
    public void Resolver_fills_missing_file_name_from_an_earlier_event()
    {
        var r = new IoResolver(new FileTable());
        r.File(T, Firefox, 77, @"C:\Users\a\AppData\Roaming\Mozilla\places.sqlite", 10, 0);

        var s = r.Disk(T, Firefox, 77, eventFileName: "", read: 4096, write: 0);
        Assert.Equal(@"C:\Users\a\AppData\Roaming\Mozilla\places.sqlite", s.FilePath);
    }

    [Fact]
    public void Resolver_uses_rundown_names()
    {
        var table = new FileTable();
        table.SetName(88, @"C:\Windows\System32\config\SOFTWARE");
        var s = new IoResolver(table).Disk(T, System4, 88, null, 0, 8192);
        Assert.Equal(@"C:\Windows\System32\config\SOFTWARE", s.FilePath);
        Assert.Equal(4, s.ProcessId); // nobody else touched it: stays on System
        Assert.False(s.ViaKernel);
    }

    [Fact]
    public void Resolver_moves_system_disk_writes_back_to_the_last_writer()
    {
        var r = new IoResolver(new FileTable());
        r.File(T, Firefox, 99, @"C:\Users\a\AppData\Roaming\Mozilla\x.sqlite-wal", 0, 65536);

        var s = r.Disk(T, System4, 99, null, 0, 65536);

        Assert.Equal(40300, s.ProcessId);
        Assert.Equal("firefox.exe", s.ProcessName);
        Assert.Equal(Firefox.Path, s.ProcessPath);
        Assert.True(s.ViaKernel);
        Assert.Equal(IoLayer.Disk, s.Layer);
    }

    [Fact]
    public void Resolver_keeps_direct_user_disk_io_on_its_own_process()
    {
        var r = new IoResolver(new FileTable());
        var chrome = new ProcessRef(38712, "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe");
        r.File(T, Firefox, 5, @"C:\shared.dat", 1, 0);

        var s = r.Disk(T, chrome, 5, null, 4096, 0);
        Assert.Equal(38712, s.ProcessId);
        Assert.False(s.ViaKernel);
    }

    [Fact]
    public void Aggregator_reports_path_and_bytes_flushed_by_system()
    {
        var r = new IoResolver(new FileTable());
        r.File(T, Firefox, 99, @"C:\Users\a\AppData\Roaming\Mozilla\x.db", 0, 100);

        var agg = new WindowAggregator(new PathBucketer());
        agg.Add(r.Disk(T, System4, 99, null, 0, 1000));
        agg.Add(r.Disk(T, Firefox, 99, null, 0, 24));

        var p = Assert.Single(agg.Flush().TopDiskProcesses);
        Assert.Equal(Firefox.Path, p.ProcessPath);
        Assert.Equal(1024, p.Totals.WriteBytes);
        Assert.Equal(1000, p.ViaKernelBytes);
    }
}

public class UnnamedShareTests
{
    [Fact]
    public void Counts_unnamed_bytes_per_layer()
    {
        var agg = new WindowAggregator(new PathBucketer());
        var t = DateTime.UtcNow;
        agg.Add(new IoSample(t, IoLayer.Disk, 4, "System", null, 0, 900));
        agg.Add(new IoSample(t, IoLayer.Disk, 9, "a.exe", @"C:\x\y.z", 100, 0));
        agg.Add(new IoSample(t, IoLayer.File, 9, "a.exe", "", 50, 0));

        var r = agg.Flush();
        Assert.Equal(900, r.DiskUnnamedBytes);
        Assert.Equal(50, r.FileUnnamedBytes);
        Assert.Equal(0, agg.Flush().DiskUnnamedBytes);

        var text = ConsoleReportFormatter.Format(r, new ReportContext(null, SysmonSummary.Empty, false, 0));
        Assert.Contains("file unknown for 90%", text);
        Assert.Contains("file unknown for 100%", text);
    }
}
