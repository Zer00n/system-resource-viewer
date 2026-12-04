using Srv.Core;
using Srv.Storage;
using Srv.Web;

namespace Srv.Core.Tests;

public sealed class DataLayoutTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "srv-layout-" + Guid.NewGuid().ToString("N"));

    public DataLayoutTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public void The_list_names_every_file_the_page_writes()
    {
        // Installing the service moves exactly these; a store with a new file must be added here.
        foreach (var name in new[] { WebServer.TokenFile, AppSettingsStore.FileName, LlmSettingsStore.FileName, InventoryStore.OldFileName, ProgramStore.FileName })
        {
            Assert.Contains(name, DataLayout.UserFiles);
        }

        Assert.Contains(InventoryStore.OldFileName + "-wal", DataLayout.UserFiles);

        // state.db is written by whoever collects (the service in service mode) and stays at the top.
        Assert.DoesNotContain(InventoryStore.FileName, DataLayout.UserFiles);
        Assert.Contains(ProgramStore.FileName + "-shm", DataLayout.UserFiles);
    }

    [Fact]
    public void Portable_layout_keeps_everything_at_the_top()
    {
        Assert.Equal(_dir, DataLayout.UserDir(_dir));
        WebServer.LoadOrCreateToken(_dir);
        new AppSettingsStore(_dir).Save(new AppSettings());
        Assert.True(File.Exists(Path.Combine(_dir, WebServer.TokenFile)));
        Assert.True(File.Exists(Path.Combine(_dir, AppSettingsStore.FileName)));
    }

    [Fact]
    public void With_a_user_folder_the_page_writes_only_there()
    {
        var user = Directory.CreateDirectory(Path.Combine(_dir, DataLayout.UserFolder)).FullName;
        var token = WebServer.LoadOrCreateToken(_dir);
        new AppSettingsStore(_dir).Save(new AppSettings());
        new ProgramStore(_dir).Uninspected(1);

        Assert.Equal(token, File.ReadAllText(Path.Combine(user, WebServer.TokenFile)).Trim());
        Assert.True(File.Exists(Path.Combine(user, AppSettingsStore.FileName)));
        Assert.True(File.Exists(Path.Combine(user, ProgramStore.FileName)));
        Assert.Empty(Directory.GetFiles(_dir));
        Assert.Equal(token, WebServer.LoadOrCreateToken(_dir));
    }

    [Fact]
    public void Files_moved_into_the_user_folder_are_picked_up_by_running_stores()
    {
        var settings = new AppSettingsStore(_dir);
        settings.Save(new AppSettings { Health = new HealthSettings { MaxDataDirMb = 1234 } });

        // What installing the service does while the page runs.
        var user = Directory.CreateDirectory(Path.Combine(_dir, DataLayout.UserFolder)).FullName;
        File.Move(Path.Combine(_dir, AppSettingsStore.FileName), Path.Combine(user, AppSettingsStore.FileName));

        Assert.Equal(1234, settings.Load().Health.MaxDataDirMb);
    }

    [Fact]
    public void Data_folder_size_counts_the_user_folder()
    {
        var user = Directory.CreateDirectory(Path.Combine(_dir, DataLayout.UserFolder)).FullName;
        new ProgramStore(_dir).Uninspected(1);
        var health = new HealthMonitor(_dir, new AppSettingsStore(_dir), null);
        var data = health.Data();
        Assert.True(data.ProgramsBytes > 0);
        Assert.True(data.TotalBytes >= new FileInfo(Path.Combine(user, ProgramStore.FileName)).Length);
    }
}
