using Srv.Core;

namespace Srv.Core.Tests;

public class PathBucketerTests
{
    private readonly PathBucketer _bucketer = new(depth: 3);

    [Theory]
    [InlineData(null, PathBucketer.UnknownBucket)]
    [InlineData("", PathBucketer.UnknownBucket)]
    [InlineData("   ", PathBucketer.UnknownBucket)]
    [InlineData(@"C:\$Mft", PathBucketer.NtfsMetadataBucket)]
    [InlineData(@"C:\$Extend\$UsnJrnl:$J", PathBucketer.NtfsMetadataBucket)]
    [InlineData(@"C:\pagefile.sys", @"C:\")]
    [InlineData(@"c:\Windows\System32\config\SOFTWARE", @"C:\Windows\System32\config")]
    [InlineData(@"C:\Windows\SoftwareDistribution\Download\abc\def\file.cab", @"C:\Windows\SoftwareDistribution\Download")]
    [InlineData(@"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Cache\f_0001", @"%USERPROFILE%\AppData\Local\Google")]
    [InlineData(@"C:\Users\alice\ntuser.dat", @"%USERPROFILE%\")]
    [InlineData(@"D:\Data\x.bin", @"D:\Data")]
    [InlineData(@"\Device\HarddiskVolume3\Windows\Temp\a.tmp", @"\Device\HarddiskVolume3\Windows\Temp")]
    [InlineData(@"\Device\HarddiskVolume3\$Mft", PathBucketer.NtfsMetadataBucket)]
    public void Buckets_paths(string? path, string expected)
    {
        Assert.Equal(expected, _bucketer.Bucket(path));
    }

    [Fact]
    public void User_name_is_never_in_the_bucket()
    {
        var bucket = _bucketer.Bucket(@"C:\Users\alice\Documents\secret\plan.docx");
        Assert.DoesNotContain("alice", bucket);
        Assert.Equal(@"%USERPROFILE%\Documents\secret", bucket);
    }

    [Fact]
    public void Depth_must_be_positive()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new PathBucketer(0));
    }

    [Theory]
    [InlineData(@"\Device\HarddiskVolume3\Windows\System32\drivers\x.sys", @"C:\Windows\System32\drivers")]
    [InlineData(@"\Device\HarddiskVolume3\Users\alice\AppData\Roaming\x.db", @"%USERPROFILE%\AppData\Roaming")]
    [InlineData(@"\Device\HarddiskVolume4", @"D:\")]
    [InlineData(@"\Device\HarddiskVolume4\$LogFile", PathBucketer.NtfsMetadataBucket)]
    [InlineData(@"\Device\HarddiskVolume9\EFI\Boot\x.efi", @"\Device\HarddiskVolume9\EFI\Boot")]
    public void Device_paths_use_drive_letters_when_known(string path, string expected)
    {
        var b = new PathBucketer(3, new Dictionary<string, string> { ["HarddiskVolume3"] = "C:", ["harddiskvolume4"] = "D:" });
        Assert.Equal(expected, b.Bucket(path));
    }
}
