using Srv.Core.Pe;

namespace Srv.Core.Tests;

public class PeReaderTests
{
    private static PeInfo Read(byte[] bytes)
    {
        using var ms = new MemoryStream(bytes);
        var info = PeReader.TryRead(ms);
        Assert.NotNull(info);
        return info;
    }

    private static byte[] Random(int n, int seed = 1)
    {
        var b = new byte[n];
        new Random(seed).NextBytes(b);
        return b;
    }

    [Fact]
    public void Reads_headers()
    {
        var info = Read(new PeBuilder { Timestamp = 1_700_000_000, Subsystem = 3 }.Section(".text", new byte[64]).Build());
        Assert.Equal("x64", info.Machine);
        Assert.True(info.Is64Bit);
        Assert.False(info.IsDll);
        Assert.False(info.IsNative);
        Assert.Equal(3, info.Subsystem);
        Assert.False(info.IsDotNet);
        Assert.Equal(new DateTime(2023, 11, 14, 22, 13, 20, DateTimeKind.Utc), info.CompileTimeUtc);
        Assert.Equal(".text", info.EntryPointSection);
        Assert.Empty(info.Problems);
    }

    [Theory]
    [InlineData((ushort)0x014C, "x86")]
    [InlineData((ushort)0xAA64, "arm64")]
    [InlineData((ushort)0x1234, "0x1234")]
    public void Machine_names(ushort machine, string expected)
    {
        Assert.Equal(expected, Read(new PeBuilder { Machine = machine }.Section(".text", [1]).Build()).Machine);
    }

    [Fact]
    public void Dll_driver_and_dotnet_flags()
    {
        var dll = Read(new PeBuilder { Dll = true, DotNet = true }.Section(".text", [1]).Build());
        Assert.True(dll.IsDll);
        Assert.True(dll.IsDotNet);
        var driver = Read(new PeBuilder { Subsystem = 1 }.Section(".text", [1]).Build());
        Assert.True(driver.IsNative);
    }

    [Fact]
    public void Entropy_separates_random_from_plain_data()
    {
        var info = Read(new PeBuilder()
            .Section(".text", Random(8192))
            .Section(".data", new byte[8192], PeBuilder.Data)
            .Build());
        Assert.True(info.Sections[0].Entropy > 7.5, $"random: {info.Sections[0].Entropy}");
        Assert.Equal(0, info.Sections[1].Entropy);
        Assert.Equal(info.Sections[0].Entropy, info.MaxEntropy);
        Assert.True(info.Sections[0].Executable);
        Assert.False(info.Sections[1].Executable);
    }

    [Fact]
    public void Writable_executable_section()
    {
        var s = Read(new PeBuilder().Section("UPX0", [1, 2, 3], PeBuilder.ReadWriteExecute).Build()).Sections[0];
        Assert.Equal("UPX0", s.Name);
        Assert.True(s.Executable);
        Assert.True(s.Writable);
    }

    [Fact]
    public void Imports_are_counted()
    {
        var info = Read(new PeBuilder()
            .Section(".text", [0xC3])
            .Imports(("KERNEL32.dll", ["CreateFileW", "ReadFile", "CloseHandle"]), ("ADVAPI32.dll", ["RegOpenKeyExW"]))
            .Build());
        Assert.Equal(["KERNEL32.dll", "ADVAPI32.dll"], info.ImportedDlls);
        Assert.Equal(4, info.ImportedFunctions);
    }

    [Fact]
    public void No_imports()
    {
        var info = Read(new PeBuilder().Section(".text", [0xC3]).Build());
        Assert.Empty(info.ImportedDlls);
        Assert.Equal(0, info.ImportedFunctions);
    }

    [Fact]
    public void Reproducible_build_timestamp_is_not_a_time()
    {
        var info = Read(new PeBuilder { Timestamp = 0xF1234567 }.Section(".text", [1]).Debug(repro: true, pdb: null).Build());
        Assert.True(info.Reproducible);
        Assert.Null(info.CompileTimeUtc);
        Assert.Equal(0xF1234567u, info.RawTimestamp);
    }

    [Fact]
    public void Pdb_path_is_read()
    {
        var info = Read(new PeBuilder().Section(".text", [1]).Debug(repro: false, pdb: @"C:\Users\dev\src\tool\Release\tool.pdb").Build());
        Assert.False(info.Reproducible);
        Assert.Equal(@"C:\Users\dev\src\tool\Release\tool.pdb", info.PdbPath);
    }

    [Fact]
    public void Version_resource()
    {
        var info = Read(new PeBuilder()
            .Section(".text", [1])
            .Version(("CompanyName", "Microsoft Corporation"), ("OriginalFilename", "svchost.exe"), ("ProductName", "Microsoft® Windows® Operating System"), ("FileVersion", "10.0.26100.1"))
            .Build());
        Assert.NotNull(info.Version);
        Assert.Equal("Microsoft Corporation", info.Version.CompanyName);
        Assert.Equal("svchost.exe", info.Version.OriginalFilename);
        Assert.Equal("Microsoft® Windows® Operating System", info.Version.ProductName);
        Assert.Equal("10.0.26100.1", info.Version.FileVersion);
        Assert.Null(info.Version.InternalName);
    }

    [Fact]
    public void Version_block_with_no_strings()
    {
        var v = VersionInfoParser.Parse(PeBuilder.VersionBlock());
        Assert.NotNull(v);
        Assert.Null(v.CompanyName);
    }

    [Fact]
    public void Version_block_garbage_is_null()
    {
        Assert.Null(VersionInfoParser.Parse(Random(200)));
        Assert.Null(VersionInfoParser.Parse([]));
    }

    [Fact]
    public void Overlay_excludes_the_signature_at_the_end()
    {
        var info = Read(new PeBuilder { Overlay = Random(1000), SignatureBytes = 256 }.Section(".text", [1]).Build());
        Assert.True(info.HasEmbeddedSignature);
        Assert.Equal(1000, info.OverlayBytes);

        var plain = Read(new PeBuilder().Section(".text", [1]).Build());
        Assert.False(plain.HasEmbeddedSignature);
        Assert.Equal(0, plain.OverlayBytes);
    }

    [Fact]
    public void Entry_point_outside_every_section()
    {
        var info = Read(new PeBuilder { EntryPoint = 0x90000 }.Section(".text", [1]).Build());
        Assert.Null(info.EntryPointSection);
    }

    [Theory]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { (byte)'M' })]
    [InlineData(new byte[] { (byte)'P', (byte)'K', 3, 4 })]
    public void Not_a_pe_file(byte[] bytes)
    {
        using var ms = new MemoryStream(bytes);
        Assert.Null(PeReader.TryRead(ms));
    }

    [Fact]
    public void Mz_without_pe_header_is_not_a_pe_file()
    {
        var bytes = new byte[512];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        bytes[0x3C] = 0x80;
        using var ms = new MemoryStream(bytes);
        Assert.Null(PeReader.TryRead(ms));
    }

    [Fact]
    public void Truncated_file_reports_problems_instead_of_throwing()
    {
        var full = new PeBuilder().Section(".text", Random(4096)).Imports(("KERNEL32.dll", ["Sleep"])).Build();
        var info = Read(full[..0x600]);
        Assert.Contains(info.Problems, p => p.Contains("past the end", StringComparison.Ordinal));
    }

    [Fact]
    public void Random_bytes_after_a_valid_header_never_throw()
    {
        var template = new PeBuilder().Section(".text", [1]).Imports(("KERNEL32.dll", ["Sleep"])).Version(("CompanyName", "x")).Debug(true, "a.pdb").Build();
        var rng = new Random(7);
        for (var i = 0; i < 300; i++)
        {
            var copy = (byte[])template.Clone();
            for (var k = 0; k < 40; k++)
            {
                copy[rng.Next(0x40, copy.Length)] = (byte)rng.Next(256);
            }

            using var ms = new MemoryStream(copy);
            _ = PeReader.TryRead(ms);
        }
    }

    [Fact]
    public void Reads_a_real_managed_assembly()
    {
        var path = typeof(PeReader).Assembly.Location;
        var info = PeReader.TryRead(path);
        Assert.NotNull(info);
        Assert.True(info.IsDotNet);
        Assert.True(info.IsDll);
        Assert.Equal("Srv.Core.dll", info.Version?.OriginalFilename);
        Assert.True(info.Reproducible);
    }

    [Fact]
    public void Reads_a_real_native_dll_when_present()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "runtimes", "win-x64", "native", "e_sqlite3.dll");
        if (!File.Exists(path))
        {
            return; // Only shipped with the SQLite package's Windows runtimes.
        }

        var info = PeReader.TryRead(path);
        Assert.NotNull(info);
        Assert.Equal("x64", info.Machine);
        Assert.True(info.IsDll);
        Assert.False(info.IsDotNet);
        Assert.Contains(info.ImportedDlls, d => d.Equals("KERNEL32.dll", StringComparison.OrdinalIgnoreCase));
        Assert.True(info.ImportedFunctions > 10);
    }

    [Fact]
    public void Missing_file_is_null()
    {
        Assert.Null(PeReader.TryRead(Path.Combine(Path.GetTempPath(), "srv-no-such-file.exe")));
    }

    // ---- Mark of the Web -----------------------------------------------------------------------

    [Fact]
    public void Motw_internet_download()
    {
        var m = MarkOfTheWeb.Parse("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.test/page\r\nHostUrl=https://dl.example.test/setup.exe\r\n");
        Assert.NotNull(m);
        Assert.Equal(3, m.ZoneId);
        Assert.True(m.FromInternet);
        Assert.Equal("https://dl.example.test/setup.exe", m.HostUrl);
        Assert.Equal("https://example.test/page", m.ReferrerUrl);
    }

    [Fact]
    public void Motw_zone_only_and_store_writer()
    {
        var m = MarkOfTheWeb.Parse("\uFEFF[ZoneTransfer]\nZoneId=2\nLastWriterPackageFamilyName=Microsoft.WindowsTerminal_8wekyb3d8bbwe\n");
        Assert.NotNull(m);
        Assert.False(m.FromInternet);
        Assert.Null(m.HostUrl);
        Assert.Equal("Microsoft.WindowsTerminal_8wekyb3d8bbwe", m.LastWriterPackageFamilyName);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ZoneId=3")]
    [InlineData("[Other]\nZoneId=3")]
    public void Motw_without_zone_transfer_section(string text)
    {
        Assert.Null(MarkOfTheWeb.Parse(text));
    }

    [Fact]
    public void Motw_read_is_null_off_windows_or_without_stream()
    {
        var file = Path.Combine(Path.GetTempPath(), "srv-motw-" + Guid.NewGuid().ToString("N") + ".txt");
        File.WriteAllText(file, "x");
        try
        {
            Assert.Null(MarkOfTheWeb.Read(file));
        }
        finally
        {
            File.Delete(file);
        }
    }
}
