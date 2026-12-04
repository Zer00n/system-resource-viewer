namespace Srv.Core.Pe;

/// <summary>
/// The Mark of the Web: the Zone.Identifier alternate data stream that browsers, mail clients and
/// archivers attach to downloaded files. Its URLs come from the downloader and are untrusted text.
/// </summary>
/// <param name="ZoneId">0 local machine, 1 intranet, 2 trusted, 3 internet, 4 restricted.</param>
public sealed record MarkOfTheWeb(int? ZoneId, string? HostUrl, string? ReferrerUrl, string? LastWriterPackageFamilyName)
{
    public const string StreamName = "Zone.Identifier";

    /// <summary>Reads the file's Zone.Identifier stream (Windows, NTFS). Null when there is none or it cannot be read.</summary>
    public static MarkOfTheWeb? TryRead(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            var stream = path + ":" + StreamName;
            var info = new FileInfo(stream);
            return info.Exists && info.Length <= 64 * 1024 ? Parse(File.ReadAllText(stream)) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Downloaded from the internet or a restricted zone.</summary>
    public bool FromInternet => ZoneId is 3 or 4;

    /// <summary>Parses the stream's INI text. Null if it has no [ZoneTransfer] section.</summary>
    public static MarkOfTheWeb? Parse(string text)
    {
        int? zone = null;
        string? host = null, referrer = null, writer = null;
        var inSection = false;
        var seen = false;
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim().TrimStart('﻿');
            if (line.StartsWith('['))
            {
                inSection = line.Equals("[ZoneTransfer]", StringComparison.OrdinalIgnoreCase);
                seen |= inSection;
                continue;
            }

            if (!inSection)
            {
                continue;
            }

            var eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (value.Length > 2048)
            {
                value = value[..2048];
            }

            switch (key.ToLowerInvariant())
            {
                case "zoneid" when int.TryParse(value, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var z):
                    zone = z;
                    break;
                case "hosturl":
                    host = value.Length == 0 ? null : value;
                    break;
                case "referrerurl":
                    referrer = value.Length == 0 ? null : value;
                    break;
                case "lastwriterpackagefamilyname":
                    writer = value.Length == 0 ? null : value;
                    break;
            }
        }

        return seen ? new MarkOfTheWeb(zone, host, referrer, writer) : null;
    }

    /// <summary>Reads the mark of <paramref name="path"/> on Windows (NTFS). Null when there is none or elsewhere.</summary>
    public static MarkOfTheWeb? Read(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            using var fs = new FileStream(path + ":" + StreamName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length > 64 * 1024)
            {
                return null;
            }

            using var reader = new StreamReader(fs, detectEncodingFromByteOrderMarks: true);
            return Parse(reader.ReadToEnd());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}
