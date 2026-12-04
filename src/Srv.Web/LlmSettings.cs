using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Srv.Core;

namespace Srv.Web;

/// <summary>
/// Settings for an OpenAI-compatible chat completions endpoint, entered by the user in the web UI.
/// </summary>
public sealed record LlmSettings
{
    /// <summary>Base URL up to and including the version, e.g. https://api.openai.com/v1 or http://127.0.0.1:11434/v1.</summary>
    public string BaseUrl { get; init; } = string.Empty;

    public string Model { get; init; } = string.Empty;

    /// <summary>Null to leave the parameter out (some reasoning models reject it).</summary>
    public double? Temperature { get; init; } = 0.3;

    public double? TopP { get; init; }

    public int MaxTokens { get; init; } = 1500;

    public int TimeoutSeconds { get; init; } = 120;

    /// <summary>Overrides <see cref="LlmPrompt.DefaultSystemPrompt"/> when set.</summary>
    public string? SystemPrompt { get; init; }

    [JsonIgnore]
    public bool IsComplete => Uri.TryCreate(BaseUrl, UriKind.Absolute, out _) && Model.Length > 0;

    /// <summary>Checks ranges; returns the first problem in plain Chinese, or null.</summary>
    public string? Validate()
    {
        if (!Uri.TryCreate(BaseUrl, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps))
        {
            return "接口地址需要是 http:// 或 https:// 开头的完整地址";
        }

        if (string.IsNullOrWhiteSpace(Model))
        {
            return "请填写模型名称";
        }

        if (Temperature is < 0 or > 2)
        {
            return "温度需要在 0 到 2 之间";
        }

        if (TopP is <= 0 or > 1)
        {
            return "top_p 需要大于 0、不超过 1";
        }

        if (MaxTokens is < 64 or > 32768)
        {
            return "最大输出长度需要在 64 到 32768 之间";
        }

        if (TimeoutSeconds is < 10 or > 600)
        {
            return "超时需要在 10 到 600 秒之间";
        }

        return null;
    }
}

/// <summary>
/// Keeps <see cref="LlmSettings"/> and the API key in <c>&lt;data-dir&gt;\llm.json</c>. The key is
/// encrypted with Windows DPAPI for the current user, so the file is useless on another account or
/// machine. On other systems (tests, development) it is only base64-encoded, and says so.
/// </summary>
public sealed class LlmSettingsStore(string dataDir)
{
    public const string FileName = "llm.json";
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("SystemResourceViewer.llm.v1");
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly object _gate = new();

    private string Path => System.IO.Path.Combine(DataLayout.UserDir(dataDir), FileName);

    /// <summary>"DPAPI" on Windows, "base64" elsewhere.</summary>
    public static string KeyProtection => OperatingSystem.IsWindows() ? "DPAPI" : "base64";

    public (LlmSettings Settings, string? ApiKey) Load()
    {
        lock (_gate)
        {
            if (!File.Exists(Path))
            {
                return (new LlmSettings(), null);
            }

            var file = JsonSerializer.Deserialize<StoredFile>(File.ReadAllText(Path), Json) ?? new StoredFile();
            return (file.Settings ?? new LlmSettings(), Unprotect(file.ApiKey));
        }
    }

    /// <param name="apiKey">New key; null keeps the stored one.</param>
    /// <param name="clearKey">Removes the stored key.</param>
    public void Save(LlmSettings settings, string? apiKey, bool clearKey)
    {
        lock (_gate)
        {
            var key = clearKey ? null : apiKey ?? Load().ApiKey;
            Directory.CreateDirectory(dataDir);
            var file = new StoredFile { Settings = settings, ApiKey = Protect(key) };
            var tmp = Path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(file, Json));
            File.Move(tmp, Path, overwrite: true);
        }
    }

    /// <summary>Shows only enough of a key to recognize it: "sk-…a1b2".</summary>
    public static string? Hint(string? key) =>
        key is null ? null
        : key.Length <= 8 ? new string('•', key.Length)
        : key[..3] + "…" + key[^4..];

    private static string? Protect(string? key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return null;
        }

        var bytes = Encoding.UTF8.GetBytes(key);
        return OperatingSystem.IsWindows()
            ? "dpapi:" + Convert.ToBase64String(ProtectedData.Protect(bytes, Entropy, DataProtectionScope.CurrentUser))
            : "base64:" + Convert.ToBase64String(bytes);
    }

    private static string? Unprotect(string? stored)
    {
        if (string.IsNullOrEmpty(stored))
        {
            return null;
        }

        try
        {
            if (stored.StartsWith("dpapi:", StringComparison.Ordinal) && OperatingSystem.IsWindows())
            {
                return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(stored[6..]), Entropy, DataProtectionScope.CurrentUser));
            }

            if (stored.StartsWith("base64:", StringComparison.Ordinal))
            {
                return Encoding.UTF8.GetString(Convert.FromBase64String(stored[7..]));
            }
        }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            // Encrypted by another Windows account or machine: treat as no key; the user enters it again.
        }

        return null;
    }

    private sealed class StoredFile
    {
        public LlmSettings? Settings { get; set; }

        public string? ApiKey { get; set; }
    }
}
