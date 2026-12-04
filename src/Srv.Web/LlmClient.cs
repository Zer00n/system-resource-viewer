using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Srv.Core;

namespace Srv.Web;

/// <summary>The model's answer.</summary>
public sealed record LlmAnswer(string Text, string Model, int? PromptTokens, int? CompletionTokens, long ElapsedMs);

/// <summary>A failed call, with a message meant for the user.</summary>
public sealed class LlmException(string message) : Exception(message);

/// <summary>Calls an OpenAI-compatible <c>POST {baseUrl}/chat/completions</c>.</summary>
public sealed class LlmClient(HttpMessageHandler? handler = null)
{
    public async Task<LlmAnswer> CompleteAsync(LlmSettings s, string? apiKey, string system, string user, CancellationToken ct)
    {
        if (!s.IsComplete)
        {
            throw new LlmException("还没有配置大模型：请先在“大模型设置”里填写接口地址和模型名称。");
        }

        var body = new JsonObject
        {
            ["model"] = s.Model,
            ["messages"] = new JsonArray
            {
                new JsonObject { ["role"] = "system", ["content"] = system },
                new JsonObject { ["role"] = "user", ["content"] = user },
            },
            ["max_tokens"] = s.MaxTokens,
            ["stream"] = false,
        };
        if (s.Temperature is { } t)
        {
            body["temperature"] = t;
        }

        if (s.TopP is { } p)
        {
            body["top_p"] = p;
        }

        using var http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
        http.Timeout = TimeSpan.FromSeconds(s.TimeoutSeconds);
        using var req = new HttpRequestMessage(HttpMethod.Post, s.BaseUrl.TrimEnd('/') + "/chat/completions")
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        if (!string.IsNullOrEmpty(apiKey))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
        }

        var sw = Stopwatch.StartNew();
        HttpResponseMessage res;
        try
        {
            res = await http.SendAsync(req, ct);
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new LlmException($"等待 {s.TimeoutSeconds} 秒仍没有响应，可以在设置里调大超时，或换一个更快的模型。");
        }
        catch (HttpRequestException e)
        {
            throw new LlmException($"连接不上接口地址 {s.BaseUrl}：{e.Message}");
        }

        using (res)
        {
            var text = await res.Content.ReadAsStringAsync(ct);
            if (!res.IsSuccessStatusCode)
            {
                throw new LlmException($"接口返回 HTTP {(int)res.StatusCode}：{ErrorMessage(text)}");
            }

            try
            {
                var json = JsonNode.Parse(text);
                var content = json?["choices"]?[0]?["message"]?["content"]?.GetValue<string>();
                if (string.IsNullOrWhiteSpace(content))
                {
                    throw new LlmException("接口返回了空内容。如果是推理模型，可能是最大输出长度太小，内容都用在了思考上。");
                }

                var usage = json?["usage"];
                return new LlmAnswer(
                    content.Trim(),
                    json?["model"]?.GetValue<string>() ?? s.Model,
                    usage?["prompt_tokens"]?.GetValue<int>(),
                    usage?["completion_tokens"]?.GetValue<int>(),
                    sw.ElapsedMilliseconds);
            }
            catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException)
            {
                throw new LlmException("接口返回的不是 OpenAI 兼容格式，请检查接口地址是否以 /v1 之类的版本结尾。");
            }
        }
    }

    /// <summary>The "error.message" of an OpenAI-style error body, else the start of the body.</summary>
    private static string ErrorMessage(string body)
    {
        try
        {
            if (JsonNode.Parse(body)?["error"] is { } err)
            {
                return (err["message"] ?? err).ToString();
            }
        }
        catch (JsonException)
        {
        }

        body = body.Trim();
        return body.Length > 300 ? body[..300] + "…" : body.Length == 0 ? "（无内容）" : body;
    }
}
