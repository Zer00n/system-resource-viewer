using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Srv.Ipc;

/// <summary>Well-known pipe names.</summary>
public static class PipeNames
{
    /// <summary>The service's command pipe (tray app and MCP server connect to it).</summary>
    public const string Service = "SystemResourceViewer.Service";
}

/// <summary>A call: <see cref="Method"/> with optional JSON parameters.</summary>
public sealed record IpcRequest(long Id, string Method, JsonElement? Params);

/// <summary>The answer to the request with the same <see cref="Id"/>.</summary>
public sealed record IpcResponse(long Id, bool Ok, JsonElement? Result, string? Error);

/// <summary>An error the handler wants the caller to see as-is.</summary>
public sealed class IpcException(string message) : Exception(message);

/// <summary>
/// Framing: each message is a 4-byte little-endian length followed by that many bytes of UTF-8 JSON.
/// Messages above <see cref="MaxMessageBytes"/> are refused on both ends.
/// </summary>
public static class IpcFraming
{
    public const int MaxMessageBytes = 4 * 1024 * 1024;

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static async Task WriteAsync<T>(Stream stream, T message, CancellationToken ct)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(message, Json);
        if (body.Length > MaxMessageBytes)
        {
            throw new IpcException($"message too large ({body.Length} bytes)");
        }

        var frame = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, body.Length);
        body.CopyTo(frame, 4);
        await stream.WriteAsync(frame, ct);
        await stream.FlushAsync(ct);
    }

    /// <summary>Reads one message. Null when the other end closed the pipe before a new message began.</summary>
    public static async Task<T?> ReadAsync<T>(Stream stream, CancellationToken ct)
        where T : class
    {
        var header = new byte[4];
        if (!await FillAsync(stream, header, allowEof: true, ct))
        {
            return null;
        }

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length < 0 || length > MaxMessageBytes)
        {
            throw new InvalidDataException($"bad message length {length}");
        }

        var body = new byte[length];
        await FillAsync(stream, body, allowEof: false, ct);
        return JsonSerializer.Deserialize<T>(body, Json) ?? throw new InvalidDataException("empty message");
    }

    private static async Task<bool> FillAsync(Stream stream, byte[] buffer, bool allowEof, CancellationToken ct)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var got = await stream.ReadAsync(buffer.AsMemory(read), ct);
            if (got == 0)
            {
                if (allowEof && read == 0)
                {
                    return false;
                }

                throw new EndOfStreamException("pipe closed in the middle of a message");
            }

            read += got;
        }

        return true;
    }
}
