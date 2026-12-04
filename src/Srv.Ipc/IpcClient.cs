using System.IO.Pipes;
using System.Text.Json;

namespace Srv.Ipc;

/// <summary>One connection to an <see cref="IpcServer"/>. Calls are sent one at a time.</summary>
public sealed class IpcClient : IAsyncDisposable
{
    private readonly NamedPipeClientStream _pipe;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private long _nextId;

    private IpcClient(NamedPipeClientStream pipe) => _pipe = pipe;

    /// <summary>Connects, or throws <see cref="TimeoutException"/> when nobody serves the pipe in time.</summary>
    public static async Task<IpcClient> ConnectAsync(string name, TimeSpan timeout, CancellationToken ct = default)
    {
        var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await pipe.ConnectAsync((int)timeout.TotalMilliseconds, ct).ConfigureAwait(false);
            return new IpcClient(pipe);
        }
        catch
        {
            await pipe.DisposeAsync();
            throw;
        }
    }

    /// <summary>Calls <paramref name="method"/>. Throws <see cref="IpcException"/> with the server's message when it fails.</summary>
    public async Task<T?> CallAsync<T>(string method, object? parameters = null, CancellationToken ct = default)
    {
        var result = await CallAsync(method, parameters, ct).ConfigureAwait(false);
        return result is { } r ? r.Deserialize<T>(IpcFraming.Json) : default;
    }

    public async Task<JsonElement?> CallAsync(string method, object? parameters = null, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var id = Interlocked.Increment(ref _nextId);
            var p = parameters is null ? (JsonElement?)null : JsonSerializer.SerializeToElement(parameters, IpcFraming.Json);
            await IpcFraming.WriteAsync(_pipe, new IpcRequest(id, method, p), ct).ConfigureAwait(false);
            var response = await IpcFraming.ReadAsync<IpcResponse>(_pipe, ct).ConfigureAwait(false)
                ?? throw new IOException("the server closed the connection");
            if (response.Id != id)
            {
                throw new InvalidDataException($"answer {response.Id} for request {id}");
            }

            return response.Ok ? response.Result : throw new IpcException(response.Error ?? "failed");
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _pipe.DisposeAsync();
        _gate.Dispose();
    }
}
