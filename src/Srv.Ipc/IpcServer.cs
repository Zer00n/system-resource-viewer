using System.IO.Pipes;
using System.Text.Json;

namespace Srv.Ipc;

/// <summary>Handles one call. Throw <see cref="IpcException"/> for an error the caller should see.</summary>
public delegate Task<object?> IpcHandler(IpcCall call, CancellationToken ct);

/// <summary>A request as the handler sees it, with the connection it came from.</summary>
public sealed record IpcCall(string Method, JsonElement? Params, NamedPipeServerStream Pipe)
{
    public T? Get<T>() => Params is { } p ? p.Deserialize<T>(IpcFraming.Json) : default;
}

/// <summary>
/// Serves a named pipe: any number of clients (up to <c>maxClients</c>), each sending requests one at
/// a time. The pipe itself, and so who may connect, comes from <c>createPipe</c>; the Windows host
/// passes a pipe with an access-control list.
/// </summary>
public sealed class IpcServer : IAsyncDisposable
{
    private readonly string _name;
    private readonly IpcHandler _handler;
    private readonly Func<string, NamedPipeServerStream> _createPipe;
    private readonly Func<NamedPipeServerStream, bool> _accept;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Task> _connections = [];
    private Task? _listen;

    /// <param name="createPipe">Creates one server instance of the pipe; default: any local user may connect.</param>
    /// <param name="accept">Checks a connected client (e.g. its process path); false drops it before any request is read.</param>
    public IpcServer(string name, IpcHandler handler, Func<string, NamedPipeServerStream>? createPipe = null, Func<NamedPipeServerStream, bool>? accept = null, int maxClients = 8)
    {
        _name = name;
        _handler = handler;
        MaxClients = maxClients;
        _createPipe = createPipe ?? (n => new NamedPipeServerStream(n, PipeDirection.InOut, maxClients, PipeTransmissionMode.Byte, PipeOptions.Asynchronous));
        _accept = accept ?? (_ => true);
    }

    public int MaxClients { get; }

    /// <summary>Clients refused by the accept check since start.</summary>
    public int Refused { get; private set; }

    public void Start() => _listen ??= Task.Run(ListenAsync);

    private async Task ListenAsync()
    {
        var ct = _stop.Token;
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream pipe;
            try
            {
                pipe = _createPipe(_name);
            }
            catch (IOException)
            {
                // All instances busy: wait for one to free up.
                await Task.Delay(200, ct).ConfigureAwait(false);
                continue;
            }

            try
            {
                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync();
                break;
            }
            catch (IOException)
            {
                await pipe.DisposeAsync();
                continue;
            }

            if (!_accept(pipe))
            {
                Refused++;
                await pipe.DisposeAsync();
                continue;
            }

            lock (_connections)
            {
                _connections.RemoveAll(t => t.IsCompleted);
                _connections.Add(Task.Run(() => ServeAsync(pipe, ct), CancellationToken.None));
            }
        }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using var _ = pipe;
        try
        {
            while (!ct.IsCancellationRequested && pipe.IsConnected)
            {
                var request = await IpcFraming.ReadAsync<IpcRequest>(pipe, ct).ConfigureAwait(false);
                if (request is null)
                {
                    return;
                }

                IpcResponse response;
                try
                {
                    var result = await _handler(new IpcCall(request.Method, request.Params, pipe), ct).ConfigureAwait(false);
                    response = new IpcResponse(request.Id, true, result is null ? null : JsonSerializer.SerializeToElement(result, IpcFraming.Json), null);
                }
                catch (IpcException e)
                {
                    response = new IpcResponse(request.Id, false, null, e.Message);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    response = new IpcResponse(request.Id, false, null, $"{request.Method} failed: {e.GetType().Name}");
                }

                try
                {
                    await IpcFraming.WriteAsync(pipe, response, ct).ConfigureAwait(false);
                }
                catch (IpcException e)
                {
                    // Answer too large: nothing was written yet, so the caller can still be told.
                    await IpcFraming.WriteAsync(pipe, new IpcResponse(request.Id, false, null, e.Message), ct).ConfigureAwait(false);
                }
            }
        }
        catch (Exception e) when (e is IOException or InvalidDataException or JsonException or OperationCanceledException or ObjectDisposedException)
        {
            // Client went away or sent garbage: drop the connection.
        }
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        if (_listen is not null)
        {
            await _listen.ConfigureAwait(false);
        }

        Task[] open;
        lock (_connections)
        {
            open = [.. _connections];
        }

        await Task.WhenAll(open).ConfigureAwait(false);
        _stop.Dispose();
    }
}
