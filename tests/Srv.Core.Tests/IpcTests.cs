using System.Text.Json;
using Srv.Ipc;

namespace Srv.Core.Tests;

public class IpcTests
{
    private static string Name() => "srv-test-" + Guid.NewGuid().ToString("N")[..12];

    private sealed record Echo(string Text, int Times);

    private static Task<object?> Handler(IpcCall call, CancellationToken ct) => call.Method switch
    {
        "echo" => Task.FromResult<object?>(new Echo(call.Get<Echo>()!.Text, call.Get<Echo>()!.Times + 1)),
        "nothing" => Task.FromResult<object?>(null),
        "fail" => throw new IpcException("not allowed"),
        "crash" => throw new InvalidOperationException("secret detail"),
        "big" => Task.FromResult<object?>(new string('x', IpcFraming.MaxMessageBytes)),
        "slow" => Slow(ct),
        _ => throw new IpcException($"unknown method {call.Method}"),
    };

    private static async Task<object?> Slow(CancellationToken ct)
    {
        await Task.Delay(200, ct);
        return "done";
    }

    private static async Task<(IpcServer Server, IpcClient Client)> Start(string name, Func<System.IO.Pipes.NamedPipeServerStream, string?>? refuse = null)
    {
        var server = new IpcServer(name, Handler, refuse: refuse);
        server.Start();
        var client = await IpcClient.ConnectAsync(name, TimeSpan.FromSeconds(5));
        return (server, client);
    }

    [Fact]
    public async Task Round_trip()
    {
        var (server, client) = await Start(Name());
        await using (server)
        await using (client)
        {
            var answer = await client.CallAsync<Echo>("echo", new Echo("hi", 1));
            Assert.Equal(new Echo("hi", 2), answer);
            Assert.Null(await client.CallAsync("nothing"));
        }
    }

    [Fact]
    public async Task Handler_errors_reach_the_caller()
    {
        var (server, client) = await Start(Name());
        await using (server)
        await using (client)
        {
            var e = await Assert.ThrowsAsync<IpcException>(() => client.CallAsync("fail"));
            Assert.Equal("not allowed", e.Message);
            var unknown = await Assert.ThrowsAsync<IpcException>(() => client.CallAsync("nope"));
            Assert.Contains("unknown method", unknown.Message);

            // Unexpected exceptions do not leak their message.
            var crash = await Assert.ThrowsAsync<IpcException>(() => client.CallAsync("crash"));
            Assert.DoesNotContain("secret", crash.Message);

            // The connection still works afterwards.
            Assert.Equal(new Echo("a", 1), await client.CallAsync<Echo>("echo", new Echo("a", 0)));
        }
    }

    [Fact]
    public async Task Oversized_answer_is_an_error_not_a_hang()
    {
        var (server, client) = await Start(Name());
        await using (server)
        await using (client)
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var e = await Assert.ThrowsAsync<IpcException>(() => client.CallAsync("big", ct: cts.Token));
            Assert.Contains("too large", e.Message);
            Assert.Equal(new Echo("a", 1), await client.CallAsync<Echo>("echo", new Echo("a", 0)));
        }
    }

    [Fact]
    public async Task Several_clients_at_once()
    {
        var name = Name();
        var server = new IpcServer(name, Handler);
        server.Start();
        await using (server)
        {
            var clients = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => IpcClient.ConnectAsync(name, TimeSpan.FromSeconds(5))));
            var answers = await Task.WhenAll(clients.Select(c => c.CallAsync<string>("slow")));
            Assert.All(answers, a => Assert.Equal("done", a));
            foreach (var c in clients)
            {
                await c.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task Refused_client_is_told_why_and_dropped()
    {
        var name = Name();
        var calls = 0;
        var server = new IpcServer(name, (call, ct) => { Interlocked.Increment(ref calls); return Handler(call, ct); }, refuse: _ => "not our program");
        server.Start();
        await using (server)
        {
            await using var client = await IpcClient.ConnectAsync(name, TimeSpan.FromSeconds(5));
            var e = await Assert.ThrowsAsync<IpcException>(() => client.CallAsync("echo", new Echo("x", 0)));
            Assert.Equal("not our program", e.Message);
            await Assert.ThrowsAnyAsync<IOException>(() => client.CallAsync("echo", new Echo("x", 0)));
            Assert.Equal(1, server.Refused);
            Assert.Equal(0, calls);
        }
    }

    [Fact]
    public async Task A_failing_check_refuses()
    {
        var name = Name();
        var server = new IpcServer(name, Handler, refuse: _ => throw new InvalidOperationException("boom"));
        server.Start();
        await using (server)
        {
            await using var client = await IpcClient.ConnectAsync(name, TimeSpan.FromSeconds(5));
            var e = await Assert.ThrowsAsync<IpcException>(() => client.CallAsync("echo", new Echo("x", 0)));
            Assert.Contains("could not be checked", e.Message);
        }
    }

    [Fact]
    public async Task No_server_times_out()
    {
        await Assert.ThrowsAsync<TimeoutException>(() => IpcClient.ConnectAsync(Name(), TimeSpan.FromMilliseconds(300)));
    }

    [Fact]
    public async Task Bad_length_is_rejected()
    {
        using var ms = new MemoryStream([0xFF, 0xFF, 0xFF, 0x7F]);
        await Assert.ThrowsAsync<InvalidDataException>(() => IpcFraming.ReadAsync<IpcRequest>(ms, CancellationToken.None));
    }

    [Fact]
    public async Task Framing_round_trip_and_clean_end()
    {
        using var ms = new MemoryStream();
        await IpcFraming.WriteAsync(ms, new IpcRequest(7, "m", JsonSerializer.SerializeToElement(new { a = 1 })), CancellationToken.None);
        ms.Position = 0;
        var r = await IpcFraming.ReadAsync<IpcRequest>(ms, CancellationToken.None);
        Assert.Equal(7, r!.Id);
        Assert.Equal("m", r.Method);
        Assert.Equal(1, r.Params!.Value.GetProperty("a").GetInt32());
        Assert.Null(await IpcFraming.ReadAsync<IpcRequest>(ms, CancellationToken.None));
    }

    [Fact]
    public async Task Truncated_message_is_an_error()
    {
        using var ms = new MemoryStream([10, 0, 0, 0, (byte)'{']);
        await Assert.ThrowsAsync<EndOfStreamException>(() => IpcFraming.ReadAsync<IpcRequest>(ms, CancellationToken.None));
    }
}
