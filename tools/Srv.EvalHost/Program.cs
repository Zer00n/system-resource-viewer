using System.Reflection;
using Srv.Mcp;
using Srv.Mcp.Eval;
using Srv.Storage.Fixtures;

// srv-eval: the replay half of M6 on any OS (the export needs Windows: SystemResourceViewer fixture export).
//   srv-eval mcp --fixture <path> [--no-redact] [--hide-user]
//   srv-eval eval --fixture <path> [--scenario s.json] [--weights w.json] [--json o] [--md o]
//   srv-eval fixture info <path>
//   srv-eval capacity --data-dir <path>
Console.OutputEncoding = System.Text.Encoding.UTF8;
var version = typeof(EvalCli).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "dev";
var command = args.Length > 0 ? args[0] : null;
var rest = args.Length > 0 ? args[1..] : [];
switch (command)
{
    case "mcp":
        var o = EvalCli.Options.Parse(rest, ["--fixture"], ["--no-redact", "--hide-user"]);
        if (o.Error is not null || o.Value("--fixture") is not { } path)
        {
            Console.Error.WriteLine("usage: srv-eval mcp --fixture <folder|zip> [--no-redact] [--hide-user]");
            return 2;
        }

        using (var fixture = FixtureStore.Open(path))
        {
            using var stop = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                stop.Cancel();
            };
            var ctx = McpContext.FromFixture(fixture, new Redactor(!o.Flag("--no-redact"), o.Flag("--hide-user")));
            Console.Error.WriteLine($"srv-eval mcp: replaying {path} ({fixture.Manifest.Scenario ?? "no label"}) read-only.");
            await SrvMcpServer.RunStdioAsync(ctx, version, stop.Token);
        }

        return 0;
    case "eval":
        return await EvalCli.EvalAsync(rest, dir => new McpContext(dir), CancellationToken.None);
    case "fixture" when rest.Length > 0 && rest[0] == "info":
        return await EvalCli.FixtureAsync(rest, ".", () => throw new PlatformNotSupportedException(), @"C:\Windows", null, CancellationToken.None);
    case "capacity":
        return EvalCli.Capacity(rest, ".");
    default:
        Console.Error.WriteLine("usage: srv-eval (mcp --fixture <path> | eval ... | fixture info <path> | capacity --data-dir <path>)");
        return 2;
}
