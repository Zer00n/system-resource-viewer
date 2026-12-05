"""Asks Claude Code the typical questions (eval/questions.json) over the MCP server replaying a fixture,
and measures what task book §9.3 asks for: tokens and time per question, and how many of the evidence
fields the answer cites really exist in the tools' answers (citations.py).

usage: python run-agent-eval.py --server <SystemResourceViewer.exe | srv-eval> --fixture <folder|zip> --out <results.json>
                                [--questions eval/questions.json] [--only boot,suspect] [--model <model>] [--md <out.md>]

Needs the `claude` CLI signed in. Only the MCP tools are available to the agent (no shell, no files), and
agent/ANALYSIS_GUIDE.md is appended to its system prompt the way the skill would load it.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import citations  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def run_one(question, args, config, guide):
    cmd = ["claude", "-p", question, "--output-format", "stream-json", "--verbose",
           "--mcp-config", config, "--strict-mcp-config", "--tools", "",
           "--allowedTools", "mcp__srv", "--append-system-prompt", guide]
    if args.model:
        cmd += ["--model", args.model]
    t = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=args.timeout)
    wall = time.perf_counter() - t
    pending, results, calls, final = {}, {}, [], None
    for line in p.stdout.splitlines():
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("type") == "assistant":
            for b in msg.get("message", {}).get("content", []):
                if b.get("type") == "tool_use":
                    name = b["name"].split("__")[-1]
                    pending[b["id"]] = name
                    calls.append({"tool": name, "input": b.get("input")})
        elif msg.get("type") == "user":
            content = msg.get("message", {}).get("content", [])
            for b in content if isinstance(content, list) else []:
                if b.get("type") == "tool_result" and b.get("tool_use_id") in pending:
                    raw = b.get("content")
                    text = raw if isinstance(raw, str) else "".join(x.get("text", "") for x in raw or [] if isinstance(x, dict))
                    try:
                        results.setdefault(pending[b["tool_use_id"]], []).append(json.loads(text))
                    except json.JSONDecodeError:
                        pass
        elif msg.get("type") == "result":
            final = msg
    if final is None:
        return {"error": (p.stderr or p.stdout)[-2000:], "wall_s": round(wall, 1)}
    answer = final.get("result") or ""
    rows, summary = citations.check(answer, results)
    usage = final.get("usage") or {}
    return {
        "answer": answer,
        "tool_calls": calls,
        "duration_s": round((final.get("duration_ms") or wall * 1000) / 1000, 1),
        "wall_s": round(wall, 1),
        "turns": final.get("num_turns"),
        "cost_usd": final.get("total_cost_usd"),
        "usage": usage,
        "tokens_in": (usage.get("input_tokens") or 0) + (usage.get("cache_read_input_tokens") or 0) + (usage.get("cache_creation_input_tokens") or 0),
        "tokens_out": usage.get("output_tokens") or 0,
        "citations": rows,
        "citation_summary": summary,
        "says_safe": any(w in answer for w in ("是安全的", "很安全", "可以放心", "没有风险")),
    }


def markdown(out):
    lines = ["| 问题 | 工具调用 | 轮次 | 输入 token | 输出 token | 耗时 | 引用 | 有效 | 有效率 |", "|---|---|---|---|---|---|---|---|---|"]
    for r in out["questions"]:
        x = r["result"]
        if "error" in x:
            lines.append(f"| {r['id']} | 失败 | | | | {x['wall_s']} s | | | |")
            continue
        s = x["citation_summary"]
        rate = f"{s['rate']:.0%}" if s["rate"] is not None else "—"
        lines.append(f"| {r['id']} | {len(x['tool_calls'])} | {x['turns']} | {x['tokens_in']} | {x['tokens_out']} | {x['duration_s']} s | {s['citations']} | {s['valid']} | {rate} |")
    t = out["totals"]
    lines.append("")
    lines.append(f"合计：引用 {t['citations']} 条，有效 {t['valid']} 条（{t['rate']:.0%}）；平均每题输入 {t['avg_in']:.0f}、输出 {t['avg_out']:.0f} token，平均 {t['avg_s']:.1f} 秒。" if t["rate"] is not None else "没有可核对的引用。")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--fixture", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--md")
    ap.add_argument("--questions", default=os.path.join(ROOT, "eval", "questions.json"))
    ap.add_argument("--only")
    ap.add_argument("--model")
    ap.add_argument("--timeout", type=int, default=600)
    args = ap.parse_args()

    with open(os.path.join(ROOT, "agent", "ANALYSIS_GUIDE.md"), encoding="utf-8") as f:
        guide = f.read()
    qs = json.load(open(args.questions, encoding="utf-8"))["questions"]
    if args.only:
        keep = set(args.only.split(","))
        qs = [q for q in qs if q["id"] in keep]
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as cfg:
        json.dump({"mcpServers": {"srv": {"type": "stdio", "command": args.server, "args": ["mcp", "--fixture", os.path.abspath(args.fixture)]}}}, cfg)
    out = {"fixture": os.path.abspath(args.fixture), "model": args.model, "questions": []}
    try:
        for q in qs:
            print(f"{q['id']}: {q['question']}", flush=True)
            r = run_one(q["question"], args, cfg.name, guide)
            out["questions"].append({**q, "result": r})
            if "error" in r:
                print(f"  failed: {r['error'][:300]}")
            else:
                s = r["citation_summary"]
                print(f"  {len(r['tool_calls'])} tool calls, {r['tokens_in']} in / {r['tokens_out']} out tokens, {r['duration_s']} s, citations {s['valid']}/{s['citations']}")
                for c in r["citations"]:
                    if not c["valid"]:
                        print(f"    invalid: {c['text']}")
    finally:
        os.unlink(cfg.name)
    ok = [q["result"] for q in out["questions"] if "error" not in q["result"]]
    n = sum(r["citation_summary"]["citations"] for r in ok)
    v = sum(r["citation_summary"]["valid"] for r in ok)
    out["totals"] = {
        "questions": len(out["questions"]), "answered": len(ok), "citations": n, "valid": v, "rate": (v / n) if n else None,
        "avg_in": sum(r["tokens_in"] for r in ok) / max(1, len(ok)), "avg_out": sum(r["tokens_out"] for r in ok) / max(1, len(ok)),
        "avg_s": sum(r["duration_s"] for r in ok) / max(1, len(ok)), "says_safe": sum(1 for r in ok if r["says_safe"]),
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    md = markdown(out)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(md)
    print(md)


if __name__ == "__main__":
    main()
