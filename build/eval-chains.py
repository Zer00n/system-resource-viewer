"""Runs the tool chains agent/ANALYSIS_GUIDE.md recommends for each typical question against a fixture,
without a model (M6, task book §9.3 "token 消耗和响应时间" — the tool side). For each call: time, size of the
answer in characters, an estimate of its tokens (characters / 4; the model's real count comes from
eval/agent/run-agent-eval.py), and the largest list (must be ≤ 200).

usage: python eval-chains.py <server-exe> <fixture-folder> <out.json> [--host srv-eval]
       server-exe is SystemResourceViewer.exe, or srv-eval (tools/Srv.EvalHost) on Linux and macOS.
"""
import json
import os
import sqlite3
import subprocess
import sys
import time

EXE, FIXTURE, OUT = sys.argv[1], sys.argv[2], sys.argv[3]


def max_rows(v):
    if isinstance(v, list):
        return max([len(v)] + [max_rows(x) for x in v])
    if isinstance(v, dict):
        return max([0] + [max_rows(x) for x in v.values()])
    return 0


class Client:
    def __init__(self):
        self.p = subprocess.Popen([EXE, "mcp", "--fixture", FIXTURE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.id = 0
        self.calls = []

    def request(self, method, params):
        self.id += 1
        self.p.stdin.write((json.dumps({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}) + "\n").encode())
        self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise SystemExit(f"server closed during {method}")
            msg = json.loads(line)
            if msg.get("id") == self.id:
                if "error" in msg:
                    raise SystemExit(f"{method}: {msg['error']}")
                return msg["result"]

    def call(self, tool, args=None):
        t = time.perf_counter()
        r = self.request("tools/call", {"name": tool, "arguments": args or {}})
        ms = (time.perf_counter() - t) * 1000
        text = "".join(c.get("text", "") for c in r.get("content", []))
        error = bool(r.get("isError"))
        data = None if error else json.loads(text)
        rows = 0 if data is None else max_rows(data)
        self.calls.append({"tool": tool, "args": args or {}, "ms": round(ms, 1), "chars": len(text), "est_tokens": (len(text) + 3) // 4, "max_rows": rows, "error": error})
        if rows > 200:
            raise SystemExit(f"{tool} returned {rows} rows")
        return data or {}

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=30)


def manifest():
    c = sqlite3.connect(f"file:{os.path.join(FIXTURE, 'fixture.db')}?mode=ro", uri=True)
    return json.loads(c.execute("SELECT value FROM meta WHERE key = 'manifest'").fetchone()[0])


def iso(s):
    # Manifest times are UTC ISO strings; the tools want a zone, which they have (Z or +00:00).
    return s if s.endswith("Z") or "+" in s[10:] else s + "Z"


def is_path(s):
    return isinstance(s, str) and len(s) > 3 and s[1] == ":" and s[2] == "\\"


def chains(c, m):
    start, end = iso(m["from_utc"]), iso(m["to_utc"])

    def boot():
        s = c.call("get_sessions", {"since": start, "until": end})
        sid = s.get("sessions", [{}])[0].get("session_id") if s.get("sessions") else None
        b = c.call("boot_report", {"session_id": sid} if sid else {})
        for item in [i for i in b.get("items", []) if i.get("first_appeared_recently")][:3]:
            t = item.get("target_untrusted")
            if is_path(t):
                c.call("file_provenance", {"path": t})
            else:
                c.call("list_persistence", {"filter": item.get("name_untrusted", "")[:40]})

    def window():
        c.call("timeline", {"start": start, "end": end})
        c.call("changes_since", {"ts": start})
        raw = c.call("timeline", {"start": start, "end": end, "kinds": "process", "raw": True, "limit": 50})
        keys = [r["process_key"] for r in raw.get("rows", []) if r.get("process_key")]
        if keys:
            c.call("process_lineage", {"process_key": keys[-1]})
            c.call("process_activity", {"process_key": keys[-1]})

    def installer():
        apps = c.call("list_apps", {"filter": "srvci-green", "limit": 20})
        if not apps.get("apps"):
            apps = c.call("list_apps", {"limit": 20})
        if apps.get("apps"):
            app = c.call("get_app", {"app_id": apps["apps"][0]["app_id"]})
            progs = [p.get("path_untrusted") for p in app.get("programs", []) if is_path(p.get("path_untrusted"))]
            if progs:
                c.call("file_provenance", {"path": progs[0]})

    def suspect():
        s = c.call("list_suspects", {"min_tier": "hint", "limit": 20})
        if s.get("items"):
            pack = c.call("get_evidence_pack", {"item_id": s["items"][0]["item_id"]})
            keys = [e.get("process_key") for e in pack.get("executions", []) if e.get("process_key")]
            if keys:
                c.call("process_lineage", {"process_key": keys[0]})
            path = (pack.get("file") or {}).get("path_untrusted")
            if is_path(path):
                c.call("file_provenance", {"path": path})

    def network():
        n = c.call("network_summary", {"start": start, "end": end, "group_by": "program"})
        c.call("network_summary", {"start": start, "end": end, "group_by": "remote", "limit": 20})

    def hotspot():
        c.call("resource_hotspots", {"start": start, "end": end})

    return {"boot": boot, "window": window, "installer": installer, "suspect": suspect, "network": network, "hotspot": hotspot}


def main():
    m = manifest()
    c = Client()
    c.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "srv-eval-chains", "version": "1"}})
    c.p.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode())
    c.p.stdin.flush()
    results = []
    for qid, run in chains(c, m).items():
        first = len(c.calls)
        t = time.perf_counter()
        run()
        calls = c.calls[first:]
        results.append({
            "id": qid,
            "calls": calls,
            "tool_calls": len(calls),
            "ms": round((time.perf_counter() - t) * 1000, 1),
            "chars": sum(x["chars"] for x in calls),
            "est_tokens": sum(x["est_tokens"] for x in calls),
            "max_rows": max([0] + [x["max_rows"] for x in calls]),
            "errors": sum(1 for x in calls if x["error"]),
        })
        r = results[-1]
        print(f"{qid:10} {r['tool_calls']} calls  {r['ms']:8.1f} ms  {r['chars']:7} chars  ~{r['est_tokens']} tokens  max rows {r['max_rows']}  errors {r['errors']}")
    c.close()
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump({"fixture": m, "questions": results}, f, ensure_ascii=False, indent=2)
    if any(r["errors"] for r in results):
        raise SystemExit("a tool call failed")


if __name__ == "__main__":
    main()
