"""Drives `SystemResourceViewer mcp` over stdio like an agent would, for CI (M5).

usage: python mcp-check.py <SystemResourceViewer.exe> <data-dir> [full|recent|fixture]

full:   lists the tools, calls every one on the data folder, checks that none fails (except the
        expected refusals), that no answer holds more than 200 rows, and that no database changed.
recent: only get_recent_metrics, which must reach the running service's ring buffer.
fixture: like full, on a fixture folder replayed with `mcp --fixture` (M6).
"""
import datetime
import glob
import hashlib
import json
import os
import subprocess
import sys

EXE, DATA = sys.argv[1], sys.argv[2]
MODE = sys.argv[3] if len(sys.argv) > 3 else "full"
TOOLS = sorted([
    "get_sessions", "boot_report", "timeline", "changes_since", "list_apps", "get_app", "list_persistence",
    "process_lineage", "process_activity", "network_summary", "file_provenance", "resource_hotspots",
    "get_recent_metrics", "list_suspects", "get_evidence_pack", "query_sql",
])


def hashes():
    files = sorted(glob.glob(os.path.join(DATA, "*.db")) + glob.glob(os.path.join(DATA, "user", "*.db")))
    return {os.path.basename(f): hashlib.sha256(open(f, "rb").read()).hexdigest() for f in files}


def max_rows(v):
    if isinstance(v, list):
        return max([len(v)] + [max_rows(x) for x in v])
    if isinstance(v, dict):
        return max([0] + [max_rows(x) for x in v.values()])
    return 0


class Client:
    def __init__(self):
        source = ["--fixture", DATA] if MODE == "fixture" else ["--data-dir", DATA]
        self.p = subprocess.Popen([EXE, "mcp"] + source, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None)
        self.id = 0

    def send(self, msg):
        self.p.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def request(self, method, params):
        self.id += 1
        self.send({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params})
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise SystemExit(f"server closed stdout during {method} (exit {self.p.poll()})")
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                raise SystemExit(f"non-JSON on stdout: {line[:200]!r}")
            if msg.get("id") == self.id:
                if "error" in msg:
                    raise SystemExit(f"{method} protocol error: {msg['error']}")
                return msg["result"]

    def call(self, tool, args=None, expect_error=None):
        r = self.request("tools/call", {"name": tool, "arguments": args or {}})
        text = "".join(c.get("text", "") for c in r.get("content", []))
        if expect_error is not None:
            if not r.get("isError") or expect_error not in text:
                raise SystemExit(f"{tool} {args} should fail with '{expect_error}', got: {text[:300]}")
            print(f"  {tool}: refused as expected ({text[:80]})")
            return None
        if r.get("isError"):
            raise SystemExit(f"{tool} {args} failed: {text[:500]}")
        data = json.loads(text)
        rows = max_rows(data)
        if rows > 200:
            raise SystemExit(f"{tool} returned {rows} rows")
        print(f"  {tool}: {len(text)} chars, largest list {rows}")
        return data

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=30)


c = Client()
init = c.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "srv-ci", "version": "1"}})
print("server:", init["serverInfo"], "protocol", init["protocolVersion"])
c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

if MODE == "recent":
    r = c.call("get_recent_metrics", {"minutes": 2})
    if not r.get("available"):
        raise SystemExit(f"ring buffer not reachable through the service: {r}")
    print(f"  ring buffer: {r['frames']} frames, top program {r['by_cpu'][0]['image_untrusted'] if r['by_cpu'] else '-'}")
    c.close()
    sys.exit(0)

before = hashes()
tools = c.request("tools/list", {})["tools"]
names = sorted(t["name"] for t in tools)
if names != TOOLS:
    raise SystemExit(f"tools differ: {names}")
for t in tools:
    a = t.get("annotations") or {}
    if a.get("readOnlyHint") is not True or a.get("destructiveHint") is not False:
        raise SystemExit(f"{t['name']} is not annotated read-only: {a}")
print(f"tools: {len(tools)}, all read-only")

now = datetime.datetime.now(datetime.timezone.utc)
iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
sessions = c.call("get_sessions")
c.call("boot_report", {"limit": 999})
c.call("changes_since", {"ts": iso(now - datetime.timedelta(hours=3)), "limit": 999})
apps = c.call("list_apps", {"limit": 999})
if apps["apps"]:
    c.call("get_app", {"app_id": apps["apps"][0]["app_id"]})
persistence = c.call("list_persistence", {"limit": 999})
if persistence["total"] > 200 and "next_cursor" not in persistence:
    raise SystemExit("more than 200 persistence items but no cursor")
c.call("timeline", {"start": iso(now - datetime.timedelta(hours=1))})
raw = c.call("timeline", {"start": iso(now - datetime.timedelta(hours=1)), "kinds": "process", "raw": True, "filter": "srvci-m43", "limit": 200})
c.call("network_summary", {"start": iso(now - datetime.timedelta(hours=1)), "group_by": "program"})
c.call("network_summary", {"start": iso(now - datetime.timedelta(hours=1)), "group_by": "domain"})
c.call("resource_hotspots", {"start": iso(now - datetime.timedelta(hours=1))})
c.call("get_recent_metrics")
suspects = c.call("list_suspects", {"min_tier": "high", "limit": 999})
if not suspects["items"]:
    raise SystemExit("the M4 simulation left no high suspects to explain")
for s in suspects["items"][:3]:
    pack = c.call("get_evidence_pack", {"item_id": s["item_id"]})
    print(f"    {s['item_id'][:70]}: score {pack['score']}, rules {[r['id'] for r in pack['rules']]}, persistence {len(pack['persistence'])}, executions {len(pack['executions'])}")
    if pack.get("file") and pack["file"].get("path_untrusted"):
        c.call("file_provenance", {"path": pack["file"]["path_untrusted"]})
keys = [r["process_key"] for r in raw["rows"] if r.get("process_key")]
if not keys:
    raise SystemExit("no process starts of the M4 simulation in the timeline")
lineage = c.call("process_lineage", {"process_key": keys[0]})
print(f"    lineage of {lineage['process']['image_untrusted']}: {len(lineage['ancestors'])} ancestors")
c.call("process_activity", {"process_key": keys[0]})
c.call("query_sql")
c.call("query_sql", {"sql": "SELECT kind, count(*) AS n FROM items GROUP BY kind"})
c.call("query_sql", {"sql": "SELECT * FROM items", "max_rows": 999})
c.call("query_sql", {"sql": "DELETE FROM items"}, expect_error="refused")
c.call("query_sql", {"sql": "WITH x AS (SELECT 1) UPDATE items SET name = 'x'"}, expect_error="refused")
c.call("query_sql", {"sql": "SELECT 1; DROP TABLE items"}, expect_error="one statement")
c.call("timeline", {"start": "2026-12-04 10:00"}, expect_error="time zone")
c.close()

after = hashes()
changed = [k for k in before if after.get(k) != before[k]]
if changed:
    raise SystemExit(f"databases changed while only the MCP server read them: {changed}")
print(f"no database changed ({len(before)} files)")
