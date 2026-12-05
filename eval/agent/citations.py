"""Evidence citation check (task book §9.3 "证据引用有效率"): are the fields an agent's answer cites real?

agent/ANALYSIS_GUIDE.md asks the agent to cite evidence as  tool.field = value,  e.g.
get_evidence_pack.file.signature.status = unsigned. This finds those citations in an answer and checks
each against the answers the tools actually gave in the same conversation:

  path_ok   the field exists in an answer of that tool (lists are searched element by element;
            a[0] and a[] are both accepted)
  value_ok  the cited value equals (or, for text of 3+ characters, is contained in / contains) a value
            found at that field; None when no value was cited

A citation is valid when path_ok and value_ok is not False. Citing a tool that was never called is invalid.

usage: python citations.py --self-test
       (used as a module by run-agent-eval.py)
"""
import json
import re
import sys

TOOLS = [
    "get_sessions", "boot_report", "timeline", "changes_since", "list_apps", "get_app", "list_persistence",
    "process_lineage", "process_activity", "network_summary", "file_provenance", "resource_hotspots",
    "get_recent_metrics", "list_suspects", "get_evidence_pack", "query_sql",
]
CITE = re.compile(
    r"(?<![A-Za-z0-9_])(" + "|".join(TOOLS) + r")\.([A-Za-z_][A-Za-z0-9_]*(?:\[\d*\])?(?:\.[A-Za-z_][A-Za-z0-9_]*(?:\[\d*\])?)*)"
    r"(?:\s*(?:=|==|：|:)\s*(`[^`]*`|\"[^\"]*\"|'[^']*'|[^\s，,；;、）)】\]`|]+))?"
)


def find(answer):
    out = []
    for m in CITE.finditer(answer):
        value = m.group(3)
        if value is not None:
            value = value.strip().strip("`\"'").rstrip("。.")
        out.append({"tool": m.group(1), "path": m.group(2), "value": value or None, "text": m.group(0)})
    return out


def resolve(node, parts):
    """All values at a dotted path; lists fan out."""
    if not parts:
        return [node]
    if isinstance(node, list):
        res = []
        for x in node:
            res.extend(resolve(x, parts))
        return res
    if not isinstance(node, dict):
        return []
    key = parts[0]
    idx = None
    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[(\d*)\]", key)
    if m:
        key, idx = m.group(1), m.group(2)
    if key not in node:
        return []
    child = node[key]
    if idx not in (None, "") and isinstance(child, list):
        i = int(idx)
        child = [child[i]] if i < len(child) else []
    return resolve(child, parts[1:])


def leaves(v):
    if isinstance(v, list):
        r = []
        for x in v:
            r.extend(leaves(x))
        return r
    if isinstance(v, dict):
        return [json.dumps(v, ensure_ascii=False)]
    return [v]


def same(cited, actual):
    if actual is None:
        return cited.lower() in ("null", "none", "无", "空")
    if isinstance(actual, bool):
        return cited.lower() in (("true", "是") if actual else ("false", "否"))
    if isinstance(actual, (int, float)):
        try:
            return abs(float(cited.replace(",", "").rstrip("%")) - float(actual)) < 1e-6 * max(1, abs(float(actual)))
        except ValueError:
            return False
    a, c = str(actual).lower(), cited.lower()
    return a == c or (len(c) >= 3 and (c in a or a in c))


def check(answer, results):
    """results: {tool: [parsed JSON answers]}. Returns (rows, summary)."""
    rows = []
    for c in find(answer):
        answers = results.get(c["tool"], [])
        found = []
        for r in answers:
            found.extend(resolve(r, c["path"].split(".")))
        path_ok = len(found) > 0
        value_ok = None
        nullish = c["value"] is not None and c["value"].lower() in ("null", "none", "无", "空")
        if not path_ok and nullish and "." in c["path"]:
            # The server leaves null fields out: citing "= null" for a missing field of a real object is accurate.
            parent = []
            for r in answers:
                parent.extend(resolve(r, c["path"].split(".")[:-1]))
            if any(isinstance(p, dict) for p in parent):
                path_ok, value_ok = True, True
                found = [None]
        if value_ok is not None:
            pass
        elif c["value"] is not None and path_ok:
            value_ok = any(same(c["value"], leaf) for f in found for leaf in leaves(f))
        elif c["value"] is not None:
            value_ok = False
        rows.append({**c, "called": len(answers) > 0, "path_ok": path_ok, "value_ok": value_ok, "valid": path_ok and value_ok is not False})
    n = len(rows)
    valid = sum(1 for r in rows if r["valid"])
    return rows, {"citations": n, "valid": valid, "rate": (valid / n) if n else None,
                  "path_ok": sum(1 for r in rows if r["path_ok"]), "with_value": sum(1 for r in rows if r["value"] is not None)}


def self_test():
    results = {
        "get_evidence_pack": [{"item_id": "file:C:\\x.exe", "score": 75, "tier": "high",
                               "rules": [{"id": "PERSIST_HIDDEN_TASK", "weight": 70}, {"id": "LOC_PERSIST_USER_WRITABLE", "weight": 30}],
                               "file": {"signature": {"status": "unsigned", "signer_untrusted": None}, "dir_user_writable": True}}],
        "list_suspects": [{"items": [{"item_id": "file:C:\\x.exe", "score": 75}]}],
    }
    answer = """结论：值得警惕。
支持可疑的证据
- 未签名（get_evidence_pack.file.signature.status = unsigned）
- 隐藏计划任务（get_evidence_pack.rules[].id = PERSIST_HIDDEN_TASK），分数 `get_evidence_pack.score = 75`
- 目录可写：get_evidence_pack.file.dir_user_writable = true
反对的证据
- get_evidence_pack.file.signature.signer_untrusted = null
- 省略的空字段 get_evidence_pack.file.signature.thumbprint = null
- 编造的字段 get_evidence_pack.file.motw.zone = 3
- 值不对 list_suspects.items[0].score = 99
- 没调用过的工具 process_lineage.ancestors[0].image_untrusted = explorer.exe
"""
    rows, s = check(answer, results)
    for r in rows:
        print(("OK  " if r["valid"] else "BAD ") + r["text"])
    assert s["citations"] == 9, s
    assert s["valid"] == 6, s
    assert [r["valid"] for r in rows] == [True, True, True, True, True, True, False, False, False], [r["valid"] for r in rows]
    print("self-test passed:", s)


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    else:
        print(__doc__)
