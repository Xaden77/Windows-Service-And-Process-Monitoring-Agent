"""
tree_analyzer.py

Builds the parent-child process tree and flags:
  * suspicious direct parent->child pairs            (suspicious_parent_child)
  * multi-hop chains, e.g. winword -> x -> powershell (suspicious_ancestry)
  * system processes with an unexpected parent        (unexpected_parent)
  * processes that should never have children        (injection_suspected)
  * orphaned shells/LOLBins whose parent already exited (orphaned_process)

PID reuse is handled: a "parent" that started AFTER its child cannot be the
real parent (Windows recycles PIDs), so it is treated as exited.
"""

import json
import re

from core.paths import RULES_PATH
from core.process_scanner import ProcessInfo

MAX_DEPTH = 50


def load_rules(rules_path=RULES_PATH) -> dict:
    with open(rules_path, "r", encoding="utf-8") as f:
        return json.load(f)


def build_pid_index(processes):
    return {p.pid: p for p in processes}


def _real_parent(p: ProcessInfo, index: dict):
    parent = index.get(p.ppid)
    if parent is None or parent.pid == p.pid:
        return None
    if parent.create_time and p.create_time and parent.create_time > p.create_time:
        return None  # PID was recycled: this is not the original parent
    return parent


def annotate_parent_names(processes):
    index = build_pid_index(processes)
    for p in processes:
        parent = _real_parent(p, index)
        p.parent_name = parent.name if parent else "unknown (parent exited)"
    return processes


def ancestry(p: ProcessInfo, index: dict) -> list[ProcessInfo]:
    """Ancestors from direct parent upward (cycle-safe, depth-limited)."""
    chain, seen, cur = [], {p.pid}, p
    for _ in range(MAX_DEPTH):
        parent = _real_parent(cur, index)
        if parent is None or parent.pid in seen:
            break
        chain.append(parent)
        seen.add(parent.pid)
        cur = parent
    return chain


def _base(p, rule_type, severity, reason, chain=None, **extra):
    d = {
        "type": rule_type, "severity": severity, "reason": reason,
        "pid": p.pid, "ppid": p.ppid, "process": p.name,
        "parent_process": p.parent_name, "exe_path": p.exe_path,
        "cmdline": p.cmdline, "create_time": p.create_time,
    }
    if chain:
        d["chain"] = chain
    d.update(extra)
    return d


def _chain_str(p, anc):
    return " -> ".join([a.name for a in reversed(anc)] + [p.name])


def analyze_tree(processes: list[ProcessInfo], rules: dict) -> list[dict]:
    processes = annotate_parent_names(processes)
    index = build_pid_index(processes)
    findings = []

    pair_rules = {(r["parent"].lower(), r["child"].lower()): r for r in rules.get("suspicious_parent_child", [])}
    # Pre-compute lowercase sets once instead of rebuilding them for every process.
    ancestry_rules = [
        {**r,
         "_anc": [a.lower() for a in r.get("ancestors", [])],
         "_desc": {d.lower() for d in r.get("descendants", [])}}
        for r in rules.get("suspicious_ancestry", [])
    ]
    no_children = {n.lower() for n in rules.get("never_spawn_children", [])}
    expected = {k.lower(): {x.lower() for x in v} for k, v in rules.get("expected_parents", {}).items()}
    orphan_watch = {n.lower() for n in rules.get("orphan_watch_names", [])}
    path_pats = [re.compile(x, re.IGNORECASE) for x in rules.get("suspicious_path_patterns", [])]

    for p in processes:
        anc = ancestry(p, index)
        parent = anc[0] if anc else None
        chain = _chain_str(p, anc)
        fired_pair = False

        if parent:
            # 1. direct pair
            rule = pair_rules.get((parent.name.lower(), p.name.lower()))
            if rule:
                fired_pair = True
                findings.append(_base(p, "suspicious_parent_child", rule["severity"], rule["reason"], chain=chain))

            # 2. never-spawn parents (injection sign)
            if parent.name in no_children:
                findings.append(_base(p, "injection_suspected", "critical",
                                      f"{parent.name} never legitimately spawns children - possible code injection",
                                      chain=chain))

            # 3. unexpected parent for core system processes
            exp = expected.get(p.name)
            if exp and parent.name not in exp:
                findings.append(_base(p, "unexpected_parent", "high",
                                      f"{p.name} should be started by {', '.join(sorted(exp))}, not {parent.name} "
                                      f"- possible masquerading/process hollowing", chain=chain))
        else:
            # 4. orphan - only for shells/LOLBins or binaries in risky paths (avoids system-process noise)
            risky_path = any(pat.search(p.exe_path) for pat in path_pats) if p.exe_path else False
            if p.name in orphan_watch or risky_path:
                findings.append(_base(p, "orphaned_process", "low",
                                      "Parent process has already exited (possible dropper/launcher)", chain=chain))

        # 5. multi-hop ancestry (skip if the direct-pair rule already reported this process)
        if not fired_pair:
            names = {a.name for a in anc}
            for r in ancestry_rules:
                if p.name in r["_desc"]:
                    if any(a in names for a in r["_anc"]):
                        findings.append(_base(p, "suspicious_ancestry", r["severity"], r["reason"], chain=chain))
                        break
    return findings


if __name__ == "__main__":
    from core.process_scanner import scan_processes
    rules = load_rules()
    results = analyze_tree(scan_processes(check_signatures=False), rules)
    print(f"Found {len(results)} tree-based findings.\n")
    for f in results:
        print(f"[{f['severity'].upper()}] {f['type']}: {f.get('chain', f['process'])} (PID {f['pid']}) :: {f['reason']}")