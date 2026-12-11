"""
tree_analyzer.py

Builds the parent-child process tree from a process snapshot and flags
lineages that match known-suspicious patterns (e.g. an Office app
spawning a shell, a browser spawning PowerShell).

Depends on: core.process_scanner.ProcessInfo
Rules are loaded from config/rules.json so detection logic can be tuned
without touching code.
"""

import json
from pathlib import Path
from core.process_scanner import ProcessInfo


def load_rules(rules_path: str = "config/rules.json") -> dict:
    with open(rules_path, "r") as f:
        return json.load(f)


def build_pid_index(processes: list[ProcessInfo]) -> dict[int, ProcessInfo]:
    """Map PID -> ProcessInfo for quick parent lookups."""
    return {p.pid: p for p in processes}


def annotate_parent_names(processes: list[ProcessInfo]) -> list[ProcessInfo]:
    """
    Fill in parent_name for every process by looking up its PPID.
    If the parent is no longer running (already exited), parent_name
    is left as 'unknown' - this itself can be a mild signal for
    short-lived dropper/launcher behavior.
    """
    pid_index = build_pid_index(processes)
    for p in processes:
        parent = pid_index.get(p.ppid)
        p.parent_name = parent.name if parent else "unknown (parent exited)"
    return processes


def detect_suspicious_lineages(processes: list[ProcessInfo], rules: dict) -> list[dict]:
    """
    Compare each process's (parent, child) name pair against the
    suspicious_parent_child rule table. Returns a list of findings.
    """
    findings = []
    rule_table = rules.get("suspicious_parent_child", [])

    # Build a quick lookup: (parent_name, child_name) -> rule
    rule_index = {
        (r["parent"].lower(), r["child"].lower()): r for r in rule_table
    }

    for p in processes:
        key = (p.parent_name.lower(), p.name.lower())
        rule = rule_index.get(key)
        if rule:
            findings.append(
                {
                    "type": "suspicious_parent_child",
                    "severity": rule["severity"],
                    "reason": rule["reason"],
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "process": p.name,
                    "parent_process": p.parent_name,
                    "exe_path": p.exe_path,
                    "cmdline": p.cmdline,
                    "create_time": p.create_time,
                }
            )

    return findings


def detect_orphaned_or_unknown_parents(processes: list[ProcessInfo]) -> list[dict]:
    """
    Flag processes whose parent has already exited. Not inherently
    malicious, but a common trait of droppers/launchers that spawn
    a payload and immediately terminate. Reported as low severity
    informational findings for the analyst to review.
    """
    findings = []
    for p in processes:
        if p.parent_name.startswith("unknown"):
            findings.append(
                {
                    "type": "orphaned_process",
                    "severity": "low",
                    "reason": "Parent process has already exited",
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "process": p.name,
                    "exe_path": p.exe_path,
                    "cmdline": p.cmdline,
                    "create_time": p.create_time,
                }
            )
    return findings


def analyze_tree(processes: list[ProcessInfo], rules: dict) -> list[dict]:
    """Full pipeline: annotate parents, then run all tree-based checks."""
    processes = annotate_parent_names(processes)
    findings = []
    findings.extend(detect_suspicious_lineages(processes, rules))
    findings.extend(detect_orphaned_or_unknown_parents(processes))
    return findings


if __name__ == "__main__":
    from core.process_scanner import scan_processes

    rules = load_rules()
    procs = scan_processes()
    results = analyze_tree(procs, rules)

    print(f"Found {len(results)} tree-based findings.\n")
    for f in results:
        print(f"[{f['severity'].upper()}] {f['type']}: {f['process']} (PID {f['pid']}) "
              f"<- parent {f.get('parent_process', 'n/a')} :: {f['reason']}")
