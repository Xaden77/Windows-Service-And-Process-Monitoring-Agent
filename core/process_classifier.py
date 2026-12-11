"""
process_classifier.py

Classifies running processes against a whitelist/blacklist and flags
processes executing from suspicious (temp/user-writable) directories.

Depends on: core.process_scanner.ProcessInfo
"""

import re
from core.process_scanner import ProcessInfo


def classify_processes(processes: list[ProcessInfo], rules: dict) -> list[dict]:
    """
    Runs three checks per process:
      1. Blacklist match -> critical finding
      2. Suspicious path (temp/public/downloads/etc.) -> high finding
      3. Not on whitelist AND not a common/known name -> informational finding
    """
    findings = []

    whitelist = set(n.lower() for n in rules.get("process_whitelist", []))
    blacklist = set(n.lower() for n in rules.get("process_blacklist", []))
    path_patterns = [re.compile(p, re.IGNORECASE) for p in rules.get("suspicious_path_patterns", [])]

    for p in processes:
        name_lower = p.name.lower()

        # Check 1: blacklist
        if name_lower in blacklist:
            findings.append({
                "type": "blacklisted_process",
                "severity": "critical",
                "reason": "Process name matches known malicious/dual-use tool blacklist",
                "pid": p.pid,
                "process": p.name,
                "exe_path": p.exe_path,
                "cmdline": p.cmdline,
                "username": p.username,
            })
            continue  # no need to also report path/whitelist for a blacklisted hit

        # Check 2: suspicious execution path
        matched_pattern = next((pat for pat in path_patterns if pat.search(p.exe_path)), None)
        if matched_pattern:
            findings.append({
                "type": "suspicious_execution_path",
                "severity": "high",
                "reason": f"Process executing from suspicious path ({matched_pattern.pattern})",
                "pid": p.pid,
                "process": p.name,
                "exe_path": p.exe_path,
                "cmdline": p.cmdline,
                "username": p.username,
            })

        # Check 3: unknown process (not whitelisted)
        if name_lower not in whitelist and not matched_pattern and name_lower not in blacklist:
            findings.append({
                "type": "unrecognized_process",
                "severity": "low",
                "reason": "Process not present in whitelist - review for legitimacy",
                "pid": p.pid,
                "process": p.name,
                "exe_path": p.exe_path,
                "cmdline": p.cmdline,
                "username": p.username,
            })

    return findings


if __name__ == "__main__":
    import json
    from core.process_scanner import scan_processes

    rules = json.load(open("config/rules.json"))
    procs = scan_processes()
    results = classify_processes(procs, rules)

    print(f"Classified {len(procs)} processes, {len(results)} findings.\n")
    for f in results:
        print(f"[{f['severity'].upper()}] {f['type']}: {f['process']} (PID {f['pid']}) :: {f['reason']}")
