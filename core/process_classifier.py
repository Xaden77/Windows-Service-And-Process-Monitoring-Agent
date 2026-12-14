"""
process_classifier.py

Whitelist/blacklist and reputation checks per process:

  blacklisted_process        critical  name on the blacklist
  masquerading_process       critical  system binary name running outside its expected folder
  typosquatted_process       high      name one edit away from a protected system binary (scvhost.exe)
  suspicious_execution_path  high      running from temp / downloads / public / etc.
  unsigned_process           medium    no valid Authenticode signature (high if signature is invalid)
  unrecognized_process       low       unknown name AND not in a trusted install location

Processes that are whitelisted, or live in C:\\Windows / Program Files and are
not otherwise suspicious, produce NO finding - this keeps the report readable.
"""

import re
from core.process_scanner import ProcessInfo


def _osa_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment): a transposition counts as 1 edit."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _strip_drive(path: str) -> str:
    p = path.lower().replace("/", "\\")
    return p[2:] if len(p) > 1 and p[1] == ":" else p


def _finding(p: ProcessInfo, ftype, severity, reason):
    return {
        "type": ftype, "severity": severity, "reason": reason,
        "pid": p.pid, "process": p.name, "exe_path": p.exe_path,
        "cmdline": p.cmdline, "username": p.username,
        "signature": p.signature, "create_time": p.create_time,
    }


def classify_processes(processes: list[ProcessInfo], rules: dict) -> list[dict]:
    findings = []
    whitelist = {n.lower() for n in rules.get("process_whitelist", [])}
    blacklist = {n.lower() for n in rules.get("process_blacklist", [])}
    path_patterns = [re.compile(x, re.IGNORECASE) for x in rules.get("suspicious_path_patterns", [])]
    trusted = [re.compile(x, re.IGNORECASE) for x in rules.get("trusted_path_patterns", [])]
    sysbins = {k.lower(): [d.lower() for d in v] for k, v in rules.get("system_binaries", {}).items()}

    for p in processes:
        name = p.name.lower()

        if name in blacklist:
            findings.append(_finding(p, "blacklisted_process", "critical",
                                     "Process name matches known malicious/dual-use tool blacklist"))
            continue

        flagged = False

        # Masquerading: a protected name running from the wrong directory
        if name in sysbins and p.exe_path:
            norm = _strip_drive(p.exe_path)
            if not any(norm.startswith(d) for d in sysbins[name]):
                findings.append(_finding(p, "masquerading_process", "critical",
                                         f"{name} is a system binary but runs from {p.exe_path} "
                                         f"(expected {' or '.join(sysbins[name])})"))
                flagged = True

        # Typosquat: one edit away from a protected name (but not that name itself).
        # Skipped for whitelisted names and for programs installed in a trusted location
        # (C:\\Windows, Program Files) with a signature that is not unsigned/invalid: writing
        # there needs admin rights, and real vendor tools such as uihost.exe live there
        # (uihost.exe is one letter away from sihost.exe).
        in_trusted_install = (bool(p.exe_path) and any(t.search(p.exe_path) for t in trusted)
                              and p.signature not in ("unsigned", "invalid"))
        if name not in sysbins and name not in whitelist and not in_trusted_install:
            for protected in sysbins:
                if len(protected) >= 6 and _osa_distance(name, protected) == 1:
                    findings.append(_finding(p, "typosquatted_process", "high",
                                             f"Name is one edit away from system binary '{protected}' - lookalike"))
                    flagged = True
                    break

        # Suspicious execution path
        pat = next((x for x in path_patterns if p.exe_path and x.search(p.exe_path)), None)
        if pat:
            findings.append(_finding(p, "suspicious_execution_path", "high",
                                     f"Process executing from suspicious path ({pat.pattern})"))
            flagged = True

        # Signature
        if p.signature in ("unsigned", "invalid"):
            sev = "high" if p.signature == "invalid" else "medium"
            findings.append(_finding(p, "unsigned_process", sev,
                                     f"Executable signature status: {p.signature}"))
            flagged = True

        # Unknown name in a non-trusted location (only if nothing else already flagged it)
        if not flagged and name not in whitelist:
            in_trusted = bool(p.exe_path) and any(t.search(p.exe_path) for t in trusted)
            if not in_trusted:
                reason = ("Process not on whitelist and not in a trusted install location - review"
                          if p.exe_path else
                          "Process not on whitelist and its executable path could not be read "
                          "(run as Administrator for full visibility) - review")
                findings.append(_finding(p, "unrecognized_process", "low", reason))
    return findings


if __name__ == "__main__":
    import json
    from core.paths import RULES_PATH
    from core.process_scanner import scan_processes
    with open(RULES_PATH, encoding="utf-8") as fh:
        rules = json.load(fh)
    procs = scan_processes(check_signatures=False)
    results = classify_processes(procs, rules)
    print(f"Classified {len(procs)} processes, {len(results)} findings.\n")
    for f in results:
        print(f"[{f['severity'].upper()}] {f['type']}: {f['process']} (PID {f['pid']}) :: {f['reason']}")