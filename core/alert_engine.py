"""
alert_engine.py

Consolidates findings from all detectors, de-duplicates them, scores risk and
prioritises alerts.

Scoring: sum of severity weights, but LOW findings contribute at most
`low_severity_score_cap` points in total, so many informational findings can no
longer push a clean machine to CRITICAL. The overall level is also tied to the
worst finding:
  * floor:   any critical finding => CRITICAL, any high finding => at least ELEVATED
  * ceiling: with no high/critical findings the level is at most ELEVATED, so a pile of
             medium findings (e.g. unsigned apps) is not reported as HIGH risk; with no
             critical finding the level is at most HIGH.
"""

import datetime

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
LEVELS = ["clean", "low", "elevated", "high", "critical"]


def finding_key(f: dict) -> tuple:
    """Identity of a finding (used for de-duplication and for 'new alert' detection in watch mode)."""
    return (f.get("type"), f.get("pid"), f.get("create_time", ""),
            f.get("process") or f.get("service_name"), f.get("reason"))


def consolidate_findings(*finding_lists: list[dict]) -> list[dict]:
    """Flatten, timestamp and de-duplicate findings."""
    now = datetime.datetime.now().isoformat(timespec="seconds")
    seen, out = set(), []
    for findings in finding_lists:
        for f in findings:
            k = finding_key(f)
            if k in seen:
                continue
            seen.add(k)
            f = dict(f)
            f.setdefault("detected_at", now)
            out.append(f)
    return out


def score_overall_risk(findings: list[dict], rules: dict) -> dict:
    weights = rules.get("severity_weights", {"low": 1, "medium": 3, "high": 7, "critical": 10})
    low_cap = rules.get("low_severity_score_cap", 10)
    breakdown = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for f in findings:
        sev = f.get("severity", "low")
        breakdown[sev if sev in breakdown else "low"] += 1

    score = sum(breakdown[s] * weights.get(s, 0) for s in ("medium", "high", "critical"))
    score += min(breakdown["low"] * weights.get("low", 1), low_cap)

    if score == 0:
        level = "clean"
    elif score < 10:
        level = "low"
    elif score < 30:
        level = "elevated"
    elif score < 60:
        level = "high"
    else:
        level = "critical"

    floor = "critical" if breakdown["critical"] else "elevated" if breakdown["high"] else "clean"
    if LEVELS.index(floor) > LEVELS.index(level):
        level = floor
    if not breakdown["critical"] and not breakdown["high"] and LEVELS.index(level) > LEVELS.index("elevated"):
        level = "elevated"
    elif not breakdown["critical"] and level == "critical":
        level = "high"

    return {"score": score, "level": level, "breakdown": breakdown, "total_findings": len(findings)}


def prioritize_alerts(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: SEV_ORDER.get(f.get("severity", "low"), 3))


if __name__ == "__main__":
    sample = [{"type": "t", "severity": "critical", "reason": "test", "pid": 1, "process": "x"},
              {"type": "t2", "severity": "low", "reason": "test", "pid": 2, "process": "y"}]
    c = consolidate_findings(sample)
    print(score_overall_risk(c, {}))
    print(prioritize_alerts(c))