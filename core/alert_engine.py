"""
alert_engine.py

Consolidates findings from all detection modules (tree_analyzer,
service_auditor, process_classifier), deduplicates, scores overall
risk, and produces a prioritized alert list.
"""

import datetime


def consolidate_findings(*finding_lists: list[dict]) -> list[dict]:
    """Flatten multiple lists of findings into one list, tagging each with a timestamp."""
    now = datetime.datetime.now().isoformat()
    consolidated = []
    for findings in finding_lists:
        for f in findings:
            f = dict(f)  # copy to avoid mutating caller's data
            f["detected_at"] = now
            consolidated.append(f)
    return consolidated


def score_overall_risk(findings: list[dict], rules: dict) -> dict:
    """
    Computes an overall risk score as the sum of severity weights,
    plus a breakdown by severity level.
    """
    weights = rules.get("severity_weights", {"low": 1, "medium": 3, "high": 7, "critical": 10})
    breakdown = {"low": 0, "medium": 0, "high": 0, "critical": 0}

    for f in findings:
        sev = f.get("severity", "low")
        breakdown[sev] = breakdown.get(sev, 0) + 1

    score = sum(breakdown[sev] * weights.get(sev, 0) for sev in breakdown)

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

    return {
        "score": score,
        "level": level,
        "breakdown": breakdown,
        "total_findings": len(findings),
    }


def prioritize_alerts(findings: list[dict]) -> list[dict]:
    """Sort findings by severity, highest first, for alert display."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(findings, key=lambda f: order.get(f.get("severity", "low"), 3))


if __name__ == "__main__":
    # Minimal smoke test with fabricated findings
    sample = [
        {"type": "suspicious_parent_child", "severity": "critical", "reason": "test"},
        {"type": "unrecognized_process", "severity": "low", "reason": "test"},
    ]
    rules = {"severity_weights": {"low": 1, "medium": 3, "high": 7, "critical": 10}}
    consolidated = consolidate_findings(sample)
    print(score_overall_risk(consolidated, rules))
    print(prioritize_alerts(consolidated))
