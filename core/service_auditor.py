"""
service_auditor.py

Enumerates Windows services and flags ones that look suspicious:
unusual install paths (temp/user-writable directories), services
running from unsigned-looking locations, and services not present
in a "known good" baseline snapshot (newly registered).

Requires `wmi` and `pywin32` on Windows (pip install wmi pywin32).
On non-Windows platforms this module runs in "demo mode" using
sample data so the rest of the pipeline and report generation can
still be exercised during development.
"""

import json
import platform
import re
from dataclasses import dataclass, asdict


@dataclass
class ServiceInfo:
    name: str
    display_name: str
    path: str
    start_mode: str
    state: str
    account: str

    def to_dict(self):
        return asdict(self)


def _is_windows() -> bool:
    return platform.system().lower() == "windows"


def enumerate_services() -> list[ServiceInfo]:
    """
    Enumerate services. Uses WMI on Windows; returns sample/demo data
    on other platforms so the module can be developed/tested off-target.
    """
    if _is_windows():
        import wmi  # imported here so the module still loads on non-Windows

        c = wmi.WMI()
        services = []
        for s in c.Win32_Service():
            services.append(
                ServiceInfo(
                    name=s.Name or "",
                    display_name=s.DisplayName or "",
                    path=s.PathName or "",
                    start_mode=s.StartMode or "",
                    state=s.State or "",
                    account=s.StartName or "",
                )
            )
        return services

    # ---- Demo/sample data for non-Windows development & testing ----
    return [
        ServiceInfo("wuauserv", "Windows Update", r"C:\Windows\System32\svchost.exe -k netsvcs", "Auto", "Running", "LocalSystem"),
        ServiceInfo("UnknownSvcXYZ", "System Helper", r"C:\Users\Public\svc.exe", "Auto", "Running", "LocalSystem"),
        ServiceInfo("Spooler", "Print Spooler", r"C:\Windows\System32\spoolsv.exe", "Auto", "Running", "LocalSystem"),
        ServiceInfo("TempUpdater", "Update Helper", r"C:\Windows\Temp\update.exe", "Auto", "Running", "LocalSystem"),
    ]


def load_baseline(baseline_path: str = "config/service_baseline.json") -> set[str]:
    """
    Load a baseline list of known/expected service names, if one exists.
    Any enumerated service NOT in this set is flagged as newly registered.
    Returns an empty set if no baseline file is present (first run).
    """
    try:
        with open(baseline_path, "r") as f:
            data = json.load(f)
            return set(name.lower() for name in data.get("known_services", []))
    except FileNotFoundError:
        return set()


def save_baseline(services: list[ServiceInfo], baseline_path: str = "config/service_baseline.json"):
    """Persist the current service list as the new baseline for future runs."""
    data = {"known_services": sorted(set(s.name.lower() for s in services))}
    with open(baseline_path, "w") as f:
        json.dump(data, f, indent=2)


def audit_services(services: list[ServiceInfo], rules: dict, baseline: set[str] | None = None) -> list[dict]:
    """
    Run all service-related checks:
      - unusual install path (matches suspicious_service_path_patterns)
      - not present in baseline (newly registered since last scan)
    """
    findings = []
    path_patterns = [re.compile(p, re.IGNORECASE) for p in rules.get("suspicious_service_path_patterns", [])]
    baseline = baseline or set()

    for svc in services:
        # Check 1: suspicious install path
        for pattern in path_patterns:
            if pattern.search(svc.path):
                findings.append({
                    "type": "suspicious_service_path",
                    "severity": "high",
                    "reason": f"Service binary located in suspicious path ({pattern.pattern})",
                    "service_name": svc.name,
                    "display_name": svc.display_name,
                    "path": svc.path,
                    "state": svc.state,
                    "account": svc.account,
                })
                break

        # Check 2: not in baseline = newly registered
        if baseline and svc.name.lower() not in baseline:
            findings.append({
                "type": "newly_registered_service",
                "severity": "medium",
                "reason": "Service not present in last known baseline",
                "service_name": svc.name,
                "display_name": svc.display_name,
                "path": svc.path,
                "state": svc.state,
                "account": svc.account,
            })

    return findings


if __name__ == "__main__":
    rules = json.load(open("config/rules.json"))
    services = enumerate_services()
    baseline = load_baseline()

    results = audit_services(services, rules, baseline)
    print(f"Enumerated {len(services)} services, {len(results)} findings.\n")
    for f in results:
        print(f"[{f['severity'].upper()}] {f['type']}: {f['service_name']} :: {f['reason']}")

    # Save current state as new baseline for next run
    save_baseline(services)
