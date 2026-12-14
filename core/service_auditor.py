"""
service_auditor.py

Enumerates Windows services and audits them.

  suspicious_service_path       high    binary in temp / AppData / Downloads / Public
  unquoted_service_path         medium  path with spaces and no quotes (privilege-escalation vector)
  weak_service_permissions      high    non-admins can reconfigure the service (SDDL)
  writable_service_binary       high    non-admins can overwrite the service binary or its folder (icacls)
  newly_registered_service      medium  not in the baseline
  modified_service              high    path/account changed since the baseline
  service_start_mode_changed    medium  start mode changed since the baseline

BASELINE: it is only (re)written on first run or when explicitly requested
(--init-baseline / --update-baseline). It is NOT overwritten by ordinary scans,
so a malicious service keeps being reported until an analyst accepts it.

Windows data sources: `wmi` if installed, otherwise PowerShell Get-CimInstance;
`sc sdshow` for service permissions; `icacls` for file permissions.
Non-Windows: demo data so the pipeline can be developed and tested.
"""

import datetime
import json
import os
import platform
import re
import subprocess
from dataclasses import dataclass, asdict

from core.paths import BASELINE_PATH, RULES_PATH


@dataclass
class ServiceInfo:
    name: str
    display_name: str
    path: str
    start_mode: str
    state: str
    account: str
    sddl: str = ""        # raw output of `sc sdshow <name>`
    binary_acl: str = ""  # raw output of `icacls <binary>` + `icacls <folder>`

    def to_dict(self):
        return asdict(self)


def _is_windows() -> bool:
    return platform.system().lower() == "windows"


def source_name() -> str:
    return "windows" if _is_windows() else "demo"


# ----------------------------------------------------------------- parsing helpers
def extract_exe_path(image_path: str) -> str:
    """Executable portion of a service ImagePath (handles quotes, spaces and arguments)."""
    s = (image_path or "").strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        return s[1:end] if end > 0 else s[1:]
    m = re.match(r"^(.*?\.(?:exe|sys|dll|bat|cmd))(?:\s|$)", s, re.IGNORECASE)
    return m.group(1) if m else s.split(" ")[0]


def is_unquoted_path_vulnerable(image_path: str) -> bool:
    s = (image_path or "").strip()
    if not s or s.startswith('"'):
        return False
    return " " in extract_exe_path(s)


_DANGEROUS_RIGHTS = {"DC", "WD", "WO", "GA", "GW", "SD"}        # change config, write DACL/owner, generic, delete
_DANGEROUS_MASK = 0x0002 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000 | 0x10000
_ACE_RE = re.compile(r"\(([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*)\)")


def weak_sddl_trustees(sddl: str, weak=("WD", "BU", "AU", "IU")) -> list[str]:
    """Return weak trustees (Everyone/Users/Authenticated Users/Interactive) that hold dangerous allow rights."""
    out = []
    for ace_type, _flags, rights, _o, _oi, trustee in _ACE_RE.findall(sddl or ""):
        if ace_type != "A" or trustee not in weak:
            continue
        if rights.lower().startswith("0x"):
            try:
                bad = bool(int(rights, 16) & _DANGEROUS_MASK)
            except ValueError:
                bad = False
        else:
            bad = any(rights[i:i + 2] in _DANGEROUS_RIGHTS for i in range(0, len(rights), 2))
        if bad and trustee not in out:
            out.append(trustee)
    return out


_ICACLS_RE = re.compile(r"([^\s:()][^:()]*?):((?:\([^)]*\))+)")
_WRITE_TOKENS = {"F", "M", "W", "WD", "AD", "GA", "GW", "DC"}


def weak_acl_principals(icacls_output: str, weak) -> list[str]:
    """
    Principals in `icacls` output that are in `weak` and hold write/modify/full rights.
    The first icacls line starts with the file path, so a principal is matched as a
    whole-word suffix of the text before the colon.
    """
    weak_l = {w.lower(): w for w in weak}
    out = []
    for principal, perms in _ICACLS_RE.findall(icacls_output or ""):
        norm = principal.strip().lower()
        match = next((orig for low, orig in weak_l.items() if norm == low or norm.endswith(" " + low)), None)
        if not match:
            continue
        tokens = set()
        for grp in re.findall(r"\(([^)]*)\)", perms):
            tokens.update(x.strip() for x in grp.split(","))
        if "DENY" in tokens:
            continue
        if tokens & _WRITE_TOKENS and match not in out:
            out.append(match)
    return out


# ----------------------------------------------------------------- enumeration
def _run(cmd: list[str], timeout: int = 30) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


_ACL_CACHE: dict[tuple, tuple] = {}


def _collect_security(svc: ServiceInfo):
    key = (svc.name.lower(), svc.path)
    if key not in _ACL_CACHE:
        exe = extract_exe_path(svc.path)
        folder = os.path.dirname(exe)
        acl = _run(["icacls", exe]) if exe else ""
        if folder:
            acl += "\n" + _run(["icacls", folder])
        _ACL_CACHE[key] = (_run(["sc.exe", "sdshow", svc.name]), acl)
    svc.sddl, svc.binary_acl = _ACL_CACHE[key]


def _enumerate_windows() -> list[ServiceInfo]:
    services = []
    try:
        import wmi
        for s in wmi.WMI().Win32_Service():
            services.append(ServiceInfo(s.Name or "", s.DisplayName or "", s.PathName or "",
                                        s.StartMode or "", s.State or "", s.StartName or ""))
    except Exception:
        # wmi/pywin32 missing or failing -> PowerShell fallback
        out = _run(["powershell", "-NoProfile", "-Command",
                    "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,PathName,StartMode,State,StartName | ConvertTo-Json -Compress"], 120)
        try:
            data = json.loads(out) if out.strip() else []
            for s in (data if isinstance(data, list) else [data]):
                services.append(ServiceInfo(s.get("Name") or "", s.get("DisplayName") or "", s.get("PathName") or "",
                                            s.get("StartMode") or "", s.get("State") or "", s.get("StartName") or ""))
        except (ValueError, AttributeError):
            pass
    for svc in services:
        _collect_security(svc)
    return services


_DEMO_SDDL_WEAK = "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BU)"
_DEMO_SDDL_OK = "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
_DEMO_ACL_WEAK = r"C:\Users\Public\svc.exe Everyone:(I)(F)" + "\n" + r"NT AUTHORITY\SYSTEM:(I)(F)"
_DEMO_ACL_OK = r"C:\Windows\System32\spoolsv.exe NT AUTHORITY\SYSTEM:(I)(F)" + "\n" + r"BUILTIN\Users:(I)(RX)"


def enumerate_services() -> list[ServiceInfo]:
    if _is_windows():
        return _enumerate_windows()
    return [
        ServiceInfo("wuauserv", "Windows Update", r"C:\Windows\System32\svchost.exe -k netsvcs", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
        ServiceInfo("UnknownSvcXYZ", "System Helper", r"C:\Users\Public\svc.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_WEAK, _DEMO_ACL_WEAK),
        ServiceInfo("Spooler", "Print Spooler", r"C:\Windows\System32\spoolsv.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
        ServiceInfo("TempUpdater", "Update Helper", r"C:\Windows\Temp\update.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
        ServiceInfo("VendorSync", "Vendor Sync", r"C:\Program Files\Vendor App\sync svc.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
        ServiceInfo("WinDefendLite", "Defender Lite", r"C:\Windows\System32\wdlite.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
    ]


# ----------------------------------------------------------------- baseline
def load_baseline(baseline_path=BASELINE_PATH) -> dict | None:
    """
    Returns {name_lower: {path,start_mode,account}} or None when there is no usable baseline
    (missing file, or the baseline was created on another source - e.g. the shipped demo baseline
    when running on real Windows). Old format {"known_services": [...]} is still accepted.
    """
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, ValueError):
        return None
    if data.get("source") not in (None, source_name()):
        return None
    if "services" in data:
        return {k.lower(): v for k, v in data["services"].items()}
    if "known_services" in data:
        return {n.lower(): {} for n in data["known_services"]}
    return None


def save_baseline(services: list[ServiceInfo], baseline_path=BASELINE_PATH):
    data = {
        "source": source_name(),
        "created": datetime.datetime.now().isoformat(),
        "services": {s.name.lower(): {"path": s.path, "start_mode": s.start_mode, "account": s.account} for s in services},
    }
    tmp = f"{baseline_path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, baseline_path)


# ----------------------------------------------------------------- audit
def _f(svc, ftype, severity, reason, **extra):
    d = {"type": ftype, "severity": severity, "reason": reason, "service_name": svc.name,
         "display_name": svc.display_name, "path": svc.path, "state": svc.state,
         "account": svc.account, "start_mode": svc.start_mode}
    d.update(extra)
    return d


def audit_services(services: list[ServiceInfo], rules: dict, baseline: dict | None = None) -> list[dict]:
    findings = []
    patterns = [re.compile(p, re.IGNORECASE) for p in rules.get("suspicious_service_path_patterns", [])]
    weak = rules.get("weak_trustees", ["WD", "BU", "AU", "IU"])
    sddl_weak = [w for w in weak if len(w) == 2]

    for svc in services:
        pat = next((p for p in patterns if p.search(svc.path)), None)
        if pat:
            findings.append(_f(svc, "suspicious_service_path", "high",
                               f"Service binary located in suspicious path ({pat.pattern})"))

        if is_unquoted_path_vulnerable(svc.path):
            findings.append(_f(svc, "unquoted_service_path", "medium",
                               "Service path contains spaces and is not quoted - can be hijacked for privilege escalation"))

        bad = weak_sddl_trustees(svc.sddl, sddl_weak)
        if bad:
            findings.append(_f(svc, "weak_service_permissions", "high",
                               f"Non-admin trustee(s) {', '.join(bad)} can reconfigure this service (privilege escalation)"))

        bad = weak_acl_principals(svc.binary_acl, weak)
        if bad:
            findings.append(_f(svc, "writable_service_binary", "high",
                               f"{', '.join(bad)} can modify the service binary or its folder (privilege escalation)"))

        if baseline is not None:
            known = baseline.get(svc.name.lower())
            if known is None:
                findings.append(_f(svc, "newly_registered_service", "medium", "Service not present in baseline"))
            else:
                if known.get("path") and known["path"].lower() != svc.path.lower():
                    findings.append(_f(svc, "modified_service", "high",
                                       f"Service binary path changed: {known['path']} -> {svc.path}"))
                if known.get("account") and known["account"].lower() != svc.account.lower():
                    findings.append(_f(svc, "modified_service", "high",
                                       f"Service account changed: {known['account']} -> {svc.account}"))
                if known.get("start_mode") and known["start_mode"].lower() != svc.start_mode.lower():
                    findings.append(_f(svc, "service_start_mode_changed", "medium",
                                       f"Start mode changed: {known['start_mode']} -> {svc.start_mode}"))
    return findings


if __name__ == "__main__":
    rules = json.load(open(RULES_PATH))
    services = enumerate_services()
    baseline = load_baseline()
    results = audit_services(services, rules, baseline)
    print(f"Enumerated {len(services)} services, {len(results)} findings "
          f"(baseline {'loaded' if baseline is not None else 'missing'}).\n")
    for f in results:
        print(f"[{f['severity'].upper()}] {f['type']}: {f['service_name']} :: {f['reason']}")
