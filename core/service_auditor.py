r"""
service_auditor.py

Enumerates Windows services and audits them.

  suspicious_service_path       high    binary in temp / AppData / Downloads / Public
  unquoted_service_path         medium  path with spaces and no quotes (privilege-escalation vector)
  weak_service_permissions      high    non-admins can reconfigure the service (SDDL)
  writable_service_binary       high    non-admins can overwrite the service binary or its folder (icacls)
  newly_registered_service      medium  not in the baseline
  modified_service              high    path/account changed since the baseline
  service_binary_updated        low     path changed only in a version/package folder (software update)
  service_start_mode_changed    medium  start mode changed since the baseline

Two normal Windows behaviours are handled so they are not reported as changes:
  * Per-user services get a random suffix per logon session (CDPUserSvc_3c7a2,
    WpnUserService_5f2a1, ...). The suffix is stripped before comparing with the baseline.
  * Updated software installs into a new version folder (Defender Platform\4.18.x,
    OneDrive\25.040.x, Brave\131.1.x, WindowsApps\Pkg_32.106.x_x64__..., DriverStore
    hash folders). If the path differs ONLY in such version/hash parts it is reported as a
    low "service_binary_updated" instead of a high "modified_service".

BASELINE: it is only (re)written on first run or when explicitly requested
(--init-baseline / --update-baseline). It is NOT overwritten by ordinary scans,
so a malicious service keeps being reported until an analyst accepts it.
A baseline must carry a "source" tag ("windows" / "demo"); the old
{"known_services": [...]} format is rejected so a stale file can never mark
hundreds of real services as "new".

Windows data sources: `wmi` if installed, otherwise PowerShell Get-CimInstance;
`sc sdshow` for service permissions; `icacls` for file permissions.
Permission collection runs in a thread pool and `icacls` results are cached
per file/folder (most services share svchost.exe / System32), which cuts the
number of spawned processes from ~3 per service to ~1 per service.
Non-Windows (or demo=True): demo data so the pipeline can be developed and tested.
"""

import datetime
import json
import ntpath
import os
import platform
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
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


def source_name(demo: bool = False) -> str:
    return "demo" if demo or not _is_windows() else "windows"


# ----------------------------------------------------------------- parsing helpers
def extract_exe_path(image_path: str) -> str:
    """
    Executable portion of a service ImagePath (handles quotes, spaces, arguments,
    the NT prefixes \\??\\ and \\SystemRoot\\, and %ENV% variables).
    """
    s = (image_path or "").strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        return _normalize_exe(s[1:end] if end > 0 else s[1:])
    m = re.match(r"^(.*?\.(?:exe|sys|dll|bat|cmd))(?:\s|$)", s, re.IGNORECASE)
    return _normalize_exe(m.group(1) if m else s.split(" ")[0])


def _normalize_exe(p: str) -> str:
    if p.startswith("\\??\\"):
        p = p[4:]
    low = p.lower()
    if low.startswith("\\systemroot\\"):
        p = "%SystemRoot%" + p[len("\\SystemRoot"):]
    elif low.startswith("systemroot\\"):
        p = "%SystemRoot%\\" + p[len("SystemRoot\\"):]
    elif low.startswith("system32\\"):
        p = "%SystemRoot%\\" + p
    return ntpath.expandvars(p) if _is_windows() else p


def _raw_exe_path(image_path: str) -> str:
    """Executable portion without normalisation (used for the unquoted-path check)."""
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
    return " " in _raw_exe_path(s)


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
# Stops sc.exe / icacls / PowerShell from flashing a console window for every call when the
# agent runs as a windowed app (gui.py with pythonw, or the packaged .exe). 0 on other systems.
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _run(cmd: list[str], timeout: int = 30) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              creationflags=NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


_ICACLS_CACHE: dict[str, str] = {}
_SDDL_CACHE: dict[str, str] = {}


def _icacls(target: str) -> str:
    key = target.lower()
    if key not in _ICACLS_CACHE:
        _ICACLS_CACHE[key] = _run(["icacls", target])
    return _ICACLS_CACHE[key]


def _collect_security(svc: ServiceInfo):
    exe = extract_exe_path(svc.path)
    folder = ntpath.dirname(exe)
    acl = _icacls(exe) if exe else ""
    if folder:
        acl += "\n" + _icacls(folder)
    name = svc.name.lower()
    if name not in _SDDL_CACHE:
        _SDDL_CACHE[name] = _run(["sc.exe", "sdshow", svc.name])
    svc.sddl, svc.binary_acl = _SDDL_CACHE[name], acl


def _enumerate_windows(workers: int = 16) -> list[ServiceInfo]:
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
    # Collect permissions in parallel: each call is an external process, so threads give a big speed-up.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(_collect_security, services))
    return services


def clear_security_cache():
    """Call before a fresh service audit in long-running watch mode so permission changes are noticed."""
    _ICACLS_CACHE.clear()
    _SDDL_CACHE.clear()


_DEMO_SDDL_WEAK = "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BU)"
_DEMO_SDDL_OK = "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
_DEMO_ACL_WEAK = r"C:\Users\Public\svc.exe Everyone:(I)(F)" + "\n" + r"NT AUTHORITY\SYSTEM:(I)(F)"
_DEMO_ACL_OK = r"C:\Windows\System32\spoolsv.exe NT AUTHORITY\SYSTEM:(I)(F)" + "\n" + r"BUILTIN\Users:(I)(RX)"


def demo_services() -> list[ServiceInfo]:
    """Simulated services used off-Windows or with --demo (each one demonstrates a detection)."""
    return [
        ServiceInfo("wuauserv", "Windows Update", r"C:\Windows\System32\svchost.exe -k netsvcs", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
        ServiceInfo("Spooler", "Print Spooler", r"C:\Windows\System32\spoolsv.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
        # new service, user-writable path, weak SDDL and weak file ACL
        ServiceInfo("UnknownSvcXYZ", "System Helper", r"C:\Users\Public\svc.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_WEAK, _DEMO_ACL_WEAK),
        # new service running from Temp
        ServiceInfo("TempUpdater", "Update Helper", r"C:\Windows\Temp\update.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
        # unquoted path + start mode changed (Manual -> Auto in baseline)
        ServiceInfo("VendorSync", "Vendor Sync", r"C:\Program Files\Vendor App\sync svc.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
        # binary path changed since baseline
        ServiceInfo("WinDefendLite", "Defender Lite", r"C:\Windows\System32\wdlite.exe", "Auto", "Running", "LocalSystem", _DEMO_SDDL_OK, _DEMO_ACL_OK),
    ]


def enumerate_services(demo: bool = False) -> list[ServiceInfo]:
    if demo or not _is_windows():
        return demo_services()
    return _enumerate_windows()


# ----------------------------------------------------------------- name / path normalisation
_PER_USER_SUFFIX = re.compile(r"_[0-9a-f]{4,8}$", re.IGNORECASE)
# Long hex ids (DriverStore "inf_amd64_1fdbc918cb04eef5") are replaced FIRST, as whole words,
# so the version pattern cannot swallow part of them ("amd64_7239..." would otherwise match).
_HEX_IDS = re.compile(r"(?<![0-9a-z])[0-9a-f]{12,}(?![0-9a-z])")
_VERSION_PARTS = re.compile(r"\d+(?:[._]\d+)+|\d{5,}")


def service_key(name: str) -> str:
    """Baseline key: lower-case name without the per-logon-session suffix of per-user services."""
    return _PER_USER_SUFFIX.sub("", (name or "").lower())


def path_without_versions(path: str) -> str:
    """Path with version numbers / long hex ids replaced, used to recognise software updates."""
    p = _HEX_IDS.sub("#", (path or "").lower())
    return _VERSION_PARTS.sub("#", p)


# ----------------------------------------------------------------- baseline
def load_baseline(baseline_path=BASELINE_PATH, demo: bool = False) -> dict | None:
    """
    Returns {name_lower: {path,start_mode,account}} or None when there is no usable baseline:
    missing/corrupt file, legacy format without a "source" tag, or a baseline recorded on a
    different source (e.g. a demo baseline when running on real Windows).
    """
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, ValueError, OSError):
        return None
    if not isinstance(data, dict) or data.get("source") != source_name(demo):
        return None
    services = data.get("services")
    if not isinstance(services, dict):
        return None
    return {service_key(k): v for k, v in services.items()}


def save_baseline(services: list[ServiceInfo], baseline_path=BASELINE_PATH, demo: bool = False):
    data = {
        "source": source_name(demo),
        "created": datetime.datetime.now().isoformat(timespec="seconds"),
        "services": {service_key(s.name): {"path": s.path, "start_mode": s.start_mode, "account": s.account} for s in services},
    }
    os.makedirs(os.path.dirname(str(baseline_path)) or ".", exist_ok=True)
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
    # Services whose start mode Windows changes by itself (e.g. BITS flips Manual <-> Auto)
    mode_ignore = {n.lower() for n in rules.get("start_mode_change_ignore", [])}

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
            known = baseline.get(service_key(svc.name))
            if known is None:
                findings.append(_f(svc, "newly_registered_service", "medium", "Service not present in baseline"))
            else:
                if known.get("path") and known["path"].lower() != svc.path.lower():
                    if path_without_versions(known["path"]) == path_without_versions(svc.path):
                        findings.append(_f(svc, "service_binary_updated", "low",
                                           f"Binary moved to a new version folder (software update): "
                                           f"{known['path']} -> {svc.path}. Run --update-baseline to accept."))
                    else:
                        findings.append(_f(svc, "modified_service", "high",
                                           f"Service binary path changed: {known['path']} -> {svc.path}"))
                if known.get("account") and known["account"].lower() != svc.account.lower():
                    findings.append(_f(svc, "modified_service", "high",
                                       f"Service account changed: {known['account']} -> {svc.account}"))
                if (known.get("start_mode") and known["start_mode"].lower() != svc.start_mode.lower()
                        and svc.name.lower() not in mode_ignore):
                    findings.append(_f(svc, "service_start_mode_changed", "medium",
                                       f"Start mode changed: {known['start_mode']} -> {svc.start_mode}"))
    return findings


if __name__ == "__main__":
    with open(RULES_PATH, encoding="utf-8") as fh:
        rules = json.load(fh)
    services = enumerate_services()
    baseline = load_baseline()
    results = audit_services(services, rules, baseline)
    print(f"Enumerated {len(services)} services, {len(results)} findings "
          f"(baseline {'loaded' if baseline is not None else 'missing'}).\n")
    for f in results:
        print(f"[{f['severity'].upper()}] {f['type']}: {f['service_name']} :: {f['reason']}")