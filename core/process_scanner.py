"""
process_scanner.py

Enumerates running processes and captures: PID, PPID, name, executable
path, command line, user, start time and (optionally, Windows only) the
Authenticode signature status of the executable.

Requires: psutil
"""

import datetime
from dataclasses import dataclass

import psutil

from core.signatures import get_signatures


@dataclass
class ProcessInfo:
    pid: int
    ppid: int
    name: str
    exe_path: str
    cmdline: str
    username: str
    create_time: str            # ISO string, "" when unavailable
    parent_name: str = ""       # filled in by tree_analyzer
    signature: str = "not_checked"   # valid | unsigned | invalid | not_checked

    def to_dict(self):
        return dict(self.__dict__)


def _iso(ts) -> str:
    """Epoch -> ISO string. Returns '' for None/invalid values instead of crashing."""
    try:
        return datetime.datetime.fromtimestamp(ts).isoformat() if ts else ""
    except (OSError, OverflowError, ValueError, TypeError):
        return ""


def scan_processes(check_signatures: bool = True) -> list[ProcessInfo]:
    """
    Snapshot every running process. Processes that vanish mid-scan or that
    cannot be inspected are skipped; individual unreadable fields (psutil
    returns None for them) are replaced with safe defaults.
    """
    processes = []
    for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]):
        try:
            info = proc.info
            processes.append(ProcessInfo(
                pid=info.get("pid") or 0,
                ppid=info.get("ppid") or 0,
                name=(info.get("name") or "").lower(),
                exe_path=info.get("exe") or "",
                cmdline=" ".join(info.get("cmdline") or []),
                username=info.get("username") or "unknown",
                create_time=_iso(info.get("create_time")),
            ))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if check_signatures:
        sigs = get_signatures([p.exe_path for p in processes if p.exe_path])
        for p in processes:
            p.signature = sigs.get(p.exe_path, "not_checked")
    return processes


if __name__ == "__main__":
    procs = scan_processes(check_signatures=False)
    print(f"Captured {len(procs)} processes.\n")
    for p in procs[:10]:
        print(f"PID={p.pid:<7} PPID={p.ppid:<7} {p.name:<25} {p.exe_path}")
