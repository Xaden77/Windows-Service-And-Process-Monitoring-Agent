"""
process_scanner.py

Enumerates all running processes on the system and captures the fields
needed by downstream analysis modules: PID, PPID, name, executable path,
command line, username, and start time.

Requires: psutil (pip install psutil)
Works cross-platform, but path/service semantics target Windows.
"""

import psutil
import datetime
from dataclasses import dataclass, field


@dataclass
class ProcessInfo:
    pid: int
    ppid: int
    name: str
    exe_path: str
    cmdline: str
    username: str
    create_time: str
    parent_name: str = ""  # filled in by tree_analyzer later

    def to_dict(self):
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "name": self.name,
            "exe_path": self.exe_path,
            "cmdline": self.cmdline,
            "username": self.username,
            "create_time": self.create_time,
            "parent_name": self.parent_name,
        }


def scan_processes() -> list[ProcessInfo]:
    """
    Snapshot every running process. Returns a list of ProcessInfo objects.
    Gracefully skips processes that disappear mid-scan or that we lack
    permission to inspect (common for SYSTEM-owned processes).
    """
    processes = []

    for proc in psutil.process_iter(
        ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]
    ):
        try:
            info = proc.info
            create_time = datetime.datetime.fromtimestamp(
                info.get("create_time", 0)
            ).isoformat()

            processes.append(
                ProcessInfo(
                    pid=info.get("pid"),
                    ppid=info.get("ppid"),
                    name=(info.get("name") or "").lower(),
                    exe_path=info.get("exe") or "",
                    cmdline=" ".join(info.get("cmdline") or []),
                    username=info.get("username") or "unknown",
                    create_time=create_time,
                )
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # Process ended during enumeration, or we don't have access rights.
            continue

    return processes


if __name__ == "__main__":
    # Quick standalone test: print a snapshot of current processes.
    procs = scan_processes()
    print(f"Captured {len(procs)} processes.\n")
    for p in procs[:10]:
        print(f"PID={p.pid:<7} PPID={p.ppid:<7} {p.name:<25} {p.exe_path}")
