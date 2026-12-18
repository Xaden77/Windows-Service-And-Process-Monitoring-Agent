"""
signatures.py

Authenticode signature lookup for executables (Windows only).
Uses PowerShell's Get-AuthenticodeSignature, which also understands
catalog-signed Windows binaries. Results are cached per path so watch
mode does not re-check the same file every cycle.

Returned status per path: "valid" | "package_signed" | "unsigned" | "invalid" | "not_checked"

Fixes vs. previous version:
  * Paths are exchanged with PowerShell as UTF-8 in both directions, so paths
    with non-ASCII characters (e.g. user names) are matched correctly.
  * "UnknownError" / "NotSupportedFileFormat" / "Incompatible" mean the file
    could not be checked (access denied, not a PE file, ...). They are now
    reported as "not_checked" instead of "invalid" - previously these produced
    HIGH-severity false positives.
  * Microsoft Store / MSIX apps (under \\Program Files\\WindowsApps\\ or
    \\Windows\\SystemApps\\) are signed through their package, not inside the .exe,
    so Get-AuthenticodeSignature reports them as NotSigned. Those are reported as
    "package_signed" instead of "unsigned" (only TrustedInstaller can write there).
"""

import platform
import re
import subprocess

_CACHE: dict[str, str] = {}
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)   # no console flash when run from the GUI/.exe

_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue';"
    "[Console]::InputEncoding=[Text.Encoding]::UTF8;"
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "$paths=[Console]::In.ReadToEnd() -split \"`r?`n\" | Where-Object { $_ };"
    "foreach($p in $paths){ $s=Get-AuthenticodeSignature -LiteralPath $p; \"$($s.Status)|$p\" }"
)

_NOT_CHECKED = {"unknownerror", "notsupportedfileformat", "incompatible", ""}
_PACKAGE_DIRS = re.compile(r"\\(Program Files\\WindowsApps|Windows\\SystemApps)\\", re.IGNORECASE)


def _map_status(raw: str, path: str = "") -> str:
    raw = raw.strip().lower()
    if raw == "valid":
        return "valid"
    if raw == "notsigned":
        return "package_signed" if _PACKAGE_DIRS.search(path or "") else "unsigned"
    if raw in _NOT_CHECKED:
        return "not_checked"
    return "invalid"  # HashMismatch, NotTrusted and anything else that indicates tampering


def get_signatures(paths: list[str], chunk: int = 60, timeout: int = 180) -> dict[str, str]:
    """Return {path: status}. Off Windows, or on any failure, returns 'not_checked'."""
    result = {p: "not_checked" for p in paths}
    if platform.system().lower() != "windows":
        return result

    todo = []
    for p in dict.fromkeys(x for x in paths if x):
        if p in _CACHE:
            result[p] = _CACHE[p]
        else:
            todo.append(p)

    for i in range(0, len(todo), chunk):
        batch = todo[i:i + chunk]
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
                input="\n".join(batch), capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=timeout, creationflags=NO_WINDOW,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in out.splitlines():
            status, _, path = line.lstrip("\ufeff").partition("|")
            if path in result:
                _CACHE[path] = result[path] = _map_status(status, path)
    return result