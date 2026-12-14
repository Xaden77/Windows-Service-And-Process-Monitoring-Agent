"""
signatures.py

Authenticode signature lookup for executables (Windows only).
Uses PowerShell's Get-AuthenticodeSignature, which also understands
catalog-signed Windows binaries. Results are cached per path so watch
mode does not re-check the same file every cycle.

Returned status per path: "valid" | "unsigned" | "invalid" | "not_checked"
"""

import platform
import subprocess

_CACHE: dict[str, str] = {}

_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue';"
    "[Console]::InputEncoding=[Text.Encoding]::UTF8;"
    "$paths=[Console]::In.ReadToEnd() -split \"`r?`n\" | Where-Object { $_ };"
    "foreach($p in $paths){ $s=Get-AuthenticodeSignature -LiteralPath $p; \"$($s.Status)|$p\" }"
)


def _map_status(raw: str) -> str:
    raw = raw.strip().lower()
    if raw == "valid":
        return "valid"
    if raw == "notsigned":
        return "unsigned"
    return "invalid"  # HashMismatch, NotTrusted, UnknownError, ...


def get_signatures(paths: list[str], chunk: int = 40, timeout: int = 120) -> dict[str, str]:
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
                input="\n".join(batch), capture_output=True, text=True, timeout=timeout,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in out.splitlines():
            status, _, path = line.partition("|")
            if path in result:
                _CACHE[path] = result[path] = _map_status(status)
    return result
