"""
report_generator.py

Writes scan results to disk:
  * scan_<ts>.json   full machine-readable log (SIEM friendly)
  * scan_<ts>.csv    flat table of every finding
  * report_<ts>.html human-readable summary (all dynamic text is HTML-escaped)
  * monitor.log      append-only timestamped alert log (see get_monitor_logger)
"""

import csv
import datetime
import html
import json
import logging
from pathlib import Path

from core.paths import LOG_DIR

SEV_COLORS = {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb"}
COLUMNS = ["detected_at", "severity", "type", "process", "service_name", "pid", "exe_path", "path", "chain", "signature", "reason"]


def _stamp() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def get_monitor_logger(out_dir=LOG_DIR) -> logging.Logger:
    """Timestamped alert log: time | severity | type | name | PID | path | reason."""
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    target = str((Path(out_dir) / "monitor.log").resolve())
    logger = logging.getLogger("monitor")
    logger.propagate = False
    # (Re)attach the file handler if there is none yet or it points at a different log folder.
    if not any(getattr(h, "baseFilename", None) == target for h in logger.handlers):
        for h in list(logger.handlers):
            logger.removeHandler(h)
            h.close()
        logger.setLevel(logging.INFO)
        h = logging.FileHandler(target, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s | %(message)s"))
        logger.addHandler(h)
    return logger


def close_monitor_logger():
    """Close monitor.log so the file is released (Windows locks open files)."""
    logger = logging.getLogger("monitor")
    for h in list(logger.handlers):
        logger.removeHandler(h)
        h.close()


def log_alert(logger: logging.Logger, f: dict):
    logger.info("%s | %s | %s | PID=%s | %s | %s", f.get("severity", "").upper(), f.get("type"),
                f.get("process") or f.get("service_name"), f.get("pid", "-"),
                f.get("exe_path") or f.get("path") or "-", f.get("reason"))


def write_json_log(findings, risk_summary, out_dir=LOG_DIR, notes=None, meta=None, stamp=None) -> str:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    path = Path(out_dir) / f"scan_{stamp or _stamp()}.json"
    payload = {"scan_time": datetime.datetime.now().isoformat(timespec="seconds"), "meta": meta or {},
               "risk_summary": risk_summary, "notes": notes or [], "findings": findings}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)
    return str(path)


def write_csv_log(findings, out_dir=LOG_DIR, stamp=None) -> str:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    path = Path(out_dir) / f"scan_{stamp or _stamp()}.csv"
    extra = sorted({k for f in findings for k in f} - set(COLUMNS))
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS + extra, extrasaction="ignore", restval="")
        w.writeheader()
        for f in findings:
            w.writerow(f)
    return str(path)


def _e(v) -> str:
    return html.escape(str(v if v is not None else ""))


def _row(f) -> str:
    sev = f.get("severity", "low")
    color = SEV_COLORS.get(sev, "#6b7280")
    name = f.get("process") or f.get("service_name") or ""
    where = f.get("exe_path") or f.get("path") or ""
    chain = f"<div class='chain'>{_e(f['chain'])}</div>" if f.get("chain") else ""
    return (f"<tr><td>{_e(f.get('detected_at', ''))}</td>"
            f"<td><span class='sev' style='background:{color}'>{_e(sev)}</span></td>"
            f"<td>{_e(f.get('type'))}</td><td>{_e(name)}</td><td>{_e(f.get('pid', ''))}</td>"
            f"<td class='path'>{_e(where)}</td><td>{_e(f.get('reason'))}{chain}</td></tr>")


def generate_html_report(findings, risk_summary, out_dir=LOG_DIR, notes=None, meta=None, stamp=None) -> str:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    path = Path(out_dir) / f"report_{stamp or _stamp()}.html"
    meta_html = " &middot; ".join(f"{_e(k)}: {_e(v)}" for k, v in (meta or {}).items())
    important = [f for f in findings if f.get("severity") != "low"]
    low = [f for f in findings if f.get("severity") == "low"]
    head = "<thead><tr><th>Detected</th><th>Severity</th><th>Type</th><th>Process / Service</th><th>PID</th><th>Path</th><th>Reason</th></tr></thead>"
    bd = risk_summary.get("breakdown", {})
    note_html = "".join(f"<p class='note'>{_e(n)}</p>" for n in (notes or []))
    body_main = "".join(_row(f) for f in important) or "<tr><td colspan='7'>No medium/high/critical findings.</td></tr>"
    low_html = (f"<details><summary>Informational (low) findings: {len(low)}</summary><table>{head}<tbody>"
                + "".join(_row(f) for f in low) + "</tbody></table></details>") if low else ""

    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Process &amp; Service Monitoring Report</title>
<style>
body{{font-family:-apple-system,Segoe UI,sans-serif;margin:40px;background:#f9fafb;color:#111827}}
.subtitle{{color:#6b7280;margin-top:0}} .summary{{display:flex;gap:16px;margin:24px 0;flex-wrap:wrap}}
.card{{background:#fff;border-radius:8px;padding:16px 24px;box-shadow:0 1px 3px rgba(0,0,0,.1);flex:1;min-width:120px}}
.num{{font-size:28px;font-weight:700}} .label{{color:#6b7280;font-size:13px;text-transform:uppercase}}
table{{width:100%;border-collapse:collapse;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.1);margin-bottom:16px}}
th{{background:#111827;color:#fff;text-align:left;padding:10px 12px;font-size:13px}}
td{{padding:10px 12px;border-bottom:1px solid #e5e7eb;font-size:13px;vertical-align:top}}
.sev{{color:#fff;padding:2px 8px;border-radius:4px;font-size:12px;text-transform:uppercase}}
.path{{word-break:break-all;font-family:Consolas,monospace;font-size:12px}} .chain{{color:#6b7280;font-size:12px;margin-top:4px}}
.note{{background:#fef3c7;padding:8px 12px;border-radius:6px}} summary{{cursor:pointer;margin:12px 0;font-weight:600}}
</style></head><body>
<h1>Windows Process &amp; Service Monitoring Report</h1>
<p class="subtitle">Generated {_e(datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}</p>
<p class="subtitle">{meta_html}</p>{note_html}
<div class="summary">
<div class="card"><div class="num">{_e(risk_summary.get('score', 0))}</div><div class="label">Risk score</div></div>
<div class="card"><div class="num">{_e(str(risk_summary.get('level', 'n/a')).upper())}</div><div class="label">Risk level</div></div>
<div class="card"><div class="num">{_e(risk_summary.get('total_findings', 0))}</div><div class="label">Findings</div></div>
<div class="card"><div class="num">{bd.get('critical', 0)}</div><div class="label">Critical</div></div>
<div class="card"><div class="num">{bd.get('high', 0)}</div><div class="label">High</div></div>
<div class="card"><div class="num">{bd.get('medium', 0)}</div><div class="label">Medium</div></div>
</div>
<table>{head}<tbody>{body_main}</tbody></table>{low_html}
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return str(path)