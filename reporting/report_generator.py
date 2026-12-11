"""
report_generator.py

Writes scan results to disk in two formats:
  1. A machine-readable JSON log (full detail, for later analysis / SIEM import)
  2. A human-readable HTML summary report (for the final project deliverable)
"""

import json
import csv
import datetime
from pathlib import Path


def write_json_log(findings: list[dict], risk_summary: dict, out_dir: str = "logs") -> str:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = Path(out_dir) / f"scan_{timestamp}.json"

    payload = {
        "scan_time": datetime.datetime.now().isoformat(),
        "risk_summary": risk_summary,
        "findings": findings,
    }

    with open(path, "w") as f:
        json.dump(payload, f, indent=2)

    return str(path)


def write_csv_log(findings: list[dict], out_dir: str = "logs") -> str:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = Path(out_dir) / f"scan_{timestamp}.csv"

    if not findings:
        Path(path).touch()
        return str(path)

    # Union of all keys across findings, so varying finding types still line up
    fieldnames = sorted({key for f in findings for key in f.keys()})

    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow(finding)

    return str(path)


def generate_html_report(findings: list[dict], risk_summary: dict, out_dir: str = "logs") -> str:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = Path(out_dir) / f"report_{timestamp}.html"

    severity_colors = {
        "critical": "#dc2626",
        "high": "#ea580c",
        "medium": "#ca8a04",
        "low": "#2563eb",
    }

    rows = ""
    for f in findings:
        color = severity_colors.get(f.get("severity", "low"), "#6b7280")
        rows += f"""
        <tr>
            <td><span style="background:{color};color:white;padding:2px 8px;border-radius:4px;
                font-size:12px;text-transform:uppercase;">{f.get('severity','')}</span></td>
            <td>{f.get('type','')}</td>
            <td>{f.get('process', f.get('service_name',''))}</td>
            <td>{f.get('pid', f.get('path',''))}</td>
            <td>{f.get('reason','')}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Process & Service Monitoring Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, sans-serif; margin: 40px; background: #f9fafb; color: #111827; }}
  h1 {{ margin-bottom: 4px; }}
  .subtitle {{ color: #6b7280; margin-top: 0; }}
  .summary {{ display: flex; gap: 16px; margin: 24px 0; }}
  .card {{ background: white; border-radius: 8px; padding: 16px 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); flex: 1; }}
  .card .num {{ font-size: 28px; font-weight: 700; }}
  .card .label {{ color: #6b7280; font-size: 13px; text-transform: uppercase; }}
  table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  th {{ background: #111827; color: white; text-align: left; padding: 10px 12px; font-size: 13px; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #e5e7eb; font-size: 14px; }}
  tr:last-child td {{ border-bottom: none; }}
</style>
</head>
<body>
  <h1>Windows Process & Service Monitoring Report</h1>
  <p class="subtitle">Generated {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>

  <div class="summary">
    <div class="card"><div class="num">{risk_summary.get('score', 0)}</div><div class="label">Risk Score</div></div>
    <div class="card"><div class="num">{risk_summary.get('level', 'n/a').upper()}</div><div class="label">Risk Level</div></div>
    <div class="card"><div class="num">{risk_summary.get('total_findings', 0)}</div><div class="label">Total Findings</div></div>
    <div class="card"><div class="num">{risk_summary.get('breakdown', {}).get('critical', 0)}</div><div class="label">Critical</div></div>
  </div>

  <table>
    <thead>
      <tr><th>Severity</th><th>Type</th><th>Process / Service</th><th>PID / Path</th><th>Reason</th></tr>
    </thead>
    <tbody>
      {rows if rows else '<tr><td colspan="5">No findings - system appears clean.</td></tr>'}
    </tbody>
  </table>
</body>
</html>"""

    with open(path, "w") as f:
        f.write(html)

    return str(path)
