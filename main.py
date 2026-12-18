"""
main.py

Orchestrates the full monitoring pipeline:
  1. Scan processes
  2. Analyze parent-child tree
  3. Audit startup services (against a baseline that is NOT overwritten by normal scans)
  4. Classify processes (whitelist / blacklist / masquerading / path / signature)
  5. Consolidate + score alerts
  6. Generate reports (JSON, CSV, HTML) and the timestamped monitor.log

Usage:
  python main.py                      one scan (run as Administrator on Windows for full visibility)
  python main.py --watch              real-time mode: re-scan every --interval seconds, alert on NEW findings
  python main.py --demo               simulated processes + services (works on any OS; for demos/screenshots)
  python main.py --init-baseline      (re)create the service baseline from the current machine
  python main.py --update-baseline    report changes, then accept the current services as the new baseline
  python main.py --no-signatures      skip Authenticode checks (faster)

Exit codes: 0 = success, 1 = interrupted/config error,
            2 = high/critical findings present (only with --fail-on-high, useful for scheduled tasks/CI).
"""

import argparse
import datetime
import json
import platform
import sys
import threading
import time
from pathlib import Path

from core.paths import BASELINE_PATH, DEMO_BASELINE_PATH, LOG_DIR, RULES_PATH
from core.process_scanner import scan_processes
from core.tree_analyzer import load_rules, analyze_tree
from core.service_auditor import (enumerate_services, audit_services, load_baseline, save_baseline,
                                  clear_security_cache)
from core.process_classifier import classify_processes
from core.alert_engine import consolidate_findings, score_overall_risk, prioritize_alerts, finding_key
from reporting.report_generator import (write_json_log, write_csv_log, generate_html_report,
                                        get_monitor_logger, log_alert, close_monitor_logger)

REQUIRED_RULE_KEYS = ["process_whitelist", "process_blacklist", "suspicious_parent_child", "suspicious_path_patterns",
                      "suspicious_service_path_patterns", "severity_weights"]


def is_admin() -> bool:
    if platform.system().lower() != "windows":
        return True
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def validate_rules(rules: dict) -> list[str]:
    """Return human-readable warnings for missing / optional rule sections."""
    warnings = [f"rules.json is missing required section '{k}'" for k in REQUIRED_RULE_KEYS if k not in rules]
    optional = ["suspicious_ancestry", "never_spawn_children", "expected_parents", "orphan_watch_names",
                "system_binaries", "trusted_path_patterns", "weak_trustees"]
    warnings += [f"rules.json has no '{k}' section - that detector is disabled" for k in optional if k not in rules]
    return warnings


# ---------------------------------------------------------------------------- service stage
def service_stage(args, rules, notes, demo):
    simulated = demo or platform.system().lower() != "windows"   # services are demo data off-Windows
    baseline_path = Path(args.baseline) if args.baseline else (DEMO_BASELINE_PATH if simulated else BASELINE_PATH)
    services = enumerate_services(demo=demo)
    baseline = None if args.init_baseline else load_baseline(baseline_path, demo=demo)

    if baseline is None:
        save_baseline(services, baseline_path, demo=demo)
        notes.append(f"Service baseline created at {baseline_path} with {len(services)} services. "
                     "New/modified-service detection is active from the next scan.")
        findings = audit_services(services, rules, None)
    else:
        findings = audit_services(services, rules, baseline)
        if args.update_baseline:
            save_baseline(services, baseline_path, demo=demo)
            notes.append(f"Service baseline updated at {baseline_path} - current services accepted as known-good.")
    return services, findings


# ---------------------------------------------------------------------------- process stage
def process_stage(args, rules, demo):
    if demo:
        from core.demo_data import demo_processes
        processes = demo_processes()
    else:
        processes = scan_processes(check_signatures=not args.no_signatures)
    return processes, analyze_tree(processes, rules), classify_processes(processes, rules)


def _write_reports(findings, risk, out_dir, notes, meta):
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return (write_json_log(findings, risk, out_dir, notes=notes, meta=meta, stamp=stamp),
            write_csv_log(findings, out_dir, stamp=stamp),
            generate_html_report(findings, risk, out_dir, notes=notes, meta=meta, stamp=stamp))


def _summary_line(risk):
    b = risk["breakdown"]
    return (f"{risk['total_findings']} findings ({b['critical']} critical, {b['high']} high, "
            f"{b['medium']} medium, {b['low']} low) - overall risk {risk['level'].upper()} (score {risk['score']})")


# ---------------------------------------------------------------------------- single scan
def run_scan(args) -> tuple[list[dict], dict]:
    demo = args.demo
    out_dir = Path(args.log_dir) if args.log_dir else LOG_DIR
    rules = load_rules(args.rules or RULES_PATH)
    notes = validate_rules(rules)
    if not is_admin():
        notes.append("Not running as Administrator: some process paths, signatures and service permissions "
                     "could not be read. Re-run from an elevated prompt for full coverage.")
    if not demo and platform.system().lower() != "windows":
        notes.append("Not running on Windows: processes are from this host, services are simulated demo data.")

    print("=" * 60)
    print("Windows Service & Process Monitoring Agent" + ("  [DEMO MODE]" if demo else ""))
    print("=" * 60)
    t0 = time.perf_counter()

    print("\n[1/6] Scanning running processes...")
    processes, tree_findings, classifier_findings = process_stage(args, rules, demo)
    print(f"      -> {len(processes)} processes captured")
    print("[2/6] Analyzing parent-child process tree...")
    print(f"      -> {len(tree_findings)} tree-based findings")

    print("[3/6] Auditing Windows services...")
    services, service_findings = service_stage(args, rules, notes, demo)
    print(f"      -> {len(services)} services enumerated, {len(service_findings)} findings")

    print("[4/6] Classifying processes against whitelist/blacklist...")
    print(f"      -> {len(classifier_findings)} findings")

    print("[5/6] Consolidating findings and scoring risk...")
    findings = prioritize_alerts(consolidate_findings(tree_findings, service_findings, classifier_findings))
    risk = score_overall_risk(findings, rules)
    print(f"      -> Overall risk: {risk['level'].upper()} (score: {risk['score']})")

    print("[6/6] Generating reports...")
    logger = get_monitor_logger(out_dir)
    for f in findings:
        log_alert(logger, f)
    meta = {"host": platform.node(), "mode": "demo" if demo else "live", "processes": len(processes),
            "services": len(services), "duration_s": round(time.perf_counter() - t0, 2)}
    json_path, csv_path, html_path = _write_reports(findings, risk, out_dir, notes, meta)
    print(f"      -> JSON log   : {json_path}")
    print(f"      -> CSV log    : {csv_path}")
    print(f"      -> HTML report: {html_path}")
    print(f"      -> Alert log  : {Path(out_dir) / 'monitor.log'}")

    for n in notes:
        print(f"NOTE: {n}")
    print("\n" + "=" * 60)
    print(f"Scan complete in {meta['duration_s']}s. {_summary_line(risk)}")
    for f in findings:
        if f["severity"] in ("critical", "high"):
            print(f"  [{f['severity'].upper():8}] {f['type']}: {f.get('chain') or f.get('process') or f.get('service_name')}")
    print("=" * 60)
    return findings, risk


# ---------------------------------------------------------------------------- watch mode
def run_watch(args, stop_event: threading.Event | None = None) -> tuple[list[dict], dict]:
    """Real-time monitoring: re-scan processes every --interval s and services every --service-interval s.
    Only NEW findings are printed/logged; a consolidated report is written when monitoring stops.
    Stops on Ctrl+C (command line) or when `stop_event` is set (GUI Stop button)."""
    demo = args.demo
    out_dir = Path(args.log_dir) if args.log_dir else LOG_DIR
    rules = load_rules(args.rules or RULES_PATH)
    notes = validate_rules(rules)
    if not is_admin():
        notes.append("Not running as Administrator - visibility is reduced.")
    logger = get_monitor_logger(out_dir)

    seen: dict[tuple, dict] = {}
    service_findings: list[dict] = []
    last_service_scan = -1e18
    cycle = 0
    print(f"Real-time monitoring started (processes every {args.interval}s, services every "
          f"{args.service_interval}s). Press Ctrl+C to stop.")
    try:
        while (args.cycles == 0 or cycle < args.cycles) and not (stop_event and stop_event.is_set()):
            cycle += 1
            now = time.monotonic()
            _, tree_f, cls_f = process_stage(args, rules, demo)
            if now - last_service_scan >= args.service_interval:
                clear_security_cache()
                _, service_findings = service_stage(args, rules, notes, demo)
                last_service_scan = now
            current = consolidate_findings(tree_f, service_findings, cls_f)
            new = [f for f in current if finding_key(f) not in seen]
            for f in prioritize_alerts(new):
                seen[finding_key(f)] = f
                log_alert(logger, f)
                if f["severity"] != "low" or args.verbose:
                    pid = f" (PID {f['pid']})" if f.get("pid") is not None else ""
                    print(f"{f['detected_at']} [{f['severity'].upper():8}] {f['type']}: "
                          f"{f.get('chain') or f.get('process') or f.get('service_name')}{pid} :: {f['reason']}")
            if args.cycles and cycle >= args.cycles:
                break
            if stop_event is not None:
                if stop_event.wait(args.interval):     # returns True as soon as Stop is pressed
                    print("\nMonitoring stopped by user.")
                    break
            else:
                time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")

    findings = prioritize_alerts(list(seen.values()))
    risk = score_overall_risk(findings, rules)
    meta = {"host": platform.node(), "mode": "watch-demo" if demo else "watch", "cycles": cycle}
    json_path, csv_path, html_path = _write_reports(findings, risk, out_dir, notes, meta)
    print(f"Session report: {html_path}\n{_summary_line(risk)}")
    return findings, risk


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Windows Service & Process Monitoring Agent")
    ap.add_argument("--watch", action="store_true", help="real-time monitoring mode")
    ap.add_argument("--interval", type=float, default=10.0, help="process re-scan interval in seconds (watch mode)")
    ap.add_argument("--service-interval", type=float, default=300.0, help="service re-audit interval in seconds (watch mode)")
    ap.add_argument("--cycles", type=int, default=0, help="stop watch mode after N cycles (0 = until Ctrl+C)")
    ap.add_argument("--demo", action="store_true", help="use simulated processes and services")
    ap.add_argument("--init-baseline", action="store_true", help="(re)create the service baseline")
    ap.add_argument("--update-baseline", action="store_true", help="accept current services as the new baseline after reporting")
    ap.add_argument("--no-signatures", action="store_true", help="skip Authenticode signature checks")
    ap.add_argument("--rules", help="path to an alternative rules.json")
    ap.add_argument("--baseline", help="path to an alternative service baseline file")
    ap.add_argument("--log-dir", help="folder for reports and monitor.log (default: ./logs next to main.py)")
    ap.add_argument("--fail-on-high", action="store_true", help="exit with code 2 if high/critical findings exist")
    ap.add_argument("-v", "--verbose", action="store_true", help="also print low-severity alerts in watch mode")
    return ap


def execute(args, stop_event: threading.Event | None = None) -> tuple[int, dict | None]:
    """Run a scan or watch session for parsed `args`. Returns (exit_code, risk_summary_or_None).
    Shared by the command line (main) and the GUI (gui.py)."""
    try:
        findings, risk = run_watch(args, stop_event) if args.watch else run_scan(args)
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        return 1, None
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"ERROR: could not load configuration: {e}", file=sys.stderr)
        return 1, None
    finally:
        close_monitor_logger()
    if args.fail_on_high and (risk["breakdown"]["critical"] or risk["breakdown"]["high"]):
        return 2, risk
    return 0, risk


def main(argv=None) -> int:
    code, _ = execute(build_parser().parse_args(argv))
    return code


if __name__ == "__main__":
    sys.exit(main())