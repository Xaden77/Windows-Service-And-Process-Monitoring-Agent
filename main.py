"""
main.py

Orchestrates the full monitoring pipeline:
  1. Scan processes
  2. Analyze parent-child tree
  3. Audit startup services
  4. Classify processes (whitelist/blacklist/path)
  5. Consolidate + score alerts
  6. Generate reports (JSON, CSV, HTML)

Run with:  python main.py
"""

import json
import sys

from core.process_scanner import scan_processes
from core.tree_analyzer import load_rules, analyze_tree
from core.service_auditor import enumerate_services, audit_services, load_baseline, save_baseline
from core.process_classifier import classify_processes
from core.alert_engine import consolidate_findings, score_overall_risk, prioritize_alerts
from reporting.report_generator import write_json_log, write_csv_log, generate_html_report


def run_scan():
    print("=" * 60)
    print("Windows Service & Process Monitoring Agent")
    print("=" * 60)

    rules = load_rules("config/rules.json")

    # STEP 1: Enumerate processes
    print("\n[1/6] Scanning running processes...")
    processes = scan_processes()
    print(f"      -> {len(processes)} processes captured")

    # STEP 2: Analyze process tree
    print("[2/6] Analyzing parent-child process tree...")
    tree_findings = analyze_tree(processes, rules)
    print(f"      -> {len(tree_findings)} tree-based findings")

    # STEP 3: Audit startup services
    print("[3/6] Auditing Windows services...")
    services = enumerate_services()
    baseline = load_baseline()
    service_findings = audit_services(services, rules, baseline)
    save_baseline(services)
    print(f"      -> {len(services)} services enumerated, {len(service_findings)} findings")

    # STEP 4: Classify processes (whitelist/blacklist/path)
    print("[4/6] Classifying processes against whitelist/blacklist...")
    classifier_findings = classify_processes(processes, rules)
    print(f"      -> {len(classifier_findings)} findings")

    # STEP 5: Consolidate + score
    print("[5/6] Consolidating findings and scoring risk...")
    all_findings = consolidate_findings(tree_findings, service_findings, classifier_findings)
    all_findings = prioritize_alerts(all_findings)
    risk_summary = score_overall_risk(all_findings, rules)
    print(f"      -> Overall risk: {risk_summary['level'].upper()} (score: {risk_summary['score']})")

    # STEP 6: Generate reports
    print("[6/6] Generating reports...")
    json_path = write_json_log(all_findings, risk_summary)
    csv_path = write_csv_log(all_findings)
    html_path = generate_html_report(all_findings, risk_summary)
    print(f"      -> JSON log : {json_path}")
    print(f"      -> CSV log  : {csv_path}")
    print(f"      -> HTML report: {html_path}")

    print("\n" + "=" * 60)
    print(f"Scan complete. {risk_summary['total_findings']} findings "
          f"({risk_summary['breakdown']['critical']} critical, "
          f"{risk_summary['breakdown']['high']} high, "
          f"{risk_summary['breakdown']['medium']} medium, "
          f"{risk_summary['breakdown']['low']} low)")
    print("=" * 60)

    return all_findings, risk_summary


if __name__ == "__main__":
    try:
        run_scan()
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        sys.exit(1)
