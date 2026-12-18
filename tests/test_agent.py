"""
Test-suite for the Windows Service & Process Monitoring Agent.

Run from the project folder:
    python -m unittest discover -s tests -v
(or:  python -m pytest tests -v   if pytest is installed)

Windows-only code paths (wmi / PowerShell / sc.exe / icacls / Authenticode) are
tested with mocks, so the whole suite also runs on Linux/macOS.
"""

import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import service_auditor as sa                       # noqa: E402
from core import signatures as sig                           # noqa: E402
from core.alert_engine import consolidate_findings, score_overall_risk, prioritize_alerts  # noqa: E402
from core.process_classifier import classify_processes, _osa_distance  # noqa: E402
from core.process_scanner import ProcessInfo, scan_processes, _iso    # noqa: E402
from core.tree_analyzer import analyze_tree, ancestry, build_pid_index, load_rules  # noqa: E402
from reporting import report_generator as rg                 # noqa: E402

RULES = load_rules(ROOT / "config" / "rules.json")
S32 = r"C:\Windows\System32"


def P(pid, ppid, name, path="", t="2026-12-14T09:00:00", sig_="valid"):
    return ProcessInfo(pid=pid, ppid=ppid, name=name.lower(), exe_path=path, cmdline=path,
                       username="u", create_time=t, signature=sig_)


def types(findings):
    return [f["type"] for f in findings]


# =============================================================== rules.json
class TestRulesFile(unittest.TestCase):
    def test_all_sections_present(self):
        for k in ["process_whitelist", "process_blacklist", "suspicious_parent_child", "suspicious_ancestry",
                  "never_spawn_children", "expected_parents", "orphan_watch_names", "system_binaries",
                  "suspicious_path_patterns", "trusted_path_patterns", "suspicious_service_path_patterns",
                  "weak_trustees", "severity_weights", "low_severity_score_cap"]:
            self.assertIn(k, RULES, k)

    def test_regexes_compile_and_match(self):
        for key in ("suspicious_path_patterns", "trusted_path_patterns", "suspicious_service_path_patterns"):
            for pat in RULES[key]:
                re.compile(pat)
        sus = [re.compile(p, re.I) for p in RULES["suspicious_path_patterns"]]
        hit = lambda s: any(p.search(s) for p in sus)
        self.assertTrue(hit(r"C:\Users\a\AppData\Local\Temp\x.exe"))
        self.assertTrue(hit(r"C:\Users\a\Downloads\x.exe"))
        self.assertTrue(hit(r"C:\ProgramData\evil\x.exe"))
        self.assertTrue(hit(r"C:\$Recycle.Bin\S-1-5\x.exe"))
        self.assertFalse(hit(r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe"))
        self.assertFalse(hit(r"C:\Program Files\App\app.exe"))

    def test_severities_valid(self):
        ok = set(RULES["severity_weights"])
        for r in RULES["suspicious_parent_child"] + RULES["suspicious_ancestry"]:
            self.assertIn(r["severity"], ok)


# =============================================================== process scanner
class TestProcessScanner(unittest.TestCase):
    def test_live_scan(self):
        procs = scan_processes(check_signatures=False)
        self.assertGreater(len(procs), 0)
        me = [p for p in procs if p.pid == os.getpid()]
        self.assertEqual(len(me), 1)
        self.assertEqual(me[0].ppid, os.getppid())

    def test_iso_handles_bad_values(self):
        self.assertEqual(_iso(None), "")
        self.assertEqual(_iso("x"), "")
        self.assertTrue(_iso(1_700_000_000).startswith("2023"))


# =============================================================== tree analyzer
class TestTreeAnalyzer(unittest.TestCase):
    def test_direct_pair(self):
        f = analyze_tree([P(1, 0, "winword.exe"), P(2, 1, "powershell.exe")], RULES)
        self.assertIn("suspicious_parent_child", types(f))
        self.assertEqual(f[0]["chain"], "winword.exe -> powershell.exe")

    def test_pair_case_insensitive(self):
        f = analyze_tree([P(1, 0, "WINWORD.EXE"), P(2, 1, "CMD.EXE")], RULES)
        self.assertIn("suspicious_parent_child", types(f))

    def test_multi_hop_ancestry(self):
        procs = [P(1, 0, "excel.exe"), P(2, 1, "conhost.exe"), P(3, 2, "rundll32.exe")]
        f = analyze_tree(procs, RULES)
        self.assertEqual(types(f), ["suspicious_ancestry"])

    def test_ancestry_not_duplicated_with_pair(self):
        f = analyze_tree([P(1, 0, "winword.exe"), P(2, 1, "cmd.exe")], RULES)
        self.assertEqual(types(f), ["suspicious_parent_child"])

    def test_injection(self):
        f = analyze_tree([P(1, 0, "lsass.exe"), P(2, 1, "whoami.exe")], RULES)
        self.assertIn("injection_suspected", types(f))

    def test_unexpected_parent(self):
        f = analyze_tree([P(1, 0, "explorer.exe"), P(2, 1, "lsass.exe")], RULES)
        self.assertIn("unexpected_parent", types(f))

    def test_expected_parent_ok(self):
        f = analyze_tree([P(1, 0, "wininit.exe"), P(2, 1, "lsass.exe"), P(3, 1, "services.exe"),
                          P(4, 3, "svchost.exe")], RULES)
        self.assertEqual(f, [])

    def test_orphan_only_for_watched(self):
        f = analyze_tree([P(5, 999, "powershell.exe"), P(6, 999, "explorer.exe")], RULES)
        self.assertEqual(types(f), ["orphaned_process"])

    def test_pid_reuse(self):
        parent = P(10, 0, "winword.exe", t="2026-12-14T10:00:00")
        child = P(11, 10, "cmd.exe", t="2026-12-14T09:00:00")   # child older than "parent" -> PID reused
        f = analyze_tree([parent, child], RULES)
        self.assertNotIn("suspicious_parent_child", types(f))
        self.assertEqual(child.parent_name, "unknown (parent exited)")

    def test_cycle_safe(self):
        procs = [P(1, 2, "a.exe"), P(2, 1, "b.exe")]
        idx = build_pid_index(procs)
        self.assertLessEqual(len(ancestry(procs[0], idx)), 2)
        analyze_tree(procs, RULES)  # must terminate

    def test_self_parent(self):
        self.assertEqual(analyze_tree([P(0, 0, "system idle process")], RULES), [])

    def test_performance_large_tree(self):
        procs = [P(1, 0, "explorer.exe", r"C:\Windows\explorer.exe")]
        for i in range(2, 3001):                          # deep-ish random tree of 3000 processes
            procs.append(P(i, max(1, i // 3), f"app{i % 50}.exe", rf"C:\Program Files\X\app{i}.exe"))
        t = time.perf_counter()
        analyze_tree(procs, RULES)
        classify_processes(procs, RULES)
        self.assertLess(time.perf_counter() - t, 5.0)


# =============================================================== classifier
class TestClassifier(unittest.TestCase):
    def one(self, p):
        return classify_processes([p], RULES)

    def test_blacklist(self):
        self.assertEqual(types(self.one(P(1, 0, "mimikatz.exe", r"C:\x\mimikatz.exe"))), ["blacklisted_process"])

    def test_masquerading(self):
        f = self.one(P(1, 0, "svchost.exe", r"C:\Users\a\AppData\Local\Temp\svchost.exe"))
        self.assertIn("masquerading_process", types(f))
        self.assertIn("suspicious_execution_path", types(f))

    def test_real_system_binary_clean(self):
        self.assertEqual(self.one(P(1, 0, "svchost.exe", rf"{S32}\svchost.exe")), [])
        self.assertEqual(self.one(P(1, 0, "svchost.exe", r"c:/windows/syswow64/svchost.exe")), [])

    def test_typosquat(self):
        self.assertIn("typosquatted_process", types(self.one(P(1, 0, "scvhost.exe", r"C:\x\scvhost.exe"))))
        self.assertIn("typosquatted_process", types(self.one(P(1, 0, "lsasss.exe", r"C:\x\lsasss.exe"))))
        self.assertEqual(_osa_distance("svchost.exe", "scvhost.exe"), 1)

    def test_typosquat_not_flagged_for_installed_vendor_tool(self):
        # uihost.exe is one edit from sihost.exe but is a real vendor tool under Program Files
        legit = P(1, 0, "uihost.exe", r"C:\Program Files\McAfee\WebAdvisor\UIHost.exe")
        self.assertNotIn("typosquatted_process", types(self.one(legit)))
        legit_nosig = P(1, 0, "uihost.exe", r"C:\Program Files\Vendor\UIHost.exe", sig_="not_checked")
        self.assertNotIn("typosquatted_process", types(self.one(legit_nosig)))
        # same name in a user folder, or unsigned in Program Files, is still flagged
        self.assertIn("typosquatted_process", types(self.one(P(1, 0, "uihost.exe", r"C:\Users\a\uihost.exe"))))
        self.assertIn("typosquatted_process",
                      types(self.one(P(1, 0, "uihost.exe", r"C:\Program Files\X\uihost.exe", sig_="unsigned"))))

    def test_signature(self):
        self.assertEqual(self.one(P(1, 0, "a.exe", r"C:\Program Files\A\a.exe", sig_="unsigned"))[0]["severity"], "medium")
        self.assertEqual(self.one(P(1, 0, "a.exe", r"C:\Program Files\A\a.exe", sig_="invalid"))[0]["severity"], "high")

    def test_trusted_location_quiet(self):
        self.assertEqual(self.one(P(1, 0, "vendor.exe", r"C:\Program Files (x86)\Vendor\vendor.exe")), [])

    def test_unknown_untrusted_low(self):
        f = self.one(P(1, 0, "tool.exe", r"D:\tools\tool.exe"))
        self.assertEqual([(x["type"], x["severity"]) for x in f], [("unrecognized_process", "low")])

    def test_unknown_no_path_mentions_admin(self):
        f = self.one(P(1, 0, "tool.exe", ""))
        self.assertIn("Administrator", f[0]["reason"])


# =============================================================== service auditor
class TestServiceParsing(unittest.TestCase):
    def test_extract_exe_path(self):
        self.assertEqual(sa.extract_exe_path(r'"C:\Program Files\A B\x.exe" -k'), r"C:\Program Files\A B\x.exe")
        self.assertEqual(sa.extract_exe_path(r"C:\Windows\System32\svchost.exe -k netsvcs -p"), rf"{S32}\svchost.exe")
        self.assertEqual(sa.extract_exe_path(r"C:\Program Files\A B\x.exe /run"), r"C:\Program Files\A B\x.exe")
        self.assertEqual(sa.extract_exe_path(""), "")

    def test_extract_exe_path_nt_prefixes(self):
        with mock.patch.object(sa, "_is_windows", return_value=False):
            self.assertEqual(sa.extract_exe_path(r"\??\C:\x\y.exe"), r"C:\x\y.exe")
            self.assertEqual(sa.extract_exe_path(r"\SystemRoot\System32\a.exe"), r"%SystemRoot%\System32\a.exe")
            self.assertEqual(sa.extract_exe_path(r"system32\drivers\a.sys"), r"%SystemRoot%\system32\drivers\a.sys")

    def test_env_var_expanded_on_windows(self):
        with mock.patch.object(sa, "_is_windows", return_value=True), \
             mock.patch.dict(os.environ, {"SystemRoot": r"C:\Windows"}):
            self.assertEqual(sa.extract_exe_path(r"%SystemRoot%\System32\svchost.exe -k x"), rf"{S32}\svchost.exe")

    def test_unquoted(self):
        self.assertTrue(sa.is_unquoted_path_vulnerable(r"C:\Program Files\A B\x.exe"))
        self.assertFalse(sa.is_unquoted_path_vulnerable(r'"C:\Program Files\A B\x.exe"'))
        self.assertFalse(sa.is_unquoted_path_vulnerable(r"C:\Windows\System32\svchost.exe -k netsvcs"))
        self.assertFalse(sa.is_unquoted_path_vulnerable(r"%SystemRoot%\System32\x.exe -arg with space"))

    def test_sddl(self):
        self.assertEqual(sa.weak_sddl_trustees(sa._DEMO_SDDL_WEAK), ["BU"])
        self.assertEqual(sa.weak_sddl_trustees(sa._DEMO_SDDL_OK), [])
        self.assertEqual(sa.weak_sddl_trustees("D:(A;;0x2;;;WD)"), ["WD"])
        self.assertEqual(sa.weak_sddl_trustees("D:(D;;DCWD;;;WD)"), [])       # deny ACE ignored
        self.assertEqual(sa.weak_sddl_trustees("D:(A;;RPWP;;;AU)"), [])      # start/stop only is fine

    def test_icacls(self):
        weak = RULES["weak_trustees"]
        self.assertEqual(sa.weak_acl_principals(sa._DEMO_ACL_WEAK, weak), ["Everyone"])
        self.assertEqual(sa.weak_acl_principals(sa._DEMO_ACL_OK, weak), [])
        out = (r"C:\Program Files (x86)\App\a.exe BUILTIN\Users:(I)(M)" "\n"
               r"                                NT AUTHORITY\SYSTEM:(I)(F)" "\n"
               "Successfully processed 1 files; Failed processing 0 files")
        self.assertEqual(sa.weak_acl_principals(out, weak), [r"BUILTIN\Users"])
        self.assertEqual(sa.weak_acl_principals(r"C:\a.exe Everyone:(DENY)(W)", weak), [])
        self.assertEqual(sa.weak_acl_principals(r"C:\a NT AUTHORITY\Authenticated Users:(OI)(CI)(M)", weak),
                         [r"NT AUTHORITY\Authenticated Users"])


class TestServiceAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bl = Path(self.tmp.name) / "baseline.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_demo_audit_against_shipped_baseline(self):
        baseline = sa.load_baseline(ROOT / "config" / "service_baseline_demo.json", demo=True)
        self.assertIsNotNone(baseline)
        f = sa.audit_services(sa.demo_services(), RULES, baseline)
        got = {(x["service_name"], x["type"]) for x in f}
        expect = {("UnknownSvcXYZ", "newly_registered_service"), ("UnknownSvcXYZ", "suspicious_service_path"),
                  ("UnknownSvcXYZ", "weak_service_permissions"), ("UnknownSvcXYZ", "writable_service_binary"),
                  ("TempUpdater", "newly_registered_service"), ("TempUpdater", "suspicious_service_path"),
                  ("VendorSync", "unquoted_service_path"), ("VendorSync", "service_start_mode_changed"),
                  ("WinDefendLite", "modified_service")}
        self.assertEqual(got, expect)

    def test_start_mode_ignore_list(self):
        bits = sa.ServiceInfo("BITS", "BITS", r"C:\Windows\System32\svchost.exe -k netsvcs", "Auto", "Running", "LocalSystem")
        other = sa.ServiceInfo("Foo", "Foo", r"C:\Windows\System32\foo.exe", "Auto", "Running", "LocalSystem")
        base = {"bits": {"path": bits.path, "start_mode": "Manual", "account": "LocalSystem"},
                "foo": {"path": other.path, "start_mode": "Manual", "account": "LocalSystem"}}
        f = sa.audit_services([bits, other], RULES, base)
        self.assertEqual([(x["service_name"], x["type"]) for x in f], [("Foo", "service_start_mode_changed")])

    def test_per_user_service_suffix_ignored(self):
        self.assertEqual(sa.service_key("CDPUserSvc_3c7a2"), "cdpusersvc")
        self.assertEqual(sa.service_key("WpnUserService_5f2a1b"), "wpnuserservice")
        self.assertEqual(sa.service_key("Spooler"), "spooler")
        old = sa.ServiceInfo("CDPUserSvc_3c7a2", "CDP", r"C:\Windows\system32\svchost.exe -k UnistackSvcGroup", "Auto", "Running", "")
        sa.save_baseline([old], self.bl, demo=True)
        new = sa.ServiceInfo("CDPUserSvc_9e1f0", "CDP", old.path, "Auto", "Running", "")
        self.assertEqual(sa.audit_services([new], RULES, sa.load_baseline(self.bl, demo=True)), [])

    def test_version_folder_update_is_low(self):
        cases = [
            (r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe",
             r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.7-0\MsMpEng.exe"),
            (r"C:\Program Files\Microsoft OneDrive\25.040.0302.0001\FileSyncHelper.exe",
             r"C:\Program Files\Microsoft OneDrive\25.226.1130.0002\FileSyncHelper.exe"),
            (r'"C:\Program Files\BraveSoftware\Brave-Browser\Application\131.1.73.97\elevation_service.exe"',
             r'"C:\Program Files\BraveSoftware\Brave-Browser\Application\143.1.85.111\elevation_service.exe"'),
            (r'"C:\Program Files\WindowsApps\Microsoft.GamingServices_32.105.5001.0_x64__8wekyb3d8bbwe\GamingServices.exe"',
             r'"C:\Program Files\WindowsApps\Microsoft.GamingServices_32.106.6001.0_x64__8wekyb3d8bbwe\GamingServices.exe"'),
            (r"C:\Windows\System32\DriverStore\FileRepository\u0405487.inf_amd64_0f1c2b3a4d5e6f70\B405297\atiesrxx.exe",
             r"C:\Windows\System32\DriverStore\FileRepository\u0412345.inf_amd64_9a8b7c6d5e4f3a21\B412001\atiesrxx.exe"),
            # real AMD driver update seen on a test machine (id starting with digits)
            (r"C:\WINDOWS\System32\DriverStore\FileRepository\u0206168.inf_amd64_1fdbc918cb04eef5\B026806\atiesrxx.exe",
             r"C:\WINDOWS\System32\DriverStore\FileRepository\u0206916.inf_amd64_723918264eea21ee\B026907\atiesrxx.exe"),
        ]
        for old, new in cases:
            base = {"svc": {"path": old, "start_mode": "Auto", "account": "LocalSystem"}}
            f = sa.audit_services([sa.ServiceInfo("Svc", "Svc", new, "Auto", "Running", "LocalSystem")], RULES, base)
            changes = [(x["type"], x["severity"]) for x in f if x["type"] != "unquoted_service_path"]
            self.assertEqual(changes, [("service_binary_updated", "low")], new)
        # a real hijack (different folder) is still HIGH
        base = {"svc": {"path": cases[1][0], "start_mode": "Auto", "account": "LocalSystem"}}
        f = sa.audit_services([sa.ServiceInfo("Svc", "Svc", r"C:\Users\Public\FileSyncHelper.exe", "Auto",
                                              "Running", "LocalSystem")], RULES, base)
        self.assertIn(("modified_service", "high"), [(x["type"], x["severity"]) for x in f])

    def test_baseline_roundtrip_and_no_findings(self):
        svcs = sa.demo_services()[:2]
        sa.save_baseline(svcs, self.bl, demo=True)
        self.assertEqual(sa.audit_services(svcs, RULES, sa.load_baseline(self.bl, demo=True)), [])

    def test_legacy_baseline_rejected(self):
        self.bl.write_text(json.dumps({"known_services": ["spooler"]}))
        self.assertIsNone(sa.load_baseline(self.bl, demo=True))

    def test_corrupt_or_missing_baseline(self):
        self.assertIsNone(sa.load_baseline(self.bl, demo=True))
        self.bl.write_text("{not json")
        self.assertIsNone(sa.load_baseline(self.bl, demo=True))

    def test_source_mismatch(self):
        sa.save_baseline(sa.demo_services(), self.bl, demo=True)
        with mock.patch.object(sa, "_is_windows", return_value=True):
            self.assertIsNone(sa.load_baseline(self.bl, demo=False))


class TestWindowsEnumerationMocked(unittest.TestCase):
    """Exercises the real-Windows path (PowerShell fallback, sc, icacls) with fake command output."""

    SERVICES_JSON = json.dumps([
        {"Name": "wuauserv", "DisplayName": "Windows Update", "PathName": r"C:\Windows\system32\svchost.exe -k netsvcs -p",
         "StartMode": "Manual", "State": "Running", "StartName": "LocalSystem"},
        {"Name": "BITS", "DisplayName": "BITS", "PathName": r"C:\Windows\System32\svchost.exe -k netsvcs -p",
         "StartMode": "Auto", "State": "Running", "StartName": "LocalSystem"},
        {"Name": "Evil", "DisplayName": "Evil", "PathName": r"C:\Users\Public\evil.exe",
         "StartMode": "Auto", "State": "Running", "StartName": "LocalSystem"},
    ])

    def fake_run(self, cmd, timeout=30):
        self.calls.append(cmd)
        if cmd[0] == "powershell":
            return self.SERVICES_JSON
        if cmd[0] == "sc.exe":
            return "\n" + (sa._DEMO_SDDL_WEAK if cmd[2] == "Evil" else sa._DEMO_SDDL_OK) + "\n"
        if cmd[0] == "icacls":
            if "evil" in cmd[1].lower():
                return rf"{cmd[1]} Everyone:(F)" + "\n" + r"   NT AUTHORITY\SYSTEM:(F)"
            return rf"{cmd[1]} NT AUTHORITY\SYSTEM:(F)" + "\n" + r"   BUILTIN\Users:(RX)"
        return ""

    def test_enumerate_and_audit(self):
        self.calls = []
        sa.clear_security_cache()
        with mock.patch.object(sa, "_is_windows", return_value=True), \
             mock.patch.object(sa, "_run", side_effect=self.fake_run), \
             mock.patch.dict(sys.modules, {"wmi": None}):          # force the PowerShell fallback
            svcs = sa.enumerate_services()
        self.assertEqual([s.name for s in svcs], ["wuauserv", "BITS", "Evil"])
        icacls_calls = [c for c in self.calls if c[0] == "icacls"]
        # svchost.exe + System32 are shared -> cached; Evil adds 2 -> 4 total instead of 6
        self.assertEqual(len(icacls_calls), 4)
        f = sa.audit_services(svcs, RULES, None)
        self.assertEqual({(x["service_name"], x["type"]) for x in f},
                         {("Evil", "suspicious_service_path"), ("Evil", "weak_service_permissions"),
                          ("Evil", "writable_service_binary")})


# =============================================================== signatures
class TestSignatures(unittest.TestCase):
    def test_status_mapping(self):
        self.assertEqual(sig._map_status("Valid"), "valid")
        self.assertEqual(sig._map_status("NotSigned"), "unsigned")
        self.assertEqual(sig._map_status("HashMismatch"), "invalid")
        self.assertEqual(sig._map_status("NotTrusted"), "invalid")
        self.assertEqual(sig._map_status("UnknownError"), "not_checked")
        self.assertEqual(sig._map_status("NotSupportedFileFormat"), "not_checked")

    def test_store_apps_are_package_signed(self):
        store = r"C:\Program Files\WindowsApps\5319275A.WhatsAppDesktop_2.2450.6.0_x64__cv1g1gvanyjgm\WhatsApp.Root.exe"
        self.assertEqual(sig._map_status("NotSigned", store), "package_signed")
        self.assertEqual(sig._map_status("NotSigned", r"C:\Windows\SystemApps\X\a.exe"), "package_signed")
        self.assertEqual(sig._map_status("NotSigned", r"C:\Users\a\Downloads\updates.exe"), "unsigned")
        self.assertEqual(sig._map_status("HashMismatch", store), "invalid")
        p = P(1, 0, "whatsapp.root.exe", store, sig_="package_signed")
        self.assertEqual(classify_processes([p], RULES), [])

    def test_non_windows(self):
        with mock.patch.object(sig.platform, "system", return_value="Linux"):
            self.assertEqual(sig.get_signatures(["/bin/ls"]), {"/bin/ls": "not_checked"})

    def test_windows_mocked_and_cached(self):
        sig._CACHE.clear()
        paths = [rf"{S32}\a.exe", r"C:\Users\Jörg\x.exe", r"C:\locked.exe"]
        out = f"\ufeffValid|{paths[0]}\nNotSigned|{paths[1]}\nUnknownError|{paths[2]}\n"
        run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, stdout=out))
        with mock.patch.object(sig.platform, "system", return_value="Windows"), \
             mock.patch.object(sig.subprocess, "run", run):
            r = sig.get_signatures(paths)
            self.assertEqual(r, {paths[0]: "valid", paths[1]: "unsigned", paths[2]: "not_checked"})
            self.assertEqual(run.call_args.kwargs["encoding"], "utf-8")
            sig.get_signatures(paths)
            self.assertEqual(run.call_count, 1)      # second call served from cache


# =============================================================== alert engine
class TestAlertEngine(unittest.TestCase):
    def test_dedupe(self):
        f = {"type": "t", "severity": "high", "reason": "r", "pid": 1, "process": "x"}
        self.assertEqual(len(consolidate_findings([f], [dict(f)])), 1)

    def test_low_cap(self):
        lows = [{"type": "u", "severity": "low", "reason": "r", "pid": i, "process": "x"} for i in range(500)]
        r = score_overall_risk(consolidate_findings(lows), RULES)
        self.assertEqual(r["score"], 10)
        self.assertEqual(r["level"], "elevated")

    def test_mediums_only_capped_at_elevated(self):
        mediums = [{"type": "u", "severity": "medium", "reason": "r", "pid": i, "process": "x"} for i in range(20)]
        r = score_overall_risk(mediums, RULES)
        self.assertEqual(r["score"], 60)
        self.assertEqual(r["level"], "elevated")
        r = score_overall_risk(mediums + [{"type": "h", "severity": "high", "reason": "r"}], RULES)
        self.assertEqual(r["level"], "high")          # no critical finding -> at most HIGH
        r = score_overall_risk(mediums + [{"type": "c", "severity": "critical", "reason": "r"}], RULES)
        self.assertEqual(r["level"], "critical")

    def test_floor_and_clean(self):
        self.assertEqual(score_overall_risk([], RULES)["level"], "clean")
        crit = [{"type": "t", "severity": "critical", "reason": "r"}]
        self.assertEqual(score_overall_risk(crit, RULES)["level"], "critical")

    def test_prioritize(self):
        fs = [{"severity": s} for s in ("low", "critical", "medium", "high")]
        self.assertEqual([f["severity"] for f in prioritize_alerts(fs)], ["critical", "high", "medium", "low"])


# =============================================================== reporting
class TestReporting(unittest.TestCase):
    def test_reports_and_escaping(self):
        with tempfile.TemporaryDirectory() as d:
            bad = [{"type": "t", "severity": "high", "reason": "<script>alert(1)</script>", "pid": 1,
                    "process": "a&b.exe", "chain": "x -> y", "detected_at": "now"}]
            risk = score_overall_risk(bad, RULES)
            h = Path(rg.generate_html_report(bad, risk, d, notes=["n<1>"], meta={"mode": "test"})).read_text("utf-8")
            self.assertNotIn("<script>", h)
            self.assertIn("&lt;script&gt;", h)
            self.assertIn("a&amp;b.exe", h)
            c = Path(rg.write_csv_log(bad, d)).read_text("utf-8").splitlines()
            self.assertTrue(c[0].startswith("detected_at,severity,type"))
            j = json.loads(Path(rg.write_json_log(bad, risk, d, meta={"m": 1})).read_text("utf-8"))
            self.assertEqual(j["meta"], {"m": 1})

    def test_monitor_logger_switches_folder(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            rg.log_alert(rg.get_monitor_logger(d1), {"severity": "high", "type": "a", "reason": "r1"})
            rg.log_alert(rg.get_monitor_logger(d2), {"severity": "low", "type": "b", "reason": "r2"})
            rg.close_monitor_logger()          # release the file, otherwise Windows can't delete the temp folder
            self.assertIn("r1", (Path(d1) / "monitor.log").read_text())
            self.assertIn("r2", (Path(d2) / "monitor.log").read_text())
            self.assertEqual(logging.getLogger("monitor").handlers, [])


# =============================================================== end-to-end
class TestEndToEnd(unittest.TestCase):
    def run_main(self, *args, cwd=None):
        return subprocess.run([sys.executable, str(ROOT / "main.py"), *args], capture_output=True, text=True,
                              cwd=cwd or tempfile.gettempdir(), timeout=120)

    def test_demo_scan_from_other_folder(self):
        with tempfile.TemporaryDirectory() as d:
            before = (ROOT / "config" / "service_baseline_demo.json").read_bytes()
            r = self.run_main("--demo", "--log-dir", d, cwd=d)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual((ROOT / "config" / "service_baseline_demo.json").read_bytes(), before,
                             "a normal scan must not overwrite the baseline")
            data = json.loads(next(Path(d).glob("scan_*.json")).read_text("utf-8"))
            got = {f["type"] for f in data["findings"]}
            for t in ["suspicious_parent_child", "suspicious_ancestry", "injection_suspected", "unexpected_parent",
                      "orphaned_process", "blacklisted_process", "masquerading_process", "typosquatted_process",
                      "suspicious_execution_path", "unsigned_process", "newly_registered_service",
                      "modified_service", "service_start_mode_changed", "suspicious_service_path",
                      "unquoted_service_path", "weak_service_permissions", "writable_service_binary"]:
                self.assertIn(t, got, t)
            self.assertTrue(list(Path(d).glob("report_*.html")))
            self.assertTrue(list(Path(d).glob("scan_*.csv")))
            self.assertIn("CRITICAL", (Path(d) / "monitor.log").read_text("utf-8"))

    def test_fail_on_high_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.run_main("--demo", "--log-dir", d, "--fail-on-high").returncode, 2)

    def test_first_run_creates_baseline_then_detects_changes(self):
        with tempfile.TemporaryDirectory() as d:
            bl = Path(d) / "bl.json"
            r1 = self.run_main("--demo", "--log-dir", d, "--baseline", str(bl))
            self.assertIn("baseline created", r1.stdout)
            self.assertTrue(bl.exists())
            data = json.loads(bl.read_text())
            del data["services"]["unknownsvcxyz"]
            bl.write_text(json.dumps(data))
            self.run_main("--demo", "--log-dir", d, "--baseline", str(bl))
            latest = sorted(Path(d).glob("scan_*.json"))[-1]
            found = json.loads(latest.read_text("utf-8"))["findings"]
            self.assertTrue(any(f["type"] == "newly_registered_service" and f["service_name"] == "UnknownSvcXYZ"
                                for f in found))

    def test_watch_mode_reports_only_new(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_main("--demo", "--watch", "--cycles", "3", "--interval", "0", "--log-dir", d)
            self.assertEqual(r.returncode, 0, r.stderr)
            alert_lines = [l for l in r.stdout.splitlines() if "[CRITICAL]" in l or "[HIGH    ]" in l]
            self.assertEqual(len(alert_lines), len(set(alert_lines)), "alerts must not repeat across cycles")
            self.assertIn("Session report", r.stdout)

    def test_live_scan_runs(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_main("--no-signatures", "--log-dir", d, "--baseline", str(Path(d) / "b.json"))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Scan complete", r.stdout)

    def test_bad_rules_file(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_main("--demo", "--rules", str(Path(d) / "missing.json"), "--log-dir", d)
            self.assertEqual(r.returncode, 1)
            self.assertIn("could not load configuration", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)