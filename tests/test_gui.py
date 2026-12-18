"""
Tests for the GUI (gui.py) and the stop signal it relies on in main.py.

Run from the project folder:
    python -m unittest discover -s tests -v

The window tests open a real (hidden) Tk window and click through it. They are
skipped automatically when Tkinter or a display is not available.
"""

import contextlib
import io
import queue
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import main as agent                                        # noqa: E402

try:
    import tkinter as tk
    import gui
    _TK_IMPORT_ERROR = None
except ImportError as e:                                    # Python built without Tkinter
    tk = gui = None
    _TK_IMPORT_ERROR = e


def quiet():
    """Swallow the agent's console output so the test log stays readable."""
    return contextlib.redirect_stdout(io.StringIO())


# =============================================================== stop signal (no window needed)
class TestStopSignal(unittest.TestCase):
    def test_watch_stops_quickly_and_writes_report(self):
        with tempfile.TemporaryDirectory() as d:
            args = agent.build_parser().parse_args(["--demo", "--watch", "--interval", "60", "--log-dir", d])
            stop = threading.Event()
            threading.Timer(0.5, stop.set).start()
            t = time.perf_counter()
            with quiet():
                code, risk = agent.execute(args, stop)
            self.assertLess(time.perf_counter() - t, 10, "Stop must not wait for the 60 s interval")
            self.assertEqual(code, 0)
            self.assertEqual(risk["level"], "critical")
            self.assertTrue(list(Path(d).glob("report_*.html")), "session report must be written on stop")

    def test_stop_before_start_runs_no_cycles(self):
        with tempfile.TemporaryDirectory() as d:
            args = agent.build_parser().parse_args(["--demo", "--watch", "--log-dir", d])
            stop = threading.Event()
            stop.set()
            with quiet():
                code, risk = agent.execute(args, stop)
            self.assertEqual((code, risk["total_findings"]), (0, 0))

    def test_cli_main_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            with quiet():
                self.assertEqual(agent.main(["--demo", "--log-dir", d]), 0)
                self.assertEqual(agent.main(["--demo", "--log-dir", d, "--fail-on-high"]), 2)


# =============================================================== helpers (no window needed)
@unittest.skipIf(gui is None, f"Tkinter not available: {_TK_IMPORT_ERROR}")
class TestGuiHelpers(unittest.TestCase):
    def test_build_argv(self):
        self.assertEqual(gui.build_argv("scan"), [])
        self.assertEqual(gui.build_argv("scan", demo=True, no_signatures=True), ["--demo", "--no-signatures"])
        self.assertEqual(gui.build_argv("watch", interval=5), ["--watch", "--interval", "5"])
        self.assertEqual(gui.build_argv("watch", interval=2.5), ["--watch", "--interval", "2.5"])
        self.assertEqual(gui.build_argv("update_baseline"), ["--update-baseline"])
        self.assertEqual(gui.build_argv("scan", log_dir="x"), ["--log-dir", "x"])
        with self.assertRaises(ValueError):
            gui.build_argv("format_c_drive")

    def test_every_argv_is_valid_for_main(self):
        for action in ("scan", "watch", "update_baseline"):
            agent.build_parser().parse_args(gui.build_argv(action, True, True, 3, "logs"))

    def test_line_tag(self):
        self.assertEqual(gui.line_tag("  [CRITICAL] masquerading_process: svchost.exe"), "critical")
        self.assertEqual(gui.line_tag("  [HIGH    ] typosquatted_process: scvhost.exe"), "high")
        self.assertEqual(gui.line_tag("2026-12-18T10:00:00 [MEDIUM  ] unsigned_process: x"), "medium")
        self.assertEqual(gui.line_tag("NOTE: Not running as Administrator"), "note")
        self.assertEqual(gui.line_tag("ERROR: could not load configuration"), "error")
        self.assertEqual(gui.line_tag("Scan complete in 0.1s. 23 findings"), "summary")
        self.assertIsNone(gui.line_tag("[1/6] Scanning running processes..."))

    def test_queue_writer(self):
        q = queue.Queue()
        w = gui.QueueWriter(q)
        self.assertEqual(w.write("abc"), 3)
        w.write("")
        w.flush()
        self.assertEqual(q.get_nowait(), ("text", "abc"))
        self.assertTrue(q.empty())

    def test_latest_report(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(gui.latest_report(d))
            old, new = Path(d) / "report_1.html", Path(d) / "report_2.html"
            old.write_text("a")
            time.sleep(0.05)
            new.write_text("b")
            self.assertEqual(gui.latest_report(d), new)


# =============================================================== the real window
@unittest.skipIf(gui is None, f"Tkinter not available: {_TK_IMPORT_ERROR}")
class TestGuiWindow(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as e:
            self.skipTest(f"no display available: {e}")
        self.root.withdraw()
        self.tmp = tempfile.TemporaryDirectory()
        self.app = gui.AgentGUI(self.root, log_dir=self.tmp.name)

    def tearDown(self):
        if self.app.busy:
            self.app.stop_event.set()
            self.app.worker.join(15)
        try:
            self.root.destroy()
        except tk.TclError:
            pass
        self.tmp.cleanup()

    def pump(self, until, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            self.root.update()
            if until():
                return True
            time.sleep(0.02)
        return False

    def output(self) -> str:
        return self.app.text.get("1.0", "end")

    def test_demo_scan_from_button(self):
        self.app.demo_var.set(True)
        self.app.btn_scan.invoke()
        self.assertTrue(self.app.busy)
        self.assertEqual(str(self.app.btn_scan["state"]), "disabled")        # no double runs
        self.assertEqual(str(self.app.btn_stop["state"]), "disabled")        # scans can't be stopped
        self.assertTrue(self.pump(lambda: self.app.last_result is not None))
        out = self.output()
        self.assertIn("> python main.py --demo", out)
        self.assertIn("Scan complete", out)
        self.assertIn("CRITICAL", self.app.risk_label.cget("text"))
        self.assertEqual(self.app.last_result[0], 0)
        self.assertEqual(str(self.app.btn_scan["state"]), "normal")
        self.assertTrue(self.app.text.tag_ranges("critical"), "critical lines must be coloured")
        self.assertIsNotNone(gui.latest_report(self.tmp.name))

    def test_monitoring_start_and_stop(self):
        self.app.demo_var.set(True)
        self.app.interval_var.set("1")
        self.app.btn_watch.invoke()
        self.assertEqual(str(self.app.btn_stop["state"]), "normal")
        self.assertTrue(self.pump(lambda: "masquerading_process" in self.output(), 30))
        self.app.btn_stop.invoke()
        self.assertTrue(self.pump(lambda: self.app.last_result is not None, 30))
        out = self.output()
        self.assertIn("Monitoring stopped by user.", out)
        self.assertIn("Session report", out)
        self.assertEqual(out.count("masquerading_process"), 1, "alerts must not repeat between cycles")
        self.assertIn("stopped", self.app.status_var.get())

    def test_invalid_interval_is_rejected(self):
        shown = []
        original = gui.messagebox.showerror
        gui.messagebox.showerror = lambda *a, **k: shown.append(a)
        try:
            self.app.interval_var.set("abc")
            self.app.btn_watch.invoke()
        finally:
            gui.messagebox.showerror = original
        self.assertEqual(len(shown), 1)
        self.assertFalse(self.app.busy)

    def test_update_baseline_needs_confirmation(self):
        original = gui.messagebox.askyesno
        gui.messagebox.askyesno = lambda *a, **k: False            # user clicks "No"
        try:
            self.app.btn_baseline.invoke()
        finally:
            gui.messagebox.askyesno = original
        self.assertFalse(self.app.busy)
        self.assertNotIn("--update-baseline", self.output())


if __name__ == "__main__":
    unittest.main(verbosity=2)