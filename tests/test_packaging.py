"""
Tests for running as a packaged .exe (PyInstaller): where files are kept, first-run
config copy, and hidden console windows for helper commands.

Run from the project folder:
    python -m unittest discover -s tests -v
"""

import importlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import paths                    # noqa: E402
from core import service_auditor as sa    # noqa: E402


class TestPaths(unittest.TestCase):
    def test_source_mode_uses_project_folder(self):
        self.assertFalse(paths.FROZEN)
        self.assertEqual(paths.BASE_DIR, ROOT)
        self.assertEqual(paths.RULES_PATH, ROOT / "config" / "rules.json")
        self.assertEqual(paths.LOG_DIR, ROOT / "logs")

    def test_frozen_mode_uses_exe_folder(self):
        with tempfile.TemporaryDirectory() as app, tempfile.TemporaryDirectory() as bundle:
            (Path(bundle) / "config").mkdir()
            for name in paths.DEFAULT_CONFIG_FILES:
                (Path(bundle) / "config" / name).write_text((ROOT / "config" / name).read_text())
            exe = Path(app) / "ProcessMonitorAgent.exe"
            try:
                with mock.patch.object(sys, "frozen", True, create=True), \
                     mock.patch.object(sys, "_MEIPASS", bundle, create=True), \
                     mock.patch.object(sys, "executable", str(exe)):
                    p = importlib.reload(paths)
                    self.assertTrue(p.FROZEN)
                    self.assertEqual(p.BASE_DIR, Path(app).resolve())
                    self.assertEqual(p.LOG_DIR, Path(app).resolve() / "logs")
                    self.assertEqual(p.BUNDLE_DIR, Path(bundle))
                    # default config was copied next to the .exe on import
                    self.assertTrue((Path(app) / "config" / "rules.json").is_file())
                    self.assertTrue((Path(app) / "config" / "service_baseline_demo.json").is_file())
            finally:
                importlib.reload(paths)                     # back to source mode for other tests
            self.assertEqual(paths.BASE_DIR, ROOT)

    def test_ensure_config_never_overwrites_user_edits(self):
        with tempfile.TemporaryDirectory() as app:
            cfg = Path(app) / "config"
            self.assertEqual(sorted(paths.ensure_config(cfg, ROOT)), sorted(paths.DEFAULT_CONFIG_FILES))
            edited = json.loads((cfg / "rules.json").read_text())
            edited["process_whitelist"].append("my-trusted-tool.exe")
            (cfg / "rules.json").write_text(json.dumps(edited))
            self.assertEqual(paths.ensure_config(cfg, ROOT), [])             # second start: nothing copied
            self.assertIn("my-trusted-tool.exe", (cfg / "rules.json").read_text())

    def test_ensure_config_same_folder_is_noop(self):
        self.assertEqual(paths.ensure_config(ROOT / "config", ROOT), [])


class TestNoConsoleWindows(unittest.TestCase):
    def test_service_commands_hide_console(self):
        run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, stdout="ok"))
        with mock.patch.object(sa.subprocess, "run", run):
            self.assertEqual(sa._run(["sc.exe", "sdshow", "x"]), "ok")
        self.assertEqual(run.call_args.kwargs["creationflags"], sa.NO_WINDOW)

    def test_flag_value(self):
        expected = 0x08000000 if sys.platform == "win32" else 0      # CREATE_NO_WINDOW on Windows
        self.assertEqual(sa.NO_WINDOW, expected)


class TestBuildScript(unittest.TestCase):
    def test_build_script_bundles_config_and_runs_tests_first(self):
        script = (ROOT / "build_exe.ps1").read_text()
        for needle in ("--onefile", "--windowed", "--uac-admin", "config\\rules.json;config",
                       "config\\service_baseline_demo.json;config", "gui.py"):
            self.assertIn(needle, script)
        self.assertLess(script.index("unittest discover"), script.index("PyInstaller --noconfirm"))
        for name in paths.DEFAULT_CONFIG_FILES:                       # every bundled file exists
            self.assertTrue((ROOT / "config" / name).is_file(), name)


if __name__ == "__main__":
    unittest.main(verbosity=2)