"""
paths.py

Absolute paths so the agent works no matter which folder it is launched from.

Two ways of running are supported:
  * from source  (python main.py / python gui.py): everything lives in the project folder.
  * packaged .exe (PyInstaller --onefile): the program files are unpacked to a temporary
    folder (sys._MEIPASS) on every start, so anything that must survive - logs, the
    service baseline and an editable rules.json - is kept in the folder that contains
    the .exe instead. On first start the default config files are copied there; files
    that already exist (e.g. a rules.json you tuned) are never overwritten.
"""

import shutil
import sys
from pathlib import Path

FROZEN = bool(getattr(sys, "frozen", False))
SOURCE_DIR = Path(__file__).resolve().parent.parent
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", SOURCE_DIR))                    # read-only program files
BASE_DIR = Path(sys.executable).resolve().parent if FROZEN else SOURCE_DIR  # writable app folder

CONFIG_DIR = BASE_DIR / "config"
LOG_DIR = BASE_DIR / "logs"
RULES_PATH = CONFIG_DIR / "rules.json"
BASELINE_PATH = CONFIG_DIR / "service_baseline.json"            # real Windows baseline (created on first run)
DEMO_BASELINE_PATH = CONFIG_DIR / "service_baseline_demo.json"  # shipped baseline for demo/simulation mode

DEFAULT_CONFIG_FILES = ("rules.json", "service_baseline_demo.json")


def ensure_config(config_dir=CONFIG_DIR, bundle_dir=BUNDLE_DIR) -> list[str]:
    """Copy missing default config files from the bundle into `config_dir`. Returns the names copied."""
    src_dir = Path(bundle_dir) / "config"
    dst_dir = Path(config_dir)
    if src_dir.resolve() == dst_dir.resolve():
        return []
    copied = []
    try:
        dst_dir.mkdir(parents=True, exist_ok=True)
        for name in DEFAULT_CONFIG_FILES:
            src, dst = src_dir / name, dst_dir / name
            if src.is_file() and not dst.exists():
                shutil.copy2(src, dst)
                copied.append(name)
    except OSError:
        pass   # read-only location: loading rules will report a clear error later
    return copied


if FROZEN:
    ensure_config()