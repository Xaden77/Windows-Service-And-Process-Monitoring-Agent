"""Absolute paths so the agent works no matter which folder it is launched from."""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
LOG_DIR = BASE_DIR / "logs"
RULES_PATH = CONFIG_DIR / "rules.json"
BASELINE_PATH = CONFIG_DIR / "service_baseline.json"            # real Windows baseline (created on first run)
DEMO_BASELINE_PATH = CONFIG_DIR / "service_baseline_demo.json"  # shipped baseline for demo/simulation mode