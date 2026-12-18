"""
gui.py

Desktop front-end for the Windows Service & Process Monitoring Agent.

It is a thin layer over main.py: every button builds the same command-line
arguments you would type (for example ["--watch", "--interval", "5"]) and runs
them through main.execute() in a background thread. Detection code, rules,
baseline and reports are exactly the same as on the command line, so
`python main.py ...`, the tests and any scheduled task keep working unchanged.

Run:
    python gui.py
For full visibility start it from an Administrator prompt, or use the
"Restart as administrator" button shown in the window.
"""

import contextlib
import os
import platform
import queue
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

import tkinter as tk
from tkinter import messagebox, ttk

import main as agent
from core.paths import BASE_DIR, LOG_DIR

APP_TITLE = "Windows Service & Process Monitoring Agent"
LEVEL_COLORS = {"clean": "#16a34a", "low": "#2563eb", "elevated": "#ca8a04",
                "high": "#ea580c", "critical": "#dc2626"}
TAG_COLORS = {"critical": "#dc2626", "high": "#ea580c", "medium": "#a16207",
              "note": "#2563eb", "error": "#dc2626", "summary": "#111827", "cmd": "#6b7280"}


# ------------------------------------------------------------------ helpers (no Tk needed, unit-tested)
class QueueWriter:
    """File-like object: forwards everything print() writes to the GUI thread through a queue."""

    def __init__(self, q: queue.Queue):
        self.q = q

    def write(self, text: str) -> int:
        if text:
            self.q.put(("text", text))
        return len(text)

    def flush(self):
        pass


def build_argv(action: str, demo: bool = False, no_signatures: bool = False,
               interval: float = 10.0, log_dir=None) -> list[str]:
    """Translate a button press into the same arguments you would type after `python main.py`."""
    if action == "scan":
        argv = []
    elif action == "watch":
        argv = ["--watch", "--interval", f"{interval:g}"]
    elif action == "update_baseline":
        argv = ["--update-baseline"]
    else:
        raise ValueError(f"unknown action: {action}")
    if demo:
        argv.append("--demo")
    if no_signatures:
        argv.append("--no-signatures")
    if log_dir:
        argv += ["--log-dir", str(log_dir)]
    return argv


def line_tag(line: str) -> str | None:
    """Colour category for one line of agent output."""
    if "[CRITICAL]" in line:
        return "critical"
    if "[HIGH" in line:
        return "high"
    if "[MEDIUM" in line:
        return "medium"
    if line.startswith("NOTE:"):
        return "note"
    if line.startswith("ERROR"):
        return "error"
    if line.startswith("Scan complete") or line.startswith("Session report"):
        return "summary"
    return None


def latest_report(log_dir=LOG_DIR) -> Path | None:
    reports = sorted(Path(log_dir).glob("report_*.html"), key=lambda p: p.stat().st_mtime)
    return reports[-1] if reports else None


def open_path(path) -> None:
    """Open a file or folder with the default application."""
    path = str(path)
    if platform.system() == "Windows":
        os.startfile(path)  # noqa: S606 - opening our own report/log folder
    elif platform.system() == "Darwin":
        subprocess.Popen(["open", path])
    else:
        try:
            subprocess.Popen(["xdg-open", path])
        except OSError:
            webbrowser.open(Path(path).resolve().as_uri())


def relaunch_as_admin() -> bool:
    """Start a new elevated copy of the GUI (UAC prompt). Returns True if it was launched."""
    if platform.system() != "Windows":
        return False
    import ctypes
    if getattr(sys, "frozen", False):                    # packaged .exe
        exe, params = sys.executable, ""
    else:
        exe, params = sys.executable, f'"{Path(__file__).resolve()}"'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, str(BASE_DIR), 1)
    return rc > 32


# ------------------------------------------------------------------ the window
class AgentGUI:
    POLL_MS = 100

    def __init__(self, root: tk.Tk, log_dir=None):
        self.root = root
        self.log_dir = Path(log_dir) if log_dir else LOG_DIR
        self._custom_log_dir = log_dir is not None
        self.q: queue.Queue = queue.Queue()
        self.worker: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.current_action: str | None = None
        self.last_result: tuple[int, dict | None] | None = None
        self._partial = ""

        root.title(APP_TITLE)
        root.geometry("1000x660")
        root.minsize(780, 480)
        self._build()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(self.POLL_MS, self._poll)

    # ---------------------------------------------------------- layout
    def _build(self):
        root = self.root
        style = ttk.Style(root)
        style.configure("Risk.TLabel", font=("Segoe UI", 10, "bold"))

        if not agent.is_admin():
            banner = tk.Frame(root, bg="#fef3c7")
            banner.pack(fill="x")
            tk.Label(banner, bg="#fef3c7", fg="#92400e",
                     text="Not running as Administrator - some process paths, signatures and service "
                          "permissions can't be read.").pack(side="left", padx=10, pady=6)
            ttk.Button(banner, text="Restart as administrator", command=self.on_restart_admin) \
                .pack(side="right", padx=10, pady=4)

        bar = ttk.Frame(root, padding=(10, 8, 10, 4))
        bar.pack(fill="x")
        self.btn_scan = ttk.Button(bar, text="Run scan", command=lambda: self.start("scan"))
        self.btn_watch = ttk.Button(bar, text="Start monitoring", command=lambda: self.start("watch"))
        self.btn_stop = ttk.Button(bar, text="Stop", command=self.stop, state="disabled")
        self.btn_baseline = ttk.Button(bar, text="Update baseline...", command=lambda: self.start("update_baseline"))
        for b in (self.btn_scan, self.btn_watch, self.btn_stop, self.btn_baseline):
            b.pack(side="left", padx=(0, 6))
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)
        self.btn_report = ttk.Button(bar, text="Open latest report", command=self.on_open_report)
        self.btn_logs = ttk.Button(bar, text="Open logs folder", command=self.on_open_logs)
        self.btn_clear = ttk.Button(bar, text="Clear output", command=self.clear_output)
        for b in (self.btn_report, self.btn_logs, self.btn_clear):
            b.pack(side="left", padx=(0, 6))

        opts = ttk.Frame(root, padding=(10, 0, 10, 6))
        opts.pack(fill="x")
        self.demo_var = tk.BooleanVar(value=False)
        self.nosig_var = tk.BooleanVar(value=False)
        self.interval_var = tk.StringVar(value="10")
        self.chk_demo = ttk.Checkbutton(opts, text="Demo mode (simulated attack data)", variable=self.demo_var)
        self.chk_nosig = ttk.Checkbutton(opts, text="Skip signature checks (faster)", variable=self.nosig_var)
        self.chk_demo.pack(side="left", padx=(0, 16))
        self.chk_nosig.pack(side="left", padx=(0, 16))
        ttk.Label(opts, text="Monitoring: check every").pack(side="left")
        self.spin_interval = ttk.Spinbox(opts, from_=1, to=300, width=5, textvariable=self.interval_var)
        self.spin_interval.pack(side="left", padx=4)
        ttk.Label(opts, text="seconds").pack(side="left")

        body = ttk.Frame(root, padding=(10, 0, 10, 0))
        body.pack(fill="both", expand=True)
        mono = ("Consolas", 10) if platform.system() == "Windows" else ("DejaVu Sans Mono", 10)
        self.text = tk.Text(body, wrap="none", font=mono, bg="#ffffff", fg="#111827",
                            relief="solid", borderwidth=1, state="disabled")
        ysb = ttk.Scrollbar(body, orient="vertical", command=self.text.yview)
        xsb = ttk.Scrollbar(body, orient="horizontal", command=self.text.xview)
        self.text.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)
        for tag, color in TAG_COLORS.items():
            self.text.tag_configure(tag, foreground=color)
        for tag in ("critical", "high", "summary"):
            self.text.tag_configure(tag, font=mono + ("bold",))

        status = ttk.Frame(root, padding=(10, 6))
        status.pack(fill="x")
        self.status_var = tk.StringVar(value="Ready.")
        ttk.Label(status, textvariable=self.status_var).pack(side="left")
        self.risk_label = ttk.Label(status, text="", style="Risk.TLabel")
        self.risk_label.pack(side="right")

        self._append("Ready. Choose 'Run scan' for a one-off scan or 'Start monitoring' for live alerts.\n", "cmd")

    # ---------------------------------------------------------- actions
    @property
    def busy(self) -> bool:
        return self.worker is not None and self.worker.is_alive()

    def start(self, action: str):
        if self.busy:
            return
        if action == "update_baseline" and not messagebox.askyesno(
                "Update baseline",
                "This accepts ALL services as they are right now as normal.\n\n"
                "Only continue if you have checked the latest report and nothing looks suspicious.\n\n"
                "Update the baseline?", parent=self.root):
            return
        try:
            interval = float(self.interval_var.get())
            if interval < 1:
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid interval", "Enter a number of seconds (1 or more).", parent=self.root)
            return

        argv = build_argv(action, self.demo_var.get(), self.nosig_var.get(), interval,
                          self.log_dir if self._custom_log_dir else None)
        args = agent.build_parser().parse_args(argv)
        self.stop_event = threading.Event()
        self.current_action = action
        self.last_result = None
        self._set_busy(True)
        shown = " ".join(a for a in argv if a != "--log-dir" and a != str(self.log_dir))
        self._append(f"\n> python main.py {shown}".rstrip() + "\n", "cmd")
        self.status_var.set({"scan": "Scanning...", "watch": "Monitoring - press Stop to end.",
                             "update_baseline": "Scanning and updating baseline..."}[action])
        self.worker = threading.Thread(target=self._run, args=(args,), daemon=True)
        self.worker.start()

    def _run(self, args):
        """Background thread: run the agent with its printed output routed into the window."""
        writer = QueueWriter(self.q)
        code, risk = 1, None
        try:
            with contextlib.redirect_stdout(writer), contextlib.redirect_stderr(writer):
                code, risk = agent.execute(args, self.stop_event)
        except Exception as e:                    # never let an unexpected error kill the GUI silently
            self.q.put(("text", f"ERROR: {type(e).__name__}: {e}\n"))
        self.q.put(("done", (code, risk)))

    def stop(self):
        if self.busy and self.current_action == "watch":
            self.stop_event.set()
            self.btn_stop.configure(state="disabled")
            self.status_var.set("Stopping - finishing the current check and writing the session report...")

    # ---------------------------------------------------------- output handling (GUI thread only)
    def _poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "text":
                    self._feed(payload)
                elif kind == "done":
                    self._finish(*payload)
        except queue.Empty:
            pass
        self.root.after(self.POLL_MS, self._poll)

    def _feed(self, text: str):
        self._partial += text
        *lines, self._partial = self._partial.split("\n")
        for line in lines:
            self._append(line + "\n", line_tag(line))

    def _append(self, text: str, tag: str | None = None):
        at_bottom = self.text.yview()[1] >= 0.999
        self.text.configure(state="normal")
        self.text.insert("end", text, (tag,) if tag else ())
        self.text.configure(state="disabled")
        if at_bottom:
            self.text.see("end")

    def _finish(self, code: int, risk: dict | None):
        if self._partial:
            self._feed("\n")
        self.last_result = (code, risk)
        self._set_busy(False)
        if risk:
            b = risk["breakdown"]
            level = risk["level"]
            self.risk_label.configure(
                text=f"Risk: {level.upper()} (score {risk['score']})  -  {b['critical']} critical, "
                     f"{b['high']} high, {b['medium']} medium, {b['low']} low",
                foreground=LEVEL_COLORS.get(level, "#111827"))
        if code == 1 and risk is None:
            self.status_var.set("Failed - see the output above.")
        elif self.current_action == "watch":
            self.status_var.set("Monitoring stopped. Session report written.")
        else:
            self.status_var.set("Finished. Use 'Open latest report' to view the HTML report.")
        self.current_action = None

    def _set_busy(self, busy: bool):
        state = "disabled" if busy else "normal"
        for w in (self.btn_scan, self.btn_watch, self.btn_baseline, self.chk_demo, self.chk_nosig,
                  self.spin_interval):
            w.configure(state=state)
        self.btn_stop.configure(state="normal" if busy and self.current_action == "watch" else "disabled")

    def clear_output(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")

    # ---------------------------------------------------------- other buttons
    def on_open_report(self):
        report = latest_report(self.log_dir)
        if report is None:
            messagebox.showinfo("No report yet", "Run a scan first - reports are saved in the logs folder.",
                                parent=self.root)
            return
        open_path(report)

    def on_open_logs(self):
        self.log_dir.mkdir(parents=True, exist_ok=True)
        open_path(self.log_dir)

    def on_restart_admin(self):
        if self.busy:
            messagebox.showinfo("Busy", "Wait for the current scan to finish (or stop monitoring) first.",
                                parent=self.root)
            return
        if relaunch_as_admin():
            self.root.destroy()
        else:
            messagebox.showerror("Could not restart",
                                 "Windows did not start the elevated copy (the prompt may have been cancelled).",
                                 parent=self.root)

    def on_close(self):
        if not self.busy:
            self.root.destroy()
            return
        if self.current_action == "watch":
            if messagebox.askyesno("Exit", "Stop monitoring, save the session report and exit?", parent=self.root):
                self.stop()
                self._close_when_idle(tries=200)            # wait up to ~20 s for the report to be written
        elif messagebox.askyesno("Exit", "A scan is still running and its report will not be saved.\n\nExit anyway?",
                                 parent=self.root):
            self.root.destroy()

    def _close_when_idle(self, tries: int):
        if not self.busy or tries <= 0:
            self.root.destroy()
        else:
            self.root.after(100, self._close_when_idle, tries - 1)


def run():
    if platform.system() == "Windows":
        try:                                  # crisp text on high-DPI screens
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    AgentGUI(root)
    root.mainloop()


if __name__ == "__main__":
    run()