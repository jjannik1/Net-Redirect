"""NetRedirect BandwidthLimiter — Windows entry point.

Default: GUI (PyQt6). Headless/CLI modes (no Qt needed):
  python main.py --list-processes
  python main.py --list-rules
  python main.py --add-rule PATH\\chrome.exe --down 100 --up 50
  python main.py --remove-rule PATH\\chrome.exe
  python main.py --capture          # WinDivert limiting until Ctrl+C (admin)
  python main.py --serve            # background engine: keeps limiting with
                                    # no window, reloads rules live (for the
                                    # autostart scheduled task / tray setups)
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import Database, Rule          # noqa: E402
from process_manager import ProcessManager   # noqa: E402


def _print_processes():
    processes = ProcessManager.get_processes()
    if not processes:
        print("No processes with an executable path found.")
        return
    for p in processes:
        print(f'{p["name"]:<35} PID: {p["pid"]:<8} {p["exe"]}')


def _print_rules(db):
    rules = db.get_rules()
    if not rules:
        print("No rules saved. Add one from the GUI (--add-rule works too).")
        return
    for r in rules:
        down = "Unlimited" if r.download_kb_s is None else f"{r.download_kb_s:g} KB/s"
        up = "Unlimited" if r.upload_kb_s is None else f"{r.upload_kb_s:g} KB/s"
        state = "Limited" if r.enabled else "Disabled"
        print(f"{r.name:<35} ↓ {down:<12} ↑ {up:<12} {state}  {r.exe}")


def _run_capture(db, serve=False):
    """Foreground capture (--capture) or background engine (--serve).

    Both use engine.Engine: --serve additionally reloads rules from the
    DB while running, so it can live in a scheduled task/system service
    while the GUI (separate process) edits rules.
    """
    from engine import run_serve
    from packet_capture import backend_status

    ok, reason = backend_status()
    print(f"Backend: {reason}", flush=True)
    if not ok:
        return 1
    print("Capturing/limiting — Ctrl+C to stop." if not serve else "Engine serving — Ctrl+C/SIGTERM to stop.", flush=True)
    return run_serve(db=db)


def main(argv=None):
    parser = argparse.ArgumentParser(description="NetRedirect BandwidthLimiter (Windows)")
    parser.add_argument("--cli", action="store_true", help="CLI mode instead of the GUI")
    parser.add_argument("--list-processes", action="store_true")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--add-rule", metavar="EXE", help="add/update a rule for this .exe path")
    parser.add_argument("--remove-rule", metavar="EXE")
    parser.add_argument("--down", type=float, default=None, help="download limit KB/s (omit = unlimited)")
    parser.add_argument("--up", type=float, default=None, help="upload limit KB/s (omit = unlimited)")
    parser.add_argument("--capture", action="store_true", help="headless WinDivert capture/limiting")
    parser.add_argument("--serve", action="store_true", help="background engine (no window; live rule reload; for autostart/service)")
    parser.add_argument("--db", default=None, help="alternate settings.db path")
    args = parser.parse_args(argv)

    db = Database(args.db) if args.db else Database()

    if args.list_processes:
        _print_processes()
        return 0
    if args.add_rule:
        db.add_or_update_rule(Rule(args.add_rule, download_kb_s=args.down, upload_kb_s=args.up))
        print(f"Rule saved for {args.add_rule}")
        return 0
    if args.remove_rule:
        print("Removed." if db.remove_rule(args.remove_rule) else "No such rule.")
        return 0
    if args.list_rules or args.cli:
        _print_rules(db)
        return 0
    if args.serve:
        return _run_capture(db, serve=True)
    if args.capture:
        return _run_capture(db)

    try:
        from gui import launch
    except ImportError as exc:
        print(str(exc), file=sys.stderr)
        print("\nProcesses running now:", file=sys.stderr)
        _print_processes()
        return 1
    return launch(db=db)


if __name__ == "__main__":
    raise SystemExit(main())
