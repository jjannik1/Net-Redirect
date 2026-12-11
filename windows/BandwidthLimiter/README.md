# NetRedirect BandwidthLimiter — Windows (v1)

Per-application download/upload limiter for Windows: pick an `.exe`
(e.g. `chrome.exe` at 100 KB/s, `FortniteClient-Win64-Shipping.exe` at
200 KB/s), save a rule, and while capture runs its traffic is delayed
to that rate. Everything else is untouched.

Implemented from `../../first-step.txt` + `../../recomendation.txt`
(WinDivert + Python, PyQt6 GUI, psutil, SQLite).

## Run

Needs Python 3.12+ and the WinDivert files (bundled via `pydivert`).

```powershell
cd windows\BandwidthLimiter
.\run.bat                      # installs deps on first run, opens the GUI
python main.py --list-processes
python main.py --add-rule C:\Path\chrome.exe --down 100 --up 50
```

For actual limiting, run **as Administrator** (WinDivert installs a
driver), click **▶ Start Capture** in the GUI (or `python main.py
--capture`). Rules are saved in
`%LOCALAPPDATA%\NetRedirect\BandwidthLimiter\settings.db` and survive
restarts; toggle/apply/remove them any time from the table —
**Apply** pushes the change to the running limiter immediately.

Limits are KB/s (1 KB = 1024 B). Empty checkbox = *Unlimited*;
`0 KB/s` = block that direction entirely.

## Run in the background (closing the window doesn't stop limiting)

- **Tray (easiest):** click **▶ Start Capture**, then close the window —
  it hides to the system tray and limiting keeps running. Double-click
  the tray icon (or tray menu → *Show window*) to bring it back; tray
  menu → **Quit (stop limiting)** exits for real.
- **Headless engine + autostart:** `python main.py --serve` runs the
  capture/limiter with no window and reloads rules from the DB live
  (GUI edits apply without restarting it). To start it automatically
  at logon, from an **elevated** PowerShell:

  ```powershell
  .\install-autostart.ps1     # scheduled task NetRedirectServe (pythonw --serve)
  .\uninstall-autostart.ps1   # remove it
  ```

  Without a tray, closing a GUI with capture running asks before
  quitting, since that stops limiting (the `--serve` engine doesn't
  have this problem — it's a separate process).

## Build an .exe (optional)

```powershell
powershell -ExecutionPolicy Bypass -File build_exe.ps1
# -> dist\BandwidthLimiter\BandwidthLimiter.exe
```

## How it works / status vs the roadmap

| Phase | Status |
|---|---|
| 1 – Basic GUI (process list, search, limits, save rules) | ✅ this folder: `gui.py`, `process_manager.py`, `database.py` |
| 2 – Packet capture (WinDivert, identify app packets) | ✅ `packet_capture.py` — best-effort owner lookup via `psutil.net_connections()` (WinDivert doesn't report PIDs) |
| 3 – Bandwidth limiter (token bucket, per-direction limits, delay) | ✅ `limiter.py` (pure logic, unit-tested) + delay/re-inject (or drop at 0 KB/s) in `packet_capture.py` |
| 4 – Polish (profiles, tray, autostart, graphs, logging) | 🔶 tray ✅ (close hides, limiting continues), background `--serve` engine + logon autostart ✅ (`engine.py`, `install-autostart.ps1`); profiles/graphs/logging ⏳ |

Known v1 limitations:

- Owner attribution is best-effort (exact 4-tuple match, then local-port
  fallback for UDP). Short-lived connections may be missed until the
  index refreshes (every 2 s).
- A delayed packet sleeps the capture thread (single-threaded loop), so
  a very low limit can add latency/head-of-line blocking for other
  ruled apps. Next step: per-packet threads / queue.
- Must run elevated; unverified on a live Windows box from this repo —
  run `python -m unittest discover -s tests -v` first (logic tests pass
  anywhere), then try `--list-processes` and a capture on localhost apps.

## Files

```
main.py             entry point: GUI by default, --cli/--list-*/--add-rule/--capture/--serve headless modes
engine.py           background engine (capture + live DB rule reload, SIGTERM-safe) for --serve/autostart
gui.py              PyQt6 window + system tray (searchable table, Add/Remove/Apply, Browse, Start/Stop)
process_manager.py  psutil process enumeration (from first-step.txt, extended)
database.py         SQLite rules (exe -> download/upload KB/s, enabled)
limiter.py          token bucket + per-exe RateLimiter (platform-independent)
packet_capture.py   WinDivert backend (pydivert, lazy import, graceful degradation)
settings.py         data dir (%LOCALAPPDATA%), admin check
tests/test_core.py  stdlib unittest: bucket, DB, owner matching
tests/test_engine.py  engine lifecycle + live rule reload (fake backend)
run.bat / build_exe.ps1 / install-autostart.ps1 / uninstall-autostart.ps1
```
