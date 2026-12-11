# NetRedirect — per-application bandwidth limiter (v1)

Pick an application, set its download/upload limit (e.g. Chrome
100 KB/s, Fortnite 200 KB/s), and its traffic is slowed to that rate
while everything else runs untouched. A lightweight, Python
NetLimiter-style tool, built from `first-step.txt` + `recomendation.txt`.

Two self-contained builds, same GUI/rules/token-bucket core:

| | [`windows/`](windows/BandwidthLimiter/README.md) | [`linux/`](linux/BandwidthLimiter/README.md) |
|---|---|---|
| Entry | `windows\BandwidthLimiter\run.bat` | `linux/BandwidthLimiter/run.sh` |
| GUI | PyQt6 searchable process table, Add/Remove/Apply rules, Browse, live stats | same |
| Process list / rules DB | psutil / SQLite `settings.db` (`%LOCALAPPDATA%\…`) | psutil / SQLite (`$XDG_DATA_HOME/…`, default `~/.local/share/…`) |
| Capture (Phase 2) | WinDivert via `pydivert`, admin required | AF_PACKET raw sniff, root/`CAP_NET_RAW` required |
| Limiting (Phase 3) | ✅ token bucket delays/re-injects packets; 0 KB/s drops | ⚠️ token bucket implemented & tested, **monitor-only in v1** (NFQUEUE / tc-eBPF planned) |
| Build `.exe` | `build_exe.ps1` (PyInstaller) | — |
| Background run | Close window → tray (keeps limiting); `install-autostart.ps1` logon task running `--serve` | Close window → tray; `install-service.sh` systemd `--user` service running `--serve` |

## Quick start

Windows (Python 3.12+):

```powershell
cd windows\BandwidthLimiter
.\run.bat                                  # GUI; run elevated for capture
python main.py --list-processes
python main.py --add-rule C:\Apps\chrome.exe --down 100 --up 50
```

Linux (Python 3.12+):

```bash
cd linux/BandwidthLimiter
./run.sh                                   # GUI (rules work unprivileged)
python3 main.py --list-processes
python3 main.py --add-rule /usr/bin/chromium --down 100 --up 50
sudo -E python3 main.py --capture          # monitor-only capture on Linux v1
```

Limits are KB/s (1 KB = 1024 B) per direction. Empty = unlimited,
0 = block that direction.

## Run in the background (window closed ≠ stopped)

Closing the GUI window now hides it to the **system tray** — capture/
limiting keeps running; use the tray menu (**Quit (stop limiting)**)
to really exit. For running with no window at all, both builds have a
headless engine (`engine.py`, `main.py --serve`) that reloads rules
from the DB live, so GUI edits apply without restarting it:

```bash
# Linux: systemd --user service (starts at login)
cd linux/BandwidthLimiter
sudo setcap cap_net_raw+eip "$PWD/.venv/bin/python"   # one-time, for AF_PACKET
./install-service.sh        # enable --now netredirect.service
systemctl --user status netredirect
journalctl --user -u netredirect -f
./uninstall-service.sh      # remove when done
```

```powershell
# Windows: logon scheduled task (run PowerShell elevated)
cd windows\BandwidthLimiter
.\install-autostart.ps1     # registers NetRedirectServe (pythonw --serve)
.\uninstall-autostart.ps1
```

Without tray/service, `--serve` also works interactively:
`python main.py --serve` (Windows, admin) / `sudo -E python3 main.py --serve` (Linux).

## Tests

Stdlib `unittest`, no root/Qt/WinDivert needed (live-capture smoke
test runs only as root):

```bash
python3 -m unittest discover -s windows/BandwidthLimiter/tests -v   # 19 tests
python3 -m unittest discover -s linux/BandwidthLimiter/tests -v     # 29 tests (1 root-only skip)
```

## Roadmap (from first-step.txt)

- ✅ Phase 1 – Basic GUI: window, process list, select app, download/upload
  limits, saved rules.
- ✅ Phase 2 – Packet capture: Windows WinDivert; Linux AF_PACKET. App
  attribution is best-effort via `psutil.net_connections()` on both.
- ✅/⚠️ Phase 3 – Bandwidth limiter: token bucket logic in both builds;
  delay-and-reinject enforcement on Windows, Linux enforcement pending
  (NFQUEUE or tc/cgroup-eBPF — see `linux/.../packet_capture.py`).
- 🔶 Phase 4 – Polish: ✅ system tray (close hides window, limiting continues),
  ✅ background engine `--serve` + autostart (Linux systemd `--user`, Windows
  logon scheduled task), ✅ live rule reload; ⏳ profiles, graphs, logging panel.
