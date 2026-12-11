# NetRedirect BandwidthLimiter — Linux (v1)

Linux sibling of `../../windows/BandwidthLimiter/`: same GUI, process
list, SQLite rules and token-bucket limiter; Linux-specific capture.

## Run

Needs Python 3.12+ (PyQt6 + psutil from `requirements.txt`; no
pydivert/WinDivert on Linux).

```bash
cd linux/BandwidthLimiter
./run.sh                       # installs deps on first run, opens the GUI
python3 main.py --list-processes
python3 main.py --add-rule /usr/bin/chromium --down 100 --up 50
python3 main.py --list-rules
```

Rules are saved in `$XDG_DATA_HOME/NetRedirect/BandwidthLimiter/settings.db`
(default `~/.local/share/NetRedirect/BandwidthLimiter/settings.db`)
and survive restarts. Limits are KB/s (1 KB = 1024 B); empty =
*Unlimited*, `0 KB/s` = block that direction (enforced on Windows;
on Linux v1 see below).

Packet capture needs root or `CAP_NET_RAW`:

```bash
sudo -E python3 main.py --capture     # headless monitor until Ctrl+C
# or, once:
sudo setcap cap_net_raw+eip "$(readlink -f "$(command -v python3)")"
```

## Run in the background (closing the window doesn't stop the engine)

- **Tray (easiest):** start capture in the GUI, then close the window —
  it hides to the system tray and keeps running. Double-click the tray
  icon to bring it back; tray menu → **Quit (stop limiting)** exits.
- **Headless engine as a systemd --user service** (no window at all,
  starts at login, reloads rules from the DB live so GUI edits apply
  without restarting it):

  ```bash
  sudo setcap cap_net_raw+eip "$PWD/.venv/bin/python"   # one-time, AF_PACKET
  ./install-service.sh        # writes + enables netredirect.service
  systemctl --user status netredirect
  journalctl --user -u netredirect -f   # engine logs (loaded N rule(s), ...)
  systemctl --user stop netredirect     # stop now (service still enabled)
  ./uninstall-service.sh      # stop + disable + remove the unit
  ```

  The one-time `setcap` matters: without it the service starts, logs
  `backend unavailable: … needs root/CAP_NET_RAW`, and systemd keeps
  restarting it (check the journal). Re-run `setcap` after recreating
  `.venv/`. Or skip the service and run the engine in a terminal:
  `sudo -E python3 main.py --serve`.

## Honest v1 status vs the roadmap

| Phase | Windows build | Linux build (this folder) |
|---|---|---|
| 1 – Basic GUI (searchable process table, limits, Save/Add/Remove/Apply, Browse) | ✅ | ✅ same GUI code, *Browse for executable* instead of `.exe` |
| 2 – Packet capture + identify app packets | ✅ WinDivert/pydivert | ✅ AF_PACKET raw sniff + `psutil.net_connections()` owner lookup (best effort, same as Windows) |
| 3 – Bandwidth limiter | ✅ token bucket + delay/re-inject (drop at 0 KB/s) | ⚠️ token bucket logic ✅ identical & tested; **enforcement not yet — monitor-only** |
| 4 – Polish (profiles, tray, autostart, graphs, logging) | 🔶 tray+`--serve` autostart ✅ | 🔶 tray ✅, `--serve` engine + systemd `--user` autostart ✅ (`engine.py`, `install-service.sh`); profiles/graphs/logging ⏳ |

Why monitor-only on Linux v1? Packets seen on an `AF_PACKET` socket
have already been delivered to the stack — sleeping and re-injecting
them (the WinDivert trick) isn't safe/reliable there. Real Linux
enforcement options, in likely order:

1. **NFQUEUE**: `nft` rule queues ruled traffic to userspace
   (`netfilterqueue`); the token bucket then delays/verdicts each
   packet — closest analogue to WinDivert.
2. **tc + cgroups/eBPF**: put the app's PIDs in a cgroup, shape with
   `tc htb` + cgroup/eBPF filter (`TcEnforcer` in `packet_capture.py`
   is the placeholder; it applies nothing in v1).
3. **eBPF/XDP** — most robust, most work.

Until one of those lands, the Linux GUI says *monitor-only* in its
backend status instead of pretending limits are enforced.

Known limitations (both builds): owner attribution is best-effort
(exact 4-tuple match, then local-port fallback; index refreshes every
2 s, short-lived flows can be missed).

## Files

```
main.py                  entry point: GUI by default, --cli/--list-*/--add-rule/--capture/--serve headless
engine.py                background engine (capture + live DB rule reload, SIGTERM-safe) for --serve/systemd
gui.py                   PyQt6 window + system tray (adapted copy of the Windows GUI)
process_manager.py       psutil enumeration (+ cmdline fallback when exe is None)
database.py              SQLite rules (identical to Windows)
limiter.py               token bucket + per-exe RateLimiter (identical to Windows)
packet_capture.py        AF_PACKET capture, IPv4/Ethernet parsing, owner lookup, TcEnforcer stub
settings.py              $XDG_DATA_HOME paths, root check
tests/test_core.py       bucket/DB/owner-matching (shared with Windows)
tests/test_linux_capture.py  packet parsing, backend status, live-capture smoke (root only)
tests/test_engine.py     engine lifecycle + live rule reload (fake backend)
run.sh                   venv bootstrap (PEP 668-safe) + launch
install-service.sh / uninstall-service.sh   systemd --user unit install/remove
```

Tests (no root/Qt needed; live test skips without root):

```bash
python3 -m unittest discover -s tests -v
```
