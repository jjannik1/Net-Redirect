#!/usr/bin/env bash
# Install the background engine as a systemd --user service so limiting/
# monitoring survives closing the GUI (and starts at login).
#
#   ./install-service.sh            # install + enable + start now
#   systemctl --user status netredirect
#   journalctl --user -u netredirect -f     # engine logs
#   ./uninstall-service.sh          # stop + disable + remove unit
#
# Capture needs CAP_NET_RAW. The service runs as your user, so grant the
# capability to the venv python once (re-run after recreating .venv/):
#   sudo setcap cap_net_raw+eip "$PWD/.venv/bin/python"
# Without it the service starts but logs "backend unavailable: ... needs
# root/CAP_NET_RAW" and exits — see README.md.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v systemctl >/dev/null 2>&1; then
    echo "error: systemctl not found (this installer needs systemd)" >&2
    exit 1
fi

# Prefer the run.sh venv; fall back to system python3 (needs deps installed).
if [ -x .venv/bin/python ]; then
    PY="$PWD/.venv/bin/python"
else
    PY="$(command -v python3)"
    if ! python3 -c "import psutil" >/dev/null 2>&1; then
        echo "error: no .venv/ and system python3 lacks psutil." >&2
        echo "Run ./run.sh --list-rules once to create .venv/, then re-run this." >&2
        exit 1
    fi
fi

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$UNIT_DIR"
cat > "$UNIT_DIR/netredirect.service" <<EOF
[Unit]
Description=NetRedirect BandwidthLimiter engine (background capture/limiting)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$PWD
ExecStart=$PY $PWD/main.py --serve
Restart=on-failure
RestartSec=5
# Engine logs go to the journal: journalctl --user -u netredirect -f

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now netredirect.service
echo "Installed and started: netredirect.service (systemd --user)"
echo "  status:  systemctl --user status netredirect"
echo "  logs:    journalctl --user -u netredirect -f"
echo "  stop:    systemctl --user stop netredirect"
echo ""
echo "Capture needs CAP_NET_RAW — if the log says backend unavailable, run once:"
echo "  sudo setcap cap_net_raw+eip $PY"
echo "then: systemctl --user restart netredirect"
