#!/usr/bin/env bash
# Launch the GUI. Rules/process listing need no privileges; AF_PACKET
# capture (Start Capture / --capture) needs root or CAP_NET_RAW:
#   sudo -E .venv/bin/python main.py --capture
#   sudo setcap cap_net_raw+eip "$PWD/.venv/bin/python"
#   ./run.sh                    # then capture works without sudo
#
# Dependencies go into a local .venv/ (PEP 668 externally-managed
# environments refuse system-wide pip installs).
set -euo pipefail
cd "$(dirname "$0")"

PYTHON="python3"
if ! python3 -c "import PyQt6, psutil" >/dev/null 2>&1; then
    if [ ! -x .venv/bin/python ]; then
        echo "Creating virtual environment in .venv/ ..."
        if ! python3 -m venv .venv 2>/dev/null; then
            echo "error: could not create a venv (python3-venv may be missing)." >&2
            echo "Install it with: sudo apt install python3-full python3-venv" >&2
            echo "then re-run ./run.sh" >&2
            exit 1
        fi
    fi
    PYTHON="$PWD/.venv/bin/python"
    if ! "$PYTHON" -c "import PyQt6, psutil" >/dev/null 2>&1; then
        echo "Installing dependencies into .venv/ ..."
        "$PYTHON" -m pip install -r requirements.txt
    fi
fi

# Warn (don't block): GUI rules work unprivileged; capture will explain itself.
if [ "$(id -u)" -ne 0 ]; then
    echo "Note: packet capture needs root/CAP_NET_RAW — Start Capture will say so if unavailable." >&2
    echo "      (Linux v1 capture is monitor-only; see README.md)" >&2
fi

exec "$PYTHON" main.py "$@"
