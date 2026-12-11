#!/usr/bin/env bash
# Remove the systemd --user unit installed by install-service.sh.
set -euo pipefail
cd "$(dirname "$0")"

systemctl --user disable --now netredirect.service 2>/dev/null || true
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/netredirect.service"
systemctl --user daemon-reload
echo "Removed netredirect.service (engine stopped; rules in settings.db untouched)."
