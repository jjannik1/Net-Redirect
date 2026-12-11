"""Application settings and platform paths (Linux version)."""

import os
import sys

APP_NAME = "NetRedirect BandwidthLimiter"
APP_DIR = os.path.dirname(os.path.abspath(__file__))
ASSETS_DIR = os.path.join(APP_DIR, "assets")
DB_FILENAME = "settings.db"

# Limits are entered/shown in KB/s. 1 KB = 1024 bytes everywhere in this app.
KB = 1024


def get_data_dir() -> str:
    """Writable dir for the database/settings on Linux.

    Honors $XDG_DATA_HOME, else ~/.local/share/NetRedirect/BandwidthLimiter.
    Falls back to the app folder if $HOME is unset (e.g. odd sudo setups).
    """
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        data_dir = os.path.join(xdg, "NetRedirect", "BandwidthLimiter")
    elif os.environ.get("HOME"):
        data_dir = os.path.join(os.environ["HOME"], ".local", "share",
                                "NetRedirect", "BandwidthLimiter")
    else:
        data_dir = APP_DIR
    os.makedirs(data_dir, exist_ok=True)
    return data_dir


def get_db_path() -> str:
    return os.path.join(get_data_dir(), DB_FILENAME)


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def is_admin() -> bool:
    """True if euid is root (needed for AF_PACKET raw capture)."""
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False
