"""Application settings and platform paths (Windows version)."""

import os
import sys

APP_NAME = "NetRedirect BandwidthLimiter"
APP_DIR = os.path.dirname(os.path.abspath(__file__))
ASSETS_DIR = os.path.join(APP_DIR, "assets")
DB_FILENAME = "settings.db"

# Limits are entered/shown in KB/s. 1 KB = 1024 bytes everywhere in this app.
KB = 1024


def get_data_dir() -> str:
    """Writable dir for the database/settings on Windows.

    Prefers %LOCALAPPDATA%\\NetRedirect\\BandwidthLimiter, falls back to the
    app folder (e.g. when running from a portable checkout).
    """
    local = os.environ.get("LOCALAPPDATA")
    if local:
        data_dir = os.path.join(local, "NetRedirect", "BandwidthLimiter")
    else:
        data_dir = APP_DIR
    os.makedirs(data_dir, exist_ok=True)
    return data_dir


def get_db_path() -> str:
    return os.path.join(get_data_dir(), DB_FILENAME)


def is_windows() -> bool:
    return sys.platform.startswith("win")


def is_admin() -> bool:
    """True if the current process has an administrator token (Windows)."""
    if not is_windows():
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False
