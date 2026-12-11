"""SQLite storage for per-application bandwidth rules.

One row per executable. Limits are in KB/s (1 KB = 1024 bytes);
NULL means unlimited, 0 means block all traffic for that direction.
"""

import os
import sqlite3

from settings import get_db_path


def _validate_limit(value, field):
    if value is None:
        return None
    value = float(value)
    if value < 0:
        raise ValueError(f"{field} limit must be >= 0 or empty (unlimited)")
    return value


class Rule:
    def __init__(self, exe, name=None, download_kb_s=None, upload_kb_s=None, enabled=True):
        self.exe = exe
        self.name = name or os.path.basename(exe.rstrip("\\/"))
        self.download_kb_s = _validate_limit(download_kb_s, "download")
        self.upload_kb_s = _validate_limit(upload_kb_s, "upload")
        self.enabled = bool(enabled)

    def to_dict(self):
        return {
            "exe": self.exe,
            "name": self.name,
            "download_kb_s": self.download_kb_s,
            "upload_kb_s": self.upload_kb_s,
            "enabled": self.enabled,
        }

    def __repr__(self):
        return (
            f"Rule(exe={self.exe!r}, down={self.download_kb_s}, "
            f"up={self.upload_kb_s}, enabled={self.enabled})"
        )


class Database:
    def __init__(self, db_path=None):
        self.db_path = db_path or get_db_path()
        parent = os.path.dirname(os.path.abspath(self.db_path))
        os.makedirs(parent, exist_ok=True)
        self._init_schema()

    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self):
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rules (
                    exe TEXT PRIMARY KEY COLLATE NOCASE,
                    name TEXT NOT NULL,
                    download_kb_s REAL,
                    upload_kb_s REAL,
                    enabled INTEGER NOT NULL DEFAULT 1
                )
                """
            )

    def add_or_update_rule(self, rule: Rule) -> Rule:
        rule.download_kb_s = _validate_limit(rule.download_kb_s, "download")
        rule.upload_kb_s = _validate_limit(rule.upload_kb_s, "upload")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO rules (exe, name, download_kb_s, upload_kb_s, enabled)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(exe) DO UPDATE SET
                    name=excluded.name,
                    download_kb_s=excluded.download_kb_s,
                    upload_kb_s=excluded.upload_kb_s,
                    enabled=excluded.enabled
                """,
                (rule.exe, rule.name, rule.download_kb_s, rule.upload_kb_s, int(rule.enabled)),
            )
        return rule

    def remove_rule(self, exe) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM rules WHERE exe = ? COLLATE NOCASE", (exe,))
        return cur.rowcount > 0

    def get_rule(self, exe):
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM rules WHERE exe = ? COLLATE NOCASE", (exe,)).fetchone()
        return self._row_to_rule(row) if row else None

    def get_rules(self):
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM rules ORDER BY name COLLATE NOCASE").fetchall()
        return [self._row_to_rule(r) for r in rows]

    def set_enabled(self, exe, enabled) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE rules SET enabled = ? WHERE exe = ? COLLATE NOCASE",
                (int(bool(enabled)), exe),
            )
        return cur.rowcount > 0

    @staticmethod
    def _row_to_rule(row):
        return Rule(
            exe=row["exe"],
            name=row["name"],
            download_kb_s=row["download_kb_s"],
            upload_kb_s=row["upload_kb_s"],
            enabled=bool(row["enabled"]),
        )
