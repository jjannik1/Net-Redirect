"""Listing running processes via psutil (Phase 1).

Rules are keyed by executable path, so several PIDs of the same app
(e.g. many chrome.exe processes) share one rule.
"""

import os

import psutil


class ProcessManager:
    @staticmethod
    def get_processes():
        """Return [{'pid', 'name', 'exe'}] for processes with an executable.

        Kernel/idle processes without an exe are skipped (as in first-step.txt).
        """
        processes = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
                exe = info.get("exe")
                if exe is None:
                    continue
                processes.append(
                    {"pid": info["pid"], "name": info.get("name") or os.path.basename(exe), "exe": exe}
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
        return sorted(processes, key=lambda p: (p["name"].lower(), p["pid"]))

    @staticmethod
    def search(query):
        """get_processes() filtered by a case-insensitive substring of name/exe."""
        q = (query or "").strip().lower()
        procs = ProcessManager.get_processes()
        if not q:
            return procs
        return [p for p in procs if q in p["name"].lower() or q in p["exe"].lower()]

    @staticmethod
    def find_by_exe(exe):
        """All running processes whose executable matches `exe` (case-insensitive)."""
        target = os.path.normpath(exe).lower()
        return [p for p in ProcessManager.get_processes() if os.path.normpath(p["exe"]).lower() == target]
