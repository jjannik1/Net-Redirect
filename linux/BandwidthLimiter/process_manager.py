"""Listing running processes via psutil (Phase 1, Linux).

Mirrors the Windows build's ProcessManager API. Rules are keyed by
executable path, so several PIDs of the same app share one rule.

Linux differences vs Windows: psutil's ``exe`` is normally present, but
for some processes it is None/permission-denied; we then fall back to an
absolute-path argv[0] from cmdline. Kernel threads (no exe, empty
cmdline) are skipped.
"""

import os

import psutil


def _exe_for(info, proc):
    exe = info.get("exe")
    if exe:
        return exe
    try:
        cmdline = proc.cmdline()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None
    if cmdline and os.path.isabs(cmdline[0]):
        return cmdline[0]
    return None


class ProcessManager:
    @staticmethod
    def get_processes():
        """Return [{'pid', 'name', 'exe'}] for processes with an executable."""
        processes = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
                exe = _exe_for(info, proc)
                if exe is None:
                    continue
                processes.append(
                    {"pid": info["pid"],
                     "name": info.get("name") or os.path.basename(exe),
                     "exe": exe}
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
        return [p for p in ProcessManager.get_processes()
                if os.path.normpath(p["exe"]).lower() == target]
