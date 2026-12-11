"""PyQt6 GUI — Phase 1 (basic window) + live stats / capture controls.

Searchable process table (name, PID, exe, download limit, upload limit,
status), Add/Remove Rule, Apply, Browse for executable, Start/Stop Capture.
Linux v1 capture is monitor-only (see packet_capture.enforcement_status):
rules are saved and traffic is attributed/displayed, but not yet delayed.

Closing the window hides it to the system tray (engine keeps running);
use the tray menu's Quit to really exit. For fully headless background
running independent of the GUI, use `main.py --serve` instead
(see engine.py) — the tray is the in-process convenience version.
If PyQt6 is not installed, importing this module fails with a clear
message and main.py falls back to the CLI.
"""

import os

try:
    from PyQt6.QtCore import Qt, QTimer
    from PyQt6.QtGui import QAction
    from PyQt6.QtWidgets import (
        QCheckBox,
        QDoubleSpinBox,
        QFileDialog,
        QHBoxLayout,
        QLabel,
        QMainWindow,
        QMenu,
        QMessageBox,
        QPushButton,
        QStyle,
        QSystemTrayIcon,
        QTableWidget,
        QTableWidgetItem,
        QVBoxLayout,
        QWidget,
    )
except ImportError as exc:  # pragma: no cover - exercised only without PyQt6
    raise ImportError(
        "PyQt6 is not installed. Run: pip install -r requirements.txt "
        "(or use: python main.py --cli)"
    ) from exc

from database import Database, Rule
from limiter import RateLimiter
from packet_capture import LinuxPacketCapture, backend_status, enforcement_status
from process_manager import ProcessManager

COLUMNS = ["Application", "PID", "Executable", "Download limit", "Upload limit", "Status"]


def _fmt_limit(value):
    return "Unlimited" if value is None else f"{value:g} KB/s"


class MainWindow(QMainWindow):
    def __init__(self, db=None, parent=None):
        super().__init__(parent)
        self.db = db or Database()
        self.limiter = RateLimiter(self.db.get_rules())
        self.capture = None
        self._quitting = False
        self.tray = None
        self._tray_capture_action = None
        self._rows = []  # process dicts parallel to table rows

        self.setWindowTitle("NetRedirect BandwidthLimiter (Linux)")
        self.resize(980, 560)
        self._build_ui()
        self._setup_tray()
        self.refresh_processes()
        self._stats_timer = QTimer(self)
        self._stats_timer.timeout.connect(self._update_stats)
        self._stats_timer.start(1000)

    # -- UI ---------------------------------------------------------------
    def _build_ui(self):
        central = QWidget(self)
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)

        search_row = QHBoxLayout()
        search_row.addWidget(QLabel("Search:"))
        from PyQt6.QtWidgets import QLineEdit

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Filter by application name or path…")
        self.search_box.textChanged.connect(lambda _t: self.refresh_processes())
        search_row.addWidget(self.search_box, 1)
        self.btn_refresh = QPushButton("↻ Refresh processes")
        self.btn_refresh.clicked.connect(self.refresh_processes)
        search_row.addWidget(self.btn_refresh)
        layout.addLayout(search_row)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table, 1)

        # Limit editor for the selected process/rule.
        limit_row = QHBoxLayout()
        limit_row.addWidget(QLabel("Download:"))
        self.down_spin = QDoubleSpinBox()
        self.down_spin.setRange(0, 1_000_000)
        self.down_spin.setSuffix(" KB/s")
        self.down_unlimited = QCheckBox("Unlimited")
        self.down_unlimited.setChecked(True)
        self.down_unlimited.toggled.connect(lambda on: self.down_spin.setDisabled(on))
        limit_row.addWidget(self.down_spin)
        limit_row.addWidget(self.down_unlimited)
        limit_row.addWidget(QLabel("Upload:"))
        self.up_spin = QDoubleSpinBox()
        self.up_spin.setRange(0, 1_000_000)
        self.up_spin.setSuffix(" KB/s")
        self.up_unlimited = QCheckBox("Unlimited")
        self.up_unlimited.setChecked(True)
        self.up_unlimited.toggled.connect(lambda on: self.up_spin.setDisabled(on))
        limit_row.addWidget(self.up_spin)
        limit_row.addWidget(self.up_unlimited)
        self.enabled_box = QCheckBox("Enabled")
        self.enabled_box.setChecked(True)
        limit_row.addWidget(self.enabled_box)
        layout.addLayout(limit_row)

        btn_row = QHBoxLayout()
        self.btn_browse = QPushButton("Browse for executable…")
        self.btn_browse.clicked.connect(self.browse_exe)
        self.btn_add = QPushButton("Add Rule")
        self.btn_add.clicked.connect(self.add_rule)
        self.btn_remove = QPushButton("Remove Rule")
        self.btn_remove.clicked.connect(self.remove_rule)
        self.btn_apply = QPushButton("Apply")
        self.btn_apply.clicked.connect(self.apply_rules)
        self.btn_capture = QPushButton("▶ Start Capture")
        self.btn_capture.clicked.connect(self.toggle_capture)
        for btn in (self.btn_browse, self.btn_add, self.btn_remove, self.btn_apply, self.btn_capture):
            btn_row.addWidget(btn)
        layout.addLayout(btn_row)

        self.stats_label = QLabel("No traffic captured yet.")
        self.stats_label.setWordWrap(True)
        layout.addWidget(self.stats_label)

        ok, reason = backend_status()
        self.status_label = QLabel(f"Backend: {reason} | {enforcement_status()}")
        self.status_bar = self.statusBar()
        self.status_bar.showMessage(f"Backend: {reason}")

    # -- system tray (background running) -----------------------------------
    def _setup_tray(self):
        """Tray icon + menu. Closing the window hides here instead of
        quitting, so an in-GUI capture keeps limiting. No-op when the
        desktop offers no system tray (closeEvent then warns instead)."""
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(self)
        self.tray.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon))
        self.tray.setToolTip("NetRedirect BandwidthLimiter")
        menu = QMenu(self)
        show_action = QAction("Show window", self)
        show_action.triggered.connect(self._show_window)
        menu.addAction(show_action)
        self._tray_capture_action = QAction("▶ Start Capture", self)
        self._tray_capture_action.triggered.connect(self.toggle_capture)
        menu.addAction(self._tray_capture_action)
        menu.addSeparator()
        quit_action = QAction("Quit (stop limiting)", self)
        quit_action.triggered.connect(self.quit_app)
        menu.addAction(quit_action)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda reason: self._show_window()
            if reason == QSystemTrayIcon.ActivationReason.DoubleClick else None
        )
        self.tray.show()

    def _show_window(self):
        self.show()
        self.raise_()
        self.activateWindow()

    def _set_capture_ui(self, running):
        self.btn_capture.setText("⏹ Stop Capture" if running else "▶ Start Capture")
        if self._tray_capture_action is not None:
            self._tray_capture_action.setText("⏹ Stop Capture" if running else "▶ Start Capture")

    def quit_app(self):
        """Real exit (tray Quit): stop capture, then close for good."""
        self._quitting = True
        if self.capture is not None:
            self.capture.stop()
            self.capture = None
        if self.tray is not None:
            self.tray.hide()
        self.close()

    # -- data -------------------------------------------------------------
    def refresh_processes(self):
        rules = {r.exe.lower(): r for r in self.db.get_rules()}
        procs = ProcessManager.search(self.search_box.text()) if hasattr(self, "search_box") else ProcessManager.get_processes()
        # Ruled-but-not-running exes stay visible so rules can be removed.
        seen_exes = {p["exe"].lower() for p in procs}
        for rule in rules.values():
            if rule.exe.lower() not in seen_exes:
                procs.append({"pid": "—", "name": rule.name, "exe": rule.exe})
        procs.sort(key=lambda p: p["name"].lower())

        self._rows = procs
        self.table.setRowCount(len(procs))
        for row, proc in enumerate(procs):
            rule = rules.get(proc["exe"].lower())
            limited = rule is not None and rule.enabled
            values = [
                proc["name"],
                str(proc["pid"]),
                proc["exe"],
                _fmt_limit(rule.download_kb_s) if rule else "—",
                _fmt_limit(rule.upload_kb_s) if rule else "—",
                "✅ Limited" if limited else ("⏸ Disabled" if rule else "❌ Not limited"),
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, proc["exe"])
                self.table.setItem(row, col, item)
        self._on_selection_changed()

    def _selected_exe(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows or not self._rows:
            return None
        return self._rows[rows[0].row()]["exe"]

    def _on_selection_changed(self):
        exe = self._selected_exe()
        if not exe:
            return
        rule = self.db.get_rule(exe)
        if rule:
            self.down_unlimited.setChecked(rule.download_kb_s is None)
            self.up_unlimited.setChecked(rule.upload_kb_s is None)
            self.down_spin.setValue(rule.download_kb_s or 0)
            self.up_spin.setValue(rule.upload_kb_s or 0)
            self.enabled_box.setChecked(rule.enabled)
        else:
            self.down_unlimited.setChecked(True)
            self.up_unlimited.setChecked(True)
            self.enabled_box.setChecked(True)

    # -- actions ------------------------------------------------------------
    def browse_exe(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select application", "", "All files (*)")
        if not path:
            return
        # Add as a not-running row so a rule can be created for it.
        if path.lower() not in {r["exe"].lower() for r in self._rows}:
            self._rows.append({"pid": "—", "name": os.path.basename(path), "exe": path})
            self.refresh_processes()
        for row, proc in enumerate(self._rows):
            if proc["exe"].lower() == path.lower():
                self.table.selectRow(row)
                break

    def _limits_from_ui(self):
        down = None if self.down_unlimited.isChecked() else float(self.down_spin.value())
        up = None if self.up_unlimited.isChecked() else float(self.up_spin.value())
        return down, up

    def add_rule(self):
        exe = self._selected_exe()
        if not exe:
            QMessageBox.information(self, "No application selected", "Select a process or browse for an executable first.")
            return
        down, up = self._limits_from_ui()
        self.db.add_or_update_rule(Rule(exe, download_kb_s=down, upload_kb_s=up, enabled=self.enabled_box.isChecked()))
        self.apply_rules()
        self.refresh_processes()

    def remove_rule(self):
        exe = self._selected_exe()
        if exe and self.db.remove_rule(exe):
            self.apply_rules()
            self.refresh_processes()

    def apply_rules(self):
        self.limiter.apply_rules(self.db.get_rules())
        if self.capture is not None:
            self.capture.limiter = self.limiter
        self.status_bar.showMessage("Rules applied.")

    def toggle_capture(self):
        if self.capture is not None and self.capture.is_running():
            self.capture.stop()
            self._set_capture_ui(False)
            self.status_bar.showMessage("Capture stopped.")
            return
        try:
            self.capture = LinuxPacketCapture(self.limiter).start()
        except Exception as exc:
            QMessageBox.warning(self, "Capture unavailable", str(exc))
            return
        self._set_capture_ui(True)
        self.status_bar.showMessage(f"Capturing (AF_PACKET, monitor-only)… {enforcement_status()}")

    def _update_stats(self):
        if not self.capture:
            return
        snap = self.capture.stats.snapshot()
        if not snap:
            self.stats_label.setText("Capturing… no ruled-app traffic seen yet.")
            return
        lines = []
        for exe, dirs in sorted(snap.items()):
            down = dirs["download"]["bytes"] / 1024
            up = dirs["upload"]["bytes"] / 1024
            lines.append(f"{os.path.basename(exe)} — ↓ {down:.1f} KB ({dirs['download']['packets']} pkt)  ↑ {up:.1f} KB ({dirs['upload']['packets']} pkt)")
        self.stats_label.setText("\n".join(lines[:8]))

    def closeEvent(self, event):  # noqa: N802 (Qt naming)
        if self._quitting:
            if self.capture is not None:
                self.capture.stop()
            super().closeEvent(event)
            return
        if self.tray is not None:
            # Hide to tray: capture/limiting keeps running in background.
            # Tray menu -> "Quit (stop limiting)" exits for real.
            event.ignore()
            self.hide()
            self.tray.showMessage(
                "NetRedirect BandwidthLimiter",
                "Still running in the background (limiting continues). "
                "Right-click the tray icon to quit.",
                QSystemTrayIcon.MessageIcon.Information,
                3000,
            )
            return
        if self.capture is not None and self.capture.is_running():
            answer = QMessageBox.question(
                self, "Stop limiting?",
                "Capture is running in this window. Closing it will stop limiting.\n"
                "Quit anyway? (For background running with the window closed, "
                "use `python3 main.py --serve`.)",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self._quitting = True
            self.capture.stop()
        super().closeEvent(event)


def launch(db=None):
    """Create the QApplication + window and enter the Qt event loop."""
    from PyQt6.QtWidgets import QApplication

    import sys

    app = QApplication.instance() or QApplication(sys.argv)
    window = MainWindow(db=db)
    window.show()
    return app.exec()
