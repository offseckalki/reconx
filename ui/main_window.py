"""
ui/main_window.py — ReconX v2  Main Application Window
Fully responsive layout — fixed all clipping, overflow, and scroll issues.
made by @offseckalki
"""

from __future__ import annotations

import shutil
import time as _time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import (
    Qt, Signal, QTimer, Slot, QUrl,
)
from PySide6.QtGui import (
    QColor, QTextCharFormat, QTextCursor, QDesktopServices,
)
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget,
    QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QCheckBox,
    QTabWidget, QTextEdit,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QFrame, QSplitter,
    QGroupBox, QProgressBar,
    QMessageBox, QSizePolicy, QScrollArea,
)


# ═══════════════════════════════════════════════════════════════════════════════
#  COLOUR PALETTE
# ═══════════════════════════════════════════════════════════════════════════════

C = {
    "bg":      "#0d0f14",
    "bg2":     "#12151c",
    "bg3":     "#1a1e28",
    "bg4":     "#20263a",
    "border":  "#252a36",
    "border2": "#2e3548",
    "accent":  "#00ff9d",
    "accent2": "#00c9ff",
    "accent3": "#ff4d6d",
    "accent4": "#bd93f9",
    "text":    "#e2e8f0",
    "dim":     "#64748b",
    "success": "#22c55e",
    "warning": "#f59e0b",
    "error":   "#ef4444",
    "running": "#00c9ff",
}

LOG_COLOURS = {
    "DEBUG":    C["dim"],
    "INFO":     C["accent"],
    "WARNING":  C["warning"],
    "ERROR":    C["error"],
    "CRITICAL": C["accent3"],
}

# Module metadata — "short" codes are kept to 4 chars max so the badge never
# overflows its fixed 68-px cell.
MODULES_META: dict[str, dict] = {
    "nmap":         {"label": "Nmap Scan",      "short": "NMAP", "colour": C["accent"]},
    "dir":          {"label": "Dir Bruteforce", "short": "DIR",  "colour": C["accent2"]},
    "subdomain":    {"label": "Subdomains",     "short": "SUBD", "colour": C["accent4"]},
    "headers":      {"label": "HTTP Headers",   "short": "HDR",  "colour": C["warning"]},
    "live_host":    {"label": "Live Host",      "short": "LIVE", "colour": C["success"]},
    "http_probe":   {"label": "HTTP Probe",     "short": "PROB", "colour": C["accent2"]},
    "js_collector": {"label": "JS Collector",   "short": "JS",   "colour": C["accent4"]},
    "screenshot":   {"label": "Screenshots",    "short": "SHOT", "colour": C["accent3"]},
}


# ═══════════════════════════════════════════════════════════════════════════════
#  HELPER — thin horizontal rule
# ═══════════════════════════════════════════════════════════════════════════════

def _hr(colour: str = C["border"]) -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setFrameShadow(QFrame.Shadow.Plain)
    line.setFixedHeight(1)
    line.setStyleSheet(f"background:{colour};border:none;")
    return line


# ═══════════════════════════════════════════════════════════════════════════════
#  RECON TABLE
# ═══════════════════════════════════════════════════════════════════════════════

class ReconTable(QTableWidget):

    def __init__(self, columns: list[str], parent=None):
        super().__init__(parent)
        self.setColumnCount(len(columns))
        self.setHorizontalHeaderLabels(columns)

        hh = self.horizontalHeader()
        hh.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hh.setStretchLastSection(True)
        hh.setMinimumSectionSize(56)

        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(24)

        self.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.setAlternatingRowColors(True)
        self.setSortingEnabled(True)
        self.setWordWrap(False)
        self.setShowGrid(True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self._apply_style()

    def _apply_style(self):
        self.setStyleSheet(f"""
            QTableWidget {{
                background-color: {C['bg2']};
                alternate-background-color: {C['bg3']};
                color: {C['text']};
                gridline-color: {C['border']};
                border: none;
                font-family: 'JetBrains Mono','Fira Code','Consolas',monospace;
                font-size: 12px;
                outline: none;
            }}
            QTableWidget::item {{ padding: 2px 8px; }}
            QTableWidget::item:selected {{
                background-color: #1a2a3a;
                color: {C['accent2']};
            }}
            QHeaderView {{ background-color: {C['bg3']}; }}
            QHeaderView::section {{
                background-color: {C['bg3']};
                color: {C['accent']};
                border: none;
                border-right: 1px solid {C['border']};
                border-bottom: 1px solid {C['border2']};
                padding: 6px 10px;
                font-weight: bold;
                font-size: 10px;
                letter-spacing: 1px;
            }}
            QScrollBar:vertical {{
                background: {C['bg3']}; width: 8px; border-radius: 4px; margin: 0;
            }}
            QScrollBar::handle:vertical {{
                background: {C['border2']}; border-radius: 4px; min-height: 24px;
            }}
            QScrollBar::handle:vertical:hover {{ background: {C['accent']}66; }}
            QScrollBar:horizontal {{
                background: {C['bg3']}; height: 8px; border-radius: 4px; margin: 0;
            }}
            QScrollBar::handle:horizontal {{
                background: {C['border2']}; border-radius: 4px; min-width: 24px;
            }}
            QScrollBar::add-line, QScrollBar::sub-line {{ width:0; height:0; }}
        """)

    def populate(self, rows: list[list]) -> None:
        self.setSortingEnabled(False)
        self.setRowCount(0)
        for row_data in rows:
            r = self.rowCount()
            self.insertRow(r)
            for col, val in enumerate(row_data):
                item = QTableWidgetItem(str(val))
                item.setTextAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
                self.setItem(r, col, item)
        self.setSortingEnabled(True)

    def add_row(self, row_data: list, colours: dict[int, str] | None = None) -> None:
        self.setSortingEnabled(False)
        r = self.rowCount()
        self.insertRow(r)
        for col, val in enumerate(row_data):
            item = QTableWidgetItem(str(val))
            item.setTextAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
            if colours and col in colours:
                item.setForeground(QColor(colours[col]))
            self.setItem(r, col, item)
        self.setSortingEnabled(True)


# ═══════════════════════════════════════════════════════════════════════════════
#  STATUS BADGE  — compact fixed-size pill (never overflows)
# ═══════════════════════════════════════════════════════════════════════════════

class StatusBadge(QLabel):
    """
    Fixed 68 x 20 px badge showing a short status.
    Using 4-letter codes keeps it stable regardless of module name length.
    """
    _MAP = {
        "idle":    (C["dim"],     C["bg3"],    "●", "IDLE"),
        "running": (C["running"], "#06161f",   "◎", "RUN "),
        "success": (C["success"], "#061408",   "✔", "DONE"),
        "failed":  (C["error"],   "#1a0606",   "✘", "FAIL"),
        "skipped": (C["dim"],     C["bg3"],    "—", "SKIP"),
    }

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(68, 20)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_status("idle")

    def set_status(self, status: str):
        colour, bg, icon, text = self._MAP.get(status, self._MAP["idle"])
        self.setText(f"{icon} {text}")
        self.setStyleSheet(f"""
            QLabel {{
                color: {colour};
                background: {bg};
                border: 1px solid {colour}88;
                border-radius: 3px;
                font-family: 'Courier New', monospace;
                font-size: 9px;
                font-weight: bold;
                letter-spacing: 1px;
            }}
        """)


# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE ROW  — label + badge + progress bar
# ═══════════════════════════════════════════════════════════════════════════════

class ModuleRow(QWidget):
    """
    Horizontal row: [label 106px fixed] [badge 68px fixed] [bar — stretches]

    Total min width ≈ 106 + 68 + 60 bar + 2×6 spacing = ~246 px.
    Fits comfortably in a 260 px minimum panel.
    """

    def __init__(self, module_id: str, parent=None):
        super().__init__(parent)
        meta   = MODULES_META.get(module_id, {"label": module_id, "short": "???", "colour": C["text"]})
        colour = meta["colour"]
        self._colour = colour

        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setFixedHeight(26)
        self.setStyleSheet("background: transparent;")

        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)

        # Label — fixed width so the badge and bar always have predictable space
        lbl = QLabel(meta["label"])
        lbl.setFixedWidth(106)
        lbl.setAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        lbl.setStyleSheet(f"""
            color: {C['text']};
            font-family: 'Courier New', monospace;
            font-size: 10px;
            background: transparent;
        """)

        self.badge = StatusBadge()

        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.setFixedHeight(5)
        self.bar.setTextVisible(False)
        self.bar.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.bar.setStyleSheet(self._bar_css(colour))

        lay.addWidget(lbl)
        lay.addWidget(self.badge)
        lay.addWidget(self.bar, stretch=1)

    # ── CSS helpers ───────────────────────────────────────────────────────
    def _bar_css(self, colour: str) -> str:
        return f"""
            QProgressBar {{
                background: {C['bg3']};
                border: none;
                border-radius: 2px;
            }}
            QProgressBar::chunk {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                    stop:0 {colour}44, stop:1 {colour});
                border-radius: 2px;
            }}
        """

    def _bar_css_error(self) -> str:
        return f"""
            QProgressBar {{
                background: {C['bg3']};
                border: none;
                border-radius: 2px;
            }}
            QProgressBar::chunk {{
                background: {C['error']}77;
                border-radius: 2px;
            }}
        """

    # ── Public API ────────────────────────────────────────────────────────
    def set_status(self, status: str):
        self.badge.set_status(status)
        if status == "running":
            self.bar.setRange(0, 0)
            self.bar.setStyleSheet(self._bar_css(self._colour))
        elif status == "success":
            self.bar.setRange(0, 100)
            self.bar.setValue(100)
            self.bar.setStyleSheet(self._bar_css(self._colour))
        elif status == "failed":
            self.bar.setRange(0, 100)
            self.bar.setValue(100)
            self.bar.setStyleSheet(self._bar_css_error())
        else:  # idle / skipped
            self.bar.setRange(0, 100)
            self.bar.setValue(0)
            self.bar.setStyleSheet(self._bar_css(self._colour))

    def set_progress(self, pct: int):
        if self.bar.maximum() == 0:
            self.bar.setRange(0, 100)
        self.bar.setValue(min(100, max(0, pct)))


# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN WINDOW
# ═══════════════════════════════════════════════════════════════════════════════

class MainWindow(QMainWindow):

    def __init__(self):
        super().__init__()
        self._scan_start: float | None = None
        self._timer      = QTimer(self)
        self._timer.timeout.connect(self._tick_timer)
        self._active     = False
        self._output_dir = ""
        self._manager    = None
        self._module_rows: dict[str, ModuleRow] = {}

        self._setup_ui()
        self._check_tools()

    # ══════════════════════════════════════════════════════════════════════
    #  WINDOW / ROOT SETUP
    # ══════════════════════════════════════════════════════════════════════

    def _setup_ui(self):
        self.setWindowTitle("ReconX v2  //  made by @offseckalki")
        # Smaller minimum so users can resize freely; splitter handles the rest
        self.setMinimumSize(860, 580)
        self.resize(1420, 880)
        self._apply_global_style()

        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._build_header())

        # ── Main horizontal splitter ───────────────────────────────────────
        self._splitter = QSplitter(Qt.Orientation.Horizontal)
        self._splitter.setHandleWidth(1)
        self._splitter.setChildrenCollapsible(False)
        self._splitter.setStyleSheet(
            f"QSplitter::handle {{ background: {C['border2']}; }}"
        )
        self._splitter.addWidget(self._build_left_panel())
        self._splitter.addWidget(self._build_right_panel())
        self._splitter.setSizes([300, 1120])
        self._splitter.setStretchFactor(0, 0)   # left: fixed preference
        self._splitter.setStretchFactor(1, 1)   # right: takes all extra space
        root.addWidget(self._splitter, stretch=1)

        self._build_statusbar()

    def _apply_global_style(self):
        """Application-wide stylesheet — covers scrollbars and tooltips."""
        QApplication.instance().setStyleSheet(f"""
            * {{ outline: none; }}
            QMainWindow, QWidget {{
                background: {C['bg']};
                color: {C['text']};
                font-family: 'Courier New', monospace;
            }}
            QToolTip {{
                background: {C['bg3']};
                color: {C['accent']};
                border: 1px solid {C['accent']};
                padding: 4px 8px;
                font-size: 11px;
            }}
            QScrollBar:vertical {{
                background: {C['bg3']}; width: 8px;
                border-radius: 4px; margin: 0;
            }}
            QScrollBar::handle:vertical {{
                background: {C['border2']}; border-radius: 4px; min-height: 24px;
            }}
            QScrollBar::handle:vertical:hover {{ background: {C['accent']}44; }}
            QScrollBar:horizontal {{
                background: {C['bg3']}; height: 8px;
                border-radius: 4px; margin: 0;
            }}
            QScrollBar::handle:horizontal {{
                background: {C['border2']}; border-radius: 4px; min-width: 24px;
            }}
            QScrollBar::add-line, QScrollBar::sub-line,
            QScrollBar::add-page, QScrollBar::sub-page {{
                width: 0; height: 0; background: none;
            }}
        """)

    # ══════════════════════════════════════════════════════════════════════
    #  HEADER BANNER
    # ══════════════════════════════════════════════════════════════════════

    def _build_header(self) -> QWidget:
        bar = QWidget()
        bar.setFixedHeight(58)
        bar.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        bar.setStyleSheet(
            f"background: {C['bg2']}; border-bottom: 2px solid {C['accent']};"
        )

        lay = QHBoxLayout(bar)
        lay.setContentsMargins(20, 0, 20, 0)
        lay.setSpacing(0)

        logo = QLabel("◈  RECONX")
        logo.setStyleSheet(f"""
            font-family: 'Courier New', monospace;
            font-size: 19px; font-weight: bold;
            color: {C['accent']}; letter-spacing: 8px;
            background: transparent;
        """)

        sep = QLabel("  //  ")
        sep.setStyleSheet(f"color:{C['border2']}; font-size:16px; background:transparent;")

        tagline = QLabel("Automated Recon Framework  ·  made by @offseckalki")
        tagline.setStyleSheet(f"""
            font-family: 'Courier New', monospace; font-size: 10px;
            color: {C['dim']}; letter-spacing: 1px; background: transparent;
        """)

        self.timer_lbl = QLabel("00:00:00")
        self.timer_lbl.setFixedWidth(90)
        self.timer_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.timer_lbl.setStyleSheet(f"""
            font-family: 'Courier New', monospace; font-size: 14px;
            color: {C['accent2']}; letter-spacing: 4px;
            background: {C['bg3']}; border: 1px solid {C['border2']};
            border-radius: 4px; padding: 2px 4px;
        """)

        badge = QLabel("v2.0  BUG BOUNTY EDITION")
        badge.setStyleSheet(f"""
            background: {C['bg3']}; color: {C['accent4']};
            border: 1px solid {C['accent4']}77; border-radius: 3px;
            padding: 3px 10px; font-family: monospace;
            font-size: 9px; letter-spacing: 1px;
        """)

        lay.addWidget(logo)
        lay.addWidget(sep)
        lay.addWidget(tagline)
        lay.addStretch()
        lay.addWidget(self.timer_lbl)
        lay.addSpacing(14)
        lay.addWidget(badge)
        return bar

    # ══════════════════════════════════════════════════════════════════════
    #  LEFT PANEL  — scrollable content + pinned action buttons
    # ══════════════════════════════════════════════════════════════════════

    def _build_left_panel(self) -> QWidget:
        """
        Structure
        ─────────
        container  (QWidget, min 255px, max 390px)
          └── outer_lay  (QVBoxLayout, no margins)
                ├── QScrollArea  [stretch=1]
                │     └── inner  (groups: target / modules / tools / progress)
                ├── _hr divider
                └── btn_area  (start / stop / report — always visible)
        """
        container = QWidget()
        container.setMinimumWidth(255)
        container.setMaximumWidth(390)
        container.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)
        container.setStyleSheet(
            f"background: {C['bg2']}; border-right: 1px solid {C['border2']};"
        )

        outer_lay = QVBoxLayout(container)
        outer_lay.setContentsMargins(0, 0, 0, 0)
        outer_lay.setSpacing(0)

        # ── Scroll area (houses all group boxes) ───────────────────────────
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        scroll.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        scroll.setStyleSheet("""
            QScrollArea         { border: none; background: transparent; }
            QScrollArea > QWidget > QWidget { background: transparent; }
        """)

        inner = QWidget()
        # Maximum instead of Preferred makes the inner widget shrink to its
        # natural height, which lets the scroll area handle overflow correctly.
        inner.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        inner.setStyleSheet("background: transparent;")

        inner_lay = QVBoxLayout(inner)
        inner_lay.setContentsMargins(10, 12, 10, 8)
        inner_lay.setSpacing(8)

        inner_lay.addWidget(self._build_target_group())
        inner_lay.addWidget(self._build_modules_group())
        inner_lay.addWidget(self._build_tools_group())
        inner_lay.addWidget(self._build_progress_group())
        inner_lay.addSpacing(6)   # breathing room at the bottom of the scroll

        scroll.setWidget(inner)
        outer_lay.addWidget(scroll, stretch=1)

        # ── Divider ────────────────────────────────────────────────────────
        outer_lay.addWidget(_hr(C["border2"]))

        # ── Pinned action buttons (never scroll away) ──────────────────────
        btn_area = QWidget()
        btn_area.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_area.setStyleSheet(f"background: {C['bg2']};")

        btn_lay = QVBoxLayout(btn_area)
        btn_lay.setContentsMargins(10, 10, 10, 12)
        btn_lay.setSpacing(6)

        self.scan_btn = self._btn(
            "⚡  START SCAN",
            fg=C["bg"], bg=C["accent"],
            hover="#00e08a", pressed="#009e60",
            height=44, bold=True, fs=13,
        )
        self.scan_btn.clicked.connect(self._start_scan)

        self.stop_btn = self._btn(
            "■  STOP SCAN",
            fg=C["error"], bg="transparent",
            border=C["error"], hover="#1a0606",
            height=30, fs=10,
        )
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop_scan)

        self.report_btn = self._btn(
            "📄  OPEN REPORT",
            fg=C["accent2"], bg="transparent",
            border=C["accent2"], hover="#061620",
            height=30, fs=10,
        )
        self.report_btn.setEnabled(False)
        self.report_btn.clicked.connect(self._open_report)

        btn_lay.addWidget(self.scan_btn)
        btn_lay.addWidget(self.stop_btn)
        btn_lay.addWidget(self.report_btn)
        outer_lay.addWidget(btn_area)

        return container

    # ── Shared GroupBox factory ────────────────────────────────────────────
    def _grp(self, title: str) -> QGroupBox:
        g = QGroupBox(title)
        g.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        g.setStyleSheet(f"""
            QGroupBox {{
                color: {C['accent2']};
                border: 1px solid {C['border']};
                border-radius: 6px;
                margin-top: 10px;
                padding-top: 8px;
                font-family: 'Courier New', monospace;
                font-size: 9px; font-weight: bold; letter-spacing: 3px;
                background: {C['bg3']};
            }}
            QGroupBox::title {{
                subcontrol-origin: margin;
                subcontrol-position: top left;
                padding: 0 6px; left: 10px;
                background: {C['bg3']};
            }}
        """)
        lay = QVBoxLayout(g)
        lay.setContentsMargins(8, 6, 8, 8)
        lay.setSpacing(5)
        return g

    # ── TARGET group ───────────────────────────────────────────────────────
    def _build_target_group(self) -> QGroupBox:
        g = self._grp("TARGET")

        hint = QLabel("Domain or IP address")
        hint.setWordWrap(True)
        hint.setStyleSheet(
            f"color:{C['dim']}; font-size:10px; letter-spacing:1px;"
            f"background:transparent;"
        )

        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("example.com  /  192.168.1.1")
        self.target_input.setMinimumHeight(36)
        self.target_input.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed
        )
        self.target_input.setStyleSheet(f"""
            QLineEdit {{
                background: {C['bg']};
                color: {C['accent']};
                border: 1px solid {C['border2']};
                border-radius: 4px;
                padding: 0 10px;
                font-family: 'Courier New', monospace;
                font-size: 13px;
            }}
            QLineEdit:focus {{ border-color: {C['accent']}; background: {C['bg2']}; }}
        """)
        self.target_input.returnPressed.connect(self._start_scan)

        g.layout().addWidget(hint)
        g.layout().addWidget(self.target_input)
        return g

    # ── MODULES group ──────────────────────────────────────────────────────
    def _build_modules_group(self) -> QGroupBox:
        g = self._grp("MODULES")
        self.cb: dict[str, QCheckBox] = {}

        checks = [
            ("nmap",         "Nmap Port Scan",       True,  "nmap -sC -sV -O --open"),
            ("dir",          "Directory Bruteforce", True,  "gobuster dir -u -w -q --no-error"),
            ("subdomain",    "Subdomain Enum",       True,  "subfinder -d -silent"),
            ("headers",      "HTTP Headers",         True,  "Checks OWASP security headers"),
            ("http_probe",   "HTTP Probe",           True,  "Status / title / tech detection"),
            ("js_collector", "JS File Collector",    False, "Extract JS URLs from live pages"),
            ("screenshot",   "Screenshots",          False, "playwright or wkhtmltoimage"),
        ]

        for key, label, default, tip in checks:
            cb = QCheckBox(label)
            cb.setChecked(default)
            cb.setToolTip(tip)
            cb.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            cb.setStyleSheet(f"""
                QCheckBox {{
                    color: {C['text']};
                    font-family: 'Courier New', monospace;
                    font-size: 11px;
                    spacing: 8px;
                    background: transparent;
                    padding: 1px 0;
                }}
                QCheckBox::indicator {{
                    width: 13px; height: 13px;
                    border: 1px solid {C['accent']}77;
                    border-radius: 2px;
                    background: {C['bg']};
                }}
                QCheckBox::indicator:checked {{
                    background: {C['accent']};
                    border-color: {C['accent']};
                }}
                QCheckBox:hover           {{ color: {C['accent']}; }}
                QCheckBox:hover::indicator {{ border-color: {C['accent']}; }}
            """)
            self.cb[key] = cb
            g.layout().addWidget(cb)

        return g

    # ── TOOL STATUS group ──────────────────────────────────────────────────
    def _build_tools_group(self) -> QGroupBox:
        g = self._grp("TOOL STATUS")
        self._tool_lbl: dict[str, QLabel] = {}

        for tool in ["nmap", "gobuster", "subfinder"]:
            row_w = QWidget()
            row_w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            row_w.setStyleSheet("background: transparent;")

            row_lay = QHBoxLayout(row_w)
            row_lay.setContentsMargins(0, 0, 0, 0)
            row_lay.setSpacing(4)

            name_lbl = QLabel(tool)
            name_lbl.setStyleSheet(
                f"color:{C['text']}; font-family:monospace; font-size:11px;"
                f"background:transparent;"
            )
            status_lbl = QLabel("···")
            status_lbl.setAlignment(
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
            )
            status_lbl.setStyleSheet(
                f"color:{C['dim']}; font-family:monospace; font-size:11px;"
                f"background:transparent;"
            )

            row_lay.addWidget(name_lbl)
            row_lay.addStretch()
            row_lay.addWidget(status_lbl)

            g.layout().addWidget(row_w)
            self._tool_lbl[tool] = status_lbl

        return g

    # ── PROGRESS group ─────────────────────────────────────────────────────
    def _build_progress_group(self) -> QGroupBox:
        g = self._grp("PROGRESS")
        for mod_id in MODULES_META:
            mr = ModuleRow(mod_id)
            g.layout().addWidget(mr)
            self._module_rows[mod_id] = mr
        return g

    # ── Button factory ─────────────────────────────────────────────────────
    @staticmethod
    def _btn(
        text: str, *, fg: str, bg: str,
        border: str = "transparent",
        hover: str = "", pressed: str = "",
        height: int = 34, bold: bool = False, fs: int = 11,
    ) -> QPushButton:
        btn = QPushButton(text)
        btn.setMinimumHeight(height)
        btn.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)

        hover_r   = f"QPushButton:hover    {{ background:{hover}; }}"   if hover   else ""
        pressed_r = f"QPushButton:pressed  {{ background:{pressed}; }}" if pressed else ""
        weight    = "bold" if bold else "normal"

        btn.setStyleSheet(f"""
            QPushButton {{
                background: {bg}; color: {fg};
                border: 1px solid {border}; border-radius: 5px;
                font-family: 'Courier New', monospace;
                font-size: {fs}px; font-weight: {weight}; letter-spacing: 2px;
                padding: 0 8px;
            }}
            {hover_r}
            {pressed_r}
            QPushButton:disabled {{
                background: transparent; color: {C['dim']};
                border-color: {C['border']};
            }}
        """)
        return btn

    # ══════════════════════════════════════════════════════════════════════
    #  RIGHT PANEL  — console + tabbed results
    # ══════════════════════════════════════════════════════════════════════

    def _build_right_panel(self) -> QWidget:
        panel = QWidget()
        panel.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        panel.setStyleSheet(f"background:{C['bg']};")

        lay = QVBoxLayout(panel)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        vs = QSplitter(Qt.Orientation.Vertical)
        vs.setHandleWidth(1)
        vs.setChildrenCollapsible(False)
        vs.setStyleSheet(f"QSplitter::handle{{ background:{C['border2']}; }}")
        vs.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        vs.addWidget(self._build_console())
        vs.addWidget(self._build_result_tabs())
        vs.setSizes([240, 520])
        vs.setStretchFactor(0, 0)
        vs.setStretchFactor(1, 1)

        lay.addWidget(vs)
        return panel

    # ── Console ────────────────────────────────────────────────────────────
    def _build_console(self) -> QWidget:
        w = QWidget()
        w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        w.setStyleSheet(f"background:{C['bg']};")

        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        # Title bar
        tb = QWidget()
        tb.setFixedHeight(30)
        tb.setStyleSheet(
            f"background:{C['bg3']}; border-bottom:1px solid {C['border']};"
        )
        tb_lay = QHBoxLayout(tb)
        tb_lay.setContentsMargins(14, 0, 10, 0)

        title = QLabel("◈  LIVE OUTPUT")
        title.setStyleSheet(f"""
            color:{C['accent']}; font-family:monospace;
            font-size:10px; font-weight:bold; letter-spacing:3px;
            background:transparent;
        """)

        clr = QPushButton("CLEAR")
        clr.setFixedSize(50, 18)
        clr.setCursor(Qt.CursorShape.PointingHandCursor)
        clr.setStyleSheet(f"""
            QPushButton {{
                background:transparent; color:{C['dim']};
                border:1px solid {C['border']}; border-radius:2px;
                font-family:monospace; font-size:8px; letter-spacing:1px;
            }}
            QPushButton:hover {{ color:{C['accent']}; border-color:{C['accent']}; }}
        """)
        clr.clicked.connect(lambda: self.console.clear())

        tb_lay.addWidget(title)
        tb_lay.addStretch()
        tb_lay.addWidget(clr)
        lay.addWidget(tb)

        self.console = QTextEdit()
        self.console.setReadOnly(True)
        self.console.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.console.setStyleSheet(f"""
            QTextEdit {{
                background:{C['bg']}; color:{C['text']}; border:none;
                font-family:'JetBrains Mono','Fira Code','Courier New',monospace;
                font-size:12px; padding:8px 12px;
                selection-background-color:{C['bg4']};
            }}
        """)
        lay.addWidget(self.console)
        return w

    # ── Result tabs ────────────────────────────────────────────────────────
    def _build_result_tabs(self) -> QWidget:
        w = QWidget()
        w.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        w.setStyleSheet(f"background:{C['bg2']};")

        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        self.tabs = QTabWidget()
        self.tabs.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.tabs.setDocumentMode(True)
        self.tabs.setStyleSheet(f"""
            QTabWidget::pane {{
                background:{C['bg2']}; border:none;
                border-top:1px solid {C['border']};
            }}
            QTabBar {{ background:{C['bg3']}; }}
            QTabBar::tab {{
                background:{C['bg3']}; color:{C['dim']};
                border:none; border-right:1px solid {C['border']};
                padding:7px 12px;
                font-family:'Courier New',monospace;
                font-size:9px; font-weight:bold; letter-spacing:1px;
                min-width:68px;
            }}
            QTabBar::tab:selected {{
                background:{C['bg2']}; color:{C['accent']};
                border-bottom:2px solid {C['accent']};
            }}
            QTabBar::tab:hover:!selected {{ color:{C['text']}; background:{C['bg4']}; }}
        """)

        tab_defs = [
            ("PORTS",        "t_ports",       ["Port","Protocol","State","Service","Product","Version"]),
            ("DIRECTORIES",  "t_dirs",        ["Path","Status","Size","Redirect"]),
            ("SUBDOMAINS",   "t_subs",        ["Subdomain"]),
            ("LIVE HOSTS",   "t_live",        ["Host","IP","Status","Method","Latency"]),
            ("HTTP PROBE",   "t_probe",       ["URL","Status","Title","Server","Tech","Latency"]),
            ("HTTP HEADERS", "t_headers",     ["Header","Present","Risk","Value"]),
            ("JS FILES",     "t_js",          ["JS File URL"]),
            ("SCREENSHOTS",  "t_screenshots", ["Saved Path"]),
        ]

        for tab_name, attr, cols in tab_defs:
            tbl = ReconTable(cols)
            setattr(self, attr, tbl)
            self.tabs.addTab(tbl, tab_name)

        lay.addWidget(self.tabs)
        return w

    # ── Status bar ─────────────────────────────────────────────────────────
    def _build_statusbar(self):
        sb = self.statusBar()
        sb.setFixedHeight(24)
        sb.setStyleSheet(f"""
            QStatusBar {{
                background:{C['bg3']}; color:{C['dim']};
                border-top:1px solid {C['border']};
                font-family:monospace; font-size:10px; padding:0 10px;
            }}
        """)
        self._sb_lbl = QLabel("Ready  //  Enter target and select modules.")
        self._sb_lbl.setStyleSheet("background:transparent;")
        sb.addWidget(self._sb_lbl)

        right = QLabel("@offseckalki")
        right.setStyleSheet(
            f"color:{C['accent']}; font-family:monospace; font-size:10px;"
            f"background:transparent;"
        )
        sb.addPermanentWidget(right)

    # ══════════════════════════════════════════════════════════════════════
    #  TOOL CHECK
    # ══════════════════════════════════════════════════════════════════════

    def _check_tools(self):
        for tool in ["nmap", "gobuster", "subfinder"]:
            lbl = self._tool_lbl[tool]
            if shutil.which(tool):
                lbl.setText("● FOUND")
                lbl.setStyleSheet(
                    f"color:{C['success']}; font-family:monospace; font-size:10px;"
                    f"background:transparent;"
                )
            else:
                lbl.setText("✘ MISSING")
                lbl.setStyleSheet(
                    f"color:{C['error']}; font-family:monospace; font-size:10px;"
                    f"background:transparent;"
                )

    # ══════════════════════════════════════════════════════════════════════
    #  SCAN LIFECYCLE
    # ══════════════════════════════════════════════════════════════════════

    def _start_scan(self):
        target = self.target_input.text().strip()
        if not target:
            self._alert("No target", "Enter a domain or IP address.")
            return

        selected = {k: cb.isChecked() for k, cb in self.cb.items()}
        if not any(selected.values()):
            self._alert("No modules", "Select at least one module.")
            return

        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in target)
        outd = str(Path("output") / safe / ts)
        Path(outd).mkdir(parents=True, exist_ok=True)
        self._output_dir = outd
        selected["live_host"] = True

        self._reset_ui(target, ts)

        from core.scan_manager import ScanManager, ManagerSignals
        sigs = ManagerSignals()
        sigs.log.connect(self._on_log)
        sigs.module_state.connect(self._on_module_state)
        sigs.result.connect(self._on_result)
        sigs.all_done.connect(self._on_all_done)
        sigs.progress.connect(self._on_progress)

        self._manager = ScanManager(
            target=target, output_dir=outd,
            modules=selected, signals=sigs,
        )
        self._manager.start()
        self._scan_start = _time.monotonic()
        self._timer.start(1000)
        self._active = True

    def _stop_scan(self):
        if self._manager:
            self._manager.stop()
        self._timer.stop()
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self._sb_lbl.setText("Scan stopped by user.")
        self._on_log("WARNING", "⚠  Scan aborted by user.")

    def _reset_ui(self, target: str, ts: str):
        tab_labels = [
            "PORTS","DIRECTORIES","SUBDOMAINS","LIVE HOSTS",
            "HTTP PROBE","HTTP HEADERS","JS FILES","SCREENSHOTS",
        ]
        for i, lbl in enumerate(tab_labels):
            self.tabs.setTabText(i, lbl)
        for tbl in [
            self.t_ports, self.t_dirs, self.t_subs, self.t_live,
            self.t_probe, self.t_headers, self.t_js, self.t_screenshots,
        ]:
            tbl.setRowCount(0)
        for mr in self._module_rows.values():
            mr.set_status("idle")
        self.console.clear()
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.report_btn.setEnabled(False)
        self.timer_lbl.setText("00:00:00")
        self._sb_lbl.setText(f"Scanning: {target}  //  {ts}")
        self._on_log("INFO", "─" * 58)
        self._on_log("INFO", f"  ReconX v2  ◈  Target: {target}")
        self._on_log("INFO", f"  Output:  {self._output_dir}")
        self._on_log("INFO", "─" * 58)

    # ══════════════════════════════════════════════════════════════════════
    #  SIGNAL HANDLERS
    # ══════════════════════════════════════════════════════════════════════

    @Slot(str, str)
    def _on_log(self, level: str, message: str):
        colour = LOG_COLOURS.get(level, C["text"])
        cur    = self.console.textCursor()
        cur.movePosition(QTextCursor.MoveOperation.End)
        fmt = QTextCharFormat()
        fmt.setForeground(QColor(colour))
        cur.setCharFormat(fmt)
        cur.insertText(message + "\n")
        self.console.setTextCursor(cur)
        self.console.ensureCursorVisible()

    @Slot(str, str)
    def _on_module_state(self, module: str, state: str):
        mr = self._module_rows.get(module)
        if mr:
            mr.set_status(state)

    @Slot(str, int)
    def _on_progress(self, module: str, pct: int):
        mr = self._module_rows.get(module)
        if mr:
            mr.set_progress(pct)

    @Slot(str, list)
    def _on_result(self, module: str, data: list):
        dispatch = {
            "nmap":         self._fill_ports,
            "dir":          self._fill_dirs,
            "subdomain":    self._fill_subs,
            "live_host":    self._fill_live,
            "http_probe":   self._fill_probe,
            "headers":      self._fill_headers,
            "js_collector": self._fill_js,
            "screenshot":   self._fill_screenshots,
        }
        fn = dispatch.get(module)
        if fn:
            fn(data)

    @Slot()
    def _on_all_done(self):
        self._timer.stop()
        self._active = False
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.report_btn.setEnabled(True)
        self._on_log("INFO", "─" * 58)
        self._on_log("INFO", "  ✔  All modules complete.")
        self._on_log("INFO", "─" * 58)
        self._sb_lbl.setText("✔  Scan complete  //  Report ready.")

    # ══════════════════════════════════════════════════════════════════════
    #  TABLE FILLERS
    # ══════════════════════════════════════════════════════════════════════

    def _fill_ports(self, data: list):
        rows = [
            [p["port"], p["protocol"], p.get("state",""),
             p.get("service",""), p.get("product",""), p.get("version","")]
            for p in data
        ]
        self.t_ports.populate(rows)
        for r in range(self.t_ports.rowCount()):
            item = self.t_ports.item(r, 0)
            if item:
                item.setForeground(QColor(C["accent"]))
        self.tabs.setTabText(0, f"PORTS ({len(data)})")

    def _fill_dirs(self, data: list):
        self.t_dirs.setRowCount(0)
        for d in data:
            code = d.get("status", 0)
            col  = (C["success"] if 200 <= code < 300 else
                    C["warning"] if 300 <= code < 400 else
                    C["error"]   if code >= 400 else C["text"])
            self.t_dirs.add_row(
                [d["path"], str(code), d.get("size","—"), d.get("redirect","")],
                colours={1: col},
            )
        self.tabs.setTabText(1, f"DIRECTORIES ({len(data)})")

    def _fill_subs(self, data: list):
        self.t_subs.populate([[s] for s in data])
        self.tabs.setTabText(2, f"SUBDOMAINS ({len(data)})")

    def _fill_live(self, data: list):
        rows = [
            [h.get("host",""), h.get("ip",""), h.get("status",""),
             h.get("method",""), h.get("latency","")]
            for h in data
        ]
        self.t_live.populate(rows)
        for r in range(self.t_live.rowCount()):
            item = self.t_live.item(r, 2)
            if item:
                col = C["success"] if item.text() == "ALIVE" else C["error"]
                item.setForeground(QColor(col))
        self.tabs.setTabText(3, f"LIVE HOSTS ({len(data)})")

    def _fill_probe(self, data: list):
        self.t_probe.setRowCount(0)
        for p in data:
            code = p.get("status", 0)
            col  = (C["success"] if 200 <= code < 300 else
                    C["warning"] if 300 <= code < 400 else
                    C["error"]   if code >= 400 else C["text"])
            self.t_probe.add_row(
                [p.get("url",""), str(code), p.get("title",""),
                 p.get("server",""), p.get("tech",""), p.get("latency","")],
                colours={1: col},
            )
        self.tabs.setTabText(4, f"HTTP PROBE ({len(data)})")

    def _fill_headers(self, data: list):
        self.t_headers.setRowCount(0)
        for h in data:
            risk  = h.get("risk","")
            col   = (C["success"] if risk == "OK" else
                     C["warning"] if risk == "MEDIUM" else C["error"])
            pres  = h.get("present","")
            pcol  = C["success"] if "Yes" in pres else C["error"]
            self.t_headers.add_row(
                [h["header"], pres, risk, h.get("value","—")],
                colours={1: pcol, 2: col},
            )
        self.tabs.setTabText(5, f"HTTP HEADERS ({len(data)})")

    def _fill_js(self, data: list):
        self.t_js.populate([[js] for js in data])
        self.tabs.setTabText(6, f"JS FILES ({len(data)})")

    def _fill_screenshots(self, data: list):
        self.t_screenshots.populate([[p] for p in data])
        self.tabs.setTabText(7, f"SCREENSHOTS ({len(data)})")

    # ══════════════════════════════════════════════════════════════════════
    #  TIMER / REPORT / ALERT
    # ══════════════════════════════════════════════════════════════════════

    def _tick_timer(self):
        if self._scan_start is None:
            return
        elapsed = int(_time.monotonic() - self._scan_start)
        h, rem  = divmod(elapsed, 3600)
        m, s    = divmod(rem, 60)
        self.timer_lbl.setText(f"{h:02d}:{m:02d}:{s:02d}")

    def _open_report(self):
        rpt = Path(self._output_dir) / "report.html"
        if rpt.exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(rpt)))
        else:
            self._alert("Report not found", str(rpt))

    def _alert(self, title: str, msg: str):
        dlg = QMessageBox(self)
        dlg.setWindowTitle(title)
        dlg.setText(msg)
        dlg.setIcon(QMessageBox.Icon.Warning)
        dlg.setStyleSheet(f"""
            QMessageBox {{ background:{C['bg2']}; color:{C['text']}; font-family:monospace; }}
            QLabel       {{ color:{C['text']}; background:transparent; }}
            QPushButton  {{
                background:{C['bg3']}; color:{C['accent']};
                border:1px solid {C['accent']}; border-radius:4px;
                padding:5px 16px; font-family:monospace; font-size:11px;
                min-width:56px;
            }}
            QPushButton:hover {{ background:{C['bg4']}; }}
        """)
        dlg.exec()
