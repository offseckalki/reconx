"""
main.py — ReconX v2 Entry Point
Automated Reconnaissance Framework — Bug Bounty Edition
made by @offseckalki

Usage:
    python main.py

Requirements:
    pip install -r requirements.txt
    External tools: nmap, gobuster, subfinder (on PATH)
"""

from __future__ import annotations

import sys
import os

# ── Ensure project root is on sys.path ───────────────────────────────────────
ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# ── Suppress noisy Qt / urllib3 logs ─────────────────────────────────────────
os.environ.setdefault("QT_LOGGING_RULES", "*.debug=false;qt.qpa.*=false")
os.environ.setdefault("PYTHONWARNINGS", "ignore")

# ── Ensure output directory exists ───────────────────────────────────────────
os.makedirs(os.path.join(ROOT, "output"), exist_ok=True)

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QFontDatabase

from ui.main_window import MainWindow


def main() -> int:
    # HiDPI
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )

    app = QApplication(sys.argv)
    app.setApplicationName("ReconX")
    app.setApplicationVersion("2.0.0")
    app.setOrganizationName("@offseckalki")

    # Monospace base font
    font = QFont("Courier New", 10)
    font.setStyleHint(QFont.StyleHint.Monospace)
    app.setFont(font)

    win = MainWindow()
    win.show()

    # Print startup banner to terminal
    print("\n" + "═" * 60)
    print("  ◈  RECONX v2  //  Automated Reconnaissance Framework")
    print("  made by @offseckalki")
    print("  Bug Bounty Edition — For Authorized Testing Only")
    print("═" * 60 + "\n")

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
