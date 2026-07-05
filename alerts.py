"""
Modul logging & alert formatter terpusat.
Semua modul monitor pakai ini — output ke console, log file,
dashboard web, notifier (Telegram/Discord), dan exporter (JSON/CSV).
"""

import logging
from datetime import datetime

import config


def setup_logger():
    logger = logging.getLogger("security_monitor")
    logger.setLevel(logging.INFO)
    if logger.handlers:
        return logger
    formatter = logging.Formatter("%(asctime)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    file_handler = logging.FileHandler(config.LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(formatter)
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


logger = setup_logger()

# Import opsional — jangan crash kalau flask belum install
try:
    from dashboard import push_alert as _push_dashboard
    _dashboard_available = True
except Exception:
    _dashboard_available = False

try:
    from notifier import notify as _notify
    _notifier_available = True
except Exception:
    _notifier_available = False

try:
    from exporter import export as _export
    _exporter_available = True
except Exception:
    _exporter_available = False


def alert(category: str, title: str, details: dict):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")

    # ── Console output ────────────────────────────────────────────
    lines = ["", "[ALERT]", f"{category} - {title}"]
    for key, value in details.items():
        lines.append(f"{key}: {value}")
    lines.append(f"Time: {timestamp}")
    lines.append("-" * 40)
    print("\n".join(lines))

    # ── File log ──────────────────────────────────────────────────
    logger.info(
        f"ALERT | {category} | {title} | "
        + " | ".join(f"{k}={v}" for k, v in details.items())
    )

    # ── Dashboard ─────────────────────────────────────────────────
    if _dashboard_available and getattr(config, "DASHBOARD_ENABLED", False):
        try:
            _push_dashboard(category, title, details, timestamp)
        except Exception:
            pass

    # ── Notifier (Telegram/Discord) ───────────────────────────────
    notify_cats = getattr(config, "NOTIFY_CATEGORIES", set())
    if _notifier_available and (not notify_cats or category in notify_cats):
        try:
            _notify(category, title, details)
        except Exception:
            pass

    # ── Exporter (JSON/CSV) ───────────────────────────────────────
    if _exporter_available:
        try:
            _export(category, title, details)
        except Exception:
            pass


def info(message: str):
    logger.info(message)
