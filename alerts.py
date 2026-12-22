"""
Alert Formatter & Dispatcher
Output: Console, Log, Dashboard, Telegram, Email, Export JSON/CSV
"""

import logging
from datetime import datetime

import settings as config
from enricher import enrich, SEVERITY_LABEL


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
    from email_notifier import send_email as _send_email
    _email_available = True
except Exception:
    _email_available = False

try:
    from exporter import export as _export
    _exporter_available = True
except Exception:
    _exporter_available = False


def alert(category: str, title: str, details: dict):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    enrichment = enrich(category, title)

    sep = "=" * 50
    lines = ["", sep, "[ALERT]"]

    if enrichment:
        sev_label = SEVERITY_LABEL.get(enrichment["severity"], "[ UNKNOWN ]")
        lines.append(f"Severity  : {sev_label}")
        lines.append(f"MITRE     : {enrichment['mitre']}")

    lines.append(f"Category  : {category}")
    lines.append(f"Title     : {title}")
    lines.append(f"Time      : {timestamp}")
    lines.append("")

    if enrichment:
        lines.append("Reason:")
        lines.append(f"  {enrichment['reason']}")
        lines.append("")

    lines.append("Evidence:")
    for key, value in details.items():
        lines.append(f"  - {key:<20}: {value}")

    if enrichment:
        lines.append("")
        lines.append("Recommended Investigation:")
        for i, step in enumerate(enrichment["investigation"], 1):
            lines.append(f"  {i}. {step}")

    lines.append(sep)
    print("\n".join(lines))

    severity_str = enrichment["severity"] if enrichment else "Info"
    mitre_str = enrichment["mitre"] if enrichment else "-"
    logger.info(
        f"ALERT | {severity_str} | {category} | {title} | MITRE={mitre_str} | "
        + " | ".join(f"{k}={v}" for k, v in details.items())
    )

    if _dashboard_available and getattr(config, "DASHBOARD_ENABLED", False):
        try:
            enriched_details = dict(details)
            if enrichment:
                enriched_details["__severity"] = enrichment["severity"]
                enriched_details["__mitre"] = enrichment["mitre"]
            _push_dashboard(category, title, enriched_details, timestamp)
        except Exception:
            pass

    notify_cats = getattr(config, "NOTIFY_CATEGORIES", set())
    if _notifier_available and (not notify_cats or category in notify_cats):
        try:
            notif_details = dict(details)
            if enrichment:
                notif_details["Severity"] = enrichment["severity"]
                notif_details["MITRE"] = enrichment["mitre"]
                reason = enrichment["reason"]
                notif_details["Reason"] = reason[:120] + "..." if len(reason) > 120 else reason
            _notify(category, title, notif_details)
        except Exception:
            pass

    email_cats = getattr(config, "EMAIL_CATEGORIES", set())
    if _email_available and (not email_cats or category in email_cats):
        try:
            _send_email(category, title, details, enrichment)
        except Exception:
            pass

    if _exporter_available:
        try:
            export_details = dict(details)
            if enrichment:
                export_details["severity"] = enrichment["severity"]
                export_details["mitre"] = enrichment["mitre"]
            _export(category, title, export_details)
        except Exception:
            pass


def info(message: str):
    logger.info(message)
