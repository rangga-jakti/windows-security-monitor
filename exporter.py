"""
Exporter
Simpan setiap alert ke:
- JSON: format per-line (NDJSON), mudah di-ingest ke Elasticsearch/Splunk
- CSV: format spreadsheet, mudah dibuka di Excel atau diimport ke SIEM

Format JSON per baris (NDJSON):
{"timestamp": "...", "category": "...", "title": "...", "details": {...}}

Format CSV memakai kolom tetap supaya baris tidak bergeser ketika
detail tiap alert berbeda-beda:
timestamp,category,title,severity,mitre,details
Kolom details berisi pasangan key=value yang dipisah "; ".
"""

import csv
import json
import os
import threading
from datetime import datetime

import settings as config

_lock = threading.Lock()

CSV_FIELDNAMES = ["timestamp", "category", "title", "severity", "mitre", "details"]


def _csv_row(timestamp, category, title, details):
    details = dict(details)
    severity = details.pop("severity", "")
    mitre = details.pop("mitre", "")
    evidence = "; ".join(f"{key}={value}" for key, value in details.items())
    return {
        "timestamp": timestamp,
        "category": category,
        "title": title,
        "severity": severity,
        "mitre": mitre,
        "details": evidence,
    }


def export(category, title, details):
    """Simpan alert ke JSON dan CSV."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    record = {
        "timestamp": timestamp,
        "category": category,
        "title": title,
        "details": details,
    }

    with _lock:
        if config.EXPORT_JSON_ENABLED:
            try:
                with open(config.EXPORT_JSON_FILE, "a", encoding="utf-8") as f:
                    # default=str so a Path or other odd value in the
                    # evidence cannot lose the whole record.
                    f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            except Exception as e:
                print(f"[Exporter] JSON error: {e}")

        if config.EXPORT_CSV_ENABLED:
            try:
                needs_header = (
                    not os.path.exists(config.EXPORT_CSV_FILE)
                    or os.path.getsize(config.EXPORT_CSV_FILE) == 0
                )
                with open(config.EXPORT_CSV_FILE, "a", newline="", encoding="utf-8") as f:
                    writer = csv.DictWriter(f, fieldnames=CSV_FIELDNAMES)
                    if needs_header:
                        writer.writeheader()
                    writer.writerow(_csv_row(timestamp, category, title, details))
            except Exception as e:
                print(f"[Exporter] CSV error: {e}")
