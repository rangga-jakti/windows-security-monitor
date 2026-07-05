"""
Exporter
Simpan setiap alert ke:
- JSON  : format per-line (NDJSON) — mudah di-ingest ke Elasticsearch/Splunk
- CSV   : format spreadsheet — mudah dibuka di Excel atau diimport ke SIEM

Format JSON per baris (NDJSON):
{"timestamp": "...", "category": "...", "title": "...", "details": {...}}

Format CSV:
timestamp,category,title,key1,key2,...
"""

import csv
import json
import os
import threading
from datetime import datetime

import config

_lock = threading.Lock()


def _ensure_csv_header(filepath, fieldnames):
    """Tulis header CSV kalau file belum ada atau kosong."""
    if not os.path.exists(filepath) or os.path.getsize(filepath) == 0:
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()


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
        # ── JSON (NDJSON, satu record per baris) ──────────────────────────
        if config.EXPORT_JSON_ENABLED:
            try:
                with open(config.EXPORT_JSON_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps(record, ensure_ascii=False) + "\n")
            except Exception as e:
                print(f"[Exporter] JSON error: {e}")

        # ── CSV ───────────────────────────────────────────────────────────
        if config.EXPORT_CSV_ENABLED:
            try:
                # flatten details jadi kolom CSV
                flat = {
                    "timestamp": timestamp,
                    "category": category,
                    "title": title,
                }
                flat.update({k: str(v) for k, v in details.items()})

                file_exists = os.path.exists(config.EXPORT_CSV_FILE)
                with open(config.EXPORT_CSV_FILE, "a", newline="", encoding="utf-8") as f:
                    writer = csv.DictWriter(
                        f,
                        fieldnames=flat.keys(),
                        extrasaction="ignore",
                    )
                    if not file_exists or os.path.getsize(config.EXPORT_CSV_FILE) == 0:
                        writer.writeheader()
                    writer.writerow(flat)
            except Exception as e:
                print(f"[Exporter] CSV error: {e}")
