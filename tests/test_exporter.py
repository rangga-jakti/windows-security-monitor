import csv
import json
from pathlib import Path

import exporter
import settings


def _point_exports_at(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "EXPORT_JSON_ENABLED", True)
    monkeypatch.setattr(settings, "EXPORT_CSV_ENABLED", True)
    monkeypatch.setattr(settings, "EXPORT_JSON_FILE", str(tmp_path / "alerts.json"))
    monkeypatch.setattr(settings, "EXPORT_CSV_FILE", str(tmp_path / "alerts.csv"))


def test_json_export_is_one_record_per_line(monkeypatch, tmp_path):
    _point_exports_at(monkeypatch, tmp_path)
    exporter.export("Login", "Failed Login Attempt",
                    {"Username": "admin", "severity": "Medium", "mitre": "T1110"})
    exporter.export("USB", "Removable Drive Connected", {"Drive": "E:\\"})

    lines = (tmp_path / "alerts.json").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["category"] == "Login"
    assert first["details"]["Username"] == "admin"
    assert json.loads(lines[1])["details"]["Drive"] == "E:\\"


def test_csv_columns_stay_aligned_when_details_differ(monkeypatch, tmp_path):
    _point_exports_at(monkeypatch, tmp_path)
    exporter.export("Login", "Failed Login Attempt",
                    {"Username": "admin", "Source IP": "203.0.113.44",
                     "severity": "Medium", "mitre": "T1110 - Brute Force"})
    exporter.export("File", "File Modified", {"Path": "C:/tmp/a.txt"})

    with open(tmp_path / "alerts.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2
    assert rows[0]["severity"] == "Medium"
    assert "Username=admin" in rows[0]["details"]
    assert rows[1]["category"] == "File"
    assert rows[1]["severity"] == ""
    assert rows[1]["details"] == "Path=C:/tmp/a.txt"


def test_csv_header_written_once(monkeypatch, tmp_path):
    _point_exports_at(monkeypatch, tmp_path)
    for _ in range(3):
        exporter.export("USB", "Removable Drive Connected", {"Drive": "E:\\"})
    text = (tmp_path / "alerts.csv").read_text(encoding="utf-8")
    assert text.count("timestamp,category,title") == 1


def test_disabled_exports_write_nothing(monkeypatch, tmp_path):
    _point_exports_at(monkeypatch, tmp_path)
    monkeypatch.setattr(settings, "EXPORT_JSON_ENABLED", False)
    monkeypatch.setattr(settings, "EXPORT_CSV_ENABLED", False)
    exporter.export("Login", "Failed Login Attempt", {"Username": "admin"})
    assert not (tmp_path / "alerts.json").exists()
    assert not (tmp_path / "alerts.csv").exists()


def test_non_serializable_detail_does_not_lose_the_record(monkeypatch, tmp_path):
    _point_exports_at(monkeypatch, tmp_path)
    exporter.export("File", "File Modified", {"Path": Path("C:/tmp/a.txt")})
    record = json.loads((tmp_path / "alerts.json").read_text(encoding="utf-8"))
    assert "a.txt" in record["details"]["Path"]
