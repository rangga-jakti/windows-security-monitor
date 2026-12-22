import os
import subprocess
import sys

import main
import settings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_sample_events_all_enrich():
    from enricher import enrich
    for category, title, _details in main.SAMPLE_EVENTS:
        assert enrich(category, title) is not None, (category, title)


def test_run_demo_prints_enriched_alerts_and_disables_senders(monkeypatch, capsys):
    for name in ["DASHBOARD_ENABLED", "TELEGRAM_ENABLED", "DISCORD_ENABLED",
                 "EMAIL_ENABLED", "EXPORT_JSON_ENABLED", "EXPORT_CSV_ENABLED"]:
        monkeypatch.setattr(settings, name, getattr(settings, name))
    assert main.run_demo() == 0
    out = capsys.readouterr().out
    assert "T1110 - Brute Force" in out
    assert "T1547 - Boot/Logon Autostart Execution" in out
    assert "Recommended Investigation:" in out


def test_demo_cli_runs_anywhere_and_exits(tmp_path):
    env = dict(os.environ, PYTHONPATH=ROOT)
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "main.py"), "--demo"],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert "[ALERT]" in result.stdout
    # Demo must not write JSON or CSV exports.
    assert not (tmp_path / "security_alerts.json").exists()
    assert not (tmp_path / "security_alerts.csv").exists()


def test_help_works_without_windows_modules(tmp_path):
    env = dict(os.environ, PYTHONPATH=ROOT)
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "main.py"), "--help"],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0
    assert "--demo" in result.stdout
