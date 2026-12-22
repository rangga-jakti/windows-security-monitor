import alerts
import settings


def _silence_dispatch(monkeypatch):
    monkeypatch.setattr(settings, "DASHBOARD_ENABLED", False)
    monkeypatch.setattr(alerts, "_notifier_available", False)
    monkeypatch.setattr(alerts, "_email_available", False)
    monkeypatch.setattr(alerts, "_exporter_available", False)


def test_alert_prints_severity_mitre_evidence_and_steps(monkeypatch, capsys):
    _silence_dispatch(monkeypatch)
    alerts.alert("Login", "Multiple Failed Login Attempts",
                 {"Username": "admin", "Source IP": "203.0.113.44"})
    out = capsys.readouterr().out
    assert "[ HIGH" in out
    assert "T1110 - Brute Force" in out
    assert "Username" in out and "admin" in out
    assert "Recommended Investigation:" in out


def test_unenriched_alert_still_prints(monkeypatch, capsys):
    _silence_dispatch(monkeypatch)
    alerts.alert("Custom", "Something odd", {"Detail": "x"})
    out = capsys.readouterr().out
    assert "Something odd" in out
    assert "MITRE" not in out


def test_exporter_receives_severity_and_mitre(monkeypatch):
    _silence_dispatch(monkeypatch)
    monkeypatch.setattr(alerts, "_exporter_available", True)
    captured = {}
    monkeypatch.setattr(alerts, "_export",
                        lambda c, t, d: captured.update(category=c, title=t, details=d))
    alerts.alert("USB", "Removable Drive Connected", {"Drive": "E:\\"})
    assert captured["details"]["severity"] == "Medium"
    assert "T1091" in captured["details"]["mitre"]
    assert captured["details"]["Drive"] == "E:\\"


def test_notify_category_filter(monkeypatch):
    _silence_dispatch(monkeypatch)
    monkeypatch.setattr(alerts, "_notifier_available", True)
    sent = []
    monkeypatch.setattr(alerts, "_notify", lambda c, t, d: sent.append(c))
    monkeypatch.setattr(settings, "NOTIFY_CATEGORIES", {"Login"})
    alerts.alert("USB", "Removable Drive Connected", {"Drive": "E:\\"})
    alerts.alert("Login", "Failed Login Attempt", {"Username": "admin"})
    assert sent == ["Login"]


def test_short_reason_is_not_given_a_fake_ellipsis(monkeypatch):
    _silence_dispatch(monkeypatch)
    monkeypatch.setattr(alerts, "_notifier_available", True)
    captured = {}
    monkeypatch.setattr(alerts, "_notify",
                        lambda c, t, d: captured.update(d))
    monkeypatch.setattr(settings, "NOTIFY_CATEGORIES", set())
    # USB disconnect reason is short, so no truncation marker.
    alerts.alert("USB", "Removable Drive Disconnected", {"Drive": "E:\\"})
    assert not captured["Reason"].endswith("...")
