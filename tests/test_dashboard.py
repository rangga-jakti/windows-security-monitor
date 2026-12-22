import queue

import pytest

flask = pytest.importorskip("flask")

import dashboard
import settings


@pytest.fixture(autouse=True)
def clean_history():
    with dashboard._alert_history_lock:
        dashboard._alert_history.clear()
    yield
    with dashboard._alert_history_lock:
        dashboard._alert_history.clear()


@pytest.fixture
def client():
    dashboard.app.config["TESTING"] = True
    return dashboard.app.test_client()


def test_index_serves_dashboard(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Windows Security Monitor Dashboard" in response.data


def test_index_escapes_alert_fields_before_innerhtml(client):
    # Alert titles and details carry attacker-controlled strings such
    # as process command lines, so the feed must escape them.
    assert b"escapeHtml(a.title)" in client.get("/").data
    assert b"escapeHtml(v)" in client.get("/").data


def test_history_returns_pushed_alerts(client):
    dashboard.push_alert("Login", "Failed Login Attempt",
                         {"Username": "admin"}, timestamp="2026-12-23 05:00:00")
    data = client.get("/api/history").get_json()
    assert len(data) == 1
    assert data[0]["category"] == "Login"
    assert data[0]["details"]["Username"] == "admin"


def test_history_is_capped(monkeypatch):
    monkeypatch.setattr(dashboard, "MAX_HISTORY", 3)
    for i in range(5):
        dashboard.push_alert("File", "New File Detected", {"Path": str(i)})
    with dashboard._alert_history_lock:
        paths = [r["details"]["Path"] for r in dashboard._alert_history]
    assert paths == ["2", "3", "4"]


def test_each_subscriber_gets_every_alert():
    first, second = queue.Queue(), queue.Queue()
    with dashboard._subscribers_lock:
        dashboard._subscribers.update({first, second})
    try:
        dashboard.push_alert("USB", "Removable Drive Connected", {"Drive": "E:\\"})
        assert first.get_nowait()["category"] == "USB"
        assert second.get_nowait()["category"] == "USB"
    finally:
        with dashboard._subscribers_lock:
            dashboard._subscribers.difference_update({first, second})


def test_export_endpoints_404_until_file_exists(client, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "EXPORT_JSON_FILE", str(tmp_path / "a.json"))
    monkeypatch.setattr(settings, "EXPORT_CSV_FILE", str(tmp_path / "a.csv"))
    assert client.get("/export/json").status_code == 404
    assert client.get("/export/csv").status_code == 404
    (tmp_path / "a.json").write_text("{}\n", encoding="utf-8")
    response = client.get("/export/json")
    assert response.status_code == 200
    assert response.data == b"{}\n"


def test_secret_key_is_not_the_old_hardcoded_value():
    assert dashboard.app.secret_key != "wsmt-dashboard-2026"


def test_run_dashboard_binds_configured_host(monkeypatch):
    captured = {}
    monkeypatch.setattr(dashboard.app, "run",
                        lambda **kwargs: captured.update(kwargs))
    dashboard.run_dashboard()
    assert captured["host"] == settings.DASHBOARD_HOST == "127.0.0.1"
    assert captured["port"] == settings.DASHBOARD_PORT
