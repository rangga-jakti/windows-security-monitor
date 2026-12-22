import email_notifier
import notifier
import settings


def test_telegram_disabled_sends_nothing(monkeypatch):
    monkeypatch.setattr(settings, "TELEGRAM_ENABLED", False)
    sent = []
    monkeypatch.setattr(notifier, "_post", lambda url, payload: sent.append(url))
    notifier.send_telegram("Login", "Failed Login Attempt", {"Username": "admin"})
    assert sent == []


def test_telegram_enabled_without_token_sends_nothing(monkeypatch):
    monkeypatch.setattr(settings, "TELEGRAM_ENABLED", True)
    monkeypatch.setattr(settings, "TELEGRAM_BOT_TOKEN", "")
    monkeypatch.setattr(settings, "TELEGRAM_CHAT_ID", "123")
    sent = []
    monkeypatch.setattr(notifier, "_post", lambda url, payload: sent.append(url))
    notifier.send_telegram("Login", "Failed Login Attempt", {"Username": "admin"})
    assert sent == []


def test_telegram_payload_is_plain_text(monkeypatch):
    monkeypatch.setattr(settings, "TELEGRAM_ENABLED", True)
    monkeypatch.setattr(settings, "TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setattr(settings, "TELEGRAM_CHAT_ID", "123")
    captured = {}
    monkeypatch.setattr(notifier, "_post",
                        lambda url, payload: captured.update(url=url, payload=payload))
    # Underscores in paths used to break Telegram Markdown parsing.
    notifier.send_telegram("File", "File Modified",
                           {"Path": "C:\\my_folder\\a_b.txt"})
    assert "parse_mode" not in captured["payload"]
    assert "a_b.txt" in captured["payload"]["text"]
    assert captured["payload"]["chat_id"] == "123"


def test_discord_fields_capped_and_never_empty(monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_ENABLED", True)
    monkeypatch.setattr(settings, "DISCORD_WEBHOOK_URL", "https://example.invalid/hook")
    captured = {}
    monkeypatch.setattr(notifier, "_post",
                        lambda url, payload: captured.update(payload=payload))
    details = {f"key{i}": "" for i in range(40)}
    notifier.send_discord("Process", "Suspicious Process Detected", details)
    fields = captured["payload"]["embeds"][0]["fields"]
    assert len(fields) == 25
    assert all(field["value"] for field in fields)


def test_email_html_escapes_evidence():
    html = email_notifier._build_html(
        "Process", "Suspicious <script>alert(1)</script>",
        {"Command": "x <img src=x onerror=alert(1)>"},
        {"severity": "High", "mitre": "T1059.001", "reason": "r",
         "investigation": ["check <b>this</b>"]})
    assert "<script>" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html
    assert "T1059.001" in html


def test_email_disabled_sends_nothing(monkeypatch):
    monkeypatch.setattr(settings, "EMAIL_ENABLED", False)
    # Would raise or hang if it tried to open an SMTP connection.
    assert email_notifier.send_email("Login", "Failed Login Attempt", {}) is None
