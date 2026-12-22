"""
Notifier - Kirim alert ke Telegram dan Discord
"""
import json
import urllib.request
from datetime import datetime
import settings as config
def _post(url, payload_dict):
    try:
        data = json.dumps(payload_dict).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except Exception as e:
        print(f"[Notifier] Gagal kirim: {e}")
        return None
def send_telegram(category, title, details):
    if not config.TELEGRAM_ENABLED:
        return
    token = config.TELEGRAM_BOT_TOKEN
    chat_id = config.TELEGRAM_CHAT_ID
    if not token or not chat_id:
        return
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [f"[ALERT] {category}", title, ""]
    for k, v in details.items():
        lines.append(f"- {k}: {v}")
    lines.append(f"\n{timestamp}")
    payload = {
        "chat_id": chat_id,
        "text": "\n".join(lines),
    }
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    _post(url, payload)
def send_discord(category, title, details):
    if not config.DISCORD_ENABLED:
        return
    webhook_url = config.DISCORD_WEBHOOK_URL
    if not webhook_url:
        return
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    colors = {
        "Process": 0xFF4444, "Login": 0xFF8800, "Service": 0x3399FF,
        "File": 0xFFCC00, "Network": 0x44FF44, "Registry": 0xFF44FF,
        "USB": 0x44FFFF, "Startup": 0xFF6666,
    }
    color = colors.get(category, 0x888888)
    fields = [{"name": str(k)[:256], "value": (str(v) or "-")[:200], "inline": True}
              for k, v in list(details.items())[:25]]
    payload = {
        "embeds": [{
            "title": f"[{category}] {title}",
            "color": color,
            "fields": fields,
            "footer": {"text": f"Security Monitor - {timestamp}"},
        }]
    }
    _post(webhook_url, payload)
def notify(category, title, details):
    send_telegram(category, title, details)
    send_discord(category, title, details)
