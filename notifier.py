"""
Notifier
Kirim alert ke Telegram Bot dan/atau Discord Webhook secara real-time.

Setup Telegram:
1. Chat @BotFather di Telegram → /newbot → dapatkan BOT_TOKEN
2. Chat bot lo → kirim pesan apapun
3. Buka https://api.telegram.org/bot<TOKEN>/getUpdates → ambil chat_id

Setup Discord:
1. Buka server Discord lo
2. Edit Channel → Integrations → Webhooks → New Webhook → Copy URL
"""

import json
import threading
import urllib.request
import urllib.parse
import urllib.error
from datetime import datetime

import config


def _post(url, payload_dict):
    """Helper HTTP POST pakai stdlib aja, tanpa requests library."""
    try:
        data = json.dumps(payload_dict).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except Exception as e:
        print(f"[Notifier] Gagal kirim: {e}")
        return None


def send_telegram(category, title, details):
    """Kirim alert ke Telegram Bot."""
    if not config.TELEGRAM_ENABLED:
        return

    token = config.TELEGRAM_BOT_TOKEN
    chat_id = config.TELEGRAM_CHAT_ID
    if not token or not chat_id:
        return

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [f"🚨 *[ALERT] {category}*", f"*{title}*", ""]
    for k, v in details.items():
        lines.append(f"• {k}: `{v}`")
    lines.append(f"\n🕐 {timestamp}")

    payload = {
        "chat_id": chat_id,
        "text": "\n".join(lines),
        "parse_mode": "Markdown",
    }
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    threading.Thread(target=_post, args=(url, payload), daemon=True).start()


def send_discord(category, title, details):
    """Kirim alert ke Discord Webhook."""
    if not config.DISCORD_ENABLED:
        return

    webhook_url = config.DISCORD_WEBHOOK_URL
    if not webhook_url:
        return

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")

    # warna embed berdasarkan kategori
    colors = {
        "Process": 0xFF4444,   # merah
        "Login": 0xFF8800,     # orange
        "Service": 0x3399FF,   # biru
        "File": 0xFFCC00,      # kuning
        "Network": 0x44FF44,   # hijau
        "Registry": 0xFF44FF,  # pink
        "USB": 0x44FFFF,       # cyan
        "Startup": 0xFF6666,   # salmon
    }
    color = colors.get(category, 0x888888)

    fields = [{"name": k, "value": str(v)[:200], "inline": True} for k, v in details.items()]

    payload = {
        "embeds": [{
            "title": f"🚨 [{category}] {title}",
            "color": color,
            "fields": fields,
            "footer": {"text": f"Security Monitor • {timestamp}"},
        }]
    }
    threading.Thread(target=_post, args=(webhook_url, payload), daemon=True).start()


def notify(category, title, details):
    """Entry point — dipanggil dari alerts.py setiap ada alert."""
    send_telegram(category, title, details)
    send_discord(category, title, details)
