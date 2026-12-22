"""
Email Notifier
Kirim alert via email (Gmail SMTP) dengan format HTML yang rapi.
Butuh Gmail App Password - bukan password biasa.

Setup:
1. Aktifkan 2-Step Verification di Google Account
2. Buka myaccount.google.com -> Security -> App passwords
3. Generate App Password untuk Mail
4. Isi GMAIL_ADDRESS dan GMAIL_APP_PASSWORD di config.py
"""

import html as html_lib
import smtplib
import threading
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import settings as config


SEVERITY_COLORS = {
    "Low":      "#3fb950",
    "Medium":   "#d29922",
    "High":     "#f0883e",
    "Critical": "#f85149",
}

SEVERITY_EMOJI = {
    "Low":      "🟢",
    "Medium":   "🟡",
    "High":     "🟠",
    "Critical": "🔴",
}


def _build_html(category, title, details, enrichment=None):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    severity = enrichment.get("severity", "Info") if enrichment else "Info"
    mitre = enrichment.get("mitre", "-") if enrichment else "-"
    reason = enrichment.get("reason", "") if enrichment else ""
    investigation = enrichment.get("investigation", []) if enrichment else []

    color = SEVERITY_COLORS.get(severity, "#888888")
    emoji = SEVERITY_EMOJI.get(severity, "⚪")

    evidence_rows = "".join(
        f"<tr><td style='padding:6px 12px;color:#8b949e;font-weight:600;white-space:nowrap'>{html_lib.escape(str(k))}</td>"
        f"<td style='padding:6px 12px;color:#e6edf3'>{html_lib.escape(str(v))}</td></tr>"
        for k, v in details.items()
        if not str(k).startswith("__")
    )

    investigation_items = "".join(
        f"<li style='margin-bottom:8px;color:#c9d1d9'>{html_lib.escape(str(step))}</li>"
        for step in investigation
    )

    html = f"""
<!DOCTYPE html>
<html>
<head><meta charset='UTF-8'></head>
<body style='margin:0;padding:0;background:#0d1117;font-family:Segoe UI,Arial,sans-serif'>
  <div style='max-width:600px;margin:24px auto;background:#161b22;border:1px solid #30363d;border-radius:8px;overflow:hidden'>

    <!-- Header -->
    <div style='background:{color};padding:16px 24px;display:flex;align-items:center'>
      <span style='font-size:1.5rem;margin-right:12px'>{emoji}</span>
      <div>
        <div style='color:#fff;font-size:0.8rem;opacity:0.85;text-transform:uppercase;letter-spacing:0.05em'>{html_lib.escape(str(category))} Alert</div>
        <div style='color:#fff;font-size:1.1rem;font-weight:700'>{html_lib.escape(str(title))}</div>
      </div>
    </div>

    <!-- Meta -->
    <div style='padding:16px 24px;border-bottom:1px solid #30363d;display:flex;gap:24px;flex-wrap:wrap'>
      <div>
        <div style='color:#8b949e;font-size:0.75rem;text-transform:uppercase'>Severity</div>
        <div style='color:{color};font-weight:700'>{html_lib.escape(str(severity))}</div>
      </div>
      <div>
        <div style='color:#8b949e;font-size:0.75rem;text-transform:uppercase'>MITRE ATT&CK</div>
        <div style='color:#58a6ff;font-family:monospace'>{html_lib.escape(str(mitre))}</div>
      </div>
      <div>
        <div style='color:#8b949e;font-size:0.75rem;text-transform:uppercase'>Time</div>
        <div style='color:#c9d1d9'>{timestamp}</div>
      </div>
    </div>

    <!-- Reason -->
    {"" if not reason else f"""
    <div style='padding:16px 24px;border-bottom:1px solid #30363d'>
      <div style='color:#8b949e;font-size:0.75rem;text-transform:uppercase;margin-bottom:8px'>Reason</div>
      <div style='color:#c9d1d9;line-height:1.6'>{html_lib.escape(str(reason))}</div>
    </div>
    """}

    <!-- Evidence -->
    <div style='padding:16px 24px;border-bottom:1px solid #30363d'>
      <div style='color:#8b949e;font-size:0.75rem;text-transform:uppercase;margin-bottom:8px'>Evidence</div>
      <table style='width:100%;border-collapse:collapse;background:#0d1117;border-radius:6px;overflow:hidden'>
        {evidence_rows}
      </table>
    </div>

    <!-- Investigation -->
    {"" if not investigation_items else f"""
    <div style='padding:16px 24px;border-bottom:1px solid #30363d'>
      <div style='color:#8b949e;font-size:0.75rem;text-transform:uppercase;margin-bottom:8px'>Recommended Investigation</div>
      <ol style='margin:0;padding-left:20px'>
        {investigation_items}
      </ol>
    </div>
    """}

    <!-- Footer -->
    <div style='padding:12px 24px;text-align:center'>
      <span style='color:#8b949e;font-size:0.75rem'>Windows Security Monitor • {timestamp}</span>
    </div>

  </div>
</body>
</html>
"""
    return html


def send_email(category, title, details, enrichment=None):
    """Kirim alert email via Gmail SMTP."""
    if not getattr(config, "EMAIL_ENABLED", False):
        return

    gmail_address = getattr(config, "GMAIL_ADDRESS", "")
    app_password = getattr(config, "GMAIL_APP_PASSWORD", "")
    recipient = getattr(config, "EMAIL_RECIPIENT", gmail_address)

    if not gmail_address or not app_password:
        return

    severity = enrichment.get("severity", "Alert") if enrichment else "Alert"
    subject = f"[{severity}] Security Alert: {category} - {title}"

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"Security Monitor <{gmail_address}>"
    msg["To"] = recipient

    # Plain text fallback
    plain_lines = [f"[ALERT] {category} - {title}", ""]
    for k, v in details.items():
        if not str(k).startswith("__"):
            plain_lines.append(f"{k}: {v}")
    if enrichment:
        plain_lines.append(f"\nSeverity: {enrichment.get('severity', '-')}")
        plain_lines.append(f"MITRE: {enrichment.get('mitre', '-')}")
    plain_text = "\n".join(plain_lines)

    html_content = _build_html(category, title, details, enrichment)

    msg.attach(MIMEText(plain_text, "plain"))
    msg.attach(MIMEText(html_content, "html"))

    def _send():
        try:
            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=10) as server:
                server.login(gmail_address, app_password)
                server.sendmail(gmail_address, recipient, msg.as_string())
        except Exception as e:
            print(f"[Email] Gagal kirim: {e}")

    threading.Thread(target=_send, daemon=True).start()
