# Windows Security Monitoring Tool v3.0
Tool monitoring keamanan native Windows yang memantau aktivitas sistem secara real-time tanpa VM atau software tambahan.
## Screenshot
> Tambahkan screenshot dashboard di sini
## Fitur
- 8 monitor paralel berjalan secara bersamaan via threading
- Web dashboard real-time di browser (http://localhost:5000)
- Notifikasi Telegram & Discord tiap ada alert
- Export otomatis ke JSON & CSV (SIEM-compatible)
- Tidak butuh VM, VirtualBox, atau software berat
## Monitor Modules
| Module | Yang Dideteksi |
|---|---|
| Process Monitor | Proses mencurigakan (powershell dari Office, encoded command) |
| Login Monitor | Failed login & brute force detection (Event ID 4625) |
| Service Monitor | Service baru, berubah status, atau dihapus |
| File Monitor | File baru, dihapus, atau berubah isi (SHA-256 hash) |
| Network Monitor | Koneksi internet baru per proses |
| Registry Monitor | Perubahan registry key startup, UAC, Windows Defender |
| USB Monitor | Flashdisk/removable drive dicolokin atau dicabut |
| Startup Monitor | Program baru yang daftar ke Windows startup folder |
## Tech Stack
- Python 3.9+
- psutil - process, service, disk monitoring
- pywin32 - Windows Event Log (login detection)
- Flask - web dashboard
- Threading - parallel monitor execution
- SHA-256 - file integrity hashing
## Struktur Project
\\\
security-monitor/
+-- main.py              # Entry point, orchestrator semua monitor
+-- config.py            # Semua konfigurasi (folder, threshold, API keys)
+-- alerts.py            # Alert formatter + dispatcher ke semua output
+-- dashboard.py         # Flask web dashboard + SSE real-time feed
+-- notifier.py          # Telegram & Discord webhook notifier
+-- exporter.py          # Export alert ke JSON & CSV
+-- process_monitor.py   # Monitor proses mencurigakan
+-- login_monitor.py     # Monitor failed login via Security Event Log
+-- service_monitor.py   # Monitor perubahan Windows service
+-- file_monitor.py      # Monitor integritas file (SHA-256)
+-- network_monitor.py   # Monitor koneksi jaringan baru
+-- registry_monitor.py  # Monitor perubahan registry
+-- usb_monitor.py       # Monitor USB/removable drive
+-- startup_monitor.py   # Monitor startup folder
\\\
## Instalasi
\\\ash
pip install psutil pywin32 flask
\\\
## Cara Pakai
Jalankan sebagai Administrator untuk fungsi penuh (Login Monitor butuh akses Security Event Log):
\\\ash
python main.py
\\\
Buka dashboard di browser:
\\\
http://localhost:5000
\\\
## Konfigurasi
Edit \config.py\ sesuai kebutuhan:
\\\python
# Folder yang dipantau File Monitor
WATCHED_FOLDERS = [
    r"C:\Users\NamaLo\Documents",
    r"C:\Users\NamaLo\Downloads",
]
# Aktifkan Telegram notifier
TELEGRAM_ENABLED = True
TELEGRAM_BOT_TOKEN = "token-dari-botfather"
TELEGRAM_CHAT_ID   = "chat-id-lo"
# Aktifkan Discord notifier
DISCORD_ENABLED     = True
DISCORD_WEBHOOK_URL = "https://discord.com/api/webhooks/..."
\\\
## Contoh Output
\\\
[ALERT]
Process - Suspicious Process Detected
Process: powershell.exe
PID: 8472
Parent: winword.exe
User: DESKTOP\rangga
Reason: Dijalankan oleh parent mencurigakan (winword.exe)
Time: 2026-07-05 19:35
[ALERT]
Login - Multiple Failed Login Attempts (possible brute force)
Username: SMART PC
Source IP: 127.0.0.1
Attempts in window: 3
Window (s): 60
Time: 2026-07-05 22:42
\\\
## Skills yang Ditunjukkan
- Windows Internals & Security Monitoring
- Python Automation & Threading
- Web Development (Flask + SSE)
- SIEM Concepts & Log Analysis
- File Integrity Monitoring
- Brute Force Detection
- Registry & Startup Persistence Detection
