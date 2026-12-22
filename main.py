"""
Windows Security Monitoring Tool v3.0
======================================
8 monitor paralel + Dashboard Web + Notifier + Exporter

Cara pakai:
    python main.py            jalankan semua monitor (Windows)
    python main.py --demo     tampilkan contoh alert, jalan di OS apa pun

Buka dashboard di browser: http://localhost:5000
Jalankan sebagai Administrator untuk fungsi penuh.
"""

import argparse
import ctypes
import sys
import threading
import time

from alerts import alert, info
import settings as config


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


BANNER = r"""
==================================================
   Windows Security Monitoring Tool  v3.0
   Process | Login | Service | File
   Network | Registry | USB | Startup
   + Dashboard | Notifier | Exporter
==================================================
"""

# Sample events for --demo. They go through the same enrichment and
# formatting pipeline as real detections, so the output below is
# exactly what a live alert looks like. Notifications and JSON/CSV exports are
# switched off first so a demo never messages anyone or writes alert
# files.
SAMPLE_EVENTS = [
    ("Login", "Multiple Failed Login Attempts (possible brute force)", {
        "Username": "administrator",
        "Source IP": "203.0.113.44",
        "Attempts in window": 7,
        "Window (s)": 300,
    }),
    ("Process", "Suspicious Process Detected", {
        "Process": "powershell.exe",
        "PID": 6120,
        "Parent": "winword.exe",
        "User": "DESKTOP-EXAMPLE\\user",
        "Command": "powershell -enc aQBmACAAKABpAGUAeAAgACgA...",
        "Reason": "Dijalankan oleh parent mencurigakan (winword.exe)",
    }),
    ("Registry", "New Registry Value Added", {
        "Location": "Startup (HKCU - user ini)",
        "Key": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "Value Name": "Updater",
        "Data": r"C:\Users\user\AppData\Local\Temp\updater.exe",
    }),
    ("Network", "New Network Connection [SUSPICIOUS]", {
        "Process": "powershell.exe",
        "PID": 6120,
        "Remote IP": "198.51.100.23",
        "Remote Port": 4444,
        "Local Port": 51024,
        "Status": "ESTABLISHED",
        "Reason": "Port mencurigakan (4444)",
    }),
    ("USB", "Removable Drive Connected", {
        "Drive": "E:\\",
        "Label": "KINGSTON",
        "Size": "29.5 GB",
    }),
]


def run_demo():
    """Print sample enriched alerts. Works on any OS, exits by itself."""
    config.DASHBOARD_ENABLED = False
    config.TELEGRAM_ENABLED = False
    config.DISCORD_ENABLED = False
    config.EMAIL_ENABLED = False
    config.EXPORT_JSON_ENABLED = False
    config.EXPORT_CSV_ENABLED = False

    print(BANNER)
    print("Demo mode: sample events through the real alert pipeline.")
    print("No monitors started, nothing sent, no JSON or CSV exports.\n")
    for category, title, details in SAMPLE_EVENTS:
        alert(category=category, title=title, details=details)
    print("\nDemo selesai. Di Windows, jalankan `python main.py` untuk monitoring asli.")
    return 0


def start_dashboard():
    try:
        from dashboard import run_dashboard
        t = threading.Thread(target=run_dashboard, daemon=True, name="Dashboard")
        t.start()
        info(f"[Dashboard] Buka di browser: http://{config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}")
    except Exception as e:
        info(f"[Dashboard] Tidak bisa start: {e} (install flask: pip install flask)")


def _run_monitor(name, func):
    """A monitor that crashes on startup should say so, not vanish."""
    try:
        func()
    except Exception as e:
        info(f"[{name}] Berhenti karena error: {e}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Windows Security Monitoring Tool: 8 parallel monitors, "
                    "MITRE ATT&CK enriched alerts, dashboard, notifications.")
    parser.add_argument("--demo", action="store_true",
                        help="print sample enriched alerts and exit (any OS)")
    args = parser.parse_args(argv)
    if args.demo:
        return run_demo()

    print(BANNER)

    if sys.platform != "win32":
        print("[!] Tool ini didesain khusus untuk Windows.")
        print("    Monitor khusus Windows akan dilewati. Coba --demo untuk contoh alert.")

    if not is_admin():
        print("[!] PERINGATAN: Tidak dijalankan sebagai Administrator.")
        print("    Login Monitor mungkin gagal akses Security Event Log.\n")

    # Imported here so --demo and --help never need psutil or pywin32.
    import file_monitor
    import network_monitor
    import process_monitor
    import registry_monitor
    import service_monitor
    import startup_monitor
    import usb_monitor

    # Start dashboard dulu sebelum monitor
    if config.DASHBOARD_ENABLED:
        start_dashboard()

    monitors = [
        ("ProcessMonitor",  process_monitor.run),
        ("ServiceMonitor",  service_monitor.run),
        ("FileMonitor",     file_monitor.run),
        ("NetworkMonitor",  network_monitor.run),
        ("RegistryMonitor", registry_monitor.run),
        ("USBMonitor",      usb_monitor.run),
        ("StartupMonitor",  startup_monitor.run),
    ]

    try:
        import login_monitor
        if login_monitor.PYWIN32_AVAILABLE:
            monitors.append(("LoginMonitor", login_monitor.run))
        else:
            info("[Login Monitor] Dilewati: pywin32 belum terinstall")
    except ImportError:
        info("[Login Monitor] Dilewati: pywin32 belum terinstall")

    threads = []
    for name, func in monitors:
        t = threading.Thread(target=_run_monitor, args=(name, func),
                             daemon=True, name=name)
        threads.append(t)
        t.start()
        time.sleep(0.3)

    info(f"Semua monitor aktif ({len(threads)} thread). Tekan Ctrl+C untuk berhenti.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[!] Dihentikan. Bye!")
        return 0


if __name__ == "__main__":
    sys.exit(main())
