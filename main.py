"""
Windows Security Monitoring Tool v3.0
======================================
8 monitor paralel + Dashboard Web + Notifier + Exporter

Cara pakai:
    python main.py

Buka dashboard di browser: http://localhost:5000
Jalankan sebagai Administrator untuk fungsi penuh.
"""

import sys
import threading
import time
import ctypes

from alerts import info
import process_monitor
import service_monitor
import file_monitor
import network_monitor
import registry_monitor
import usb_monitor
import startup_monitor

try:
    import login_monitor
    LOGIN_MONITOR_AVAILABLE = True
except ImportError:
    LOGIN_MONITOR_AVAILABLE = False

import config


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


def start_dashboard():
    try:
        from dashboard import run_dashboard
        t = threading.Thread(target=run_dashboard, daemon=True, name="Dashboard")
        t.start()
        info(f"[Dashboard] Buka di browser: http://localhost:{config.DASHBOARD_PORT}")
    except Exception as e:
        info(f"[Dashboard] Tidak bisa start: {e} (install flask: pip install flask)")


def main():
    print(BANNER)

    if sys.platform != "win32":
        print("[!] Tool ini didesain khusus untuk Windows.")

    if not is_admin():
        print("[!] PERINGATAN: Tidak dijalankan sebagai Administrator.")
        print("    Login Monitor mungkin gagal akses Security Event Log.\n")

    # Start dashboard dulu sebelum monitor
    if getattr(config, "DASHBOARD_ENABLED", False):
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

    if LOGIN_MONITOR_AVAILABLE:
        monitors.append(("LoginMonitor", login_monitor.run))
    else:
        info("[Login Monitor] Dilewati: pywin32 belum terinstall")

    threads = []
    for name, func in monitors:
        t = threading.Thread(target=func, daemon=True, name=name)
        threads.append(t)
        t.start()
        time.sleep(0.3)

    info(f"Semua monitor aktif ({len(threads)} thread). Tekan Ctrl+C untuk berhenti.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[!] Dihentikan. Bye!")
        sys.exit(0)


if __name__ == "__main__":
    main()
