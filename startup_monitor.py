r"""
Startup Monitor
Memantau program yang mendaftarkan dirinya ke Windows startup
melalui folder Startup (bukan registry - registry sudah dipantau
oleh registry_monitor.py).

Folder Startup yang dipantau:
- Per-user: %APPDATA%\\Microsoft\Windows\Start Menu\Programs\Startup
- All users: C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp
"""

import os
import time

import settings as config
from alerts import alert, info


STARTUP_FOLDERS = [
    os.path.expandvars(r"%APPDATA%\\Microsoft\Windows\Start Menu\Programs\Startup"),
    r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
]


def scan_startup_folders():
    """Return dict {filepath: modified_time} semua file di startup folders"""
    snapshot = {}
    for folder in STARTUP_FOLDERS:
        if not os.path.isdir(folder):
            continue
        for filename in os.listdir(folder):
            if filename.startswith(".") or filename == "desktop.ini":
                continue
            filepath = os.path.join(folder, filename)
            try:
                mtime = os.path.getmtime(filepath)
                snapshot[filepath] = mtime
            except OSError:
                continue
    return snapshot


def run():
    info("[Startup Monitor] Dimulai...")
    info(f"[Startup Monitor] Memantau: {STARTUP_FOLDERS}")
    known = scan_startup_folders()

    if known:
        info(f"[Startup Monitor] {len(known)} item startup ditemukan saat ini.")

    while True:
        try:
            current = scan_startup_folders()

            # item startup baru
            new_items = set(current) - set(known)
            for filepath in new_items:
                alert(
                    category="Startup",
                    title="New Startup Item Added",
                    details={
                        "Path": filepath,
                        "Note": "Program ini akan otomatis jalan saat Windows boot",
                    },
                )

            # item startup dihapus
            removed_items = set(known) - set(current)
            for filepath in removed_items:
                alert(
                    category="Startup",
                    title="Startup Item Removed",
                    details={
                        "Path": filepath,
                    },
                )

            known = current
            time.sleep(config.STARTUP_CHECK_INTERVAL_SECONDS)

        except Exception as e:
            info(f"[Startup Monitor] Error: {e}")
            time.sleep(config.STARTUP_CHECK_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
