"""
USB / Removable Drive Monitor
Mendeteksi USB / flashdisk / external drive yang dicolokin atau dicabut
secara real-time dengan memantau drive letter yang aktif.
"""

import time
import string
import os

import settings as config
from alerts import alert, info


def get_removable_drives():
    """Return set of drive letters yang bertipe removable (USB/flashdisk)"""
    removable = set()
    try:
        import ctypes
        DRIVE_REMOVABLE = 2
        for letter in string.ascii_uppercase:
            drive = f"{letter}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(drive) == DRIVE_REMOVABLE:
                removable.add(letter)
    except Exception:
        pass
    return removable


def get_drive_info(letter):
    """Ambil info volume label dan total size dari drive letter"""
    try:
        import ctypes
        drive = f"{letter}:\\"
        volume_name = ctypes.create_unicode_buffer(261)
        ctypes.windll.kernel32.GetVolumeInformationW(
            drive, volume_name, 261, None, None, None, None, 0
        )
        total, used, free = 0, 0, 0
        try:
            usage = os.statvfs(drive) if os.name != "nt" else None
            if usage is None:
                import shutil
                total, used, free = shutil.disk_usage(drive)
        except Exception:
            pass
        label = volume_name.value or "No Label"
        total_gb = round(total / (1024 ** 3), 1) if total else "?"
        return label, total_gb
    except Exception:
        return "Unknown", "?"


def run():
    info("[USB Monitor] Dimulai...")
    known_drives = get_removable_drives()

    if known_drives:
        info(f"[USB Monitor] Drive removable yang sudah terpasang: {', '.join(known_drives)}")
    else:
        info("[USB Monitor] Tidak ada drive removable yang terpasang saat ini.")

    while True:
        try:
            current_drives = get_removable_drives()

            # USB baru dicolokin
            new_drives = current_drives - known_drives
            for letter in new_drives:
                label, size_gb = get_drive_info(letter)
                alert(
                    category="USB",
                    title="Removable Drive Connected",
                    details={
                        "Drive": f"{letter}:\\",
                        "Label": label,
                        "Size": f"{size_gb} GB",
                    },
                )

            # USB dicabut
            removed_drives = known_drives - current_drives
            for letter in removed_drives:
                alert(
                    category="USB",
                    title="Removable Drive Disconnected",
                    details={
                        "Drive": f"{letter}:\\",
                    },
                )

            known_drives = current_drives
            time.sleep(config.USB_CHECK_INTERVAL_SECONDS)

        except Exception as e:
            info(f"[USB Monitor] Error: {e}")
            time.sleep(config.USB_CHECK_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
