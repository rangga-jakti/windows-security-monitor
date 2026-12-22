"""
Registry Monitor
Memantau perubahan di registry key yang sering diincar malware:
- Startup entries (HKLM & HKCU Run)
- Browser hijack locations
- Service registry entries
- UAC & security policy settings

Butuh pywin32 (sudah terinstall).
"""

import time

try:
    import winreg
    WINREG_AVAILABLE = True
except ImportError:
    winreg = None
    WINREG_AVAILABLE = False

import settings as config
from alerts import alert, info


# Registry key yang dipantau
# Format: (hive, key_path, deskripsi)
WATCHED_KEYS = [] if not WINREG_AVAILABLE else [
    # Startup programs - favorit malware buat persistence
    (winreg.HKEY_LOCAL_MACHINE,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
     "Startup (HKLM - semua user)"),

    (winreg.HKEY_LOCAL_MACHINE,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
     "RunOnce (HKLM)"),

    (winreg.HKEY_CURRENT_USER,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
     "Startup (HKCU - user ini)"),

    (winreg.HKEY_CURRENT_USER,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
     "RunOnce (HKCU)"),

    # UAC settings - malware sering matiin UAC
    (winreg.HKEY_LOCAL_MACHINE,
     r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
     "UAC & System Policies"),

    # Windows Defender - malware sering disable ini
    (winreg.HKEY_LOCAL_MACHINE,
     r"SOFTWARE\Policies\Microsoft\Windows Defender",
     "Windows Defender Policy"),

    # Browser hijack - homepage & search engine
    (winreg.HKEY_CURRENT_USER,
     r"SOFTWARE\Microsoft\Internet Explorer\Main",
     "IE Settings (Browser Hijack)"),

    # Winlogon - bisa dimanipulasi buat auto-run saat login
    (winreg.HKEY_LOCAL_MACHINE,
     r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
     "Winlogon"),
]


def read_registry_key(hive, key_path):
    """Baca semua value dari satu registry key, return dict {name: value}"""
    values = {}
    try:
        key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ)
        i = 0
        while True:
            try:
                name, data, _ = winreg.EnumValue(key, i)
                values[name] = str(data)
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)
    except (FileNotFoundError, PermissionError, OSError):
        pass
    return values


def snapshot_all():
    """Ambil snapshot semua key yang dipantau"""
    snapshot = {}
    for hive, key_path, desc in WATCHED_KEYS:
        snapshot[(hive, key_path)] = read_registry_key(hive, key_path)
    return snapshot


def run():
    if not WINREG_AVAILABLE:
        info("[Registry Monitor] Dilewati: winreg hanya ada di Windows")
        return
    info("[Registry Monitor] Dimulai...")
    info(f"[Registry Monitor] Memantau {len(WATCHED_KEYS)} registry key lokasi...")
    known = snapshot_all()

    while True:
        try:
            current = snapshot_all()

            for (hive, key_path), desc in zip(
                [(h, k) for h, k, _ in WATCHED_KEYS],
                [d for _, _, d in WATCHED_KEYS]
            ):
                old_vals = known.get((hive, key_path), {})
                new_vals = current.get((hive, key_path), {})

                # value baru ditambah
                for name in set(new_vals) - set(old_vals):
                    alert(
                        category="Registry",
                        title="New Registry Value Added",
                        details={
                            "Location": desc,
                            "Key": key_path,
                            "Value Name": name,
                            "Data": new_vals[name][:100],
                        },
                    )

                # value dihapus
                for name in set(old_vals) - set(new_vals):
                    alert(
                        category="Registry",
                        title="Registry Value Deleted",
                        details={
                            "Location": desc,
                            "Key": key_path,
                            "Value Name": name,
                            "Old Data": old_vals[name][:100],
                        },
                    )

                # value berubah
                for name in set(old_vals) & set(new_vals):
                    if old_vals[name] != new_vals[name]:
                        alert(
                            category="Registry",
                            title="Registry Value Modified",
                            details={
                                "Location": desc,
                                "Key": key_path,
                                "Value Name": name,
                                "Old Data": old_vals[name][:80],
                                "New Data": new_vals[name][:80],
                            },
                        )

            known = current
            time.sleep(config.REGISTRY_CHECK_INTERVAL_SECONDS)

        except Exception as e:
            info(f"[Registry Monitor] Error: {e}")
            time.sleep(config.REGISTRY_CHECK_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
