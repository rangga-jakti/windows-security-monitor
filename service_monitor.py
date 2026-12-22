"""
Service Monitor
Memantau Windows services: detect service baru yang muncul dan
perubahan status service yang sudah ada (running <-> stopped).
"""

import time
import psutil

import settings as config
from alerts import alert, info


def get_service_snapshot():
    """Return dict {service_name: status}. Empty off Windows."""
    snapshot = {}
    if not hasattr(psutil, "win_service_iter"):
        return snapshot
    for svc in psutil.win_service_iter():
        try:
            info_ = svc.as_dict()
            snapshot[info_["name"]] = {
                "status": info_["status"],
                "display_name": info_["display_name"],
                "binpath": info_.get("binpath", ""),
                "start_type": info_.get("start_type", ""),
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return snapshot


def run():
    if not hasattr(psutil, "win_service_iter"):
        info("[Service Monitor] Dilewati: Windows services hanya ada di Windows")
        return
    info("[Service Monitor] Dimulai...")
    known_services = get_service_snapshot()

    while True:
        try:
            current_services = get_service_snapshot()

            # service baru
            new_services = set(current_services) - set(known_services)
            for name in new_services:
                svc = current_services[name]
                alert(
                    category="Service",
                    title="New Service Detected",
                    details={
                        "Service": name,
                        "Display Name": svc["display_name"],
                        "Status": svc["status"],
                        "Path": svc["binpath"],
                    },
                )

            # service yang berubah status
            for name, svc in current_services.items():
                old = known_services.get(name)
                if old and old["status"] != svc["status"]:
                    alert(
                        category="Service",
                        title="Service Status Changed",
                        details={
                            "Service": name,
                            "Display Name": svc["display_name"],
                            "Old Status": old["status"],
                            "New Status": svc["status"],
                        },
                    )

            # service yang hilang (uninstalled)
            removed_services = set(known_services) - set(current_services)
            for name in removed_services:
                old = known_services[name]
                alert(
                    category="Service",
                    title="Service Removed",
                    details={
                        "Service": name,
                        "Display Name": old["display_name"],
                    },
                )

            known_services = current_services
            time.sleep(config.SERVICE_CHECK_INTERVAL_SECONDS)

        except Exception as e:
            info(f"[Service Monitor] Error: {e}")
            time.sleep(config.SERVICE_CHECK_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
