"""
Process Monitor
Memantau proses baru yang muncul di sistem dan flag kalau mencurigakan
berdasarkan nama proses, parent process, dan command line.
"""

import time
import psutil

import settings as config
from alerts import alert, info


def get_process_snapshot():
    """Ambil snapshot semua proses yang sedang berjalan: {pid: info_dict}"""
    snapshot = {}
    for proc in psutil.process_iter(["pid", "name", "ppid", "cmdline", "username", "create_time"]):
        try:
            snapshot[proc.info["pid"]] = proc.info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return snapshot


def get_parent_name(ppid, snapshot):
    parent = snapshot.get(ppid)
    if parent and parent.get("name"):
        return parent["name"].lower()
    # parent mungkin sudah exit sebelum sempat dicek, coba ambil langsung
    try:
        return psutil.Process(ppid).name().lower()
    except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
        return None


def is_suspicious(proc_info, snapshot):
    name = (proc_info.get("name") or "").lower()
    cmdline = " ".join(proc_info.get("cmdline") or []).lower()
    ppid = proc_info.get("ppid")
    parent_name = get_parent_name(ppid, snapshot) if ppid else None

    reasons = []

    if name in config.SUSPICIOUS_PROCESS_NAMES:
        reasons.append(f"Proses '{name}' termasuk kategori dipantau")

    watched_children = set(config.SUSPICIOUS_PROCESS_NAMES) | set(
        getattr(config, "SUSPICIOUS_CHILD_PROCESSES", [])
    )
    if parent_name in config.SUSPICIOUS_PARENTS and name in watched_children:
        reasons.append(f"Dijalankan oleh parent mencurigakan ({parent_name})")

    for keyword in config.SUSPICIOUS_CMDLINE_KEYWORDS:
        if keyword in cmdline:
            reasons.append(f"Command line mengandung pattern '{keyword}'")
            break

    return reasons


def run():
    info("[Process Monitor] Dimulai...")
    known_pids = set(get_process_snapshot().keys())

    while True:
        try:
            snapshot = get_process_snapshot()
            current_pids = set(snapshot.keys())
            new_pids = current_pids - known_pids

            for pid in new_pids:
                proc_info = snapshot.get(pid)
                if not proc_info:
                    continue

                reasons = is_suspicious(proc_info, snapshot)
                if reasons:
                    parent_name = get_parent_name(proc_info.get("ppid"), snapshot)
                    alert(
                        category="Process",
                        title="Suspicious Process Detected",
                        details={
                            "Process": proc_info.get("name"),
                            "PID": pid,
                            "Parent": parent_name or "unknown",
                            "User": proc_info.get("username") or "unknown",
                            "Command": " ".join(proc_info.get("cmdline") or [])[:120],
                            "Reason": "; ".join(reasons),
                        },
                    )

            known_pids = current_pids
            time.sleep(config.POLL_INTERVAL_SECONDS)

        except Exception as e:
            info(f"[Process Monitor] Error: {e}")
            time.sleep(config.POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
