"""
Network Monitor
Memantau koneksi jaringan baru yang dibuat oleh proses di sistem.
Deteksi koneksi mencurigakan berdasarkan port dan proses yang konek.
"""

import time
import psutil

import config
from alerts import alert, info


# Port yang umum dipakai malware / tools hacking
SUSPICIOUS_PORTS = {
    4444,   # Metasploit default
    5555,   # Android ADB / RAT
    1337,   # umum dipakai hacker tools
    6666,   # umum dipakai backdoor
    31337,  # elite backdoor port klasik
    9001,   # Tor
    9050,   # Tor SOCKS proxy
}

# Proses yang harusnya TIDAK konek ke internet
SUSPICIOUS_NET_PROCESSES = {
    "powershell.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "certutil.exe",
}


def get_connection_snapshot():
    """Return set of (pid, laddr, raddr, status)"""
    snapshot = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.raddr and conn.raddr.ip:
                snapshot.add((
                    conn.pid,
                    conn.laddr.port if conn.laddr else None,
                    conn.raddr.ip,
                    conn.raddr.port,
                    conn.status,
                ))
    except (psutil.AccessDenied, Exception):
        pass
    return snapshot


def get_process_name(pid):
    try:
        return psutil.Process(pid).name().lower()
    except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
        return "unknown"


def run():
    info("[Network Monitor] Dimulai...")
    known_connections = get_connection_snapshot()

    while True:
        try:
            current_connections = get_connection_snapshot()
            new_connections = current_connections - known_connections

            for conn in new_connections:
                pid, local_port, remote_ip, remote_port, status = conn
                proc_name = get_process_name(pid)

                reasons = []

                if remote_port in SUSPICIOUS_PORTS:
                    reasons.append(f"Port mencurigakan ({remote_port})")

                if proc_name in SUSPICIOUS_NET_PROCESSES:
                    reasons.append(f"Proses '{proc_name}' seharusnya tidak konek internet")

                # log semua koneksi baru kalau config minta semua
                if config.LOG_ALL_NETWORK or reasons:
                    alert(
                        category="Network",
                        title="New Network Connection" + (" [SUSPICIOUS]" if reasons else ""),
                        details={
                            "Process": proc_name,
                            "PID": pid,
                            "Remote IP": remote_ip,
                            "Remote Port": remote_port,
                            "Local Port": local_port,
                            "Status": status,
                            **({"Reason": "; ".join(reasons)} if reasons else {}),
                        },
                    )

            known_connections = current_connections
            time.sleep(config.NETWORK_CHECK_INTERVAL_SECONDS)

        except Exception as e:
            info(f"[Network Monitor] Error: {e}")
            time.sleep(config.NETWORK_CHECK_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
