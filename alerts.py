"""
Modul logging & alert formatter terpusat.
Semua modul monitor (process, login, service, file) pakai ini biar
format output konsisten.
"""

import logging
from datetime import datetime

import config


def setup_logger():
    logger = logging.getLogger("security_monitor")
    logger.setLevel(logging.INFO)

    if logger.handlers:
        return logger  # hindari duplicate handler kalau dipanggil berkali-kali

    formatter = logging.Formatter("%(asctime)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")

    file_handler = logging.FileHandler(config.LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


logger = setup_logger()


def alert(category: str, title: str, details: dict):
    """
    Cetak alert dengan format konsisten ke console + log file.

    category: "Process" | "Login" | "Service" | "File"
    title: deskripsi singkat alert
    details: dict key-value tambahan (mis. {"PID": 1234, "User": "Administrator"})
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")

    lines = [
        "",
        "[ALERT]",
        f"{category} - {title}",
    ]
    for key, value in details.items():
        lines.append(f"{key}: {value}")
    lines.append(f"Time: {timestamp}")
    lines.append("-" * 40)

    message = "\n".join(lines)
    print(message)
    # tulis versi ringkas ke file log (tanpa print formatting berlebih)
    logger.info(f"ALERT | {category} | {title} | " + " | ".join(f"{k}={v}" for k, v in details.items()))


def info(message: str):
    logger.info(message)
