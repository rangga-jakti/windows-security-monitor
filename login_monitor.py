"""
Login Monitor
Membaca Windows Security Event Log untuk mendeteksi failed login
(Event ID 4625) dan memberi alert kalau jumlahnya melewati threshold
dalam window waktu tertentu (indikasi brute force).

Catatan: butuh akses admin/elevated buat baca Security log.
"""

import time
from collections import deque, defaultdict
from datetime import datetime

try:
    import win32evtlog
    import win32evtlogutil  # noqa: F401  (registers message files)
    import win32con  # noqa: F401
    PYWIN32_AVAILABLE = True
except ImportError:
    win32evtlog = None
    PYWIN32_AVAILABLE = False

import settings as config
from alerts import alert, info

SERVER = "localhost"
LOGTYPE = "Security"


def read_new_events(last_record_number):
    """
    Baca event baru dari Security log sejak last_record_number.
    Return: (list_of_events, latest_record_number)
    """
    hand = win32evtlog.OpenEventLog(SERVER, LOGTYPE)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    events_found = []
    latest_record = last_record_number

    try:
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        while events:
            stop = False
            for event in events:
                if last_record_number and event.RecordNumber <= last_record_number:
                    stop = True
                    break

                if event.RecordNumber > latest_record:
                    latest_record = event.RecordNumber

                if event.EventID & 0xFFFF == config.FAILED_LOGIN_EVENT_ID:
                    events_found.append(event)

            if stop:
                break
            events = win32evtlog.ReadEventLog(hand, flags, 0)
    finally:
        win32evtlog.CloseEventLog(hand)

    return events_found, latest_record


def parse_failed_login(event):
    """Ambil username & source IP dari StringInserts event 4625."""
    try:
        inserts = event.StringInserts or []
        # Index ini berdasarkan struktur standar event 4625 di Windows
        username = inserts[5] if len(inserts) > 5 else "unknown"
        source_ip = inserts[19] if len(inserts) > 19 else "unknown"
        return username, source_ip
    except Exception:
        return "unknown", "unknown"


def run():
    if not PYWIN32_AVAILABLE:
        info("[Login Monitor] Dilewati: pywin32 hanya ada di Windows")
        return
    info("[Login Monitor] Dimulai... (butuh akses admin untuk baca Security log)")

    # simpan timestamp percobaan gagal per (username, source_ip) buat deteksi brute force
    failed_attempts = defaultdict(lambda: deque())

    last_record_number = 0
    # inisialisasi: ambil record number terakhir tanpa proses event lama
    try:
        hand = win32evtlog.OpenEventLog(SERVER, LOGTYPE)
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        if events:
            last_record_number = events[0].RecordNumber
        win32evtlog.CloseEventLog(hand)
    except Exception as e:
        info(f"[Login Monitor] Gagal inisialisasi: {e}")

    while True:
        try:
            new_events, latest = read_new_events(last_record_number)

            for event in reversed(new_events):  # urutkan dari lama ke baru
                username, source_ip = parse_failed_login(event)
                now = time.time()
                key = (username, source_ip)
                failed_attempts[key].append(now)

                # buang attempt yang udah di luar window
                while failed_attempts[key] and now - failed_attempts[key][0] > config.FAILED_LOGIN_WINDOW_SECONDS:
                    failed_attempts[key].popleft()

                count = len(failed_attempts[key])

                if count >= config.FAILED_LOGIN_THRESHOLD:
                    alert(
                        category="Login",
                        title="Multiple Failed Login Attempts (possible brute force)",
                        details={
                            "Username": username,
                            "Source IP": source_ip,
                            "Attempts in window": count,
                            "Window (s)": config.FAILED_LOGIN_WINDOW_SECONDS,
                        },
                    )
                else:
                    alert(
                        category="Login",
                        title="Failed Login Attempt",
                        details={
                            "Username": username,
                            "Source IP": source_ip,
                        },
                    )

            if latest > last_record_number:
                last_record_number = latest

            time.sleep(config.LOGIN_CHECK_INTERVAL_SECONDS)

        except Exception as e:
            info(f"[Login Monitor] Error: {e}")
            time.sleep(config.LOGIN_CHECK_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()


