"""
File Integrity Monitor
Memantau folder tertentu untuk mendeteksi file baru, file yang dihapus,
dan file yang isinya berubah (berdasarkan hash SHA-256).
"""

import os
import time
import hashlib

import config
from alerts import alert, info


def hash_file(path, block_size=65536):
    try:
        if os.path.getsize(path) > 50 * 1024 * 1024:
            return None
        sha256 = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                data = f.read(block_size)
                if not data:
                    break
                sha256.update(data)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError, OSError):
        return None


def scan_folder(folder):
    """Return dict {filepath: hash} untuk semua file di folder (rekursif)."""
    snapshot = {}
    if not os.path.isdir(folder):
        info(f"[File Monitor] Folder tidak ditemukan, skip: {folder}")
        return snapshot

    for root, _, files in os.walk(folder):
        for filename in files:
            filepath = os.path.join(root, filename)
            file_hash = hash_file(filepath)
            filename = os.path.basename(filepath)
            if filename in getattr(config, "EXCLUDED_FILES", set()):
                continue
            if file_hash:
                snapshot[filepath] = file_hash
    return snapshot


def run():
    info("[File Monitor] Dimulai...")
    info(f"[File Monitor] Memantau folder: {config.WATCHED_FOLDERS}")

    known_snapshot = {}
    for folder in config.WATCHED_FOLDERS:
        known_snapshot.update(scan_folder(folder))

    while True:
        try:
            current_snapshot = {}
            for folder in config.WATCHED_FOLDERS:
                current_snapshot.update(scan_folder(folder))

            # file baru
            new_files = set(current_snapshot) - set(known_snapshot)
            for filepath in new_files:
                alert(
                    category="File",
                    title="New File Detected",
                    details={"Path": filepath},
                )

            # file dihapus
            deleted_files = set(known_snapshot) - set(current_snapshot)
            for filepath in deleted_files:
                alert(
                    category="File",
                    title="File Deleted",
                    details={"Path": filepath},
                )

            # file berubah isinya
            for filepath, file_hash in current_snapshot.items():
                old_hash = known_snapshot.get(filepath)
                if old_hash and old_hash != file_hash:
                    alert(
                        category="File",
                        title="File Modified",
                        details={
                            "Path": filepath,
                            "Old Hash": old_hash[:16] + "...",
                            "New Hash": file_hash[:16] + "...",
                        },
                    )

            known_snapshot = current_snapshot
            time.sleep(config.FILE_SCAN_INTERVAL_SECONDS)

        except Exception as e:
            info(f"[File Monitor] Error: {e}")
            time.sleep(config.FILE_SCAN_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()


