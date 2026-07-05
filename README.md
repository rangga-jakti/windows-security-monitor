# Windows Security Monitoring Tool

Tool monitoring native Windows (gak butuh VM) yang memantau 4 hal sekaligus:
1. **Process baru** yang mencurigakan (powershell/cmd dari parent aneh, command line ter-obfuscate)
2. **Failed login** (brute force detection via Security Event Log)
3. **Service** yang baru muncul / berubah status / dihapus
4. **File integrity** — perubahan file di folder yang dipantau (hash SHA-256)

## Setup

1. Install Python 3.9+ di Windows (kalau belum ada)
2. Install dependency:
   ```
   pip install psutil pywin32
   ```
3. Edit `config.py` — minimal ubah `WATCHED_FOLDERS` ke folder yang mau lo pantau, contoh:
   ```python
   WATCHED_FOLDERS = [
       r"C:\Users\NamaLo\Documents",
       r"C:\Windows\System32\drivers",
   ]
   ```

## Cara Jalanin

**PENTING:** Jalankan sebagai **Administrator** (klik kanan CMD/PowerShell → Run as Administrator), karena Login Monitor butuh akses baca Security Event Log.

```
python main.py
```

Semua 4 monitor jalan paralel pakai threading. Alert muncul di console + tersimpan di `security_monitor.log`.

## Struktur File

```
wsmt/
├── main.py              # entry point, jalanin semua monitor
├── config.py             # semua setting (folder, threshold, keyword mencurigakan)
├── alerts.py              # formatter alert + logger
├── process_monitor.py    # deteksi proses mencurigakan
├── login_monitor.py       # deteksi failed login / brute force
├── service_monitor.py     # deteksi perubahan service
└── file_monitor.py        # deteksi perubahan file (hash)
```

## Contoh Output

```
[ALERT]
Process - Suspicious Process Detected
Process: powershell.exe
PID: 8472
Parent: winword.exe
User: DESKTOP-XX\rangga
Command: powershell.exe -enc SQBuAHYAbwBrAGUA...
Reason: Proses 'powershell.exe' termasuk kategori dipantau; Dijalankan oleh parent mencurigakan (winword.exe)
Time: 2026-06-19 19:35
```

## Testing / Demo

Buat nge-trigger alert pas demo (misal buat portfolio/interview):
- **Process alert**: buka Run (Win+R) → ketik `powershell` (akan ke-flag karena masuk daftar suspicious process)
- **File alert**: edit/tambah file apapun di folder yang ada di `WATCHED_FOLDERS`
- **Service alert**: install/stop service apapun (`net stop "Service Name"` di CMD admin)
- **Login alert**: coba login pakai password salah di akun Windows lo (lock screen → Win+L)

## Pengembangan Lanjutan (opsional, buat portfolio makin kuat)

- Tambah output ke format JSON/CSV biar bisa diimport ke SIEM (Splunk/ELK)
- Tambah whitelist (proses/file yang dikecualikan biar gak false-positive)
- Tambah notifikasi Telegram/Discord webhook tiap ada alert kritis
- Bikin dashboard sederhana pakai Flask buat visualisasi alert real-time
- Tulis writeup di GitHub: "Building a Windows Security Monitoring Tool from Scratch" — ini yang paling penting buat portfolio SOC lo
