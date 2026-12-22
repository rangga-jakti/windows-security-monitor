# Windows Security Monitoring Tool

A native Windows security monitoring platform built entirely in Python. Eight monitor threads watch processes, logins, services, files, network connections, registry keys, USB drives, and startup items. Every detection is enriched with a severity, a MITRE ATT&CK technique, the reason it fired, and an investigation checklist, then delivered to the console, a log file, a live web dashboard, Telegram, Discord, email, and JSON/CSV exports. No virtual machine and no external security software required.

## Try it in 30 seconds (any OS)

The monitors themselves are Windows-only, but the alert pipeline runs anywhere. Demo mode pushes five sample events through the real enrichment and formatting code and exits. Nothing is sent and no export files are written.

```powershell
git clone https://github.com/rangga-jakti/windows-security-monitor
cd windows-security-monitor
pip install -r requirements.txt
python main.py --demo
```

Real output from that command (one of the five sample alerts):

```
==================================================
[ALERT]
Severity  : [ HIGH     ]
MITRE     : T1110 - Brute Force
Category  : Login
Title     : Multiple Failed Login Attempts (possible brute force)
Time      : 2026-12-22 22:40

Reason:
  Multiple failed login attempts detected within a short time window. This pattern is consistent with brute force or credential stuffing attacks.

Evidence:
  - Username            : administrator
  - Source IP           : 203.0.113.44
  - Attempts in window  : 7
  - Window (s)          : 300

Recommended Investigation:
  1. Check Windows Event ID 4625 for full login failure details.
  2. Determine if source IP is local (127.0.0.1) or remote - remote is more critical.
  3. Check if the targeted username exists and has admin privileges.
  4. Review Event ID 4624 to see if any login eventually succeeded.
  5. If source is remote, check firewall logs and consider blocking the IP.
==================================================
```

## Run it for real (Windows)

```powershell
pip install -r requirements.txt
python main.py
```

Run as Administrator for full access to the Windows Security Event Log (the login monitor reads Event ID 4625). The dashboard opens at http://localhost:5000.

It runs on built-in defaults with no setup. To change anything, copy the example config and edit only the values you care about:

```powershell
Copy-Item config.example.py config.py
```

`config.py` is gitignored on purpose, so notification tokens stay local. Never commit a filled-in config. Anything you delete from `config.py` falls back to `defaults.py`.

Things worth configuring first:

| Setting | What it does |
| --- | --- |
| `WATCHED_FOLDERS` | Folders the file integrity monitor hashes (SHA-256). Empty by default. |
| `FAILED_LOGIN_THRESHOLD` / `FAILED_LOGIN_WINDOW_SECONDS` | Brute-force trigger: 5 failures in 300 seconds by default. |
| `TELEGRAM_ENABLED` + token/chat id | Telegram alerts. Off by default. |
| `DISCORD_ENABLED` + webhook URL | Discord alerts. Off by default. |
| `EMAIL_ENABLED` + Gmail address/app password | HTML email alerts via Gmail SMTP. Off by default. Use a Google App Password, not your account password. |
| `NOTIFY_CATEGORIES` / `EMAIL_CATEGORIES` | Limit notifications to some categories. Empty set means all. |
| `DASHBOARD_HOST` / `DASHBOARD_PORT` | Dashboard bind address. See the security note below. |

## What it monitors

| Monitor | Watches | Example detection |
| --- | --- | --- |
| Process | New processes via psutil | Office app spawning PowerShell, encoded command lines, watched tool names |
| Login | Security Event Log, Event ID 4625 | Repeated failed logins from one source (brute force) |
| Service | Windows services via psutil | New service installed, service stopped or removed |
| File | SHA-256 hashes of watched folders | File created, deleted, or modified |
| Network | New outbound connections via psutil | Connection to port 4444, PowerShell connecting out |
| Registry | Run/RunOnce, UAC, Defender policy, Winlogon keys | New autostart value added |
| USB | Removable drive letters | Flash drive connected or removed |
| Startup | Startup folders (per-user and all-users) | New program set to run at logon |

Each monitor polls on its own interval in its own thread and diffs snapshots, so a slow scan never blocks the others.

## Architecture

```
Windows System
       |
       v
+------------------------------+
|   8 Parallel Monitor Threads |
+------------------------------+
       |
       v
 Event Collection (alerts.py)
       |
       v
 Alert Enrichment (enricher.py: MITRE + severity + investigation steps)
       |
       v
 Notification Engine
       |
 +-----+--------------+
 v     v              v
Dashboard  Telegram/Discord  Email
       |
       v
JSON (NDJSON) / CSV Export (exporter.py)
```

Module map: `main.py` starts everything (and hosts `--demo`), the eight `*_monitor.py` files detect, `alerts.py` formats and dispatches, `enricher.py` holds the 15 MITRE ATT&CK rules, `dashboard.py` is the Flask + Server-Sent Events web UI, `notifier.py` and `email_notifier.py` deliver, `exporter.py` writes NDJSON and CSV, and `defaults.py` + `settings.py` handle configuration.

## Dashboard

A lightweight Flask dashboard shows alerts live through Server-Sent Events, with per-category counters, a Chart.js distribution chart, category filtering, and JSON/CSV download. No page refresh or polling.

Security note: the dashboard has no login, so it binds to `127.0.0.1` by default. Only set `DASHBOARD_HOST` to something wider if you accept that anyone who can reach the port can read every alert, including process command lines and file paths.

## Tests

```powershell
pip install pytest
pytest -q
```

72 tests cover the enricher rules, settings merging, JSON/CSV export, dashboard endpoints, alert dispatch, notification payloads, the platform-independent monitor logic, and the demo CLI. They run on Windows and Linux; CI runs both. The Windows-only code paths (Event Log, registry, services) are guarded so every module imports cleanly on other platforms and those monitors exit with a clear log line instead of crashing.

## Honest limits

- Detection is polling and snapshot diffing, not ETW or a kernel driver. A process that starts and exits between polls can be missed.
- Heuristics are simple name, parent, command-line, and port checks. Expect false positives from legitimate admin tools, and tune the lists in your `config.py`.
- The login monitor needs Administrator rights to read the Security log, and the file monitor only watches folders you configure.
- Alert history on the dashboard is in memory (last 500). The durable record is the log file and the JSON/CSV exports.
- Email and chat notifications are fire-and-forget with no rate limiting or retry queue. A noisy detection can send a lot of messages.
- This is a visibility and learning tool, not a replacement for Defender or an EDR.

## Project statistics

- 18 Python modules, about 2,200 lines
- 8 concurrent monitoring threads
- 15 MITRE ATT&CK enrichment rules across all 8 categories
- 6 output channels: console, log file, dashboard, Telegram, Discord, email
- 2 export formats: NDJSON and CSV
- 72 automated tests, CI on Windows and Linux

## Future improvements

- YARA and Sigma rule support
- SQLite event history
- Threat correlation across monitors
- Windows service installation
- Elasticsearch/Splunk forwarding

## License

MIT. See [LICENSE](LICENSE). Intended for educational purposes, security research, and defensive monitoring on Windows systems you own or are authorized to monitor.
