# Windows Security Monitoring Tool

A native Windows security monitoring platform built entirely in Python. It provides real-time visibility into system activity through eight monitoring modules, enriched security alerts, and multiple notification channels-without requiring virtual machines or external security software.

## Overview

This project started with a simple question:

> **Can a lightweight security monitoring platform be built natively on Windows using only Python?**

Instead of relying on Kali Linux, virtualization, or enterprise SIEM solutions, this project demonstrates how Python can directly interact with Windows internals to detect and investigate security-relevant events.

The result is a modular monitoring platform capable of collecting, enriching, and delivering security alerts in real time.

---

## Key Features

### Real-Time Monitoring

The platform continuously monitors eight critical areas of Windows:

* Process creation and suspicious processes
* Failed login attempts (Windows Security Event Log)
* Windows services
* File integrity monitoring (SHA-256)
* Network connections
* Critical Windows Registry keys
* USB device insertion/removal
* Startup persistence locations

Each monitor runs independently using multithreading, allowing simultaneous detection with minimal overhead.

---

## Security Intelligence

Raw events are automatically enriched with contextual security information.

Every alert includes:

* Severity classification (Low, Medium, High, Critical)
* MITRE ATT&CK technique mapping
* Detection reason
* Investigation recommendations
* Supporting evidence

Example:

```
Severity      : HIGH
MITRE ATT&CK  : T1110 - Brute Force
Category      : Login
Reason        : Multiple failed login attempts detected.
Evidence      : Username, IP Address, Number of Attempts
Recommended Investigation:
1. Review Event ID 4625
2. Verify source IP
3. Check for successful logins afterward
```

This enrichment workflow follows concepts commonly used in enterprise SIEM platforms such as Splunk and IBM QRadar.

---

## Dashboard

A lightweight Flask dashboard provides real-time monitoring through Server-Sent Events (SSE).

Features include:

* Live security feed
* Severity filtering
* Category filtering
* Alert counters
* Chart.js visualization
* JSON export
* CSV export

No page refresh or polling is required.

---

## Notification Channels

Security alerts can be delivered through multiple outputs:

* Console
* Log file
* Web Dashboard
* Telegram Bot
* HTML Email

The email notification includes:

* Severity color coding
* MITRE ATT&CK mapping
* Evidence summary
* Investigation checklist

---

## Automatic Startup

The application can be configured to launch automatically using Windows Task Scheduler, allowing continuous monitoring after every system login.

---

## Architecture

```
Windows System
       │
       ▼
+-----------------------------+
|   8 Parallel Monitor Threads |
+-----------------------------+
       │
       ▼
 Event Collection
       │
       ▼
 Alert Enrichment
(MITRE + Severity + Context)
       │
       ▼
 Notification Engine
       │
 ┌─────┼─────────────┐
 ▼     ▼             ▼
Dashboard  Telegram  Email
       │
       ▼
JSON / CSV Export
```

---

## Technologies

### Python

* threading
* psutil
* pywin32
* winreg
* ctypes
* hashlib
* smtplib
* urllib

### Web

* Flask
* Server-Sent Events (SSE)
* Chart.js

### Windows

* Windows Event Log
* Windows Registry
* Windows Services
* Task Scheduler API
* Windows File System

### Security

* MITRE ATT&CK
* File Integrity Monitoring
* Threat Enrichment
* Event Correlation
* Alert Triage

---

## Project Statistics

* 15+ Python modules
* 1,400+ lines of code
* 8 concurrent monitoring engines
* 15 MITRE ATT&CK enrichment rules
* 5 notification channels
* 3 export formats (Log, JSON, CSV)

---

## Lessons Learned

Building this project provided hands-on experience with:

* Windows internals
* Native Windows APIs
* Concurrent programming with threads
* Security event analysis
* False positive identification
* Threat intelligence enrichment
* Real-time monitoring architecture
* Notification pipelines
* System reliability and long-running services

---

## Future Improvements

* YARA rule integration
* Sigma rule support
* Elasticsearch integration
* Splunk integration
* WebSocket dashboard
* Threat correlation engine
* SQLite event history
* Plugin architecture
* Remote agent deployment
* Windows service installation

---

## License

MIT. See [LICENSE](LICENSE). Intended for educational purposes, security research, and defensive monitoring on Windows systems.


## Setup

```powershell
git clone https://github.com/rangga-jakti/windows-security-monitor
cd windows-security-monitor
pip install -r requirements.txt
Copy-Item config.example.py config.py
python main.py
```

Run as Administrator for full access to the Windows Security Event Log.
`config.py` is gitignored on purpose, so notification tokens stay local.
Never commit a filled-in config.

## Tests

```powershell
pip install pytest
pytest -q
```
