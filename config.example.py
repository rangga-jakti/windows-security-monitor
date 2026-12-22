"""Copy this file to config.py and fill in your own values.

config.py is gitignored. Never commit real tokens.
"""

# Dashboard
DASHBOARD_ENABLED = True
DASHBOARD_PORT = 5000

# Logging and export
LOG_FILE = "security_monitor.log"
EXPORT_JSON_ENABLED = True
EXPORT_JSON_FILE = "security_alerts.json"
EXPORT_CSV_ENABLED = True
EXPORT_CSV_FILE = "security_alerts.csv"

# Monitor intervals in seconds
POLL_INTERVAL_SECONDS = 2
NETWORK_CHECK_INTERVAL_SECONDS = 5
REGISTRY_CHECK_INTERVAL_SECONDS = 10
SERVICE_CHECK_INTERVAL_SECONDS = 10
STARTUP_CHECK_INTERVAL_SECONDS = 30
USB_CHECK_INTERVAL_SECONDS = 5
FILE_SCAN_INTERVAL_SECONDS = 60
LOGIN_CHECK_INTERVAL_SECONDS = 10
LOG_ALL_NETWORK = False

# Failed login detection
FAILED_LOGIN_EVENT_ID = 4625
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_SECONDS = 300

# Folders watched for integrity changes
WATCHED_FOLDERS = []

# Suspicious process heuristics
SUSPICIOUS_PROCESS_NAMES = ["mimikatz.exe", "psexec.exe", "nc.exe", "ncat.exe"]
SUSPICIOUS_PARENTS = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"]
SUSPICIOUS_CMDLINE_KEYWORDS = ["-enc", "-encodedcommand", "bypass", "hidden", "iex"]

# Notifications, disabled by default
TELEGRAM_ENABLED = False
TELEGRAM_BOT_TOKEN = ""
TELEGRAM_CHAT_ID = ""
DISCORD_ENABLED = False
DISCORD_WEBHOOK_URL = ""
