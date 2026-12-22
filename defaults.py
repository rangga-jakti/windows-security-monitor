"""Built-in default settings.

The tool runs with these values out of the box. To change anything,
copy config.example.py to config.py and edit the copy. config.py is
gitignored so tokens and passwords stay on your machine. Any value set
in config.py overrides the default with the same name here.
"""

# Dashboard. Binds to localhost only by default because it has no
# login. Only change DASHBOARD_HOST if you understand that anyone who
# can reach the port can read every alert.
DASHBOARD_ENABLED = True
DASHBOARD_HOST = "127.0.0.1"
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

# Folders watched for integrity changes, and file names to skip there
WATCHED_FOLDERS = []
EXCLUDED_FILES = set()

# Suspicious process heuristics
SUSPICIOUS_PROCESS_NAMES = ["mimikatz.exe", "psexec.exe", "nc.exe", "ncat.exe"]
SUSPICIOUS_PARENTS = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"]
# Shells and script hosts that should never be spawned by an Office app
SUSPICIOUS_CHILD_PROCESSES = [
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
]
SUSPICIOUS_CMDLINE_KEYWORDS = ["-enc", "-encodedcommand", "bypass", "hidden", "iex"]

# Notifications, disabled by default. Empty category set means all
# categories are sent.
NOTIFY_CATEGORIES = set()
TELEGRAM_ENABLED = False
TELEGRAM_BOT_TOKEN = ""
TELEGRAM_CHAT_ID = ""
DISCORD_ENABLED = False
DISCORD_WEBHOOK_URL = ""

# Email via Gmail SMTP. GMAIL_APP_PASSWORD must be a Google App
# Password, not the account password.
EMAIL_ENABLED = False
EMAIL_CATEGORIES = set()
GMAIL_ADDRESS = ""
GMAIL_APP_PASSWORD = ""
EMAIL_RECIPIENT = ""
