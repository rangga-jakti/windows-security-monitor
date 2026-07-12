"""
Alert Enricher - MITRE ATT&CK mapping, Severity, Investigation Guide
"""
MITRE = {
    "T1110": "T1110 - Brute Force",
    "T1059": "T1059 - Command & Scripting Interpreter",
    "T1059.001": "T1059.001 - PowerShell",
    "T1543": "T1543 - Create or Modify System Process",
    "T1547": "T1547 - Boot/Logon Autostart Execution",
    "T1565": "T1565 - Data Manipulation",
    "T1571": "T1571 - Non-Standard Port",
    "T1091": "T1091 - Replication Through Removable Media",
    "T1112": "T1112 - Modify Registry",
}
SEVERITY_LABEL = {
    "Low":      "[ LOW      ]",
    "Medium":   "[ MEDIUM   ]",
    "High":     "[ HIGH     ]",
    "Critical": "[ CRITICAL ]",
}
ENRICHMENT_DB = [
    {
        "match_category": "Login",
        "match_title": "Multiple Failed Login",
        "severity": "High",
        "mitre": "T1110 - Brute Force",
        "reason": "Multiple failed login attempts detected within a short time window. This pattern is consistent with brute force or credential stuffing attacks.",
        "investigation": [
            "Check Windows Event ID 4625 for full login failure details.",
            "Determine if source IP is local (127.0.0.1) or remote - remote is more critical.",
            "Check if the targeted username exists and has admin privileges.",
            "Review Event ID 4624 to see if any login eventually succeeded.",
            "If source is remote, check firewall logs and consider blocking the IP.",
        ],
    },
    {
        "match_category": "Login",
        "match_title": "Failed Login Attempt",
        "severity": "Medium",
        "mitre": "T1110 - Brute Force",
        "reason": "A single failed login attempt was detected. Could be a user typo or the beginning of a brute force attempt.",
        "investigation": [
            "Check Windows Event ID 4625 for login failure reason code.",
            "Verify if the username is valid - invalid usernames may indicate enumeration.",
            "Monitor for repeated failures within 60 seconds.",
            "Check source IP - 127.0.0.1 is local, other IPs may indicate remote access attempt.",
        ],
    },
    {
        "match_category": "Process",
        "match_title": "Suspicious Process",
        "severity": "High",
        "mitre": "T1059.001 - PowerShell",
        "reason": "A process known to be abused by attackers was detected. PowerShell and CMD are commonly used for payload execution and lateral movement.",
        "investigation": [
            "Check the parent process - if spawned by Office/browser, treat as Critical.",
            "Inspect the full command line for encoded payloads (-enc, -encodedcommand).",
            "Check if the process made any network connections after spawning.",
            "If command line contains bypass, hidden, or iex - isolate immediately.",
        ],
    },
    {
        "match_category": "Service",
        "match_title": "New Service",
        "severity": "High",
        "mitre": "T1543 - Create or Modify System Process",
        "reason": "A new Windows service was installed. Attackers frequently install malicious services for persistence.",
        "investigation": [
            "Check the service binary path - legitimate services point to system directories.",
            "Verify the service publisher via digital signature.",
            "If binary is in temp/user folder, treat as Critical.",
        ],
    },
    {
        "match_category": "Service",
        "match_title": "Service Status Changed",
        "severity": "Low",
        "mitre": "T1543 - Create or Modify System Process",
        "reason": "A Windows service changed its running state. Most service changes are legitimate Windows background activity.",
        "investigation": [
            "Check if the service change correlates with user activity or scheduled tasks.",
            "For critical services (Defender, Firewall), investigate immediately if stopped.",
        ],
    },
    {
        "match_category": "Service",
        "match_title": "Service Removed",
        "severity": "Medium",
        "mitre": "T1543 - Create or Modify System Process",
        "reason": "A Windows service was removed. Attackers sometimes remove security services to disable protection.",
        "investigation": [
            "If a security service (AV, EDR) was removed - treat as Critical.",
            "Check System Event Log for service removal events.",
        ],
    },
    {
        "match_category": "File",
        "match_title": "File Modified",
        "severity": "Medium",
        "mitre": "T1565 - Data Manipulation",
        "reason": "A monitored file was modified. Unexpected changes may indicate malware tampering or ransomware.",
        "investigation": [
            "Identify which process modified the file using Process Monitor.",
            "Check if the file extension changed - ransomware often renames files.",
            "Compare file hash with known-good baseline.",
        ],
    },
    {
        "match_category": "File",
        "match_title": "New File",
        "severity": "Low",
        "mitre": "T1565 - Data Manipulation",
        "reason": "A new file appeared in a monitored directory. Could be a legitimate download or a dropped payload.",
        "investigation": [
            "Check file extension - executables in user folders are suspicious.",
            "Scan the file with Windows Defender or VirusTotal if origin is unknown.",
        ],
    },
    {
        "match_category": "File",
        "match_title": "File Deleted",
        "severity": "Low",
        "mitre": "T1565 - Data Manipulation",
        "reason": "A monitored file was deleted. Attackers often delete logs to cover their tracks.",
        "investigation": [
            "Check if the deletion was user-initiated or automatic.",
            "If log files were deleted - treat as High and investigate immediately.",
        ],
    },
    {
        "match_category": "Network",
        "match_title": "SUSPICIOUS",
        "severity": "High",
        "mitre": "T1571 - Non-Standard Port",
        "reason": "A network connection to a port associated with attack tools or backdoors was detected.",
        "investigation": [
            "Identify the process making the connection and verify its legitimacy.",
            "Check the remote IP against threat intelligence (VirusTotal, AbuseIPDB).",
            "Port 4444 = Metasploit default; 1337/6666/31337 = common backdoor ports.",
            "If process is powershell.exe making outbound connection - Critical.",
        ],
    },
    {
        "match_category": "Registry",
        "match_title": "New Registry Value Added",
        "severity": "High",
        "mitre": "T1547 - Boot/Logon Autostart Execution",
        "reason": "A new value was added to a monitored registry key. Run keys are primary persistence mechanisms used by malware.",
        "investigation": [
            "Identify the executable path in the registry value data.",
            "Verify the binary is signed and from a known publisher.",
            "Check if the addition correlates with a software installation.",
            "Review Autoruns (Sysinternals) for full startup persistence view.",
        ],
    },
    {
        "match_category": "Registry",
        "match_title": "Registry Value Modified",
        "severity": "Medium",
        "mitre": "T1112 - Modify Registry",
        "reason": "An existing registry value in a security-sensitive location was modified.",
        "investigation": [
            "Compare old vs new value - changes to UAC or Defender settings are Critical.",
            "Check if Winlogon values were modified - used for persistence.",
        ],
    },
    {
        "match_category": "USB",
        "match_title": "Removable Drive Connected",
        "severity": "Medium",
        "mitre": "T1091 - Replication Through Removable Media",
        "reason": "A removable storage device was connected. USB drives are a common vector for malware and data exfiltration.",
        "investigation": [
            "Verify the drive belongs to a trusted user.",
            "Check for autorun.inf file on the drive.",
            "Monitor for unusual file copies from system to the drive.",
        ],
    },
    {
        "match_category": "USB",
        "match_title": "Removable Drive Disconnected",
        "severity": "Low",
        "mitre": "T1091 - Replication Through Removable Media",
        "reason": "A removable storage device was disconnected.",
        "investigation": [
            "Verify no sensitive files were copied to the drive before disconnection.",
        ],
    },
    {
        "match_category": "Startup",
        "match_title": "New Startup Item",
        "severity": "High",
        "mitre": "T1547 - Boot/Logon Autostart Execution",
        "reason": "A new item was added to the Windows Startup folder. This program will execute automatically every login.",
        "investigation": [
            "Identify the executable or script added to the startup folder.",
            "Verify it was added by a known installer.",
            "If added without user action - treat as Critical.",
            "Review with Autoruns (Sysinternals) for full context.",
        ],
    },
]
def enrich(category: str, title: str) -> dict:
    for entry in ENRICHMENT_DB:
        cat_match = entry["match_category"].lower() == category.lower()
        title_match = entry["match_title"].lower() in title.lower()
        if cat_match and title_match:
            return {
                "severity": entry["severity"],
                "mitre": entry["mitre"],
                "reason": entry["reason"],
                "investigation": entry["investigation"],
            }
    return None
