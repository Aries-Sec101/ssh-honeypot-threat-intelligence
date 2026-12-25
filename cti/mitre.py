import re
from collections import defaultdict

MITRE_RULES = [
    ("T1033", "System Owner/User Discovery",
     "Discovery", r"\b(whoami|id)\b"),

    ("T1082", "System Information Discovery",
     "Discovery", r"\buname\b"),

    ("T1016", "System Network Configuration Discovery",
     "Discovery", r"\bifconfig\b|\bip\s+addr\b"),

    ("T1057", "Process Discovery",
     "Discovery", r"\bps\b"),

    ("T1049", "System Network Connections Discovery",
     "Discovery", r"\bnetstat\b|\bss\s+-"),

    ("T1087.001", "Local Account Discovery",
     "Discovery", r"\bcat\s+/etc/passwd\b"),

    ("T1105", "Ingress Tool Transfer",
     "Command and Control", r"\bwget\b|\bcurl\b.*https?://"),

    ("T1059.004", "Unix Shell",
     "Execution", r"\b(bash|sh)\s+-[ic]\b"),

    ("T1548.003", "Sudo and Sudo Caching",
     "Privilege Escalation", r"\bsudo\b"),

    ("T1053.003", "Cron",
     "Persistence", r"\bcrontab\b"),

    ("T1098.004", "SSH Authorized Keys",
     "Persistence", r"authorized_keys"),

    ("T1003.008", "/etc/passwd and /etc/shadow",
     "Credential Access", r"/etc/shadow\b"),

    ("T1136.001", "Local Account Creation",
     "Persistence", r"\b(useradd|adduser)\b"),

    ("T1098", "Account Manipulation",
     "Persistence", r"\b(usermod|chpasswd)\b"),

    ("T1562.004", "Disable or Modify System Firewall",
     "Defense Evasion",
     r"\bufw\s+disable\b|\biptables\s+-F\b"),
]


def map_mitre_events(events):
    results = {}
    failed_logins = defaultdict(int)

    def add_match(ip, tid, technique, tactic):
        key = (ip, tid)

        if key not in results:
            results[key] = {
                "Source IP": ip,
                "Technique ID": tid,
                "Technique": technique,
                "Tactic": tactic,
                "Matches": 0,
                "Reference": (
                    "https://attack.mitre.org/techniques/"
                    + tid.replace(".", "/") + "/"
                )
            }

        results[key]["Matches"] += 1

    for event in events:
        ip = event.get("src_ip") or "unknown"
        eventid = str(event.get("eventid") or "").lower()

        if "login.failed" in eventid:
            failed_logins[ip] += 1

        if "command.input" not in eventid:
            continue

        command = str(
            event.get("input")
            or event.get("command")
            or ""
        )

        for tid, technique, tactic, pattern in MITRE_RULES:
            if re.search(pattern, command, re.I):
                add_match(ip, tid, technique, tactic)

    for ip, count in failed_logins.items():
        if count >= 5:
            for _ in range(count):
                add_match(
                    ip,
                    "T1110.001",
                    "Password Guessing",
                    "Credential Access"
                )

    return sorted(
        results.values(),
        key=lambda row: row["Matches"],
        reverse=True
    )
