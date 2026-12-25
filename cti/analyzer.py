
from collections import defaultdict
import re

# Commands are classified by behaviour rather than simple command count.
COMMAND_RULES = {
    "Reconnaissance": [
        r"\bwhoami\b", r"\bid\b", r"\buname\b",
        r"\bifconfig\b", r"\bip\s+addr\b",
        r"\bps\b", r"\bnetstat\b", r"\bss\s+-",
        r"\bcat\s+/etc/passwd\b"
    ],
    "Download Activity": [
        r"\bwget\b", r"\bcurl\b"
    ],
    "Remote Shell / Network Tools": [
        r"\bnc\b", r"\bncat\b", r"\bnetcat\b",
        r"bash\s+-i", r"/dev/tcp/"
    ],
    "Privilege Escalation": [
        r"\bsudo\b", r"\bsu\s+-",
        r"\bchmod\s+777\b", r"\bchmod\s+\+x\b"
    ],
    "Persistence": [
        r"\bcrontab\b", r"authorized_keys",
        r"/etc/rc\.local", r"\bsystemctl\s+enable\b"
    ],
    "Credential Access": [
        r"/etc/shadow", r"\bpasswd\b",
        r"\bchpasswd\b"
    ],
    "Account Modification": [
        r"\buseradd\b", r"\badduser\b",
        r"\busermod\b", r"\buserdel\b"
    ],
    "Firewall Modification": [
        r"\biptables\b", r"\bufw\b"
    ],
}

CATEGORY_WEIGHTS = {
    "Reconnaissance": 4,
    "Download Activity": 12,
    "Remote Shell / Network Tools": 20,
    "Privilege Escalation": 15,
    "Persistence": 18,
    "Credential Access": 18,
    "Account Modification": 12,
    "Firewall Modification": 10,
}


def extract_urls(text):
    if not text:
        return []

    return re.findall(
        r"https?://[^\s\"'<>]+",
        str(text),
        flags=re.I
    )


def classify_command(command):
    command = str(command).lower()
    categories = []

    for category, patterns in COMMAND_RULES.items():
        if any(re.search(pattern, command) for pattern in patterns):
            categories.append(category)

    return categories


def analyze_events(events):

    profiles = defaultdict(lambda: {
        "events": 0,
        "failed_logins": 0,
        "successful_logins": 0,
        "commands": 0,
        "downloads": 0,
        "usernames": set(),
        "passwords": set(),
        "commands_seen": [],
        "suspicious_commands": set(),
        "categories": set(),
        "urls": set(),
        "first_seen": None,
        "last_seen": None,
    })

    for event in events:

        ip = event.get("src_ip") or "unknown"
        p = profiles[ip]

        p["events"] += 1

        timestamp = event.get("timestamp")

        if timestamp:
            if not p["first_seen"] or timestamp < p["first_seen"]:
                p["first_seen"] = timestamp

            if not p["last_seen"] or timestamp > p["last_seen"]:
                p["last_seen"] = timestamp

        eventid = (event.get("eventid") or "").lower()

        if "login.failed" in eventid:
            p["failed_logins"] += 1

        elif "login.success" in eventid:
            p["successful_logins"] += 1

        if "command.input" in eventid:

            p["commands"] += 1

            command = str(
                event.get("input") or event.get("command") or ""
            ).strip()

            if command:

                p["commands_seen"].append(command[:300])

                categories = classify_command(command)

                if categories:
                    p["suspicious_commands"].add(command[:300])
                    p["categories"].update(categories)

                p["urls"].update(extract_urls(command))

        if "download" in eventid or event.get("url"):
            p["downloads"] += 1

        for field in ("input", "url", "outfile"):
            p["urls"].update(
                extract_urls(event.get(field, ""))
            )

        if event.get("username"):
            p["usernames"].add(str(event["username"]))

        if event.get("password"):
            # Count unique passwords internally.
            # Never expose plaintext passwords in the report.
            p["passwords"].add(str(event["password"]))

    results = []

    for ip, p in profiles.items():

        # Explainable heuristic risk score.
        failed_score = min(p["failed_logins"] * 2, 20)
        success_score = min(p["successful_logins"] * 8, 16)
        download_score = min(p["downloads"] * 12, 24)

        category_score = sum(
            CATEGORY_WEIGHTS.get(category, 0)
            for category in p["categories"]
        )

        score = min(
            100,
            failed_score
            + success_score
            + download_score
            + category_score
        )

        level = (
            "Critical" if score >= 75 else
            "High" if score >= 45 else
            "Medium" if score >= 20 else
            "Low"
        )

        reasons = []

        if p["failed_logins"]:
            reasons.append(
                f"{p['failed_logins']} failed login attempt(s)"
            )

        if p["successful_logins"]:
            reasons.append(
                f"{p['successful_logins']} successful login(s)"
            )

        if p["downloads"]:
            reasons.append(
                f"{p['downloads']} download-related event(s)"
            )

        for category in sorted(p["categories"]):
            reasons.append(
                f"Detected {category.lower()} behaviour"
            )

        results.append({
            "src_ip": ip,
            "events": p["events"],
            "failed_logins": p["failed_logins"],
            "successful_logins": p["successful_logins"],
            "commands": p["commands"],
            "downloads": p["downloads"],
            "unique_usernames": len(p["usernames"]),
            "unique_passwords": len(p["passwords"]),
            "usernames": sorted(p["usernames"]),

            # Do not expose plaintext credentials.
            "passwords": [],

            "commands_seen": p["commands_seen"][-20:],
            "suspicious_commands": sorted(p["suspicious_commands"]),
            "behaviour_categories": sorted(p["categories"]),
            "risk_factors": reasons,
            "urls": sorted(p["urls"]),
            "risk_score": score,
            "risk_level": level,
            "first_seen": p["first_seen"],
            "last_seen": p["last_seen"],
        })

    return sorted(
        results,
        key=lambda item: item["risk_score"],
        reverse=True
    )
