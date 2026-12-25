
import json
from datetime import datetime, timezone
from collections import Counter

from .db import get_events
from .analyzer import analyze_events


def build_report():
    events = get_events()
    profiles = analyze_events(events)

    # Count attackers at each risk level
    risk_distribution = Counter(
        profile["risk_level"] for profile in profiles
    )

    # Count captured event types
    event_distribution = Counter(
        event.get("eventid", "unknown") for event in events
    )

    # Prepare attacker information
    top_attackers = []

    for profile in sorted(
        profiles,
        key=lambda item: item["risk_score"],
        reverse=True
    )[:20]:

        top_attackers.append({
            "source_ip": profile["src_ip"],
            "risk_score": profile["risk_score"],
            "risk_level": profile["risk_level"],
            "failed_logins": profile["failed_logins"],
            "successful_logins": profile["successful_logins"],
            "downloads": profile["downloads"],
            "behaviour_categories": profile["behaviour_categories"],
            "risk_factors": profile["risk_factors"],
            "suspicious_commands": profile["suspicious_commands"]
        })

    return {
        "project": "Cyber Threat Intelligence and Attacker Behaviour Analysis System",

        "generated_at": datetime.now(timezone.utc).isoformat(),

        "summary": {
            "total_events": len(events),
            "unique_source_ips": len(profiles),
            "high_or_critical_sources": sum(
                profile["risk_level"] in ("High", "Critical")
                for profile in profiles
            )
        },

        "risk_distribution": dict(risk_distribution),

        "event_distribution": dict(event_distribution),

        "top_attackers": top_attackers,

        "methodology": (
            "Rule-based heuristic risk scoring based on observed login "
            "activity, downloads and suspicious command behaviour. "
            "Scores are indicators for investigation, not definitive "
            "proof of malicious activity or attacker attribution."
        )
    }


def write_report(path):
    report = build_report()

    with open(path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    return report
