import ipaddress
from urllib.parse import urlparse

from .db import get_events
from .analyzer import analyze_events

def classify_ip(ip):
    """Classify an observed source IP address."""

    try:
        address = ipaddress.ip_address(ip)

        documentation_ranges = [
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
            ipaddress.ip_network("2001:db8::/32")
        ]

        if address.is_loopback:
            return "Informational", "Loopback address used for local testing"

        if any(address in network for network in documentation_ranges):
            return "Informational", "Reserved documentation address"

        if address.is_private:
            return "Informational", "Private network address"

        if not address.is_global:
            return "Informational", "Reserved or non-global IP address"

        return "Needs Investigation", "Public IP address requiring further analysis"

    except ValueError:
        return "Informational", "Invalid IP address"

def classify_url(url):
    """Classify an observed URL using simple heuristic rules."""

    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower()
    path = parsed.path.lower()

    if domain.endswith(".invalid"):
        return "Informational", "Reserved example domain"

    suspicious_terms = [
        "payload", "script", "shell", "malware",
        "download", "exe", "sh"
    ]

    if any(term in path for term in suspicious_terms):
        return "Suspicious", "URL contains a potentially suspicious download or script pattern"

    return "Needs Investigation", "URL requires further analysis"


def extract_domains(urls):
    domains = set()

    for url in urls:
        try:
            hostname = urlparse(url).hostname

            if hostname:
                domains.add(hostname.lower())

        except ValueError:
            continue

    return sorted(domains)


def extract_ip_addresses(events):
    ip_addresses = set()

    for event in events:
        ip = event.get("src_ip")

        if not ip:
            continue

        try:
            validated_ip = ipaddress.ip_address(str(ip))
            ip_addresses.add(str(validated_ip))

        except ValueError:
            continue

    return sorted(ip_addresses)


def build_ioc_report():

    events = get_events()
    profiles = analyze_events(events)

    ioc_records = []

    for profile in profiles:

        source_ip = profile["src_ip"]

        if source_ip != "unknown":

            classification, reason = classify_ip(source_ip)

            ioc_records.append({
                "type": "Source IP",
                "value": source_ip,
                "source_ip": source_ip,
                "classification": classification,
                "reason": reason
            })

        for url in profile["urls"]:

            classification, reason = classify_url(url)

            ioc_records.append({
                "type": "URL",
                "value": url,
                "source_ip": source_ip,
                "classification": classification,
                "reason": reason
            })

        for domain in extract_domains(profile["urls"]):

            ioc_records.append({
                "type": "Domain",
                "value": domain,
                "source_ip": source_ip,
                "classification": "Informational" if domain.endswith(".invalid")
                else "Needs Investigation",
                "reason": "Reserved example domain" if domain.endswith(".invalid")
                else "Domain requires further analysis"
            })

    return ioc_records
