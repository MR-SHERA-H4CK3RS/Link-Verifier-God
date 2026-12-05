
# ============================================================
# SHERU LINK VERIFICATION
# ADVANCED DOMAIN INTELLIGENCE ENGINE
# ============================================================

import socket
import whois
import tldextract

from datetime import datetime, timezone
from urllib.parse import urlsplit

from security_utils import normalize_url, URLSecurityError


WHOIS_TIMEOUT = 12


def extract_registered_domain(hostname):
    """Extract the registered domain."""

    result = tldextract.extract(
        hostname,
        include_psl_private_domains=True
    )

    if not result.suffix:
        return None

    return f"{result.domain}.{result.suffix}"


def normalize_date(value):
    """Normalize WHOIS dates into ISO format."""

    if isinstance(value, list):
        value = next(
            (item for item in value if item is not None),
            None
        )

    if not isinstance(value, datetime):
        return None

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def calculate_domain_age(creation_date):
    """Calculate approximate domain age in days."""

    if not creation_date:
        return None

    now = datetime.now(timezone.utc)

    age = now - creation_date

    return max(0, age.days)


def normalize_list(value):
    """Convert WHOIS values into clean lists."""

    if not value:
        return []

    if isinstance(value, str):
        return [value]

    if isinstance(value, (list, tuple, set)):
        return sorted(set(str(item) for item in value if item))

    return [str(value)]


def inspect_registration_privacy(data):
    """Look for possible registration privacy indicators."""

    text = " ".join(
        str(data.get(field, ""))
        for field in (
            "org",
            "name",
            "registrant",
            "emails"
        )
    ).lower()

    indicators = [
        "privacy",
        "proxy",
        "redacted",
        "whoisguard",
        "domains by proxy",
        "contact privacy"
    ]

    detected = [
        item for item in indicators
        if item in text
    ]

    return {
        "privacy_indicators": detected,
        "possible_privacy_protection": bool(detected)
    }


def analyze_domain(url):
    """Perform WHOIS-based domain intelligence."""

    normalized = normalize_url(url)
    hostname = urlsplit(normalized).hostname

    if not hostname:
        raise URLSecurityError("Hostname unavailable.")

    domain = extract_registered_domain(hostname)

    if not domain:
        return {
            "hostname": hostname,
            "status": "UNAVAILABLE",
            "reason": "A registered domain could not be identified."
        }

    # WHOIS lookup
    previous_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(WHOIS_TIMEOUT)

    try:
        try:
            result = whois.whois(domain)

            creation_date = normalize_date(
                getattr(result, "creation_date", None)
            )

            expiration_date = normalize_date(
                getattr(result, "expiration_date", None)
            )

            updated_date = normalize_date(
                getattr(result, "updated_date", None)
            )

            age_days = calculate_domain_age(creation_date)

            privacy = inspect_registration_privacy({
                "org": getattr(result, "org", None),
                "name": getattr(result, "name", None),
                "registrant": getattr(result, "registrant", None),
                "emails": getattr(result, "emails", None)
            })

            return {
                "hostname": hostname,
                "registered_domain": domain,

                "registrar": getattr(result, "registrar", None),

                "creation_date": (
                    creation_date.isoformat()
                    if creation_date else None
                ),

                "expiration_date": (
                    expiration_date.isoformat()
                    if expiration_date else None
                ),

                "last_updated": (
                    updated_date.isoformat()
                    if updated_date else None
                ),

                "domain_age_days": age_days,

                "nameservers": normalize_list(
                    getattr(result, "name_servers", None)
                ),

                "domain_status": normalize_list(
                    getattr(result, "status", None)
                ),

                "privacy_analysis": privacy,

                "lookup_status": "SUCCESS",
                "limitations": (
                    "WHOIS data may be incomplete, outdated "
                    "or privacy-redacted."
                )
            }

        except Exception as error:

            return {
                "hostname": hostname,
                "registered_domain": domain,
                "lookup_status": "FAILED",
                "error": str(error),
                "domain_age_days": None
            }

    finally:
        socket.setdefaulttimeout(previous_timeout)


# ============================================================
# STANDALONE TEST
# ============================================================

if __name__ == "__main__":

    print("\n=== SHERU DOMAIN INTELLIGENCE ===\n")

    target = input("[+] Enter website URL: ").strip()

    try:

        result = analyze_domain(target)

        print("\n========== DOMAIN INTELLIGENCE ==========")

        for key, value in result.items():
            print(f"\n{key}: {value}")

        print("\n=========================================")

    except URLSecurityError as error:

        print(f"\n[!] REJECTED: {error}")
  
