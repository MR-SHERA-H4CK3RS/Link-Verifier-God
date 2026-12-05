
# ============================================================
# SHERU LINK VERIFICATION
# ADVANCED PHISHING DETECTION ENGINE
# ============================================================

import re
from difflib import SequenceMatcher
from urllib.parse import urlsplit, unquote

import tldextract

from security_utils import normalize_url, URLSecurityError


# Known brand domains for comparison.
# This is a small seed list, not a complete brand database.

BRANDS = {
    "google": ["google.com"],
    "microsoft": ["microsoft.com"],
    "apple": ["apple.com"],
    "amazon": ["amazon.com"],
    "paypal": ["paypal.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "telegram": ["telegram.org", "telegram.me"],
    "whatsapp": ["whatsapp.com"],
    "binance": ["binance.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
}

PHISHING_KEYWORDS = {
    "login", "signin", "verify", "verification",
    "account", "password", "secure", "wallet",
    "banking", "payment", "confirm", "recover",
    "update", "authentication", "reset"
}

SUSPICIOUS_DOMAIN_WORDS = {
    "verify", "secure", "account", "support",
    "login", "official", "update", "recovery"
}


def get_registered_domain(hostname):
    """Extract the registrable domain."""

    extracted = tldextract.extract(
        hostname,
        include_psl_private_domains=True
    )

    if not extracted.suffix:
        return hostname.lower()

    return f"{extracted.domain}.{extracted.suffix}".lower()


def similarity(first, second):
    """Calculate string similarity."""

    return round(
        SequenceMatcher(None, first, second).ratio() * 100,
        2
    )


def detect_brand_impersonation(domain):
    """Compare the target domain against known brands."""

    registered = get_registered_domain(domain)
    findings = []

    for brand, official_domains in BRANDS.items():

        official_roots = [
            get_registered_domain(item).split(".")[0]
            for item in official_domains
        ]

        target_root = registered.split(".")[0]

        for official_root in official_roots:

            score = similarity(target_root, official_root)

            contains_brand = brand in target_root

            if target_root == official_root:
                continue

            if score >= 75 or contains_brand:

                findings.append({
                    "brand": brand,
                    "target_domain": registered,
                    "similarity": score,
                    "indicator": (
                        "Brand name embedded in domain"
                        if contains_brand
                        else "Lookalike domain similarity"
                    ),
                    "severity": (
                        "HIGH"
                        if score >= 90
                        else "MEDIUM"
                    )
                })

    return findings


def detect_punycode(hostname):
    """Identify internationalized hostname indicators."""

    if "xn--" in hostname.lower():

        return {
            "detected": True,
            "reason": "Punycode label found in hostname."
        }

    return {
        "detected": False,
        "reason": "No Punycode label detected."
    }


def detect_phishing_keywords(url):
    """Find suspicious authentication-related terms."""

    decoded = unquote(url).lower()

    found = sorted(
        keyword
        for keyword in PHISHING_KEYWORDS
        if re.search(
            rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])",
            decoded
        )
    )

    return found


def inspect_subdomains(hostname):
    """Inspect hostname structure for suspicious combinations."""

    findings = []

    labels = hostname.lower().split(".")

    if len(labels) >= 5:
        findings.append("Unusually deep subdomain structure.")

    for label in labels[:-1]:

        if label in SUSPICIOUS_DOMAIN_WORDS:
            findings.append(
                f"Sensitive-looking subdomain label: {label}"
            )

    return findings


def detect_ip_host(hostname):
    """Identify URLs using an IP address instead of a domain."""

    import ipaddress

    try:
        ipaddress.ip_address(hostname)

        return True

    except ValueError:
        return False


def analyze_phishing(url):
    """Run the complete phishing indicator inspection."""

    normalized = normalize_url(url)
    parsed = urlsplit(normalized)

    hostname = parsed.hostname or ""
    registered = get_registered_domain(hostname)

    brand_findings = detect_brand_impersonation(hostname)
    keyword_findings = detect_phishing_keywords(normalized)
    subdomain_findings = inspect_subdomains(hostname)
    punycode = detect_punycode(hostname)
    ip_host = detect_ip_host(hostname)

    evidence = []

    if brand_findings:
        evidence.append(
            "Potential brand impersonation detected."
        )

    if keyword_findings:
        evidence.append(
            "Authentication-related keywords detected."
        )

    if subdomain_findings:
        evidence.extend(subdomain_findings)

    if punycode["detected"]:
        evidence.append(
            "Internationalized/Punycode hostname detected."
        )

    if ip_host:
        evidence.append(
            "Website uses an IP address as its hostname."
        )

    return {
        "target": normalized,
        "hostname": hostname,
        "registered_domain": registered,

        "brand_impersonation": brand_findings,
        "phishing_keywords": keyword_findings,
        "subdomain_findings": subdomain_findings,
        "punycode": punycode,
        "ip_based_url": ip_host,

        "evidence": evidence,

        "analysis_status": "COMPLETED",
        "verdict": "REQUIRES_CORRELATION"
    }


# ============================================================
# STANDALONE TEST
# ============================================================

if __name__ == "__main__":

    print("\n=== SHERU PHISHING DETECTOR ===\n")

    target = input("[+] Enter URL: ").strip()

    try:

        result = analyze_phishing(target)

        print("\n========== PHISHING ANALYSIS ==========")

        for key, value in result.items():
            print(f"\n{key}: {value}")

        print("\n=======================================")

    except URLSecurityError as error:

        print(f"\n[!] URL REJECTED: {error}")
          
