
# ============================================================
# SHERU LINK VERIFICATION
# DEEP URL INTELLIGENCE ENGINE
# ============================================================

import re
import math
from collections import Counter
from urllib.parse import urlsplit, parse_qsl, unquote

import tldextract

from security_utils import normalize_url, URLSecurityError


SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "ow.ly", "buff.ly",
    "rebrand.ly", "tiny.cc"
}

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "verification",
    "account", "password", "secure", "wallet",
    "banking", "payment", "update", "confirm",
    "recover", "authentication"
}

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".apk", ".scr", ".bat",
    ".cmd", ".msi", ".ps1", ".vbs",
    ".jar", ".zip", ".rar"
}

BRAND_NAMES = {
    "google", "microsoft", "apple", "amazon",
    "paypal", "facebook", "instagram",
    "netflix", "telegram", "whatsapp",
    "binance", "steam"
}


def calculate_entropy(value):
    """Calculate Shannon entropy of a string."""

    if not value:
        return 0.0

    length = len(value)
    frequencies = Counter(value)

    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in frequencies.values()
    )

    return round(entropy, 3)


def inspect_shortener(domain):
    """Check known URL shortener domains."""

    return domain.lower() in SHORTENERS


def inspect_keywords(url):
    """Find suspicious URL keywords."""

    lowered = unquote(url).lower()

    return [
        keyword
        for keyword in sorted(SUSPICIOUS_KEYWORDS)
        if keyword in lowered
    ]


def inspect_brand_impersonation(domain):
    """Identify possible brand impersonation indicators."""

    domain = domain.lower()

    findings = []

    extracted = tldextract.extract(domain)

    registered_domain = extracted.domain

    for brand in BRAND_NAMES:

        if brand in registered_domain and registered_domain != brand:
            findings.append({
                "brand": brand,
                "observed_domain": domain,
                "reason": "Brand name appears inside a different registered domain."
            })

    return findings


def inspect_download_path(path):
    """Detect potentially executable download extensions."""

    lowered = path.lower()

    return [
        extension
        for extension in SUSPICIOUS_EXTENSIONS
        if lowered.endswith(extension)
    ]


def inspect_query_parameters(query):
    """Analyze URL query parameter names."""

    parameters = parse_qsl(
        query,
        keep_blank_values=True
    )

    suspicious = []

    sensitive_names = {
        "token", "password", "passwd",
        "secret", "auth", "session",
        "apikey", "access_token"
    }

    for name, value in parameters:

        if name.lower() in sensitive_names:
            suspicious.append({
                "parameter": name,
                "reason": "Potentially sensitive parameter name."
            })

    return {
        "parameter_count": len(parameters),
        "sensitive_parameter_names": suspicious
    }


def analyze_url(url):

    normalized = normalize_url(url)
    parsed = urlsplit(normalized)

    hostname = parsed.hostname or ""

    extracted = tldextract.extract(
        hostname,
        include_psl_private_domains=True
    )

    registered_domain = (
        f"{extracted.domain}.{extracted.suffix}"
        if extracted.suffix
        else hostname
    )

    path = parsed.path

    findings = []

    if inspect_shortener(registered_domain):
        findings.append("Known URL shortener detected.")

    keywords = inspect_keywords(normalized)

    if keywords:
        findings.append("Suspicious keywords found in URL.")

    brands = inspect_brand_impersonation(registered_domain)

    if brands:
        findings.append("Potential brand impersonation indicators.")

    extensions = inspect_download_path(path)

    if extensions:
        findings.append("Potentially executable download path.")

    if len(hostname) > 50:
        findings.append("Unusually long hostname.")

    if hostname.count(".") >= 4:
        findings.append("Deep subdomain structure.")

    if "xn--" in hostname:
        findings.append("Punycode hostname detected.")

    query_analysis = inspect_query_parameters(parsed.query)

    if query_analysis["sensitive_parameter_names"]:
        findings.append("Potentially sensitive query parameter names.")

    return {
        "original_url": url,
        "normalized_url": normalized,

        "protocol": parsed.scheme,
        "hostname": hostname,
        "subdomain": extracted.subdomain,
        "registered_domain": registered_domain,
        "suffix": extracted.suffix,

        "path": path,
        "query": parsed.query,
        "fragment": parsed.fragment,

        "hostname_length": len(hostname),
        "url_length": len(normalized),

        "hostname_entropy": calculate_entropy(hostname),

        "is_shortener": inspect_shortener(registered_domain),

        "suspicious_keywords": keywords,
        "brand_indicators": brands,
        "download_extensions": extensions,

        "query_analysis": query_analysis,

        "findings": findings
    }


if __name__ == "__main__":

    print("\n=== SHERU DEEP URL ANALYZER ===\n")

    target = input("[+] Enter URL: ").strip()

    try:
        result = analyze_url(target)

        for key, value in result.items():
            print(f"\n{key}: {value}")

    except URLSecurityError as error:
        print(f"\n[!] REJECTED: {error}")
