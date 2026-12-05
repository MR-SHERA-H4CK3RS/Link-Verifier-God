
# ============================================================
# SHERU LINK VERIFICATION
# SECURITY UTILITIES - GOD MODE
# ============================================================

import re
import ipaddress
from urllib.parse import urlsplit, urlunsplit, unquote
import idna

MAX_URL_LENGTH = 4096

ALLOWED_SCHEMES = {"http", "https"}

SUSPICIOUS_CHARACTERS = [
    "\\",
    "\r",
    "\n",
    "\t",
    "\x00"
]


class URLSecurityError(Exception):
    """Raised when a URL fails security validation."""
    pass


def normalize_url(url):
    """Normalize and validate a URL."""

    if not isinstance(url, str):
        raise URLSecurityError("URL must be text.")

    url = url.strip()

    if not url:
        raise URLSecurityError("URL cannot be empty.")

    if len(url) > MAX_URL_LENGTH:
        raise URLSecurityError("URL exceeds maximum length.")

    if any(char in url for char in SUSPICIOUS_CHARACTERS):
        raise URLSecurityError("URL contains forbidden characters.")

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise URLSecurityError("URL contains control characters.")

    if re.search(r"%(?![0-9a-fA-F]{2})", url):
        raise URLSecurityError("Malformed percent encoding.")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        scheme = parsed.scheme.lower()

        if scheme not in ALLOWED_SCHEMES:
            raise URLSecurityError("Only HTTP and HTTPS URLs are allowed.")

        if not parsed.hostname:
            raise URLSecurityError("Hostname is missing.")

        if parsed.username or parsed.password:
            raise URLSecurityError("URLs containing embedded credentials are rejected.")

        hostname = parsed.hostname.rstrip(".").lower()

        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            try:
                hostname = idna.encode(
                    hostname,
                    uts46=True,
                    std3_rules=True
                ).decode("ascii")
            except idna.IDNAError:
                raise URLSecurityError("Invalid internationalized hostname.")

        port = parsed.port

        if port is not None and not (1 <= port <= 65535):
            raise URLSecurityError("Invalid port number.")

        netloc = f"[{hostname}]" if ":" in hostname else hostname

        if port is not None:
            netloc += f":{port}"

        return urlunsplit((
            scheme,
            netloc,
            parsed.path or "/",
            parsed.query,
            parsed.fragment
        ))

    except ValueError as error:
        raise URLSecurityError(f"Invalid URL: {error}")


def extract_hostname(url):
    """Extract a validated hostname."""

    normalized = normalize_url(url)
    return urlsplit(normalized).hostname


def inspect_ip(hostname):
    """Identify IP addresses and restricted destinations."""

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return {
            "is_ip": False,
            "restricted": False,
            "reason": "Hostname is not an IP literal."
        }

    restricted = (
        not address.is_global
    )

    return {
        "is_ip": True,
        "address": str(address),
        "version": address.version,
        "private": address.is_private,
        "loopback": address.is_loopback,
        "reserved": address.is_reserved,
        "multicast": address.is_multicast,
        "link_local": address.is_link_local,
        "restricted": restricted,
        "reason": (
            "Non-global IP address detected."
            if restricted
            else "Global IP address detected."
        )
    }


def inspect_url_patterns(url):
    """Detect suspicious URL characteristics."""

    decoded = unquote(url)
    parsed = urlsplit(url)
    hostname = parsed.hostname or ""

    findings = []

    if "@" in parsed.netloc:
        findings.append("AT symbol in URL authority")

    if hostname.count("-") >= 3:
        findings.append("Multiple hyphens in hostname")

    if hostname.count(".") >= 4:
        findings.append("Unusually deep subdomain structure")

    if re.search(r"\d{1,3}(?:\.\d{1,3}){3}", hostname):
        findings.append("IP-like hostname")

    if any(ord(char) > 127 for char in decoded):
        findings.append("Non-ASCII URL characters")

    if "%" in parsed.path or "%" in parsed.query:
        findings.append("Percent-encoded URL components")

    if len(url) > 200:
        findings.append("Unusually long URL")

    return findings


def security_inspection(url):

    normalized = normalize_url(url)
    hostname = extract_hostname(normalized)

    ip_info = inspect_ip(hostname)
    patterns = inspect_url_patterns(normalized)

    return {
        "original_url": url,
        "normalized_url": normalized,
        "hostname": hostname,
        "ip_inspection": ip_info,
        "suspicious_patterns": patterns,
        "credentials_present": False,
        "validation": "PASSED"
    }


# ============================================================
# STANDALONE TEST
# ============================================================

if __name__ == "__main__":

    test_url = input("Enter URL to inspect: ")

    try:
        result = security_inspection(test_url)

        print("\n[+] SECURITY INSPECTION")

        for key, value in result.items():
            print(f"{key}: {value}")

    except URLSecurityError as error:
        print(f"\n[!] SECURITY REJECTION: {error}")
      
