
# ============================================================
# SHERU LINK VERIFICATION
# ADVANCED DNS INTELLIGENCE ENGINE
# ============================================================

import ipaddress
import dns.resolver
import dns.exception

from urllib.parse import urlsplit

from security_utils import normalize_url, URLSecurityError
from phishing_detector import get_registered_domain


DNS_TIMEOUT = 4
DNS_LIFETIME = 10

RECORD_TYPES = [
    "A",
    "AAAA",
    "MX",
    "NS",
    "TXT",
    "CNAME",
    "SOA"
]


def create_resolver():
    """Create a DNS resolver with strict timeouts."""

    resolver = dns.resolver.Resolver()

    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_LIFETIME

    return resolver


def query_record(resolver, hostname, record_type):
    """Query a DNS record safely."""

    try:
        answers = resolver.resolve(
            hostname,
            record_type,
            raise_on_no_answer=False
        )

        if answers.rrset is None:
            return {
                "records": [],
                "ttl": None,
                "status": "NO_RECORD"
            }

        records = [
            record.to_text()
            for record in answers
        ]

        return {
            "records": records,
            "ttl": answers.rrset.ttl,
            "status": "SUCCESS"
        }

    except dns.resolver.NXDOMAIN:
        return {
            "records": [],
            "ttl": None,
            "status": "NXDOMAIN"
        }

    except dns.resolver.NoAnswer:
        return {
            "records": [],
            "ttl": None,
            "status": "NO_RECORD"
        }

    except dns.resolver.NoNameservers:
        return {
            "records": [],
            "ttl": None,
            "status": "NO_NAMESERVERS"
        }

    except dns.exception.Timeout:
        return {
            "records": [],
            "ttl": None,
            "status": "TIMEOUT"
        }

    except Exception as error:
        return {
            "records": [],
            "ttl": None,
            "status": "ERROR",
            "error": str(error)
        }


def inspect_ip_addresses(records):
    """Identify public and non-global IP addresses."""

    results = []

    for address in records:

        try:
            ip = ipaddress.ip_address(address)

            results.append({
                "address": address,
                "is_global": ip.is_global,
                "is_private": ip.is_private,
                "is_loopback": ip.is_loopback,
                "is_reserved": ip.is_reserved
            })

        except ValueError:
            continue

    return results


def inspect_spf(txt_records):
    """Inspect SPF configuration."""

    spf_records = [
        record for record in txt_records
        if record.lower().startswith("v=spf1")
    ]

    findings = []

    if not spf_records:
        findings.append("SPF_RECORD_NOT_FOUND")

    if len(spf_records) > 1:
        findings.append("MULTIPLE_SPF_RECORDS")

    for record in spf_records:

        if "+all" in record.lower():
            findings.append("SPF_PERMITS_ALL_SENDERS")

        if "~all" in record.lower():
            findings.append("SPF_SOFTFAIL_POLICY")

        if "?all" in record.lower():
            findings.append("SPF_NEUTRAL_POLICY")

    return {
        "records": spf_records,
        "count": len(spf_records),
        "findings": sorted(set(findings))
    }


def inspect_dmarc(resolver, domain):
    """Inspect the domain's DMARC policy."""

    record = query_record(
        resolver,
        f"_dmarc.{domain}",
        "TXT"
    )

    dmarc_records = [
        item for item in record["records"]
        if item.lower().startswith("v=dmarc1")
    ]

    findings = []

    if not dmarc_records:
        findings.append("DMARC_RECORD_NOT_FOUND")

    for item in dmarc_records:

        lowered = item.lower()

        if "p=none" in lowered:
            findings.append("DMARC_MONITORING_ONLY")

        if "p=reject" in lowered:
            findings.append("DMARC_REJECT_POLICY")

        if "p=quarantine" in lowered:
            findings.append("DMARC_QUARANTINE_POLICY")

    return {
        "records": dmarc_records,
        "findings": findings,
        "lookup_status": record["status"]
    }


def analyze_dns(url):
    """Perform complete DNS intelligence analysis."""

    normalized = normalize_url(url)

    hostname = urlsplit(normalized).hostname

    if not hostname:
        raise URLSecurityError("Hostname unavailable.")

    domain = get_registered_domain(hostname)

    if not domain:
        domain = hostname

    resolver = create_resolver()

    results = {
        "target": normalized,
        "hostname": hostname,
        "registered_domain": domain,
        "records": {},
        "ip_analysis": [],
        "email_security": {},
        "findings": [],
        "analysis_status": "COMPLETED"
    }

    # Query DNS records.
    for record_type in RECORD_TYPES:

        # Query domain-wide records at the registered domain.
        query_host = (
            hostname
            if record_type in ("A", "AAAA", "CNAME")
            else domain
        )

        results["records"][record_type] = query_record(
            resolver,
            query_host,
            record_type
        )

    # Collect A and AAAA addresses.
    addresses = (
        results["records"]["A"]["records"]
        + results["records"]["AAAA"]["records"]
    )

    results["ip_analysis"] = inspect_ip_addresses(addresses)

    # Email security inspection.
    txt_records = results["records"]["TXT"]["records"]

    results["email_security"]["SPF"] = inspect_spf(
        txt_records
    )

    results["email_security"]["DMARC"] = inspect_dmarc(
        resolver,
        domain
    )

    # Generate evidence-based findings.
    for item in results["ip_analysis"]:

        if not item["is_global"]:
            results["findings"].append({
                "type": "NON_GLOBAL_IP",
                "address": item["address"],
                "severity": "REVIEW"
            })

    for finding in results["email_security"]["SPF"]["findings"]:

        results["findings"].append({
            "type": finding,
            "severity": "REVIEW"
        })

    for finding in results["email_security"]["DMARC"]["findings"]:

        results["findings"].append({
            "type": finding,
            "severity": "INFO"
        })

    return results


# ============================================================
# STANDALONE TEST
# ============================================================

if __name__ == "__main__":

    print("\n=== SHERU DNS INTELLIGENCE ===\n")

    target = input("[+] Enter website URL: ").strip()

    try:

        result = analyze_dns(target)

        print("\n========== DNS REPORT ==========")

        for record_type, data in result["records"].items():

            print(f"\n[{record_type}]")
            print("Status:", data["status"])

            for record in data["records"]:
                print("  >", record)

        print("\n[EMAIL SECURITY]")
        print(result["email_security"])

        print("\n[IP ANALYSIS]")
        print(result["ip_analysis"])

        print("\n[FINDINGS]")
        print(result["findings"])

        print("\n================================")

    except URLSecurityError as error:

        print("\n[!] REJECTED:", error)

    except Exception as error:

        print("\n[!] DNS ANALYSIS FAILED:", error)
