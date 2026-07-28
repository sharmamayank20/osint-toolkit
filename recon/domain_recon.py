"""
Domain reconnaissance module.
Performs passive recon on a domain: WHOIS, DNS records, and subdomain
enumeration via Certificate Transparency logs (crt.sh) — the same
technique tools like theHarvester and Amass use for passive subdomain
discovery, no active scanning involved.
"""
import socket
import dns.resolver
import whois
import requests

# python-whois can hang indefinitely on slow/unresponsive WHOIS servers
# since it doesn't expose its own timeout. Cap the underlying socket
# timeout so a single lookup can never stall the whole scan.
socket.setdefaulttimeout(8)


def get_whois(domain: str) -> dict:
    try:
        w = whois.whois(domain)
        return {
            "registrar": _stringify(w.get("registrar")),
            "creation_date": _stringify(w.get("creation_date")),
            "expiration_date": _stringify(w.get("expiration_date")),
            "name_servers": _stringify(w.get("name_servers")),
            "org": _stringify(w.get("org")) or _stringify(w.get("registrant_organization")),
            "country": _stringify(w.get("country")),
        }
    except Exception as e:
        return {"error": f"WHOIS lookup failed: {e}"}


def _stringify(val):
    if val is None:
        return None
    if isinstance(val, list):
        return ", ".join(str(v) for v in val[:5])
    return str(val)


def get_dns_records(domain: str) -> dict:
    records = {}
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "SOA"]
    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=5)
            records[rtype] = [str(r).strip() for r in answers]
        except Exception:
            records[rtype] = []
    return records


def get_subdomains(domain: str, limit: int = 40) -> list:
    """Passive subdomain enumeration via crt.sh certificate transparency logs."""
    subdomains = set()
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=15,
            headers={"User-Agent": "OSINT-Toolkit-Educational/1.0"},
        )
        if resp.status_code == 200:
            data = resp.json()
            for entry in data:
                name_value = entry.get("name_value", "")
                for name in name_value.split("\n"):
                    name = name.strip().lower()
                    if name and "*" not in name and name.endswith(domain):
                        subdomains.add(name)
    except Exception:
        pass
    return sorted(subdomains)[:limit]


def resolve_ip(domain: str) -> str:
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return "Could not resolve"


# Security headers worth checking, mapped to a plain-English description
# of what each one protects against. This mirrors the checks a basic
# pentest/security-headers scan (like securityheaders.com) performs.
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Forces browsers to only connect over HTTPS, preventing downgrade attacks.",
    "Content-Security-Policy": "Restricts which sources scripts/content can load from, mitigating XSS.",
    "X-Frame-Options": "Prevents the site from being embedded in a hidden iframe (clickjacking).",
    "X-Content-Type-Options": "Stops browsers from guessing file types in a way that can be exploited.",
    "Referrer-Policy": "Controls how much referrer info leaks to other sites when a user clicks a link.",
}


def get_security_headers(domain: str) -> dict:
    """Fetch the site over HTTPS and check for standard security headers."""
    try:
        resp = requests.get(
            f"https://{domain}",
            timeout=8,
            headers={"User-Agent": "OSINT-Toolkit-Educational/1.0"},
            allow_redirects=True,
        )
        present = {}
        missing = []
        for header, description in SECURITY_HEADERS.items():
            if header in resp.headers:
                present[header] = resp.headers[header][:120]
            else:
                missing.append(header)
        return {
            "reachable": True,
            "status_code": resp.status_code,
            "present": present,
            "missing": missing,
            "score": f"{len(present)}/{len(SECURITY_HEADERS)}",
        }
    except Exception as e:
        return {"reachable": False, "error": str(e)}


def run_domain_recon(domain: str) -> dict:
    return {
        "target": domain,
        "ip_address": resolve_ip(domain),
        "whois": get_whois(domain),
        "dns_records": get_dns_records(domain),
        "subdomains": get_subdomains(domain),
        "security_headers": get_security_headers(domain),
    }
