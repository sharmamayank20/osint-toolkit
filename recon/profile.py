"""
Full Target Profile module.
Combines domain recon, IP intelligence, and security header checks into
a single unified dossier, plus a heuristic "Exposure Score" that
summarizes how much attack surface is publicly visible.

The score is intentionally simple and transparent (each contributing
factor is returned alongside it) — it is NOT a substitute for a real
risk assessment or CVSS-style scoring, and the report says so.
"""
from .domain_recon import run_domain_recon
from .ip_recon import run_ip_recon


def _compute_exposure_score(domain_data: dict, ip_data: dict) -> dict:
    factors = []
    score = 0

    # Factor 1: missing security headers (up to 40 pts)
    sh = domain_data.get("security_headers", {})
    if sh.get("reachable"):
        missing = len(sh.get("missing", []))
        pts = missing * 8
        score += pts
        if missing:
            factors.append(f"{missing} missing security header(s): +{pts}")
    else:
        score += 10
        factors.append("Site not reachable over HTTPS to verify headers: +10")

    # Factor 2: subdomain surface area (up to 20 pts, 1 pt per subdomain)
    sub_count = len(domain_data.get("subdomains", []))
    pts = min(sub_count, 20)
    if pts:
        score += pts
        factors.append(f"{sub_count} subdomain(s) discovered (public attack surface): +{pts}")

    # Factor 3: Shodan open ports (up to 21 pts, 3 pts per port), if data available
    shodan = ip_data.get("shodan", {})
    open_ports = shodan.get("open_ports", []) if isinstance(shodan, dict) else []
    if open_ports:
        pts = min(len(open_ports) * 3, 21)
        score += pts
        factors.append(f"{len(open_ports)} open port(s) visible on Shodan: +{pts}")

    # Factor 4: known CVEs on the host, if Shodan data available (up to 30 pts, 10 per vuln)
    vulns = shodan.get("vulns", []) if isinstance(shodan, dict) else []
    if vulns:
        pts = min(len(vulns) * 10, 30)
        score += pts
        factors.append(f"{len(vulns)} known vulnerability signature(s) flagged: +{pts}")

    score = min(score, 100)

    if score >= 60:
        rating = "HIGH"
    elif score >= 30:
        rating = "MODERATE"
    else:
        rating = "LOW"

    return {"score": score, "rating": rating, "factors": factors}


def run_full_profile(domain: str, shodan_key: str = "") -> dict:
    domain_data = run_domain_recon(domain)
    ip_address = domain_data.get("ip_address")

    if ip_address and ip_address != "Could not resolve":
        ip_data = run_ip_recon(ip_address, shodan_key)
    else:
        ip_data = {"target": None, "geolocation": {"error": "No resolvable IP"}, "shodan": {"skipped": "No IP to query"}}

    exposure = _compute_exposure_score(domain_data, ip_data)

    return {
        "target": domain,
        "domain": domain_data,
        "ip": ip_data,
        "exposure": exposure,
    }
