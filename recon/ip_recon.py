"""
IP reconnaissance module.
Free-tier geolocation via ip-api.com (no key needed) plus optional
Shodan enrichment if the user supplies their own API key.
"""
import requests


def get_ip_geolocation(ip: str) -> dict:
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=8)
        data = resp.json()
        if data.get("status") == "success":
            return {
                "ip": data.get("query"),
                "country": data.get("country"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "as": data.get("as"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
            }
        return {"error": data.get("message", "Lookup failed")}
    except Exception as e:
        return {"error": str(e)}


def get_shodan_info(ip: str, api_key: str) -> dict:
    if not api_key:
        return {"skipped": "No Shodan API key provided"}
    try:
        resp = requests.get(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": api_key},
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            return {
                "open_ports": data.get("ports", []),
                "hostnames": data.get("hostnames", []),
                "org": data.get("org"),
                "os": data.get("os"),
                "vulns": list(data.get("vulns", []))[:10] if data.get("vulns") else [],
            }
        elif resp.status_code == 401:
            return {"error": "Invalid Shodan API key"}
        elif resp.status_code == 404:
            return {"error": "No Shodan data available for this host"}
        else:
            return {"error": f"Shodan returned status {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


def run_ip_recon(ip: str, shodan_key: str = "") -> dict:
    return {
        "target": ip,
        "geolocation": get_ip_geolocation(ip),
        "shodan": get_shodan_info(ip, shodan_key),
    }
