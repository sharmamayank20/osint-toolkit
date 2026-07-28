"""
Email reconnaissance module.
Checks whether an email address has appeared in publicly known data
breaches, using the free XposedOrNot breach-database API (no API key
required). This is the same category of check HaveIBeenPwned popularized,
using a source that doesn't require a paid key.
"""
import re
import requests

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def run_email_recon(email: str) -> dict:
    if not EMAIL_RE.match(email):
        return {"error": "Invalid email format."}

    domain = email.split("@")[-1].lower()
    result = {
        "email": email,
        "domain": domain,
        "breaches": [],
        "breach_count": 0,
        "status": "unknown",
    }

    try:
        resp = requests.get(
            f"https://api.xposedornot.com/v1/check-email/{email}",
            timeout=10,
            headers={"User-Agent": "OSINT-Toolkit-Educational/1.0"},
        )
        if resp.status_code == 200:
            data = resp.json()
            breaches = data.get("breaches", [])
            # API returns a list containing either a list of breach names, or ["No breaches found"]
            flat = breaches[0] if breaches and isinstance(breaches[0], list) else breaches
            if flat and flat != ["No breaches found"]:
                result["breaches"] = flat
                result["breach_count"] = len(flat)
                result["status"] = "exposed"
            else:
                result["status"] = "clean"
        elif resp.status_code == 404:
            result["status"] = "clean"
        else:
            result["status"] = "check_failed"
            result["error"] = f"Breach database returned status {resp.status_code}"
    except Exception as e:
        result["status"] = "check_failed"
        result["error"] = str(e)

    return result
