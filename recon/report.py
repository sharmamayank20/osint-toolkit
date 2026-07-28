"""
Report generation module.
Builds a self-contained, styled HTML report from scan results, suitable
for download and offline viewing. No external assets required.
"""
from datetime import datetime, timezone


def _rows(d: dict) -> str:
    if not d:
        return "<p class='empty'>No data returned.</p>"
    if "error" in d:
        return f"<p class='error'>{d['error']}</p>"
    html = "<table>"
    for k, v in d.items():
        if v in (None, "", []):
            v = "—"
        elif isinstance(v, list):
            v = ", ".join(str(i) for i in v) if v else "—"
        html += f"<tr><th>{k.replace('_', ' ').title()}</th><td>{v}</td></tr>"
    html += "</table>"
    return html


def build_report(scan_type: str, target: str, results) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body = ""

    if scan_type == "domain":
        body += f"<h2>Target Overview</h2>"
        body += f"<table><tr><th>Domain</th><td>{results['target']}</td></tr>"
        body += f"<tr><th>Resolved IP</th><td>{results['ip_address']}</td></tr></table>"
        body += "<h2>WHOIS</h2>" + _rows(results["whois"])
        body += "<h2>DNS Records</h2>" + _rows(results["dns_records"])
        subs = results["subdomains"]
        body += f"<h2>Subdomains Discovered ({len(subs)})</h2>"
        body += "<ul>" + "".join(f"<li>{s}</li>" for s in subs) + "</ul>" if subs else "<p class='empty'>None found via certificate transparency logs.</p>"

        sh = results.get("security_headers", {})
        body += "<h2>Security Headers</h2>"
        if not sh.get("reachable"):
            body += f"<p class='error'>Site not reachable: {sh.get('error', 'unknown error')}</p>"
        else:
            body += f"<p>Score: {sh.get('score')}</p>"
            body += "<table><tr><th>Header</th><th>Status</th></tr>"
            for h in sh.get("present", {}):
                body += f"<tr><td>{h}</td><td style='color:#7fbf7f;'>Present</td></tr>"
            for h in sh.get("missing", []):
                body += f"<tr><td>{h}</td><td style='color:#ff7b72;'>Missing</td></tr>"
            body += "</table>"

    elif scan_type == "username":
        found = [r for r in results if r["found"] is True]
        body += f"<h2>Username Scan: {target}</h2>"
        body += f"<p>Checked {len(results)} platforms — {len(found)} matches found.</p>"
        body += "<table><tr><th>Platform</th><th>Status</th><th>URL</th></tr>"
        for r in results:
            status = "Found" if r["found"] else ("Inconclusive" if r["found"] is None else "Not found")
            body += f"<tr><td>{r['platform']}</td><td>{status}</td><td>{r['url']}</td></tr>"
        body += "</table>"

    elif scan_type == "ip":
        body += f"<h2>IP Geolocation</h2>" + _rows(results["geolocation"])
        body += f"<h2>Shodan Enrichment</h2>" + _rows(results["shodan"])

    elif scan_type == "email":
        body += f"<h2>Breach Exposure</h2>"
        body += f"<table><tr><th>Email</th><td>{results.get('email')}</td></tr>"
        body += f"<tr><th>Status</th><td>{results.get('status', 'unknown')}</td></tr></table>"
        breaches = results.get("breaches", [])
        if breaches:
            body += f"<h2>Known Breaches ({len(breaches)})</h2><ul>"
            body += "".join(f"<li>{b}</li>" for b in breaches) + "</ul>"
        elif results.get("status") == "clean":
            body += "<p class='empty'>No known breaches found for this address.</p>"

    elif scan_type == "phone":
        body += "<h2>Phone Number Details</h2>"
        body += f"<table><tr><th>Valid</th><td>{results.get('valid')}</td></tr>" \
                f"<tr><th>International Format</th><td>{results.get('international_format')}</td></tr>" \
                f"<tr><th>Country Code</th><td>{results.get('country_code')}</td></tr>" \
                f"<tr><th>Region</th><td>{results.get('region')}</td></tr>" \
                f"<tr><th>Line Type</th><td>{results.get('line_type')}</td></tr>" \
                f"<tr><th>Timezones</th><td>{', '.join(results.get('timezones', []))}</td></tr>" \
                f"<tr><th>Carrier (original assignment)</th><td>{results.get('carrier')}</td></tr></table>" \
                f"<p class='meta'>Carrier is from an offline database reflecting original assignment, not a live lookup.</p>"

    elif scan_type == "profile":
        exposure = results["exposure"]
        body += f"<h2>Exposure Score: {exposure['score']}/100 — {exposure['rating']}</h2>"
        if exposure["factors"]:
            body += "<ul>" + "".join(f"<li>{f}</li>" for f in exposure["factors"]) + "</ul>"
        else:
            body += "<p class='empty'>No exposure factors detected from available data.</p>"

        body += "<h2>Domain Intelligence</h2>"
        d = results["domain"]
        body += f"<table><tr><th>Domain</th><td>{d['target']}</td></tr><tr><th>Resolved IP</th><td>{d['ip_address']}</td></tr></table>"
        body += "<h3>WHOIS</h3>" + _rows(d["whois"])
        body += "<h3>DNS Records</h3>" + _rows(d["dns_records"])
        subs = d["subdomains"]
        body += f"<h3>Subdomains ({len(subs)})</h3>"
        body += ("<ul>" + "".join(f"<li>{s}</li>" for s in subs) + "</ul>") if subs else "<p class='empty'>None found.</p>"
        sh = d.get("security_headers", {})
        body += "<h3>Security Headers</h3>"
        if sh.get("reachable"):
            body += f"<p>Score: {sh.get('score')}</p>"
        else:
            body += f"<p class='error'>Not reachable: {sh.get('error', 'unknown')}</p>"

        body += "<h2>IP Intelligence</h2>"
        ip_data = results["ip"]
        body += "<h3>Geolocation</h3>" + _rows(ip_data.get("geolocation", {}))
        body += "<h3>Shodan</h3>" + _rows(ip_data.get("shodan", {}))

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Recon Report — {target}</title>
<style>
  body {{ font-family: 'Courier New', monospace; background: #0d1117; color: #e6e6e6; padding: 40px; max-width: 900px; margin: auto; }}
  h1 {{ color: #ffb454; border-bottom: 2px solid #ffb454; padding-bottom: 10px; }}
  h2 {{ color: #ffb454; margin-top: 30px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
  th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #30363d; }}
  th {{ color: #8b949e; width: 220px; }}
  .meta {{ color: #8b949e; font-size: 0.9em; }}
  .error {{ color: #ff7b72; }}
  .empty {{ color: #8b949e; font-style: italic; }}
  ul {{ columns: 2; }}
</style>
</head>
<body>
  <h1>OSINT Recon Report</h1>
  <p class="meta">Target: {target} &nbsp;|&nbsp; Scan type: {scan_type} &nbsp;|&nbsp; Generated: {timestamp}</p>
  {body}
  <p class="meta" style="margin-top:40px;">Generated for educational / authorized reconnaissance purposes only.</p>
</body>
</html>"""
