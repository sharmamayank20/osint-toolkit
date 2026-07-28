import os
import re
from flask import Flask, render_template, request, jsonify, Response

from recon.domain_recon import run_domain_recon
from recon.username_recon import run_username_recon
from recon.ip_recon import run_ip_recon
from recon.email_recon import run_email_recon, EMAIL_RE
from recon.phone_recon import run_phone_recon
from recon.profile import run_full_profile
from recon.report import build_report

app = Flask(__name__)

DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$")
IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,39}$")

# Simple in-memory cache of last results, keyed by session-less "latest" —
# fine for a demo app; a real deployment would use a proper session/store.
_last_result = {}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(force=True)
    scan_type = data.get("type")
    target = (data.get("target") or "").strip()
    shodan_key = (data.get("shodan_key") or "").strip()

    if not target:
        return jsonify({"error": "Target is required."}), 400

    if scan_type == "domain":
        if not DOMAIN_RE.match(target):
            return jsonify({"error": "Enter a valid domain, e.g. example.com"}), 400
        results = run_domain_recon(target)

    elif scan_type == "username":
        if not USERNAME_RE.match(target):
            return jsonify({"error": "Enter a valid username (letters, numbers, _ . -)"}), 400
        results = run_username_recon(target)

    elif scan_type == "ip":
        if not IP_RE.match(target):
            return jsonify({"error": "Enter a valid IPv4 address, e.g. 8.8.8.8"}), 400
        results = run_ip_recon(target, shodan_key)

    elif scan_type == "email":
        if not EMAIL_RE.match(target):
            return jsonify({"error": "Enter a valid email, e.g. name@example.com"}), 400
        results = run_email_recon(target)

    elif scan_type == "phone":
        results = run_phone_recon(target)
        if "error" in results:
            return jsonify({"error": results["error"]}), 400

    elif scan_type == "profile":
        if not DOMAIN_RE.match(target):
            return jsonify({"error": "Enter a valid domain, e.g. example.com"}), 400
        results = run_full_profile(target, shodan_key)

    else:
        return jsonify({"error": "Unknown scan type."}), 400

    _last_result[scan_type] = {"target": target, "results": results}
    return jsonify({"target": target, "type": scan_type, "results": results})


@app.route("/api/report/<scan_type>")
def report(scan_type):
    cached = _last_result.get(scan_type)
    if not cached:
        return jsonify({"error": "No scan results to report yet."}), 404
    html = build_report(scan_type, cached["target"], cached["results"])
    filename = f"recon_report_{scan_type}_{cached['target']}.html".replace(" ", "_")
    return Response(
        html,
        mimetype="text/html",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
