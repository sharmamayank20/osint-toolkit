# RECON // OSINT Toolkit

A passive open-source intelligence (OSINT) reconnaissance tool that aggregates
domain, username, and IP intelligence from public sources into a single
web-based dossier — with a downloadable report for each scan.

Built as a cybersecurity internship project. Demonstrates practical recon
techniques used in real security assessments (subdomain enumeration via
Certificate Transparency logs, username footprinting, IP/ASN intelligence)
implemented from scratch rather than wrapping existing CLI tools.

## Features

- **Domain recon** — WHOIS, DNS records (A/AAAA/MX/NS/TXT/SOA), passive
  subdomain enumeration via [crt.sh](https://crt.sh) certificate transparency logs
  (the same passive-recon technique used by tools like theHarvester and Amass),
  and a security headers check (HSTS, CSP, X-Frame-Options, etc.)
- **Username recon** — checks a username's existence across 15 major platforms
  (GitHub, Twitter/X, Instagram, Reddit, TikTok, etc.) concurrently, using the
  detection approach popularized by Sherlock
- **IP recon** — free geolocation lookup (ISP, ASN, location) plus optional
  Shodan enrichment (open ports, hostnames, known CVEs) if the user supplies
  their own free Shodan API key
- **Email recon** — checks whether an email address has appeared in known
  public data breaches, via the free XposedOrNot breach database (no API key needed)
- **Phone recon** — offline lookup (Google's libphonenumber) for validity,
  country/region, line type (mobile/fixed/VoIP), timezone(s), and original
  carrier assignment — no API key or live lookup needed
- **Full Target Profile** — runs domain + IP + security header checks together
  against one target and rolls the results into a single unified dossier with
  a heuristic **Exposure Score** (0–100, visualized as a gauge) summarizing
  publicly visible attack surface
- **Scan history** — recent scans in the current session stay clickable for quick recall
- **Downloadable report** — every scan type can be exported as a self-contained
  HTML case-file report
- Dark, dossier-style UI with a live radar-sweep animation while scans run

## Tech stack

- **Backend:** Python, Flask
- **Frontend:** vanilla HTML/CSS/JS (no framework — kept lightweight for fast deploy)
- **Data sources:** crt.sh, public DNS, WHOIS, ip-api.com, Shodan (optional, user-supplied key)
- **Deployment:** Render (free tier), Gunicorn as the WSGI server

## Project structure

```
osint-toolkit/
├── app.py                  # Flask app + API routes
├── recon/
│   ├── domain_recon.py     # WHOIS, DNS, subdomain enum, security headers
│   ├── username_recon.py   # Cross-platform username checker
│   ├── ip_recon.py         # IP geolocation + Shodan enrichment
│   ├── email_recon.py      # Breach exposure check
│   ├── phone_recon.py      # Offline phone number lookup
│   ├── profile.py          # Combines domain+IP into a scored dossier
│   └── report.py           # HTML report generator
├── templates/index.html
├── static/style.css
├── static/script.js
├── requirements.txt
├── render.yaml              # Render deployment config
└── Procfile
```

## Running locally

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Visit `http://localhost:5000`.

## Deploying (Render, free tier)

1. Push this project to a GitHub repository.
2. On [render.com](https://render.com), click **New → Web Service** and connect the repo.
3. Render will detect `render.yaml` automatically (or set manually:
   Build Command: `pip install -r requirements.txt`, Start Command: `gunicorn app:app`).
4. Deploy. You'll get a live `*.onrender.com` URL.

> Note: Render's free tier spins the service down after inactivity — the
> first request after idling may take ~30–60 seconds to wake up.

## Ethical use

This tool only queries **public, passive** data sources — it does not perform
active scanning, exploitation, or unauthorized access of any kind. It is
intended for authorized security assessments, personal OSINT footprint
audits, and educational use. Do not run reconnaissance against people or
organizations without permission.

## Possible extensions

- Email breach exposure lookup (via a paid HaveIBeenPwned API key)
- PDF export in addition to HTML
- Rate limiting / auth if deployed publicly long-term
- Historical scan storage per user (currently in-memory, single most-recent scan)
