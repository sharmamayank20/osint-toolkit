"""
Username reconnaissance module.
Checks whether a given username exists across a curated set of major
platforms by requesting each profile URL and inspecting the response.
Same core technique Sherlock uses: HTTP status + content-based detection.
Runs checks concurrently for speed.
"""
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

HEADERS = {"User-Agent": "Mozilla/5.0 (OSINT-Toolkit-Educational)"}

# platform: (url_template, detection_mode, not_found_marker)
# detection_mode: "status" -> 200 means found
#                 "text_absent" -> found if not_found_marker NOT in page text
PLATFORMS = {
    "GitHub": ("https://github.com/{u}", "status", None),
    "Twitter / X": ("https://x.com/{u}", "status", None),
    "Instagram": ("https://www.instagram.com/{u}/", "status", None),
    "Reddit": ("https://www.reddit.com/user/{u}/about.json", "status", None),
    "TikTok": ("https://www.tiktok.com/@{u}", "status", None),
    "Facebook": ("https://www.facebook.com/{u}", "status", None),
    "YouTube": ("https://www.youtube.com/@{u}", "status", None),
    "Pinterest": ("https://www.pinterest.com/{u}/", "status", None),
    "Twitch": ("https://www.twitch.tv/{u}", "status", None),
    "Steam": ("https://steamcommunity.com/id/{u}", "text_absent", "The specified profile could not be found"),
    "Medium": ("https://medium.com/@{u}", "status", None),
    "GitLab": ("https://gitlab.com/{u}", "status", None),
    "DockerHub": ("https://hub.docker.com/u/{u}", "status", None),
    "HackerNews": ("https://news.ycombinator.com/user?id={u}", "text_absent", "No such user"),
    "Telegram": ("https://t.me/{u}", "text_absent", "If you have Telegram"),
}


def _check_platform(name: str, template: str, mode: str, marker: str, username: str) -> dict:
    url = template.format(u=username)
    try:
        resp = requests.get(url, headers=HEADERS, timeout=6, allow_redirects=True)
        if mode == "status":
            found = resp.status_code == 200
        else:  # text_absent
            found = resp.status_code == 200 and marker not in resp.text
        return {"platform": name, "url": url, "found": found}
    except Exception:
        return {"platform": name, "url": url, "found": None}  # None = check failed/inconclusive


def run_username_recon(username: str) -> list:
    results = []
    with ThreadPoolExecutor(max_workers=15) as executor:
        futures = [
            executor.submit(_check_platform, name, tmpl, mode, marker, username)
            for name, (tmpl, mode, marker) in PLATFORMS.items()
        ]
        for future in as_completed(futures):
            results.append(future.result())

    # Sort: found first, then inconclusive, then not found
    order = {True: 0, None: 1, False: 2}
    results.sort(key=lambda r: (order[r["found"]], r["platform"]))
    return results
