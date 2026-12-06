import concurrent.futures
import os

import requests

USER_AGENT = (
    "AhmedSobhy-WebSecurityChecker/1.1 "
    "(+https://github.com/AhmedSobhy28/Web-Security-Checker)"
)

# X-XSS-Protection is ignored by every current browser (and can make things
# worse), so it is not reported as a missing control any more.
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

# A path that answers with one of these exists, even when it is not readable.
EXISTING_STATUS = {200, 204, 301, 302, 307, 308, 401, 403}


def check_security_headers(url):
    """Missing header names, or None when the site did not answer at all."""
    try:
        response = requests.get(url, timeout=8, headers={"User-Agent": USER_AGENT})
    except requests.RequestException:
        return None

    present = {name.lower() for name in response.headers}
    return [header for header in SECURITY_HEADERS if header.lower() not in present]


def brute_force_directories(url):
    """Paths from the short wordlist that exist on the target."""
    wordlist = os.path.join(os.path.dirname(__file__), "..", "data", "common_dirs.txt")
    if not os.path.exists(wordlist):
        return []

    with open(wordlist, encoding="utf-8") as handle:
        paths = [line.strip() for line in handle if line.strip() and not line.startswith("#")]
    if not paths:
        return []

    base = url.rstrip("/")

    def probe(path):
        target = f"{base}/{path}"
        try:
            answer = requests.head(target, timeout=5, allow_redirects=False,
                                   headers={"User-Agent": USER_AGENT})
            if answer.status_code in (405, 501):
                answer = requests.get(target, timeout=5, allow_redirects=False,
                                      headers={"User-Agent": USER_AGENT}, stream=True)
            if answer.status_code in EXISTING_STATUS:
                return target
        except requests.RequestException:
            return None
        return None

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for result in pool.map(probe, paths):
            if result:
                found.append(result)
    return found
