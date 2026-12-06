import concurrent.futures
import os
from urllib.parse import urljoin, urlsplit

import requests

from core.netguard import BlockedTarget, clean_target, public_ip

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

MAX_REDIRECTS = 3
# (connect, read) seconds. The read timeout is per chunk, so the body is never
# downloaded at all: the request is streamed and closed after the headers.
TIMEOUT = (3, 5)


def checked_hop(url, allowed_ports=None):
    """Validate one URL before the scanner talks to it."""
    target = clean_target(url, allowed_ports=allowed_ports)
    public_ip(urlsplit(target).hostname)
    return target


def check_security_headers(url, allowed_ports=None):
    """Missing header names, or None when the site did not answer at all.

    Redirects are followed by hand, at most three, and every hop is validated
    again: a public site that redirects to 127.0.0.1 or to a cloud metadata
    address must not turn the scanner into a proxy into its own network.
    Raises BlockedTarget when a redirect points somewhere that is not scanned.
    """
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        try:
            response = requests.get(
                current,
                timeout=TIMEOUT,
                headers={"User-Agent": USER_AGENT},
                stream=True,
                allow_redirects=False,
            )
        except requests.RequestException:
            return None

        with response:
            if response.is_redirect:
                location = response.headers.get("Location", "")
                if not location:
                    return None
                current = checked_hop(urljoin(current, location), allowed_ports)
                continue
            present = {name.lower() for name in response.headers}
            return [header for header in SECURITY_HEADERS if header.lower() not in present]

    return None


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
            answer = requests.head(target, timeout=TIMEOUT, allow_redirects=False,
                                   headers={"User-Agent": USER_AGENT})
            if answer.status_code in (405, 501):
                answer = requests.get(target, timeout=TIMEOUT, allow_redirects=False,
                                      headers={"User-Agent": USER_AGENT}, stream=True)
                answer.close()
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
