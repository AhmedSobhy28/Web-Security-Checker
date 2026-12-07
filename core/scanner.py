import concurrent.futures
import os
import secrets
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
    """What the final page of a URL is missing, plus the status it answered with.

    Returns a dict, never a bare list, because the caller has to be able to tell
    three different things apart:

      {"ok": True,  "missing": [...], "status": 200, "final_url": "...",
       "report_only_csp": False}
      {"ok": False, "reason": "unreachable"}
      {"ok": False, "reason": "too_many_redirects"}

    The status matters: a 404 page answers with its own headers, and those are
    not the site's headers. Reporting a 404 page's missing headers as if they
    belonged to the site is how a scanner tells a lie without making a mistake.

    Redirects are followed by hand, at most three, and every hop is validated
    again: a public site that redirects to 127.0.0.1 or to a cloud metadata
    address must not turn the scanner into a proxy into its own network.
    Raises BlockedTarget when a redirect points somewhere that is not scanned.
    """
    current = url
    hops = 0
    while True:
        try:
            response = requests.get(
                current,
                timeout=TIMEOUT,
                headers={"User-Agent": USER_AGENT},
                stream=True,
                allow_redirects=False,
            )
        except requests.RequestException:
            return {"ok": False, "reason": "unreachable"}

        with response:
            if response.is_redirect:
                location = response.headers.get("Location", "")
                if not location:
                    return {"ok": False, "reason": "unreachable"}
                if hops >= MAX_REDIRECTS:
                    # The site answered; it just keeps redirecting. Saying it
                    # "did not answer" would be wrong.
                    return {"ok": False, "reason": "too_many_redirects"}
                current = checked_hop(urljoin(current, location), allowed_ports)
                hops += 1
                continue

            present = {name.lower() for name in response.headers}
            missing = [header for header in SECURITY_HEADERS if header.lower() not in present]
            return {
                "ok": True,
                "missing": missing,
                "status": response.status_code,
                "final_url": current,
                # A report-only policy reports violations and blocks nothing, so
                # it is still a missing control, but the visitor deserves to know
                # the site has one running in report mode.
                "report_only_csp": (
                    "content-security-policy" in missing
                    and "content-security-policy-report-only" in present
                ),
            }


# A path that cannot exist, used as the control for the path check.
BASELINE_PREFIX = "__not-a-real-path-"
# A candidate has to differ from the control by its status, or by at least this
# much of the larger body, before it counts as a page that really answered.
SIZE_TOLERANCE = 0.25
MIN_SIZE_DIFFERENCE = 200


def _fetch_probe(target):
    """Status, body size and redirect target for one URL, without following it."""
    try:
        answer = requests.get(
            target,
            timeout=TIMEOUT,
            allow_redirects=False,
            headers={
                "User-Agent": USER_AGENT,
                # The control path is random, but a cache must not answer for it.
                "Cache-Control": "no-cache",
                "Pragma": "no-cache",
            },
            stream=True,
        )
    except requests.RequestException:
        return None

    try:
        body = answer.raw.read(1024 * 1024, decode_content=True) or b""
        return {
            "status": answer.status_code,
            "size": len(body),
            "location": answer.headers.get("Location", ""),
        }
    except requests.RequestException:
        return None
    finally:
        answer.close()


def _differs_from(candidate, baseline):
    """True when a path answered with something other than the control page."""
    if candidate["status"] != baseline["status"]:
        return True
    if candidate["status"] >= 400:
        # Two different not-found pages are both not found.
        return False
    return abs(candidate["size"] - baseline["size"]) > max(
        MIN_SIZE_DIFFERENCE, SIZE_TOLERANCE * max(candidate["size"], baseline["size"])
    )


def brute_force_directories(url):
    """Which common paths answer differently from a path that cannot exist.

    The control path decides what "this page does not exist" looks like on this
    site. A site that answers unknown paths with its normal page (a soft 404)
    makes the whole check meaningless, and that is reported instead of a list.
    """
    wordlist = os.path.join(os.path.dirname(__file__), "..", "data", "common_dirs.txt")
    if not os.path.exists(wordlist):
        return {"paths": [], "soft_404": False, "baseline": None,
                "note": "The path list is missing on this server, so nothing was checked."}

    with open(wordlist, encoding="utf-8") as handle:
        paths = [line.strip() for line in handle if line.strip() and not line.startswith("#")]
    if not paths:
        return {"paths": [], "soft_404": False, "baseline": None,
                "note": "The path list is empty, so nothing was checked."}

    base = url.rstrip("/")
    control_path = f"/{BASELINE_PREFIX}{secrets.token_hex(8)}"
    baseline = _fetch_probe(base + control_path)
    if baseline is None:
        return {"paths": [], "soft_404": False, "baseline": None,
                "note": "The site did not answer the control request, so the paths were not checked."}

    if 200 <= baseline["status"] < 400:
        return {
            "paths": [],
            "soft_404": True,
            "baseline": {"path": control_path, **baseline},
            "note": "This site answers a path that does not exist with a normal page "
                    "(a soft 404), so this check cannot tell whether any of these paths really exist.",
        }

    def probe(path):
        answer = _fetch_probe(f"{base}/{path}")
        if answer is None or not _differs_from(answer, baseline):
            return None
        return {
            "path": f"/{path}",
            "status": answer["status"],
            "size": answer["size"],
            "location": answer["location"],
        }

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for result in pool.map(probe, paths):
            if result:
                found.append(result)
    found.sort(key=lambda item: item["path"])

    return {
        "paths": found,
        "soft_404": False,
        "baseline": {"path": control_path, **baseline},
        "note": "" if found else "No common path answered differently from the site's not-found page.",
    }
