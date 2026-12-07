"""FastAPI wrapper around the scanner. Private targets are refused and callers are rate limited."""

import concurrent.futures
import os
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from core.netguard import BlockedTarget, clean_target, public_ip
from core.recon import scan_ports
from core.scanner import brute_force_directories, check_security_headers
from core.tlscheck import NOTE as TLS_NOTE
from core.tlscheck import check_tls

app = FastAPI(title="Web Security Checker API", version="1.1.0")

# Only the pages that host the front end may call the API from a browser.
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "ALLOWED_ORIGINS",
        "https://ahmedsobhy.vercel.app,https://ahmedsobhy28.github.io,"
        "http://localhost:8000,http://127.0.0.1:8000,"
        "http://localhost:5500,http://127.0.0.1:5500",
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)

WINDOW_SECONDS = 60
LIMITS = {"scan": 10, "bruteforce": 5}
_hits = defaultdict(deque)

# The certificate check runs beside the header check, so it only has to fit in
# the time the header check was going to take anyway. Past this, the result says
# it was not checked instead of making the whole scan wait.
TLS_BUDGET_SECONDS = 7

# The header check stays on the web ports unless the deployment says otherwise.
ALLOWED_PORTS = {
    int(port) for port in os.environ.get("ALLOWED_PORTS", "80,443").split(",") if port.strip().isdigit()
}


def client_address(request: Request) -> str:
    """The caller as the platform reports it.

    A client can add its own entries to X-Forwarded-For, and the left-most entry
    is the one it controls, so the right-most entry (the one the edge proxy
    appended) is used, and X-Real-IP when the platform sets it.
    """
    real = (request.headers.get("x-real-ip") or "").strip()
    if real:
        return real
    forwarded = [part.strip() for part in (request.headers.get("x-forwarded-for") or "").split(",") if part.strip()]
    if forwarded:
        return forwarded[-1]
    return request.client.host if request.client else "unknown"


def rate_limit(request: Request, bucket: str) -> None:
    """A small in-memory limiter: one instance, one minute window."""
    caller = client_address(request)
    now = time.time()
    hits = _hits[(bucket, caller)]
    while hits and now - hits[0] > WINDOW_SECONDS:
        hits.popleft()
    if len(hits) >= LIMITS[bucket]:
        raise HTTPException(
            status_code=429,
            detail="Too many requests from this address. Wait a minute and try again.",
        )
    hits.append(now)


def tls_target(address: str):
    """The host and port a visitor's browser would make its TLS connection to."""
    parts = urlsplit(address)
    host = parts.hostname or ""
    if not host:
        return None
    scheme = (parts.scheme or "").lower()
    port = parts.port or 443
    return host, port, scheme != "https"


def tls_not_checked(detail: str) -> dict:
    return {
        "checked": False,
        "served": False,
        "issues": [
            {
                "code": "not_checked",
                "label": "TLS NOT CHECKED",
                "detail": detail,
                "severity": "medium",
            }
        ],
        "note": TLS_NOTE,
    }


def check_certificate(address: str) -> dict:
    """The certificate served for an address, or a plain reason it was not read."""
    place = tls_target(address)
    if place is None:
        return tls_not_checked("That address has no host name to read a certificate from.")
    host, port, plain_http = place
    try:
        return check_tls(host, port, plain_http=plain_http)
    except (OSError, ValueError) as exc:
        return tls_not_checked("The certificate could not be read: %s" % exc)


def tls_verdict(tls: dict) -> str:
    """ok, warn, fail or unknown, from the issues the check reported."""
    if not tls or tls.get("checked") is False and not tls.get("issues"):
        return "unknown"
    severities = {issue["severity"] for issue in tls.get("issues") or []}
    if "high" in severities:
        return "fail"
    if severities:
        return "warn"
    return "ok"


def target_or_400(raw: str) -> str:
    try:
        return clean_target(raw, allowed_ports=ALLOWED_PORTS)
    except BlockedTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def address_or_400(target: str) -> str:
    host = urlsplit(target).hostname
    if not host:
        raise HTTPException(status_code=400, detail="That address has no host name.")
    try:
        return public_ip(host)
    except BlockedTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/")
def home():
    return {
        "message": "Web Security Checker API",
        "scan": "/scan?url=https://example.com",
        "directories": "/bruteforce?url=https://example.com",
        "docs": "/docs",
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/scan")
def scan_target(url: str, request: Request):
    rate_limit(request, "scan")
    target = target_or_400(url)
    ip_address = address_or_400(target)

    open_ports = scan_ports(ip_address)

    # The certificate is read while the headers are being fetched, not after:
    # the handshake costs the visitor nothing when it happens beside work that
    # was already going to take that long.
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    certificate = pool.submit(check_certificate, target)
    try:
        result = check_security_headers(target, allowed_ports=ALLOWED_PORTS)
    except BlockedTarget as exc:
        pool.shutdown(wait=False, cancel_futures=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # A site that redirects to another host serves that host's certificate, so
    # the answer that matters is the one from where the visitor ends up.
    answer_host = result.get("final_url") if result.get("ok") else target
    if answer_host and tls_target(answer_host) != tls_target(target):
        certificate.cancel()
        tls = check_certificate(answer_host)
    else:
        try:
            tls = certificate.result(timeout=TLS_BUDGET_SECONDS)
        except concurrent.futures.TimeoutError:
            tls = tls_not_checked("The certificate check did not finish in time.")
    pool.shutdown(wait=False, cancel_futures=True)

    verdict = tls_verdict(tls)

    if not result["ok"]:
        # Two different failures, two different sentences. "It did not answer"
        # is false for a site that answered five redirects.
        if verdict == "fail":
            # The request failed because the certificate failed, so saying the
            # site "did not answer" would blame the wrong thing.
            message = "The TLS connection to this address failed, so its headers could not be checked."
        elif result["reason"] == "too_many_redirects":
            message = "The address redirected more than three times, so the page it ends on was not checked."
        else:
            message = "The site did not answer, so its headers could not be checked."
        return {
            "status": "error",
            "message": message,
            "target_url": target,
            "final_url": None,
            "status_code": None,
            "notes": [],
            "ip_address": ip_address,
            "open_ports": open_ports,
            "missing_headers": [],
            "hidden_directories": [],
            "tls": tls,
            "tls_verdict": verdict,
        }

    missing = result["missing"]
    notes = []
    if result["status"] >= 400:
        notes.append(
            f"This address answered HTTP {result['status']}, so these headers belong to that error page, "
            "not to the page a visitor would land on. Check the address before trusting the result."
        )
    if result["report_only_csp"]:
        notes.append(
            "Content-Security-Policy is running in report-only mode here: it reports violations but blocks nothing."
        )

    if missing:
        message = "Missing security headers found."
    elif verdict == "fail":
        message = "The headers are all present, but the certificate has a problem."
    elif verdict in ("warn", "unknown"):
        message = "The headers are all present. Read the TLS result below before calling this site secure."
    else:
        message = "All checked headers are present and the certificate is valid."

    if missing or verdict == "fail":
        status = "danger"
    elif verdict in ("warn", "unknown"):
        status = "warning"
    else:
        status = "secure"

    return {
        "status": status,
        "message": message,
        "target_url": target,
        "final_url": result["final_url"],
        "status_code": result["status"],
        "notes": notes,
        "ip_address": ip_address,
        "open_ports": open_ports,
        "missing_headers": missing,
        "hidden_directories": [],
        "tls": tls,
        "tls_verdict": verdict,
    }


@app.get("/bruteforce")
def brute_force_target(url: str, request: Request):
    rate_limit(request, "bruteforce")
    target = target_or_400(url)
    # The host has to be public before any request goes out.
    address_or_400(target)
    result = brute_force_directories(target)
    return {
        "status": "success",
        "target_url": target,
        "hidden_directories": [
            item["path"] for item in result["paths"] if 200 <= item["status"] < 300
        ],
        "paths": result["paths"],
        "soft_404": result["soft_404"],
        "baseline": result["baseline"],
        "note": result["note"],
    }
