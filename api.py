"""FastAPI wrapper around the scanner.

Two things a public deployment of a tool like this needs:

* it refuses private and loopback targets, so nobody can use it as a probe
  into the network it runs on (see core/netguard.py);
* it rate limits by caller, so one visitor cannot use it to hammer a site.
"""

import os
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from core.netguard import BlockedTarget, clean_target, public_ip
from core.recon import scan_ports
from core.scanner import brute_force_directories, check_security_headers

app = FastAPI(title="Web Security Checker API", version="1.1.0")

# Only the pages that actually host the front end may call the API from a
# browser. Add your own origin through the ALLOWED_ORIGINS environment variable.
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

# The header check is a website check, so it stays on the web ports unless the
# deployment says otherwise.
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
    try:
        missing_headers = check_security_headers(target, allowed_ports=ALLOWED_PORTS)
    except BlockedTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if missing_headers is None:
        # The site did not answer: say so instead of calling it secure.
        return {
            "status": "error",
            "message": "The site did not answer, so its headers could not be checked.",
            "target_url": target,
            "ip_address": ip_address,
            "open_ports": open_ports,
            "missing_headers": [],
            "hidden_directories": [],
        }

    return {
        "status": "danger" if missing_headers else "secure",
        "message": "Missing security headers found." if missing_headers else "All checked headers are present.",
        "target_url": target,
        "ip_address": ip_address,
        "open_ports": open_ports,
        "missing_headers": missing_headers,
        "hidden_directories": [],
    }


@app.get("/bruteforce")
def brute_force_target(url: str, request: Request):
    rate_limit(request, "bruteforce")
    target = target_or_400(url)
    # Same rule as the scan: the host has to be a public address before we
    # send it any request, so the path check cannot be pointed at this network.
    address_or_400(target)
    result = brute_force_directories(target)
    return {
        "status": "success",
        "target_url": target,
        # Kept for the older front end, which still reads this field.
        "hidden_directories": [
            item["path"] for item in result["paths"] if 200 <= item["status"] < 300
        ],
        "paths": result["paths"],
        "soft_404": result["soft_404"],
        "baseline": result["baseline"],
        "note": result["note"],
    }
