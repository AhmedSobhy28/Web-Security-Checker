# Web Security Checker

A small web-security scanner: give it a site and it reports the security headers that
are missing, the certificate it serves, the common ports that answer, and the usual
admin/backup paths that exist. There is a command-line version and a FastAPI backend for
the web front end.

**Live front end:** https://ahmedsobhy28.github.io/Web-Security-Checker/
**API:** https://web-security-checker-sable.vercel.app/ (docs at `/docs`)

## What it checks

- **Security headers:** `Strict-Transport-Security`, `Content-Security-Policy`,
  `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`.
  `X-XSS-Protection` is deliberately not reported: current browsers ignore it.
- **Ports:** a short list of common ports (21, 22, 23, 25, 53, 80, 110, 443, 3306, 3389)
  with the first banner line when the port speaks HTTP.
- **Paths:** the short wordlist in `data/common_dirs.txt`. A path counts as existing on
  200, 204, 301, 302, 307, 308, 401 or 403, because a 403 usually means "there, but closed".
- **TLS certificate:** read from the handshake itself (`core/tlscheck.py`), not inferred from the
  `https://` in the URL. It reports the issuer, the expiry date and days left, whether a browser
  would trust the chain, whether the certificate covers the host name, the negotiated protocol and
  cipher, and whether the server still accepts TLS 1.0/1.1. A site with an expired, untrusted or
  mismatched certificate is never called secure, however complete its headers are.

## Safety rules built in

A scanner that anyone can point at anything is an open door, so the API refuses to be one:

- **No private targets.** Host names are resolved first and loopback, private, link-local,
  multicast and reserved addresses are refused, so the service cannot be used to probe the
  network it runs on or a cloud metadata endpoint (`core/netguard.py`).
- **http and https only**, no credentials inside the URL, length capped.
- **Rate limits per caller:** 10 scans and 5 directory scans a minute.
- **CORS allowlist:** only the hosting pages listed in `ALLOWED_ORIGINS` may call it from a browser.
- **A site that does not answer is reported as "not checked"**, never as "secure".

## Run it locally

```bash
pip install -r requirements.txt

# API
python -m uvicorn api:app --reload     # http://127.0.0.1:8000/docs

# command line
python main.py -u https://example.com
```

Serve `index.html` from any static server to use the front end; it calls the deployed API.
To point it at a local API, change the two `fetch` URLs in `index.html`.

`ALLOWED_ORIGINS` (comma-separated) replaces the default list of allowed browser origins.

## Files

- `api.py` FastAPI routes, rate limiting, CORS
- `core/netguard.py` target validation and public-address check
- `core/recon.py` address lookup and port scan
- `core/scanner.py` header check and directory probing
- `core/tlscheck.py` certificate and protocol check, read from the TLS handshake
- `main.py` command-line version (prints the ports, missing headers and paths it finds)
- `index.html` the terminal-style front end

## Limits

Only the checks above, on a short port list and a 7-line wordlist: it is a teaching tool,
not a replacement for a real assessment. Only scan sites you own or are allowed to test.

The certificate check has its own limits, and the page says so next to the result:

- It reads the certificate the API is served, from the API's own network. A CDN can serve a
  different certificate in another country, and a browser's trust store can differ from the
  one installed here.
- **Revocation is not checked.** A certificate that a CA has already revoked still reads as
  valid until its expiry date.
- **TLS 1.0/1.1 is tested by offering it.** When the local OpenSSL refuses to offer those
  versions at all, the result says "not tested" rather than calling it refused.
- The check has a time budget. If the handshake does not finish in time the result says
  "TLS not checked", which is not a pass.

## Author

Ahmed Sobhy, [portfolio](https://ahmedsobhy28.github.io/portfolio/).
