# Handoff: Security Checker accuracy pass + Fix Guide (Dec 7-8, 2026)

Written by the task agent that did the work, for whoever picks it up next. Read this
before touching the repo. Nothing described here is live.

## Where the work is

- Repo: https://github.com/AhmedSobhy28/Web-Security-Checker
- **Branch `security-checker-accuracy-and-fix-guide`** holds this work: commit 368ef72
  (the two fixes and the Fix Guide) and the commit that carries this file. Nothing was
  merged, `main` was not touched, nothing was deployed.
- **Read this before merging anything.** `main` already carries a newer version of the
  same fixes, merged tonight by another agent as 87866f7 (branch
  `fix/scanner-status-and-fix-guide`), with a TLS certificate check added on top
  (e17bc91; main is at c1d0e02). That version is a superset: same status code, same
  final URL, same report-only note, same Fix Guide, plus TLS. **Do not merge this
  branch into main**: it is based on c559773 and merging it would drop the TLS work.
  This branch is the durable copy of the measurement, the test set and the reasoning.
- Live frontend: https://ahmedsobhy28.github.io/Web-Security-Checker/
- Live backend: https://web-security-checker-sable.vercel.app (FastAPI on Vercel)
- Screenshots of this version were delivered to main on Dec 7: 1440 results, 1440 Fix
  Guide on the Vercel tab, 1440 on the GitHub Pages tab, 1440 with the 404 warning, 360
  mobile. They were rendered by driving the real page in Chrome against the patched
  backend running locally, at both widths, not mocked.

## What was measured, and the number

Ground truth = the raw final HTTP response, read independently with curl using the
same user agent and following at most three redirects. The tool's `missing_headers`
was compared header by header against that.

- Headers: **126 decisions (6 headers x 21 targets), 0 false positives, 0 false negatives.**
- Paths: 28 decisions (4 targets x 7 paths), 0 false positives, 0 false negatives.
  github.com gave 5 true positives: /login /backup /dashboard /test /config.
- Ports: 30 decisions (3 hosts x 10 ports), 0 mismatches against a direct TCP connect
  from an independent network (github.com 22/80/443, example.com 80/443,
  cloudflare.com 80/443).
- Dropped: neverssl.com answered neither curl nor the scanner.
- No result: httpbin.org/redirect/5 (five hops, see defect 1).

Full table with every target and its raw-response ground truth was delivered as
`security-checker-accuracy.md`. The 21 usable targets were: github.com (5 of 6, no
Permissions-Policy), www.cloudflare.com (all 6, Cloudflare CDN), gov.uk and bbc.co.uk
(all 6), developer.mozilla.org (5 of 6), example.com over plain HTTP (0 of 6), a
GitHub Pages path (only HSTS, from GitHub's edge), web-security-checker-sable.vercel.app,
http://google.com (redirects to www, CSP report-only), httpbin.org with headers set by
hand (exactly HSTS + CSP + nosniff), www.shopify.com (Fastly), www.zillow.com (Akamai),
www.reddit.com (Fastly), www.instagram.com, www.paypal.com, http://github.com,
http://ahmedsobhy28.github.io/Web-Security-Checker/ (http to https redirect),
https://ahmedsobhy28.github.io/portfolio-redesign/ (answers 404),
https://ahmedsobhy.vercel.app/, https://dynamic-qr-gen-zeta.vercel.app/,
https://github.com/this-page-does-not-exist-abc123 (a 404 page).

## Defects found and what happened to each

1. **Wrong message on a long redirect chain (fixed).** `httpbin.org/redirect/5` printed
   "The site did not answer" for a site that answered five redirects.
   `check_security_headers` now returns a dict with `ok` and `reason`
   (`unreachable` vs `too_many_redirects`), and api.py/main.py print two different
   sentences. Verified locally.
2. **A 404 page reported as if it were the site (fixed).** The headers of an error page
   were presented as the site's own. GitHub's 404 page even ships a CSP, so a dead URL
   could look better protected than the real site. The `/scan` response now carries
   `status_code` and `final_url`, adds a `notes[]` entry when the status is >= 400, and
   the page prints "HTTP 404 - <url>" under the banner plus a yellow note. Verified
   locally against https://ahmedsobhy28.github.io/portfolio-redesign/.
3. **CSP in report-only mode read as plain missing (fixed).** Now adds a note that the
   site has a policy running in report mode, which blocks nothing. Code path added;
   the one target that would have exercised it (google.com) did not carry the header on
   the final hop, so this note was **not** seen on screen. Low risk, untested visually.
4. **Page background went white below the first screen (fixed).** The results page is
   now taller than one screen; added an `html` background colour. Seen and confirmed in
   the 1440 screenshots.

## Remediation section (status: built, verified, in the patch, not live)

Section `04 // Fix_Guide` under the three result cards. One card per missing header
with: what it stops, the exact value, and a copyable snippet for Vercel, Netlify,
Apache, Nginx and GitHub Pages. One tab row switches all cards at once. Each card has
its caveat (HSTS starts at max-age=300; CSP ships as report-only first; X-Frame-Options
is the older control, send frame-ancestors too). GitHub Pages gets a per-header answer:
CSP and referrer have real meta-tag fallbacks, the other four cannot be set there at
all, HSTS needs Cloudflare in front or another host. Two extra cards appear for open
ports (with the firewall command) and for common paths that answered 2xx.

Data lives in the `FIXES` object in `index.html`; snippets are generated by
`snippetFor()`. Adding a seventh check means adding one entry there.

## What remains

1. Get the patch onto `main`: merge it, or walk Ahmed through it step by step. The
   Vercel API and the GitHub Pages frontend both redeploy from `main`, so one merge
   ships both. He has a standing rule to see changes before anything goes live
   (memory: /memory/knowledge/preferences/instinct/instinct-style.md, Dec 2, "وريني
   قبل ما تنشر حاجه"), so the merge is his call. The screenshots are the preview.
2. After it is live, re-run the accuracy check against the deployed API, at least on
   github.com, the GitHub Pages path, example.com and a 404 URL, to confirm the
   deployed build matches the repo.
3. Two things worth telling him, neither started:
   - The footer Portfolio link on the live checker points at
     https://ahmedsobhy28.github.io/portfolio-redesign/ which returns HTTP 404 (checked
     twice on Dec 7). The repo may have been renamed or Pages moved.
   - The tool makes no TLS check at all (no certificate, no protocol version), so a
     site with an expired certificate scans as "secure". Out of scope for this task;
     say so rather than adding it silently.
