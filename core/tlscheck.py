"""What certificate a host actually serves, read from the TLS handshake itself.

The front end is a static page, but the scan is not: the API already makes the
network requests for the header check, so the certificate is read here, on the
server, the same way a browser reads it. Nothing is inferred from the `https://`
in the URL. If the handshake fails, the result says the handshake failed.

Two handshakes are made on purpose:

* one that verifies, which is what tells us whether a browser would trust the
  certificate and whether it covers the host name;
* one that does not verify, which is the only way to see the certificate at all
  when it is expired, self-signed or for another host. Without it the answer
  would be "something is wrong" with no way to say what.

A third, optional handshake asks whether the server still accepts TLS 1.0/1.1.
That one is reported as "not tested" when the local OpenSSL refuses to offer
those versions at all: a client that will not ask is not evidence that the
server would not answer.
"""

import os
import socket
import ssl
import tempfile
from datetime import datetime, timezone

CONNECT_TIMEOUT = 5
# The legacy probe is the slowest part and the least important, so it gets less.
LEGACY_TIMEOUT = 4

# A certificate inside this window is reported, not failed: it still works.
EXPIRING_SOON_DAYS = 21

NOTE = (
    "Certificate and protocol are read from the TLS handshake this scanner makes, from its own "
    "network. Revocation (OCSP/CRL) is not checked, and a browser's trust store can differ."
)


def _decode_der(der):
    """Fields of a certificate from its DER bytes, without extra dependencies."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    handle, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(handle, "w") as writer:
            writer.write(pem)
        return ssl._ssl._test_decode_cert(path)
    finally:
        os.unlink(path)


def _common_name(field):
    """The common name of an issuer or subject tuple, else its organisation."""
    flat = [item for group in (field or ()) for item in group]
    for key, value in flat:
        if key == "commonName":
            return value
    for key, value in flat:
        if key == "organizationName":
            return value
    return ""


def _iso(value):
    """An OpenSSL date ("Nov 12 00:00:00 2026 GMT") as ISO 8601 UTC."""
    if not value:
        return None
    try:
        moment = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return moment.isoformat().replace("+00:00", "Z")


def _handshake(host, port, context, timeout):
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return {
                "cert": tls.getpeercert(),
                "der": tls.getpeercert(binary_form=True),
                "protocol": tls.version(),
                "cipher": tls.cipher()[0] if tls.cipher() else "",
            }


def _verify(host, port, timeout):
    """Would a browser trust this certificate for this host?"""
    context = ssl.create_default_context()
    try:
        answer = _handshake(host, port, context, timeout)
        return {"trusted": True, "verify_error": "", **answer}
    except ssl.SSLCertVerificationError as exc:
        return {
            "trusted": False,
            "verify_code": exc.verify_code,
            "verify_error": exc.verify_message or str(exc),
            "cert": None,
        }


def _read_without_verifying(host, port, timeout):
    """The certificate as served, even when it is not trustworthy."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    answer = _handshake(host, port, context, timeout)
    if not answer["cert"] and answer["der"]:
        answer["cert"] = _decode_der(answer["der"])
    return answer


def _legacy_protocols(host, port, timeout):
    """Does the server still answer with TLS 1.0 or 1.1?

    Returns "accepted", "refused" or "not_tested". "refused" is only returned
    when the server itself ended the handshake with a protocol alert; an error
    raised by this client's own OpenSSL means we never asked a real question.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1
        # OpenSSL 3 refuses these versions at its default security level, which
        # would look like the server refusing them.
        try:
            context.set_ciphers("DEFAULT@SECLEVEL=0")
        except ssl.SSLError:
            return "not_tested"
    except (ValueError, AttributeError):
        return "not_tested"

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                return "accepted", tls.version() or ""
    except ssl.SSLError as exc:
        reason = (getattr(exc, "reason", "") or "").upper()
        text = str(exc).upper()
        if "ALERT" in reason or "ALERT" in text:
            # The server answered and said no.
            return "refused", ""
        return "not_tested", ""
    except (OSError, ValueError):
        return "not_tested", ""


def _issue(code, label, detail, severity):
    return {"code": code, "label": label, "detail": detail, "severity": severity}


def check_tls(host, port=443, plain_http=False):
    """The certificate served for `host:port`, and what is wrong with it.

    Never raises for a network problem: an unreachable or non-TLS port comes
    back as an issue, because "we could not see a certificate" is a finding a
    visitor has to be able to read.
    """
    result = {
        "checked": False,
        "served": False,
        "host": host,
        "port": port,
        "issuer": "",
        "subject": "",
        "not_before": None,
        "not_after": None,
        "days_left": None,
        "expired": None,
        "trusted": None,
        "hostname_ok": None,
        "verify_error": "",
        "protocol": "",
        "cipher": "",
        "legacy_protocols": "not_tested",
        "legacy_version": "",
        "issues": [],
        "note": NOTE,
    }

    verified = _verify(host, port, CONNECT_TIMEOUT)
    served = None
    if verified["trusted"]:
        served = verified
    else:
        result["trusted"] = False
        result["verify_error"] = verified["verify_error"]
        try:
            served = _read_without_verifying(host, port, CONNECT_TIMEOUT)
        except (ssl.SSLError, OSError):
            served = None

    if served is None:
        result["issues"].append(
            _issue(
                "no_tls",
                "NO TLS ON PORT %d" % port,
                "Nothing answered a TLS handshake on port %d, so no certificate could be read." % port,
                "high",
            )
        )
        return result

    cert = served.get("cert") or {}
    result.update(
        checked=True,
        served=True,
        issuer=_common_name(cert.get("issuer")),
        subject=_common_name(cert.get("subject")),
        not_before=_iso(cert.get("notBefore")),
        not_after=_iso(cert.get("notAfter")),
        protocol=served.get("protocol") or "",
        cipher=served.get("cipher") or "",
    )

    if verified["trusted"]:
        result["trusted"] = True
        result["hostname_ok"] = True

    # Dates come from the certificate itself, so they are reported even when the
    # chain is not trusted.
    days_left = None
    if result["not_after"]:
        try:
            expiry = datetime.fromisoformat(result["not_after"].replace("Z", "+00:00"))
            days_left = (expiry - datetime.now(timezone.utc)).days
        except ValueError:
            days_left = None
    result["days_left"] = days_left
    result["expired"] = None if days_left is None else days_left < 0

    if result["expired"]:
        result["issues"].append(
            _issue(
                "expired",
                "CERTIFICATE EXPIRED",
                "It expired %d day%s ago." % (abs(days_left), "" if abs(days_left) == 1 else "s"),
                "high",
            )
        )
    elif days_left is not None and days_left <= EXPIRING_SOON_DAYS:
        result["issues"].append(
            _issue(
                "expiring",
                "CERTIFICATE EXPIRES IN %d DAY%s" % (days_left, "" if days_left == 1 else "S"),
                "It is still valid. Renew it before it runs out.",
                "low",
            )
        )

    if result["trusted"] is False:
        message = result["verify_error"] or "the certificate chain could not be verified"
        code = verified.get("verify_code")
        lowered = message.lower()
        if code == 9:
            result["issues"].append(
                _issue(
                    "not_yet_valid",
                    "CERTIFICATE IS NOT VALID YET",
                    "Its start date is still in the future, so a browser would refuse it today.",
                    "high",
                )
            )
        elif code == 10 or "expired" in lowered:
            # The expiry line above already says it. A second line here would
            # only repeat the same fact in different words.
            pass
        elif code == 62 or "hostname mismatch" in lowered or "not valid for" in lowered:
            result["hostname_ok"] = False
            result["issues"].append(
                _issue(
                    "hostname",
                    "CERTIFICATE DOES NOT COVER THIS HOST",
                    "A browser would refuse this page: %s" % message,
                    "high",
                )
            )
        elif "self-signed" in lowered or "self signed" in lowered:
            result["issues"].append(
                _issue(
                    "self_signed",
                    "CERTIFICATE IS SELF-SIGNED",
                    "No certificate authority signed it, so no browser will trust it without an exception.",
                    "high",
                )
            )
        else:
            result["issues"].append(
                _issue(
                    "untrusted",
                    "CERTIFICATE IS NOT TRUSTED",
                    "A browser would refuse this page: %s" % message,
                    "high",
                )
            )

    if plain_http:
        result["issues"].append(
            _issue(
                "plain_http",
                "PAGE IS SERVED OVER HTTP",
                "This address ends on http://, so the page and its headers travel unencrypted.",
                "high",
            )
        )
    else:
        state, version = _legacy_protocols(host, port, LEGACY_TIMEOUT)
        result["legacy_protocols"] = state
        result["legacy_version"] = version
        if state == "accepted":
            # Only the version that actually completed a handshake is claimed:
            # asking for "up to 1.1" is not evidence that 1.0 works too.
            spoken = version.replace("TLSv", "TLS ") or "an outdated TLS version"
            result["issues"].append(
                _issue(
                    "legacy_protocols",
                    "STILL ACCEPTS %s" % spoken.upper(),
                    "The server completed a %s handshake. That version is deprecated (RFC 8996) "
                    "and no current browser needs it. Turn it off at the server." % spoken,
                    "medium",
                )
            )

    return result
