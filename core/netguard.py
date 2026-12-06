"""Target checks for a scanner that strangers can point at any address.

The API fetches a URL typed into a web form, so it has to refuse the addresses
that would make the server talk to its own network or to a cloud metadata
service. The rule is an allow-list, not a list of known-bad ranges: only
addresses Python reports as globally routable are accepted.
"""

import ipaddress
import socket
from urllib.parse import urlparse

ALLOWED_SCHEMES = ("http", "https")


class BlockedTarget(ValueError):
    """The target is not a public http(s) host."""


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _normalise_host(host):
    """Lower-case, IDNA-normalised host name without the trailing dot."""
    name = (host or "").strip().lower().rstrip(".")
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise BlockedTarget("That host name is not valid.") from exc

    if not name or len(name) > 253:
        raise BlockedTarget("That host name is not valid.")

    labels = name.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
           for label in labels):
        raise BlockedTarget("That host name is not valid.")
    if len(labels) < 2 and not _is_ip(name):
        raise BlockedTarget("That address has no host name.")
    return name


def clean_target(raw, allowed_ports=None):
    """Normalise the address a visitor typed, or raise BlockedTarget."""
    if not isinstance(raw, str):
        raise BlockedTarget("Enter a website address.")
    value = raw.strip()
    if not value:
        raise BlockedTarget("Enter a website address.")
    if len(value) > 300:
        raise BlockedTarget("That address is too long.")
    if "://" not in value:
        value = "https://" + value

    parsed = urlparse(value)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise BlockedTarget("Only http and https addresses can be scanned.")
    if not parsed.hostname:
        raise BlockedTarget("That address has no host name.")
    if parsed.username or parsed.password:
        raise BlockedTarget("Addresses with a login inside them are not scanned.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise BlockedTarget("That address has an invalid port.") from exc
    effective_port = port or (443 if parsed.scheme == "https" else 80)
    if allowed_ports is not None and effective_port not in allowed_ports:
        listed = ", ".join(str(number) for number in sorted(allowed_ports))
        raise BlockedTarget(f"Only standard web ports are scanned here ({listed}).")

    _normalise_host(parsed.hostname)
    return parsed._replace(fragment="").geturl()


def public_ip(host):
    """Return one globally routable address for host, or raise BlockedTarget.

    Every answer is checked, so a name that resolves to both a public and a
    private address is refused instead of relying on which answer comes first.
    """
    name = _normalise_host(host)
    try:
        infos = socket.getaddrinfo(name, None)
    except OSError as exc:
        # gaierror covers NXDOMAIN; herror and resolver timeouts are OSError
        # too, and a deployed resolver can raise any of them. All of them mean
        # the same thing to a visitor: this name does not lead anywhere.
        raise BlockedTarget("That host name does not resolve.") from exc

    addresses = []
    for info in infos:
        address = info[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        # is_global is False for loopback, private, link-local, multicast,
        # shared (100.64.0.0/10), documentation and other special ranges.
        if not ip.is_global:
            raise BlockedTarget("Private, loopback and reserved addresses are not scanned.")
        addresses.append(str(ip))

    if not addresses:
        raise BlockedTarget("That host name does not resolve to a public address.")
    return addresses[0]
