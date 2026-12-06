"""Target checks for a scanner that strangers can point at any address.

The API fetches a URL typed into a web form, so it has to refuse the addresses
that would make the server talk to its own network or to a cloud metadata
service: loopback, private ranges, link-local, multicast and reserved space.
"""

import ipaddress
import socket
from urllib.parse import urlparse


class BlockedTarget(ValueError):
    """The target is not a public http(s) host."""


def clean_target(raw):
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
    if parsed.scheme not in ("http", "https"):
        raise BlockedTarget("Only http and https addresses can be scanned.")
    host = parsed.hostname
    if not host:
        raise BlockedTarget("That address has no host name.")
    if parsed.username or parsed.password:
        raise BlockedTarget("Addresses with a login inside them are not scanned.")
    try:
        parsed.port  # noqa: B018 - a broken port ("host:abc") raises here
    except ValueError as exc:
        raise BlockedTarget("That address has an invalid port.") from exc
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # A name has to look like a host name; this also drops "javascript:..." tricks.
        if "." not in host:
            raise BlockedTarget("That address has no host name.") from None
    return parsed._replace(fragment="").geturl()


def public_ip(host):
    """Return one public address for host, or raise BlockedTarget."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise BlockedTarget("That host name does not resolve.") from exc

    addresses = []
    for info in infos:
        address = info[4][0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            raise BlockedTarget("Private, loopback and reserved addresses are not scanned.")
        addresses.append(str(ip))

    if not addresses:
        raise BlockedTarget("That host name does not resolve to an address.")
    return addresses[0]
