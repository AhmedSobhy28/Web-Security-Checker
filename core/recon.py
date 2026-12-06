import concurrent.futures
import socket
from urllib.parse import urlparse

from core.netguard import BlockedTarget, public_ip

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 443, 3306, 3389]


def get_ip(url):
    """Public address behind the URL, or None when it cannot be scanned."""
    host = urlparse(url).hostname
    if not host:
        return None
    try:
        return public_ip(host)
    except BlockedTarget:
        return None


def check_single_port(ip, port):
    """Return "port (banner)" for an open port, otherwise None."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3.0)
    try:
        if sock.connect_ex((ip, port)) != 0:
            return None
        banner = "Open"
        try:
            # Only ask for a banner where a plain HTTP request makes sense.
            if port in (80, 443):
                sock.sendall(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\nConnection: close\r\n\r\n")
            first_line = sock.recv(1024).decode("utf-8", errors="ignore").split("\n")[0]
            if first_line:
                banner = first_line.strip()[:120]
        except OSError:
            pass
        return f"{port} ({banner})"
    except OSError:
        return None
    finally:
        sock.close()


def scan_ports(ip):
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(check_single_port, ip, port): port for port in COMMON_PORTS}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
    return sorted(open_ports, key=lambda item: int(item.split(" ")[0]))
