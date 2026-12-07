import argparse
import sys
from urllib.parse import urlsplit

from colorama import Fore, Style, init

from core.netguard import BlockedTarget, clean_target, public_ip
from core.recon import scan_ports
from core.scanner import brute_force_directories, check_security_headers
from core.tlscheck import check_tls

init(autoreset=True)


def print_banner():
    print(Fore.CYAN + Style.BRIGHT + "=" * 50)
    print(Fore.CYAN + Style.BRIGHT + "     WEBSITE SECURITY CHECKER - BY AHMED SOBHY")
    print(Fore.CYAN + Style.BRIGHT + "=" * 50)


def main():
    parser = argparse.ArgumentParser(description="Check a website's headers, common ports and common paths")
    parser.add_argument("-u", "--url", required=True, help="Target URL (e.g., https://example.com)")
    args = parser.parse_args()

    print_banner()
    print(Fore.BLUE + f"[*] Starting scan for: {args.url}\n")

    try:
        target_url = clean_target(args.url)
        ip_address = public_ip(urlsplit(target_url).hostname or "")
    except BlockedTarget as exc:
        print(Fore.RED + f"[-] {exc}")
        sys.exit(1)

    print(Fore.GREEN + f"[+] Target IP Address: {ip_address}")

    open_ports = scan_ports(ip_address)
    if open_ports:
        print(Fore.GREEN + f"[+] Open Ports Found: {open_ports}")
    else:
        print(Fore.YELLOW + "[-] No common open ports found (the server may be filtering traffic).")

    try:
        result = check_security_headers(target_url)
    except BlockedTarget as exc:
        print(Fore.RED + f"[-] {exc}")
        sys.exit(1)
    missing = result.get("missing", [])
    if not result["ok"]:
        if result["reason"] == "too_many_redirects":
            print(Fore.YELLOW + "[-] The address redirected more than three times, so the last page was not checked.")
        else:
            print(Fore.YELLOW + "[-] The site did not answer, so its headers were not checked.")
    elif result["status"] >= 400:
        print(Fore.YELLOW + f"[!] This address answered HTTP {result['status']}: the headers below are the error page's, not the site's.")
        print(Fore.RED + f"[!] Missing {len(missing)} of 6 security headers:" if missing else Fore.GREEN + "[+] All 6 checked headers are present.")
    elif missing:
        print(Fore.RED + f"[!] Missing {len(missing)} of 6 security headers:")
        for header in missing:
            print(Fore.RED + f"    - {header}")
    else:
        print(Fore.GREEN + "[+] All 6 checked headers are present.")

    # The certificate is a separate verdict from the headers.
    parts = urlsplit(target_url)
    if parts.hostname:
        tls = check_tls(parts.hostname, parts.port or 443, plain_http=(parts.scheme or "").lower() != "https")
        if not tls["checked"]:
            print(Fore.YELLOW + "[-] No certificate could be read on port 443.")
        else:
            print(Fore.BLUE + f"[*] Certificate: {tls['issuer'] or 'unknown issuer'}, valid until {tls['not_after'] or 'unknown'}")
            print(Fore.BLUE + f"[*] Protocol: {tls['protocol'] or 'unknown'}")
        for issue in tls["issues"]:
            colour = Fore.RED if issue["severity"] == "high" else Fore.YELLOW
            print(colour + f"[!] {issue['label']}: {issue['detail']}")
        if tls["legacy_protocols"] == "refused":
            print(Fore.GREEN + "[+] TLS 1.0/1.1 refused.")
        elif tls["legacy_protocols"] == "not_tested":
            print(Fore.YELLOW + "[-] TLS 1.0/1.1 support was not tested from this machine.")
        if not tls["issues"]:
            print(Fore.GREEN + "[+] The certificate is valid, trusted and covers this host.")

    result = brute_force_directories(target_url)
    if result["soft_404"] or not result["paths"]:
        print(Fore.YELLOW + f"[-] {result['note']}")
    else:
        print(Fore.GREEN + "[+] Common paths that answered:")
        for item in result["paths"]:
            print(Fore.GREEN + f"    {item['path']} ({item['status']})")


if __name__ == "__main__":
    main()
