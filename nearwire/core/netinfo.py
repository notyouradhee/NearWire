import ipaddress
import socket
from typing import Optional


def is_rfc1918(ip_str: str) -> bool:
    """Return True if ip_str is a valid IPv4 private RFC 1918 address (10/8, 172.16/12, 192.168/16)."""
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ipaddress.AddressValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return ip in ipaddress.IPv4Network("10.0.0.0/8") or \
           ip in ipaddress.IPv4Network("172.16.0.0/12") or \
           ip in ipaddress.IPv4Network("192.168.0.0/16")


def get_lan_ip() -> Optional[str]:
    """Detect the local machine's active RFC 1918 private IPv4 address.
    Never returns 0.0.0.0. Returns None if no RFC 1918 address is found.
    """
    # Preferred method: UDP socket connect to a private target (no packets sent)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            candidate = s.getsockname()[0]
            if is_rfc1918(candidate):
                return candidate
    except OSError:
        pass

    # Fallback: enumerate host addresses
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            candidate = info[4][0]
            if is_rfc1918(candidate):
                return candidate
    except OSError:
        pass

    return None
