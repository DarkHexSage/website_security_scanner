"""Decide whether a URL may be scanned.

Two layers:
  1. Allowlist: the host must be on SCAN_ALLOWLIST. This is the main control —
     it stops the public demo from being used to attack sites you don't own.
  2. SSRF guard: every IP the host resolves to must be a public address, so a
     target (or a redirect) can never point the scanner at this server, the
     Docker network, or the cloud metadata service (169.254.169.254).

Both checks run on the initial URL and again on every redirect hop.
"""
import ipaddress
import socket
from urllib.parse import urlsplit

from config import settings


class TargetNotAllowed(Exception):
    pass


def _host_allowed(host: str) -> bool:
    host = host.lower().rstrip(".")
    for entry in settings.allowlist:
        if entry.startswith("*."):
            base = entry[2:]
            if host == base or host.endswith("." + base):
                return True
        elif host == entry:
            return True
    return False


def _resolve_public(host: str, port: int) -> None:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise TargetNotAllowed(f"Could not resolve {host}")
    if not infos:
        raise TargetNotAllowed(f"Could not resolve {host}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global or ip.is_multicast:
            raise TargetNotAllowed(f"{host} resolves to a non-public address ({ip})")


def check_url(url: str) -> None:
    """Raise TargetNotAllowed if this URL must not be requested."""
    try:
        parts = urlsplit(url)
    except ValueError:
        raise TargetNotAllowed("Invalid URL")

    if parts.scheme not in ("http", "https"):
        raise TargetNotAllowed("Only http:// and https:// URLs can be scanned")
    if not parts.hostname:
        raise TargetNotAllowed("URL has no host")
    if parts.username or parts.password:
        raise TargetNotAllowed("URLs with credentials are not allowed")

    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise TargetNotAllowed("Invalid port")
    if port not in settings.allowed_ports:
        raise TargetNotAllowed(f"Port {port} is not allowed")

    host = parts.hostname
    # Literal IPs are never on the allowlist of hostnames
    try:
        ipaddress.ip_address(host)
        raise TargetNotAllowed("Scanning raw IP addresses is not allowed")
    except ValueError:
        pass

    if not _host_allowed(host):
        allowed = ", ".join(settings.allowlist)
        raise TargetNotAllowed(
            f"{host} is not on this demo's list of scannable sites. "
            f"Allowed: {allowed}. Only scan systems you own or have written permission to test."
        )

    _resolve_public(host, port)
