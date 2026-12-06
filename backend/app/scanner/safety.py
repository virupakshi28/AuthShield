import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

from fastapi import HTTPException

from app.core.config import settings

ALLOWED_PORTS = {80, 8000, 8080, 5173}


def validate_loopback_target(target_url: str) -> str:
    try:
        parsed = urlsplit(target_url)
        hostname = (parsed.hostname or "").lower()
        port = parsed.port or 80
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid target URL")

    if parsed.scheme != "http" or not hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise HTTPException(status_code=400, detail="Target must be a plain HTTP loopback URL without credentials, query, or fragment")
    if port not in ALLOWED_PORTS:
        raise HTTPException(status_code=400, detail="Target port is not allowed")

    try:
        address = ipaddress.ip_address(hostname)
        addresses = [address]
    except ValueError:
        if hostname not in settings.scanner_hosts:
            raise HTTPException(status_code=400, detail="Scanning is restricted to configured loopback hosts")
        try:
            addresses = [
                ipaddress.ip_address(result[4][0].split("%", 1)[0])
                for result in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            ]
        except (OSError, ValueError):
            raise HTTPException(status_code=400, detail="Target hostname did not resolve to a loopback address")

    if not addresses or any(not address.is_loopback for address in addresses):
        raise HTTPException(status_code=400, detail="Scanning is restricted to loopback addresses")

    pinned_address = str(addresses[0])
    authority = f"[{pinned_address}]" if ":" in pinned_address else pinned_address
    if port != 80:
        authority = f"{authority}:{port}"
    return urlunsplit((parsed.scheme, authority, parsed.path.rstrip("/"), "", ""))
