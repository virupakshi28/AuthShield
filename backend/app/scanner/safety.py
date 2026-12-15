import ipaddress
import socket
import asyncio
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from urllib.parse import urlsplit, urlunsplit

from fastapi import HTTPException

from app.core.config import settings

ALLOWED_PORTS = {80, 8000, 8080, 5173}


def _resolve_hostname(hostname: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    return [
        ipaddress.ip_address(result[4][0].split("%", 1)[0])
        for result in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ]


def _resolve_with_timeout(hostname: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(_resolve_hostname, hostname, port)
        try:
            return future.result(timeout=settings.scanner_dns_timeout_seconds)
        except FuturesTimeoutError as exc:
            raise HTTPException(
                status_code=400,
                detail="Target hostname resolution timed out",
            ) from exc


def validate_loopback_target(target_url: str) -> str:
    try:
        parsed = urlsplit(target_url)
        hostname = (parsed.hostname or "").lower()
        port = parsed.port if parsed.port is not None else 80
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
            addresses = _resolve_with_timeout(hostname, port)
        except (OSError, ValueError):
            raise HTTPException(status_code=400, detail="Target hostname did not resolve to a loopback address")

    if not addresses or any(not address.is_loopback for address in addresses):
        raise HTTPException(status_code=400, detail="Scanning is restricted to loopback addresses")

    pinned_address = str(addresses[0])
    authority = f"[{pinned_address}]" if ":" in pinned_address else pinned_address
    if port != 80:
        authority = f"{authority}:{port}"
    return urlunsplit((parsed.scheme, authority, parsed.path.rstrip("/"), "", ""))


async def validate_loopback_target_async(target_url: str) -> str:
    try:
        parsed = urlsplit(target_url)
        hostname = (parsed.hostname or "").lower()
        port = parsed.port if parsed.port is not None else 80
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
            addresses = await asyncio.wait_for(
                asyncio.to_thread(_resolve_hostname, hostname, port),
                timeout=settings.scanner_dns_timeout_seconds,
            )
        except asyncio.TimeoutError as exc:
            raise HTTPException(status_code=400, detail="Target hostname resolution timed out") from exc
        except (OSError, ValueError):
            raise HTTPException(status_code=400, detail="Target hostname did not resolve to a loopback address")

    if not addresses or any(not address.is_loopback for address in addresses):
        raise HTTPException(status_code=400, detail="Scanning is restricted to loopback addresses")

    pinned_address = str(addresses[0])
    authority = f"[{pinned_address}]" if ":" in pinned_address else pinned_address
    if port != 80:
        authority = f"{authority}:{port}"
    return urlunsplit((parsed.scheme, authority, parsed.path.rstrip("/"), "", ""))
