import ipaddress
import secrets
import socket
from urllib.parse import urlparse
from fastapi import Header, HTTPException, status
from backend.config import get_settings


def verify_admin_api_key(x_api_key: str | None = Header(default=None)) -> str:
    settings = get_settings()
    if settings.DEMO_MODE and not x_api_key:
        return "demo-mode-bypass"
    if not x_api_key or not secrets.compare_digest(x_api_key, settings.ADMIN_API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )
    return x_api_key


def _is_restricted_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return True


def validate_public_target_url(raw_url: str) -> str:
    settings = get_settings()
    cleaned = raw_url.strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    hostname = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not hostname:
        raise ValueError("Invalid target URL scheme or hostname.")

    if not settings.BLOCK_PRIVATE_NETWORK_SCANS:
        return cleaned

    lowered = hostname.lower()
    if lowered in {"localhost", "127.0.0.1", "0.0.0.0", "::1"} or lowered.endswith(".local"):
        raise ValueError("SSRF protection: scanning localhost or internal domains is blocked.")

    try:
        addr_info = socket.getaddrinfo(hostname, None)
        for item in addr_info:
            resolved_ip = str(item[4][0])
            if _is_restricted_ip(resolved_ip):
                raise ValueError(
                    f"SSRF protection: resolved IP ({resolved_ip}) belongs to a restricted range."
                )
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve target hostname: {hostname}") from exc

    return cleaned
