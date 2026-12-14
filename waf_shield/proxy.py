import ipaddress
from dataclasses import dataclass
from urllib.parse import urljoin
import httpx
from fastapi import Request, Response
from sqlalchemy.orm import Session
from alerts.telegram_notifier import send_telegram_alert
from backend.config import get_settings
from waf_shield.honeypot import (
    ban_ip_address,
    is_honeypot_path,
    is_ip_banned,
    record_waf_event,
)
from waf_shield.rate_limiter import rate_limiter
from waf_shield.rules import inspect_request_payload

HOP_BY_HOP_HEADERS = frozenset({
    "host", "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length",
})

@dataclass
class WafInspectionResult:
    allowed: bool
    status_code: int
    reason: str
    attack_type: str = "NONE"

def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_loopback or addr.is_private
    except ValueError:
        return False

def extract_client_ip(request: Request) -> str:
    peer_ip = request.client.host if (request.client and request.client.host) else "127.0.0.1"
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded and _is_trusted_proxy(peer_ip):
        candidate = forwarded.split(",")[0].strip()
        try:
            ipaddress.ip_address(candidate)
            return candidate
        except ValueError:
            return peer_ip
    return peer_ip

async def evaluate_incoming_request(
    db: Session,
    client_ip: str,
    method: str,
    path: str,
    query_string: str,
    headers: dict[str, str],
    body_text: str = "",
) -> WafInspectionResult:
    if is_ip_banned(db, client_ip):
        return WafInspectionResult(
            allowed=False,
            status_code=403,
            reason="IP permanently blocked by AegisShield",
            attack_type="BANNED_IP",
        )

    if is_honeypot_path(path):
        reason = f"Honeypot trap triggered: {path}"
        ban_ip_address(db, client_ip=client_ip, reason=reason, source="HONEYPOT")
        record_waf_event(
            db, client_ip, method, path, "HONEYPOT_TRAP", "CRITICAL", path, "AUTO_BANNED"
        )
        await send_telegram_alert(
            event_type="Honeypot Auto-Ban",
            severity="CRITICAL",
            source_ip=client_ip,
            target_or_path=path,
            details=reason,
        )
        return WafInspectionResult(False, 403, "Access denied.", "HONEYPOT_TRAP")

    rl_decision = rate_limiter.check_ip(client_ip)
    if not rl_decision.allowed:
        record_waf_event(
            db, client_ip, method, path, "RATE_LIMIT_EXCEEDED", "MEDIUM",
            f"retry={rl_decision.retry_after_seconds}s",
        )
        return WafInspectionResult(False, 429, "Too many requests.", "RATE_LIMIT_EXCEEDED")

    match = inspect_request_payload(path, query_string, headers, body_text)
    if match is not None:
        record_waf_event(
            db, client_ip, method, path, match.attack_type, match.severity, match.matched_payload
        )
        if match.severity in {"CRITICAL", "HIGH"}:
            await send_telegram_alert(
                event_type=f"WAF Blocked: {match.attack_type}",
                severity=match.severity,
                source_ip=client_ip,
                target_or_path=path,
                details=match.matched_payload,
            )
        return WafInspectionResult(
            False, 403, f"Blocked by AegisShield WAF ({match.attack_type})", match.attack_type
        )

    return WafInspectionResult(True, 200, "ALLOWED")

async def forward_to_upstream(request: Request, subpath: str) -> Response:
    settings = get_settings()
    upstream_base = settings.TARGET_UPSTREAM_URL.rstrip("/") + "/"
    target_url = urljoin(upstream_base, subpath.lstrip("/"))
    if request.url.query:
        target_url = f"{target_url}?{request.url.query}"

    body_bytes = await request.body()
    forward_headers = {
        k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP_HEADERS
    }
    forward_headers["X-Forwarded-For"] = extract_client_ip(request)

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            upstream_resp = await client.request(
                method=request.method,
                url=target_url,
                headers=forward_headers,
                content=body_bytes,
            )
    except httpx.HTTPError:
        return Response(content='{"detail":"Upstream service unavailable"}', status_code=502, media_type="application/json")

    resp_headers = {
        k: v for k, v in upstream_resp.headers.items()
        if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() != "content-encoding"
    }
    resp_headers.setdefault("X-Content-Type-Options", "nosniff")
    resp_headers.setdefault("X-Frame-Options", "DENY")
    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        headers=resp_headers,
    )
