import time
from dataclasses import dataclass
from typing import Any
import httpx
from backend.config import get_settings

_LAST_ALERT_SENT: dict[str, float] = {}
_MAX_COOLDOWN_ENTRIES = 5000

@dataclass
class AlertDispatchResult:
    sent: bool
    status: str
    message: str

def reset_alert_cooldowns() -> None:
    _LAST_ALERT_SENT.clear()

def _prune_cooldown_cache(now: float, cooldown_seconds: int) -> None:
    if len(_LAST_ALERT_SENT) < _MAX_COOLDOWN_ENTRIES:
        return
    expired = [k for k, ts in _LAST_ALERT_SENT.items() if (now - ts) >= cooldown_seconds]
    for k in expired:
        _LAST_ALERT_SENT.pop(k, None)
    if len(_LAST_ALERT_SENT) >= _MAX_COOLDOWN_ENTRIES:
        _LAST_ALERT_SENT.clear()

def format_security_alert(
    event_type: str,
    severity: str,
    source_ip: str,
    target_or_path: str,
    details: str,
) -> str:
    safe_details = details.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:240]
    safe_path = target_or_path.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:160]
    return (
        f"🛡️ <b>AegisShield Security Alert</b>\n"
        f"• <b>Event:</b> {event_type}\n"
        f"• <b>Severity:</b> {severity.upper()}\n"
        f"• <b>Source / IP:</b> <code>{source_ip}</code>\n"
        f"• <b>Target / Path:</b> <code>{safe_path}</code>\n"
        f"• <b>Details:</b> {safe_details}"
    )

async def send_telegram_alert(
    event_type: str,
    severity: str,
    source_ip: str,
    target_or_path: str,
    details: str,
) -> AlertDispatchResult:
    settings = get_settings()
    cooldown_key = f"{event_type}:{source_ip}"
    now = time.monotonic()

    last_sent = _LAST_ALERT_SENT.get(cooldown_key)
    if last_sent is not None and (now - last_sent) < settings.ALERT_COOLDOWN_SECONDS:
        return AlertDispatchResult(
            sent=False,
            status="THROTTLED",
            message="Alert skipped due to active cooldown window.",
        )

    _prune_cooldown_cache(now, settings.ALERT_COOLDOWN_SECONDS)
    formatted_text = format_security_alert(
        event_type=event_type,
        severity=severity,
        source_ip=source_ip,
        target_or_path=target_or_path,
        details=details,
    )

    if not settings.TELEGRAM_ENABLED:
        _LAST_ALERT_SENT[cooldown_key] = now
        return AlertDispatchResult(sent=False, status="DEMO_LOGGED", message=formatted_text)

    if not settings.TELEGRAM_BOT_TOKEN or not settings.TELEGRAM_CHAT_ID:
        return AlertDispatchResult(
            sent=False, status="MISCONFIGURED", message="Telegram bot token or chat ID is missing."
        )

    api_url = f"https://telegram.org{settings.TELEGRAM_BOT_TOKEN}/sendMessage"
    payload: dict[str, Any] = {
        "chat_id": settings.TELEGRAM_CHAT_ID,
        "text": formatted_text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(api_url, json=payload)
            if resp.status_code == 200:
                _LAST_ALERT_SENT[cooldown_key] = now
                return AlertDispatchResult(True, "SENT", "Telegram alert delivered successfully.")
            return AlertDispatchResult(
                False, "API_ERROR", f"Telegram API returned HTTP {resp.status_code}"
            )
    except httpx.HTTPError as exc:
        return AlertDispatchResult(False, "NETWORK_ERROR", str(exc)[:140])
