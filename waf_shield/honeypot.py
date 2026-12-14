from sqlalchemy.orm import Session
from backend.config import get_settings
from backend.models import BannedIpRecord, WafEventLog

_BANNED_IP_CACHE: set[str] = set()

def clear_banned_ip_cache() -> None:
    _BANNED_IP_CACHE.clear()

def is_honeypot_path(request_path: str) -> bool:
    settings = get_settings()
    normalized = "/" + request_path.strip("/").lower()
    traps = {"/" + p.strip("/").lower() for p in settings.HONEYPOT_PATHS}
    return normalized in traps

def is_ip_banned(db: Session, client_ip: str) -> bool:
    if client_ip in _BANNED_IP_CACHE:
        return True
    record = (
        db.query(BannedIpRecord)
        .filter(BannedIpRecord.ip_address == client_ip, BannedIpRecord.is_active.is_(True))
        .first()
    )
    if record is not None:
        if len(_BANNED_IP_CACHE) < 10000:
            _BANNED_IP_CACHE.add(client_ip)
        return True
    return False

def ban_ip_address(
    db: Session,
    client_ip: str,
    reason: str,
    source: str = "HONEYPOT",
) -> BannedIpRecord:
    if len(_BANNED_IP_CACHE) < 10000:
        _BANNED_IP_CACHE.add(client_ip)
    existing = db.query(BannedIpRecord).filter(BannedIpRecord.ip_address == client_ip).first()
    if existing:
        existing.is_active = True
        existing.reason = reason
        existing.source = source
        db.commit()
        db.refresh(existing)
        return existing

    record = BannedIpRecord(
        ip_address=client_ip,
        reason=reason,
        source=source,
        is_active=True,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record

def unban_ip_address(db: Session, client_ip: str) -> bool:
    _BANNED_IP_CACHE.discard(client_ip)
    existing = db.query(BannedIpRecord).filter(BannedIpRecord.ip_address == client_ip).first()
    if not existing:
        return False
    existing.is_active = False
    db.commit()
    return True

def record_waf_event(
    db: Session,
    client_ip: str,
    method: str,
    path: str,
    attack_type: str,
    severity: str,
    matched_payload: str = "",
    action_taken: str = "BLOCKED",
) -> WafEventLog:
    event = WafEventLog(
        client_ip=client_ip,
        method=method.upper(),
        path=path[:512],
        attack_type=attack_type,
        severity=severity.upper(),
        matched_payload=matched_payload[:500],
        action_taken=action_taken,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event
