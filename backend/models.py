import json
from datetime import datetime, timezone
from typing import Any
from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column
from backend.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ScanReportRecord(Base):
    __tablename__ = "scan_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_url: Mapped[str] = mapped_column(String(512), index=True)
    security_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_grade: Mapped[str] = mapped_column(String(32), default="HIGH")
    findings_json: Mapped[str] = mapped_column(Text, default="[]")
    ssl_days_remaining: Mapped[int | None] = mapped_column(Integer, nullable=True)
    authorized_by_user: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True
    )

    def get_findings(self) -> list[dict[str, Any]]:
        return json.loads(self.findings_json or "[]")


class WafEventLog(Base):
    __tablename__ = "waf_event_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    client_ip: Mapped[str] = mapped_column(String(64), index=True)
    method: Mapped[str] = mapped_column(String(16))
    path: Mapped[str] = mapped_column(String(512))
    attack_type: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(32), default="HIGH")
    matched_payload: Mapped[str] = mapped_column(Text, default="")
    action_taken: Mapped[str] = mapped_column(String(32), default="BLOCKED")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True
    )


class BannedIpRecord(Base):
    __tablename__ = "banned_ips"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    reason: Mapped[str] = mapped_column(String(256))
    source: Mapped[str] = mapped_column(String(64), default="HONEYPOT_AUTO_BAN")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    banned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True
    )


class FimBaselineRecord(Base):
    __tablename__ = "fim_baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    file_path: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    sha256_hash: Mapped[str] = mapped_column(String(64))
    file_size: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True
    )
