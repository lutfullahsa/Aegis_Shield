import ipaddress
from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator

class ScanRequest(BaseModel):
    target_url: str = Field(..., min_length=4, max_length=512, examples=["https://example.com"])
    authorized: bool = Field(default=True, description="Explicit owner authorization confirmation")

class ScanReportResponse(BaseModel):
    id: int
    target_url: str
    security_score: int
    risk_grade: str
    ssl_days_remaining: int | None
    findings: list[dict[str, Any]]
    created_at: datetime

class WafEventResponse(BaseModel):
    id: int
    client_ip: str
    method: str
    path: str
    attack_type: str
    severity: str
    matched_payload: str
    action_taken: str
    created_at: datetime

class BanIpRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)
    reason: str = Field(default="Manual SOC block", max_length=255)

    @field_validator("ip_address")
    @classmethod
    def validate_ip_format(cls, value: str) -> str:
        cleaned = value.strip()
        ipaddress.ip_address(cleaned)
        return cleaned

class BannedIpResponse(BaseModel):
    id: int
    ip_address: str
    reason: str
    source: str
    is_active: bool
    banned_at: datetime

class FimBaselineRequest(BaseModel):
    watch_dir: str | None = Field(default=None, max_length=512)

class FimViolationItem(BaseModel):
    file_path: str
    violation_type: str
    severity: str
    details: str

class FimCheckResponse(BaseModel):
    scanned_files: int
    baseline_count: int
    violations: list[FimViolationItem]

class DashboardMetricsResponse(BaseModel):
    total_scans: int
    average_security_score: float
    total_waf_blocks: int
    active_banned_ips: int
    fim_tracked_files: int
    demo_mode: bool

class PdfLanguageQuery(BaseModel):
    lang: Literal["en", "tr"] = "en"
