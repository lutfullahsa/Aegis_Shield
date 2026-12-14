from dataclasses import dataclass, field
from typing import Any

SEVERITY_PENALTIES: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

@dataclass
class ScanFinding:
    code: str
    severity: str
    category: str
    title_en: str
    title_tr: str
    description_en: str
    description_tr: str
    remediation_en: str
    remediation_tr: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "category": self.category,
            "title_en": self.title_en,
            "title_tr": self.title_tr,
            "description_en": self.description_en,
            "description_tr": self.description_tr,
            "remediation_en": self.remediation_en,
            "remediation_tr": self.remediation_tr,
            "evidence": self.evidence,
        }

@dataclass
class ScanSummary:
    target_url: str
    security_score: int
    risk_grade: str
    ssl_days_remaining: int | None
    findings: list[ScanFinding] = field(default_factory=list)

def calculate_security_score(findings: list[ScanFinding]) -> tuple[int, str]:
    total_penalty = sum(
        SEVERITY_PENALTIES.get(item.severity.upper(), 0) for item in findings
    )
    score = max(0, min(100, 100 - total_penalty))

    if score >= 90:
        grade = "SAFE"
    elif score >= 75:
        grade = "LOW"
    elif score >= 50:
        grade = "MEDIUM"
    elif score >= 25:
        grade = "HIGH"
    else:
        grade = "CRITICAL"

    return score, grade

