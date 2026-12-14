import json
from contextlib import asynccontextmanager
from typing import Literal
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import func
from sqlalchemy.orm import Session
from alerts.telegram_notifier import send_telegram_alert
from backend.config import get_settings
from backend.database import get_db, init_db
from backend.models import BannedIpRecord, FimBaselineRecord, ScanReportRecord, WafEventLog
from backend.schemas import (
    BanIpRequest,
    BannedIpResponse,
    DashboardMetricsResponse,
    FimBaselineRequest,
    FimCheckResponse,
    FimViolationItem,
    ScanReportResponse,
    ScanRequest,
    WafEventResponse,
)
from backend.security import verify_admin_api_key
from fim_agent.monitor import create_or_update_baseline, run_fim_integrity_check
from scanner.checks import run_vulnerability_scan
from scanner.pdf_report import generate_audit_pdf
from waf_shield.honeypot import ban_ip_address, unban_ip_address
from waf_shield.proxy import evaluate_incoming_request, extract_client_ip, forward_to_upstream

MAX_WAF_INSPECT_BYTES = 1_048_576

@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    settings.ensure_runtime_dirs()
    init_db()
    yield

app = FastAPI(
    title="AegisShield Security Suite API",
    version="1.0.0",
    description="Commercial Web Vulnerability Scanner, Active Micro-WAF, and FIM Platform",
    lifespan=lifespan,
)

@app.middleware("http")
async def inject_api_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response

@app.get("/health")
def health_check():
    settings = get_settings()
    return {"status": "ok", "app": settings.APP_NAME, "demo_mode": settings.DEMO_MODE}

@app.get("/api/metrics", response_model=DashboardMetricsResponse, dependencies=[Depends(verify_admin_api_key)])
def get_soc_metrics(db: Session = Depends(get_db)):
    settings = get_settings()
    total_scans = db.query(func.count(ScanReportRecord.id)).scalar() or 0
    avg_score = db.query(func.avg(ScanReportRecord.security_score)).scalar()
    total_blocks = db.query(func.count(WafEventLog.id)).scalar() or 0
    active_bans = (
        db.query(func.count(BannedIpRecord.id))
        .filter(BannedIpRecord.is_active.is_(True))
        .scalar()
        or 0
    )
    fim_files = db.query(func.count(FimBaselineRecord.id)).scalar() or 0
    return DashboardMetricsResponse(
        total_scans=int(total_scans),
        average_security_score=round(float(avg_score), 1) if avg_score is not None else 100.0,
        total_waf_blocks=int(total_blocks),
        active_banned_ips=int(active_bans),
        fim_tracked_files=int(fim_files),
        demo_mode=settings.DEMO_MODE,
    )

@app.post("/api/scanner/run", response_model=ScanReportResponse, dependencies=[Depends(verify_admin_api_key)])
async def execute_security_scan(payload: ScanRequest, db: Session = Depends(get_db)):
    try:
        summary = await run_vulnerability_scan(payload.target_url, authorized=payload.authorized)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Target scan failed: {str(exc)[:140]}") from exc

    findings_dicts = [f.to_dict() for f in summary.findings]
    record = ScanReportRecord(
        target_url=summary.target_url,
        security_score=summary.security_score,
        risk_grade=summary.risk_grade,
        findings_json=json.dumps(findings_dicts, ensure_ascii=False),
        ssl_days_remaining=summary.ssl_days_remaining,
        authorized_by_user=payload.authorized,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    if summary.ssl_days_remaining is not None and summary.ssl_days_remaining < 15:
        await send_telegram_alert(
            event_type="SSL Expiry Warning",
            severity="HIGH",
            source_ip="Scanner",
            target_or_path=summary.target_url,
            details=f"SSL certificate expires in {summary.ssl_days_remaining} days.",
        )

    return ScanReportResponse(
        id=record.id,
        target_url=record.target_url,
        security_score=record.security_score,
        risk_grade=record.risk_grade,
        ssl_days_remaining=record.ssl_days_remaining,
        findings=findings_dicts,
        created_at=record.created_at,
    )

@app.get("/api/scanner/reports", response_model=list[ScanReportResponse], dependencies=[Depends(verify_admin_api_key)])
def list_scan_reports(limit: int = Query(default=20, ge=1, le=100), db: Session = Depends(get_db)):
    rows = db.query(ScanReportRecord).order_by(ScanReportRecord.id.desc()).limit(limit).all()
    return [
        ScanReportResponse(
            id=r.id,
            target_url=r.target_url,
            security_score=r.security_score,
            risk_grade=r.risk_grade,
            ssl_days_remaining=r.ssl_days_remaining,
            findings=r.get_findings(),
            created_at=r.created_at,
        )
        for r in rows
    ]

@app.get("/api/scanner/reports/{report_id}/pdf", dependencies=[Depends(verify_admin_api_key)])
def download_scan_pdf(
    report_id: int,
    lang: Literal["en", "tr"] = Query(default="en"),
    db: Session = Depends(get_db),
):
    record = db.query(ScanReportRecord).filter(ScanReportRecord.id == report_id).first()
    if record is None:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    pdf_path = generate_audit_pdf(
        report_id=record.id,
        target_url=record.target_url,
        security_score=record.security_score,
        risk_grade=record.risk_grade,
        ssl_days_remaining=record.ssl_days_remaining,
        findings=record.get_findings(),
        lang=lang,
    )
    return FileResponse(path=str(pdf_path), media_type="application/pdf", filename=pdf_path.name)
@app.get("/api/waf/events", response_model=list[WafEventResponse], dependencies=[Depends(verify_admin_api_key)])
def list_waf_events(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)):
    return db.query(WafEventLog).order_by(WafEventLog.id.desc()).limit(limit).all()

@app.get("/api/waf/bans", response_model=list[BannedIpResponse], dependencies=[Depends(verify_admin_api_key)])
def list_banned_ips(db: Session = Depends(get_db)):
    return (
        db.query(BannedIpRecord)
        .filter(BannedIpRecord.is_active.is_(True))
        .order_by(BannedIpRecord.id.desc())
        .all()
    )

@app.post("/api/waf/bans", response_model=BannedIpResponse, dependencies=[Depends(verify_admin_api_key)])
def create_manual_ban(payload: BanIpRequest, db: Session = Depends(get_db)):
    return ban_ip_address(db, client_ip=payload.ip_address, reason=payload.reason, source="MANUAL")

@app.delete("/api/waf/bans/{ip_address}", dependencies=[Depends(verify_admin_api_key)])
def remove_ip_ban(ip_address: str, db: Session = Depends(get_db)):
    removed = unban_ip_address(db, ip_address.strip())
    if not removed:
        raise HTTPException(status_code=404, detail="IP address not found in ban list.")
    return {"status": "unbanned", "ip_address": ip_address.strip()}

@app.post("/api/fim/baseline", dependencies=[Depends(verify_admin_api_key)])
def build_fim_baseline(payload: FimBaselineRequest | None = None, db: Session = Depends(get_db)):
    watch_dir = payload.watch_dir if payload else None
    try:
        count = create_or_update_baseline(db, custom_dir=watch_dir)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": "baseline_updated", "tracked_files": count}

@app.post("/api/fim/check", response_model=FimCheckResponse, dependencies=[Depends(verify_admin_api_key)])
async def verify_fim_integrity(payload: FimBaselineRequest | None = None, db: Session = Depends(get_db)):
    watch_dir = payload.watch_dir if payload else None
    try:
        summary = run_fim_integrity_check(db, custom_dir=watch_dir)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    for item in summary.violations:
        if item.severity in {"CRITICAL", "HIGH"}:
            await send_telegram_alert(
                event_type=f"FIM Alert: {item.violation_type}",
                severity=item.severity,
                source_ip="FIM-Agent",
                target_or_path=item.file_path,
                details=item.details,
            )
    return FimCheckResponse(
        scanned_files=summary.scanned_files,
        baseline_count=summary.baseline_count,
        violations=[
            FimViolationItem(
                file_path=v.file_path,
                violation_type=v.violation_type,
                severity=v.severity,
                details=v.details,
            )
            for v in summary.violations
        ],
    )

@app.api_route(
    "/shield/{subpath:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
async def micro_waf_reverse_proxy(subpath: str, request: Request, db: Session = Depends(get_db)):
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > MAX_WAF_INSPECT_BYTES:
        return JSONResponse(status_code=413, content={"detail": "Request payload exceeds 1 MB WAF limit."})

    body_bytes = await request.body()
    if len(body_bytes) > MAX_WAF_INSPECT_BYTES:
        return JSONResponse(status_code=413, content={"detail": "Request payload exceeds 1 MB WAF limit."})

    client_ip = extract_client_ip(request)
    full_path = f"/{subpath}"
    raw_body = body_bytes.decode("utf-8", errors="ignore")
    headers_dict = {k.lower(): v for k, v in request.headers.items()}

    decision = await evaluate_incoming_request(
        db=db,
        client_ip=client_ip,
        method=request.method,
        path=full_path,
        query_string=request.url.query,
        headers=headers_dict,
        body_text=raw_body,
    )
    if not decision.allowed:
        return JSONResponse(
            status_code=decision.status_code,
            content={"detail": decision.reason, "attack_type": decision.attack_type},
        )
    return await forward_to_upstream(request, subpath)
