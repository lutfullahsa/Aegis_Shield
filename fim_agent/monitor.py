import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy.orm import Session
from backend.config import get_settings
from backend.models import FimBaselineRecord

MAX_FULL_SCAN_BYTES = 1_048_576
HEAD_TAIL_SLICE_BYTES = 524_288

MALWARE_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PHP_EVAL_BACKDOOR", re.compile(r"\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|\$_)", re.I)),
    ("PHP_SHELL_EXEC", re.compile(r"\b(?:system|passthru|shell_exec|proc_open|popen)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)", re.I)),
    ("PHP_BACKTICK_RCE", re.compile(r"`[^`]*\$_(?:GET|POST|REQUEST|COOKIE)[^`]*`", re.I)),
    ("PHP_DYNAMIC_FUNC", re.compile(r"\$[a-zA-Z_]\w*\s*=\s*\$_(?:GET|POST|REQUEST)\[.+?\];\s*\$[a-zA-Z_]\w*\s*\(", re.I)),
    ("PYTHON_DYNAMIC_EXEC", re.compile(r"\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|codecs\.decode|__import__|compile)", re.I)),
    ("NODE_CHILD_PROCESS", re.compile(r"require\s*\(\s*['\"]child_process['\"]\s*\).*\b(?:exec|execSync|spawn)\b", re.I)),
    ("POWERSHELL_ENCODED", re.compile(r"powershell(?:\.exe)?\s+.*-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{24,}", re.I)),
    ("REVERSE_SHELL_SOCKET", re.compile(r"(?:/bin/(?:bash|sh)\s+-i|socket\.socket\(.*connect\(|nc(?:at)?\s+-e\s+/bin/)", re.I)),
    ("OBFUSCATED_HEX_PAYLOAD", re.compile(r"(?:\\x[0-9a-fA-F]{2}){16,}")),
)

@dataclass
class FimViolation:
    file_path: str
    violation_type: str
    severity: str
    details: str

@dataclass
class FimScanSummary:
    scanned_files: int
    baseline_count: int
    violations: list[FimViolation] = field(default_factory=list)

def _resolve_safe_watch_dir(custom_dir: str | None = None) -> Path:
    settings = get_settings()
    settings.ensure_runtime_dirs()
    default_root = Path(settings.FIM_WATCH_DIR).resolve()
    if not custom_dir:
        return default_root

    candidate = Path(custom_dir).resolve()
    project_root = Path.cwd().resolve()
    is_allowed = (
        candidate == default_root
        or default_root in candidate.parents
        or project_root in candidate.parents
    )
    if not is_allowed:
        raise ValueError("Requested watch_dir is outside permitted workspace boundaries.")
    return candidate

def _compute_sha256(file_path: Path) -> str:
    hasher = hashlib.sha256()
    with file_path.open("rb") as fobj:
        for chunk in iter(lambda: fobj.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()

def _scan_file_for_malware(file_path: Path) -> list[str]:
    try:
        size = file_path.stat().st_size
        with file_path.open("rb") as fobj:
            if size <= MAX_FULL_SCAN_BYTES:
                raw_bytes = fobj.read()
            else:
                head = fobj.read(HEAD_TAIL_SLICE_BYTES)
                fobj.seek(max(0, size - HEAD_TAIL_SLICE_BYTES))
                tail = fobj.read(HEAD_TAIL_SLICE_BYTES)
                raw_bytes = head + b"\n" + tail
        content = raw_bytes.decode("utf-8", errors="ignore")
    except OSError:
        return []

    return [sig_name for sig_name, pattern in MALWARE_SIGNATURES if pattern.search(content)]

def _collect_target_files(watch_dir: Path) -> list[Path]:
    settings = get_settings()
    if not watch_dir.exists() or not watch_dir.is_dir():
        return []
    allowed_exts = {ext.lower() for ext in settings.FIM_WATCH_EXTENSIONS}
    collected: list[Path] = []
    for item in watch_dir.rglob("*"):
        if item.is_symlink():
            continue
        if item.is_file() and item.suffix.lower() in allowed_exts:
            collected.append(item)
    return sorted(collected)
def create_or_update_baseline(db: Session, custom_dir: str | None = None) -> int:
    target_root = _resolve_safe_watch_dir(custom_dir)
    files = _collect_target_files(target_root)

    try:
        db.query(FimBaselineRecord).delete()
        now = datetime.now(timezone.utc)
        for fpath in files:
            rel_str = str(fpath.relative_to(target_root)).replace("\\", "/")
            record = FimBaselineRecord(
                file_path=rel_str,
                sha256_hash=_compute_sha256(fpath),
                file_size=fpath.stat().st_size,
                updated_at=now,
            )
            db.add(record)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return len(files)

def run_fim_integrity_check(db: Session, custom_dir: str | None = None) -> FimScanSummary:
    target_root = _resolve_safe_watch_dir(custom_dir)
    files = _collect_target_files(target_root)

    baselines = {row.file_path: row for row in db.query(FimBaselineRecord).all()}
    violations: list[FimViolation] = []
    seen_paths: set[str] = set()

    for fpath in files:
        rel_str = str(fpath.relative_to(target_root)).replace("\\", "/")
        seen_paths.add(rel_str)
        current_hash = _compute_sha256(fpath)

        malware_hits = _scan_file_for_malware(fpath)
        if malware_hits:
            violations.append(
                FimViolation(
                    file_path=rel_str,
                    violation_type="MALWARE_SIGNATURE",
                    severity="CRITICAL",
                    details=f"Suspicious code pattern matched: {', '.join(malware_hits)}",
                )
            )

        baseline = baselines.get(rel_str)
        if baseline is None:
            violations.append(
                FimViolation(
                    file_path=rel_str,
                    violation_type="UNAUTHORIZED_NEW_FILE",
                    severity="HIGH",
                    details="File was created after baseline snapshot.",
                )
            )
        elif baseline.sha256_hash != current_hash:
            violations.append(
                FimViolation(
                    file_path=rel_str,
                    violation_type="FILE_HASH_MODIFIED",
                    severity="CRITICAL",
                    details="SHA-256 digest mismatch detected.",
                )
            )

    for missing_path in sorted(set(baselines.keys()) - seen_paths):
        violations.append(
            FimViolation(
                file_path=missing_path,
                violation_type="FILE_DELETED",
                severity="HIGH",
                details="Tracked baseline file was removed.",
            )
        )

    return FimScanSummary(
        scanned_files=len(files),
        baseline_count=len(baselines),
        violations=violations,
    )
