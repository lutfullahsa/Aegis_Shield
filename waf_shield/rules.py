import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote_plus

@dataclass
class WafMatch:
    attack_type: str
    severity: str
    matched_payload: str

WAF_SIGNATURES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "SQL_INJECTION",
        "CRITICAL",
        re.compile(
            r"(\bunion\b\s+(all\s+)?\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
            r"\bdrop\b\s+\btable\b|\bselect\b.+\bfrom\b\s+information_schema|"
            r"--\s*$|;\s*shutdown\b|\bsleep\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "NOSQL_INJECTION",
        "HIGH",
        re.compile(
            r"(\$(?:ne|gt|gte|lt|lte|in|nin|regex|where|exists)\b\s*[:\]\"'])",
            re.IGNORECASE,
        ),
    ),
    (
        "XSS_INJECTION",
        "HIGH",
        re.compile(
            r"(<\s*script\b|javascript\s*:|vbscript\s*:|on(?:error|load|click|mouseover|focus)\s*=|"
            r"<\s*(?:iframe|object|embed|svg)\b|document\.cookie|alert\s*\()",
            re.IGNORECASE,
        ),
    ),
    (
        "SSTI_TEMPLATE_INJECTION",
        "CRITICAL",
        re.compile(
            r"(\{\{\s*(?:\d+\s*\*\s*\d+|config|self|__class__|__mro__|cycler|lipsum)\b|"
            r"\$\{\s*(?:\d+\s*\*\s*\d+|T\(|Runtime)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "JNDI_LOG4SHELL",
        "CRITICAL",
        re.compile(r"\$\{\s*jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop|http)\s*:", re.IGNORECASE),
    ),
    (
        "XXE_INJECTION",
        "CRITICAL",
        re.compile(r"(<!DOCTYPE\b[^>]*\[|<!ENTITY\b[^>]*\bSYSTEM\b)", re.IGNORECASE),
    ),
    (
        "PATH_TRAVERSAL",
        "HIGH",
        re.compile(
            r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|/etc/passwd|/etc/shadow|win\.ini|boot\.ini)",
            re.IGNORECASE,
        ),
    ),
    (
        "COMMAND_INJECTION",
        "CRITICAL",
        re.compile(
            r"(;\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|powershell|cmd)\b|"
            r"\|\s*(cat|id|whoami|bash|sh)\b|`[^`]+`|\$\([^)]+\))",
            re.IGNORECASE,
        ),
    ),
    (
        "SSRF_PROBE",
        "CRITICAL",
        re.compile(
            r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|"
            r"file://|gopher://|dict://)",
            re.IGNORECASE,
        ),
    ),
)

MALICIOUS_USER_AGENTS: tuple[str, ...] = (
    "sqlmap", "nikto", "nmap", "masscan", "acunetix",
    "netsparker", "dirbuster", "gobuster", "wpscan", "havij", "nuclei",
)

def _normalize_payload(raw_value: str) -> str:
    decoded = unquote_plus(unquote_plus(raw_value))
    unescaped = html.unescape(decoded)
    unicode_clean = unicodedata.normalize("NFKC", unescaped).replace("\x00", "")
    return re.sub(r"/\*.*?\*/", " ", unicode_clean)

def inspect_request_payload(
    path: str,
    query_string: str,
    headers: dict[str, str],
    body_text: str = "",
) -> WafMatch | None:
    user_agent = headers.get("user-agent", "").lower()
    for scanner_sig in MALICIOUS_USER_AGENTS:
        if scanner_sig in user_agent:
            return WafMatch("MALICIOUS_SCANNER_BOT", "MEDIUM", f"User-Agent: {scanner_sig}")

    inspection_targets = [
        _normalize_payload(path),
        _normalize_payload(query_string),
        _normalize_payload(body_text[:4096]),
        _normalize_payload(headers.get("referer", "")),
        _normalize_payload(headers.get("x-api-version", "")),
    ]

    for segment in inspection_targets:
        if not segment:
            continue
        for attack_type, severity, pattern in WAF_SIGNATURES:
            match = pattern.search(segment)
            if match:
                return WafMatch(attack_type, severity, match.group(0)[:140])
    return None
