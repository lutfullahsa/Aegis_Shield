import asyncio
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
import dns.resolver
import httpx
from backend.config import get_settings
from backend.security import validate_public_target_url
from scanner.scoring import ScanFinding, ScanSummary, calculate_security_score
import certifi
import ssl

SECURITY_HEADERS: dict[str, tuple[str, str, str, str, str]] = {
    "strict-transport-security": (
        "HIGH",
        "Missing HSTS Header",
        "HSTS Güvenlik Başlığı Eksik",
        "Enable Strict-Transport-Security to enforce HTTPS connections.",
        "HTTPS bağlantılarını zorunlu kılmak için Strict-Transport-Security başlığını ekleyin.",
    ),
    "content-security-policy": (
        "HIGH",
        "Missing Content-Security-Policy (CSP)",
        "Content-Security-Policy (CSP) Başlığı Eksik",
        "Define a strict Content-Security-Policy header to mitigate XSS and script injection.",
        "XSS ve zararlı betik enjeksiyonlarını önlemek için sıkı bir CSP başlığı tanımlayın.",
    ),
    "x-frame-options": (
        "MEDIUM",
        "Missing X-Frame-Options Header",
        "X-Frame-Options Başlığı Eksik",
        "Set X-Frame-Options to DENY or SAMEORIGIN to prevent clickjacking.",
        "Clickjacking saldırılarını önlemek için X-Frame-Options değerini DENY veya SAMEORIGIN yapın.",
    ),
    "x-content-type-options": (
        "MEDIUM",
        "Missing X-Content-Type-Options Header",
        "X-Content-Type-Options Başlığı Eksik",
        "Set X-Content-Type-Options: nosniff to block MIME-sniffing.",
        "MIME türü tahminleme saldırılarını engellemek için nosniff başlığını ekleyin.",
    ),
    "referrer-policy": (
        "LOW",
        "Missing Referrer-Policy Header",
        "Referrer-Policy Başlığı Eksik",
        "Configure Referrer-Policy: strict-origin-when-cross-origin.",
        "Referrer-Policy başlığını strict-origin-when-cross-origin olarak yapılandırın.",
    ),
    "permissions-policy": (
        "LOW",
        "Missing Permissions-Policy Header",
        "Permissions-Policy Başlığı Eksik",
        "Restrict browser APIs (camera, microphone, geolocation) via Permissions-Policy.",
        "Kamera, mikrofon ve konum gibi tarayıcı izinlerini Permissions-Policy ile sınırlandırın.",
    ),
}

SECRET_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("DB_PASSWORD", "Database Credential"),
    ("APP_KEY=", "Application Encryption Key"),
    ("sk-proj-", "OpenAI API Key"),
    ("sk-ant-", "Anthropic API Key"),
    ("AKIA", "AWS Access Key ID"),
    ("BEGIN PRIVATE KEY", "Private Cryptographic Key"),
    ("[core]", "Exposed Git Configuration"),
    ("phpinfo()", "PHP Environment Disclosure"),
)

async def _safe_get(
    client: httpx.AsyncClient, url: str, max_redirects: int = 4
) -> httpx.Response:
    current_url = validate_public_target_url(url)
    for _ in range(max_redirects + 1):
        resp = await client.get(current_url, follow_redirects=False)
        if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
            next_url = urljoin(current_url, resp.headers["location"])
            current_url = validate_public_target_url(next_url)
            continue
        return resp
    raise ValueError("Too many HTTP redirects encountered.")

def _check_ssl_certificate(hostname: str, port: int = 443) -> tuple[int | None, list[ScanFinding]]:
    findings: list[ScanFinding] = []
    ssl_context = ssl.create_default_context(cafile=certifi.where())
    try:
        context = ssl.create_default_context(cafile=certifi.where())
        with socket.create_connection((hostname, port), timeout=6.0) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version() or ""
                if protocol in {"TLSv1", "TLSv1.1"}:
                    findings.append(
                        ScanFinding(
                            code="WEAK_TLS_VERSION",
                            severity="HIGH",
                            category="SSL/TLS",
                            title_en=f"Obsolete TLS Protocol ({protocol})",
                            title_tr=f"Eski TLS Protokol Sürümü ({protocol})",
                            description_en="Server negotiates deprecated TLS 1.0/1.1 protocol.",
                            description_tr="Sunucu kullanım dışı kalmış TLS 1.0/1.1 protokolünü destekliyor.",
                            remediation_en="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                            remediation_tr="TLS 1.0 ve 1.1 sürümlerini kapatıp TLS 1.2 veya 1.3 kullanın.",
                            evidence=protocol,
                        )
                    )
                not_after = cert.get("notAfter") if cert else None
                if isinstance(not_after, str):
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    days_left = (expiry - datetime.now(timezone.utc)).days
                    if days_left < 15:
                        findings.append(
                            ScanFinding(
                                code="SSL_EXPIRING_SOON",
                                severity="HIGH",
                                category="SSL/TLS",
                                title_en=f"SSL Certificate Expiring Soon ({days_left} days)",
                                title_tr=f"SSL Sertifikası Süresi Dolmak Üzere ({days_left} gün)",
                                description_en="SSL/TLS certificate validity is below 15 days.",
                                description_tr="SSL/TLS sertifikasının geçerlilik süresi 15 günün altına düşmüş.",
                                remediation_en="Renew the TLS certificate immediately or automate renewal.",
                                remediation_tr="TLS sertifikasını hemen yenileyin veya otomatik yenileme kurun.",
                                evidence=f"{days_left} days remaining",
                            )
                        )
                    return days_left, findings
    except Exception as exc:
        findings.append(
            ScanFinding(
                code="SSL_HANDSHAKE_FAILED",
                severity="CRITICAL",
                category="SSL/TLS",
                title_en="SSL/TLS Certificate Verification Failed",
                title_tr="SSL/TLS Sertifika Doğrulaması Başarısız",
                description_en="Unable to establish a trusted TLS handshake with the target.",
                description_tr="Hedef sunucu ile güvenilir bir TLS bağlantısı kurulamadı.",
                remediation_en="Install a valid, trusted CA-signed SSL certificate.",
                remediation_tr="Geçerli ve güvenilir bir sertifika otoritesinden alınmış SSL sertifikası yükleyin.",
                evidence=str(exc)[:140],
            )
        )
    return None, findings
def _check_dns_email_security(hostname: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    parts = hostname.split(".")
    if len(parts) < 2 or hostname.replace(".", "").isdigit():
        return findings

    root_domain = ".".join(parts[-2:])
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 3.0

    has_spf = False
    try:
        for rdata in resolver.resolve(root_domain, "TXT"):
            if "v=spf1" in rdata.to_text().lower():
                has_spf = True
                break
    except Exception:
        pass

    if not has_spf:
        findings.append(
            ScanFinding(
                code="MISSING_DNS_SPF",
                severity="MEDIUM",
                category="DNS & Domain Security",
                title_en="Missing SPF Record (Email Spoofing Risk)",
                title_tr="SPF DNS Kaydı Eksik (E-Posta Sahteciliği Riski)",
                description_en="Domain lacks an SPF record, allowing attackers to forge emails.",
                description_tr="Alan adında SPF kaydı bulunmadığı için saldırganlar kurum adına sahte e-posta gönderebilir.",
                remediation_en="Publish a valid TXT SPF record (e.g., v=spf1 include:... -all).",
                remediation_tr="Alan adı DNS ayarlarına geçerli bir TXT SPF kaydı ekleyin.",
                evidence=root_domain,
            )
        )

    has_dmarc = False
    try:
        for rdata in resolver.resolve(f"_dmarc.{root_domain}", "TXT"):
            if "v=dmarc1" in rdata.to_text().lower():
                has_dmarc = True
                break
    except Exception:
        pass

    if not has_dmarc:
        findings.append(
            ScanFinding(
                code="MISSING_DNS_DMARC",
                severity="MEDIUM",
                category="DNS & Domain Security",
                title_en="Missing DMARC Policy Record",
                title_tr="DMARC DNS Politikası Eksik",
                description_en="No _dmarc TXT policy found to enforce email authentication.",
                description_tr="E-posta kimlik doğrulamasını zorunlu kılan _dmarc TXT kaydı bulunamadı.",
                remediation_en="Add a _dmarc TXT record with p=quarantine or p=reject.",
                remediation_tr="_dmarc alt alan adına p=quarantine veya p=reject içeren TXT kaydı ekleyin.",
                evidence=f"_dmarc.{root_domain}",
            )
        )
    return findings

def _inspect_headers_cookies_cors(headers: httpx.Headers, body: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    lower_headers = {k.lower(): v for k, v in headers.items()}

    for hdr, (sev, t_en, t_tr, rem_en, rem_tr) in SECURITY_HEADERS.items():
        if hdr not in lower_headers:
            findings.append(
                ScanFinding(
                    code=f"MISSING_{hdr.upper().replace('-', '_')}",
                    severity=sev,
                    category="HTTP Headers",
                    title_en=t_en,
                    title_tr=t_tr,
                    description_en=f"Response lacks the '{hdr}' security header.",
                    description_tr=f"Sunucu yanıtında '{hdr}' güvenlik başlığı bulunmuyor.",
                    remediation_en=rem_en,
                    remediation_tr=rem_tr,
                )
            )

    acao = lower_headers.get("access-control-allow-origin", "")
    acac = lower_headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(
            ScanFinding(
                code="CORS_WILDCARD_CREDENTIALS",
                severity="HIGH",
                category="CORS & API Security",
                title_en="Overly Permissive CORS Policy (* with Credentials)",
                title_tr="Aşırı İzin Veren CORS Politikası (* ve Kimlik Bilgileri)",
                description_en="Wildcard origin combined with credentials exposes cross-origin API data.",
                description_tr="Tüm kaynaklara izin veren CORS politikası oturum verilerinin çalınmasına yol açabilir.",
                remediation_en="Restrict Access-Control-Allow-Origin to explicit trusted domains.",
                remediation_tr="Access-Control-Allow-Origin başlığını yalnızca güvenilir alan adlarıyla sınırlayın.",
                evidence=f"ACAO: {acao}, ACAC: {acac}",
            )
        )

    for cookie_val in headers.get_list("set-cookie"):
        c_low = cookie_val.lower()
        if "httponly" not in c_low or "secure" not in c_low:
            cookie_name = cookie_val.split("=", 1)[0][:40]
            findings.append(
                ScanFinding(
                    code="INSECURE_COOKIE_FLAGS",
                    severity="MEDIUM",
                    category="Session Security",
                    title_en=f"Cookie Missing Secure/HttpOnly Flags ({cookie_name})",
                    title_tr=f"Çerezde Secure/HttpOnly Bayrakları Eksik ({cookie_name})",
                    description_en="Session cookies without HttpOnly/Secure are vulnerable to XSS theft.",
                    description_tr="HttpOnly ve Secure bayrağı olmayan çerezler XSS saldırılarıyla ele geçirilebilir.",
                    remediation_en="Set Secure, HttpOnly, and SameSite=Lax/Strict on all session cookies.",
                    remediation_tr="Tüm oturum çerezlerine Secure, HttpOnly ve SameSite=Lax/Strict ekleyin.",
                    evidence=cookie_name,
                )
            )
            break

    for leak_hdr in ("server", "x-powered-by"):
        val = lower_headers.get(leak_hdr, "")
        if val and any(ch.isdigit() for ch in val):
            findings.append(
                ScanFinding(
                    code=f"VERSION_LEAK_{leak_hdr.upper().replace('-', '_')}",
                    severity="LOW",
                    category="Information Disclosure",
                    title_en=f"Software Version Exposed in {leak_hdr}",
                    title_tr=f"{leak_hdr} Başlığında Yazılım Sürümü Sızıntısı",
                    description_en="Detailed server/runtime versions help attackers target known CVEs.",
                    description_tr="Sunucu sürüm bilgisi saldırganların bilinen açıklara odaklanmasını kolaylaştırır.",
                    remediation_en="Strip or obfuscate version tokens in web server headers.",
                    remediation_tr="Web sunucusu yanıt başlıklarındaki sürüm numaralarını gizleyin.",
                    evidence=f"{leak_hdr}: {val}",
                )
            )

    gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if gen_match:
        findings.append(
            ScanFinding(
                code="CMS_GENERATOR_LEAK",
                severity="INFO",
                category="Information Disclosure",
                title_en="CMS Generator Meta Tag Exposed",
                title_tr="CMS Sürüm Meta Etiketi Görünür Durumda",
                description_en="HTML source exposes the underlying CMS framework.",
                description_tr="HTML kaynak kodunda kullanılan CMS altyapısı açıkça belirtiliyor.",
                remediation_en="Remove the generator meta tag from public templates.",
                remediation_tr="Genel sayfa şablonlarından generator meta etiketini kaldırın.",
                evidence=gen_match.group(1)[:80],
            )
        )
    return findings
async def _probe_single_path(
    client: httpx.AsyncClient, base_url: str, rel_path: str
) -> ScanFinding | None:
    probe_url = urljoin(base_url.rstrip("/") + "/", rel_path.lstrip("/"))
    try:
        resp = await client.get(probe_url, follow_redirects=False)
        if resp.status_code != 200:
            return None
        body_sample = resp.text[:500]
        ctype = resp.headers.get("content-type", "").lower()

        matched_secret = next(
            (label for sig, label in SECRET_SIGNATURES if sig in body_sample), None
        )
        is_archive = ctype.startswith(("application/zip", "application/x-gzip", "application/sql"))

        if matched_secret or is_archive:
            evidence_detail = matched_secret or f"Archive Content-Type ({ctype})"
            return ScanFinding(
                code=f"EXPOSED_PATH_{rel_path.strip('/.').upper().replace('/', '_')}",
                severity="CRITICAL",
                category="Exposed Files & Secrets",
                title_en=f"Sensitive File or Secret Exposed ({rel_path})",
                title_tr=f"Hassas Dosya veya Anahtar Dışarıya Açık ({rel_path})",
                description_en="Critical configuration, API secret, or backup file is publicly downloadable.",
                description_tr="Kritik yapılandırma, API anahtarı veya yedek dosyası dışarıdan indirilebilir durumda.",
                remediation_en="Block public HTTP access to hidden files, rotate exposed keys, and remove backups.",
                remediation_tr="Gizli dosyalara HTTP erişimini engelleyin, sızan anahtarları yenileyin ve yedekleri silin.",
                evidence=f"HTTP 200 at {rel_path} — {evidence_detail}",
            )
    except httpx.HTTPError:
        return None
    return None

async def _probe_sensitive_paths(client: httpx.AsyncClient, base_url: str) -> list[ScanFinding]:
    settings = get_settings()
    tasks = [_probe_single_path(client, base_url, p) for p in settings.SENSITIVE_PROBE_PATHS]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    return [res for res in results if isinstance(res, ScanFinding)]

async def _run_authorized_passive_checks(
    client: httpx.AsyncClient, base_url: str
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    marker = "aegis_probe_9821"
    sep = "&" if "?" in base_url else "?"
    try:
        xss_resp = await _safe_get(client, f"{base_url}{sep}q={marker}")
        if marker in xss_resp.text and "content-security-policy" not in {
            k.lower() for k in xss_resp.headers
        }:
            findings.append(
                ScanFinding(
                    code="REFLECTED_INPUT_NO_CSP",
                    severity="MEDIUM",
                    category="Passive Web Audit",
                    title_en="Unescaped Query Reflection Without CSP",
                    title_tr="CSP Olmadan Yansıyan Sorgu Parametresi",
                    description_en="Query input is reflected in HTML response without CSP protection.",
                    description_tr="Sorgu parametresi CSP koruması olmadan HTML yanıtında geri yansıtılıyor.",
                    remediation_en="Apply contextual HTML output encoding and enforce CSP.",
                    remediation_tr="Çıktı kodlaması (HTML encoding) uygulayın ve CSP başlığını etkinleştirin.",
                    evidence=f"Reflected token: {marker}",
                )
            )
        sql_resp = await _safe_get(client, f"{base_url}{sep}id=1'")
        sql_errors = ("sql syntax", "mysql_fetch", "unclosed quotation mark", "pg_query", "sqlite3")
        if any(err in sql_resp.text.lower() for err in sql_errors):
            findings.append(
                ScanFinding(
                    code="SQL_ERROR_DISCLOSURE",
                    severity="CRITICAL",
                    category="Passive Web Audit",
                    title_en="Database Error Pattern Disclosed",
                    title_tr="Veritabanı Hata Deseni İfşası",
                    description_en="Application leaks raw SQL engine error messages on malformed input.",
                    description_tr="Hatalı girişte uygulama ham veritabanı hata mesajlarını dışarı sızdırıyor.",
                    remediation_en="Use parameterized queries and disable verbose production error pages.",
                    remediation_tr="Parametreli sorgular kullanın ve üretim ortamında detaylı hata sayfalarını kapatın.",
                    evidence="Raw database error signature detected",
                )
            )
    except (httpx.HTTPError, ValueError):
        pass
    return findings

async def run_vulnerability_scan(target_url: str, authorized: bool = True) -> ScanSummary:
    settings = get_settings()
    if settings.REQUIRE_SCAN_AUTHORIZATION and not authorized:
        raise PermissionError("Explicit target scan authorization is required.")

    validated_url = validate_public_target_url(target_url)
    parsed = urlparse(validated_url)
    hostname = parsed.hostname or ""

    findings: list[ScanFinding] = []
    ssl_days: int | None = None

    if parsed.scheme == "https" and hostname:
        ssl_days, ssl_findings = await asyncio.to_thread(
            _check_ssl_certificate, hostname, parsed.port or 443
        )
        findings.extend(ssl_findings)
    else:
        findings.append(
            ScanFinding(
                code="INSECURE_HTTP_SCHEME",
                severity="HIGH",
                category="Transport Security",
                title_en="Target Uses Unencrypted HTTP",
                title_tr="Hedef Şifresiz HTTP Protokolü Kullanıyor",
                description_en="Traffic is transmitted without TLS encryption.",
                description_tr="Veri trafiği TLS şifrelemesi olmadan açık metin olarak iletiliyor.",
                remediation_en="Redirect all HTTP traffic to HTTPS with a valid SSL certificate.",
                remediation_tr="Tüm HTTP trafiğini geçerli bir SSL sertifikası ile HTTPS'e yönlendirin.",
                evidence=validated_url,
            )
        )

    if hostname:
        dns_findings = await asyncio.to_thread(_check_dns_email_security, hostname)
        findings.extend(dns_findings)

    async with httpx.AsyncClient(
    timeout=10.0,
    follow_redirects=True,
    verify=certifi.where(),
    headers={"User-Agent": "AegisShield-Security-Scanner/1.0"},
    ) as client:
        main_resp = await _safe_get(client, validated_url)
        findings.extend(_inspect_headers_cookies_cors(main_resp.headers, main_resp.text))
        findings.extend(await _probe_sensitive_paths(client, str(main_resp.url)))
        if authorized:
            findings.extend(await _run_authorized_passive_checks(client, str(main_resp.url)))

    score, grade = calculate_security_score(findings)
    return ScanSummary(
        target_url=validated_url,
        security_score=score,
        risk_grade=grade,
        ssl_days_remaining=ssl_days,
        findings=findings,
    )
