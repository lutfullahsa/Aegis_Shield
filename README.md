# 🛡️ AegisShield Security Suite

[![CI](https://github.com)](https://github.com/lutfullahsa/Aegis_Shield)
![Python 3.12](https://shields.io)
![FastAPI](https://shields.io)
![Streamlit](https://shields.io)

🌐 **Language / Dil:** [English](#english-documentation) | [Türkçe](#türkçe-dokümantasyon)

---

## English Documentation

**AegisShield Security Suite** is a commercial-grade web security auditing, active Micro-WAF reverse proxy, and file integrity monitoring (FIM) platform built for security consultants, agencies, and SaaS teams.

> 🎬 **Product Walkthrough (English Loom Demo):** [Watch 75s Live Audit, PDF Report & Micro-WAF Demo](https://www.loom.com/share/6c61427e38fd4c36b655f7d7063ad07e)

### Key Capabilities

1. **Asynchronous Web Vulnerability Scanner & Bilingual PDF Reporting (`scanner/`):**
   - Evaluates HTTPS/TLS validity, SSL expiration, security headers (CSP, HSTS, X-Frame-Options), cookie flags, and exposed sensitive endpoints with Anti-SSRF protection.
   - Generates a **0–100 Security Score** with risk grades (`A`–`F`) and exports executive-ready PDF audit reports in **English** or **Turkish**.
2. **Active Micro-WAF Reverse Proxy & Honeypot Auto-Ban (`waf_shield/`):**
   - Inspects incoming `/shield/*` traffic (with 1 MB DoS payload guard) against Unicode NFKC-normalized signatures (SQLi, NoSQLi, XSS, SSTI, Log4Shell/JNDI, XXE, Path Traversal, CMDi, SSRF).
   - Enforces sliding-window rate limiting and automatically bans attackers probing decoy honeypot endpoints (`/.env`, `/wp-login.php`, `/.git/config`).
3. **File Integrity & Webshell Malware Agent (`fim_agent/`):**
   - Tracks SHA-256 cryptographic baselines across workspace-bounded web directories and scans files (including Head+Tail large-file inspection) for PHP, Python, Node.js, and PowerShell backdoors.
4. **Real-Time Telegram SOC Alerting (`alerts/`):**
   - Dispatches deduplicated, cooldown-protected critical threat alerts directly to Telegram SOC channels.
5. **Enterprise SOC Control Center (`dashboard/`):**
   - Clean, light-themed Streamlit dashboard defaulting to **English** with one-click switching to **Turkish** (single-language mode) and CSV formula injection protection.

### System Architecture

```mermaid
flowchart LR
    Client[Client / Attacker Traffic] --> WAF["Micro-WAF Reverse Proxy<br/>(/shield/*)"]
    WAF -->|Malicious / Honeypot / Rate Limit| BanDB[(SQLite WAL & IP Ban Cache)]
    WAF -->|Critical Alert| TG[Telegram SOC Bot]
    WAF -->|Clean Traffic| Upstream[Upstream Web App]

    Admin[Security Analyst] --> UI["Streamlit SOC Dashboard<br/>(Port 8501)"]
    UI -->|X-API-Key| API["FastAPI Security Core<br/>(Port 8000)"]
    API --> Scanner[Async Vulnerability Scanner & PDF]
    API --> FIM[FIM & Webshell Agent]
    Scanner --> BanDB
    FIM --> BanDB
```

### Quick Start (Local & Docker)

```bash
git clone https://github.com
cd Aegis_Shield
python -m venv .venv
# Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

# Terminal 1 (Backend & Micro-WAF): python -m uvicorn backend.main:app --reload --port 8000
# Terminal 2 (SOC Dashboard):     python -m streamlit run dashboard/app.py --server.port 8501
# Or Docker Compose:              docker compose up --build -d
# Automated Pytest Suite:         python -m pytest -v
```
---

## Türkçe Dokümantasyon

**AegisShield Security Suite**; siber güvenlik danışmanları, yazılım ajansları ve SaaS ekipleri için geliştirilmiş ticari düzeyde bir web zafiyet denetimi, aktif Micro-WAF ters vekil (reverse proxy) ve dosya bütünlüğü izleme (FIM) platformudur.

> 🎬 **Ürün Tanıtım Videosu (Türkçe Loom Demo):** [75 Saniyelik Canlı Denetim, PDF Rapor & Micro-WAF Videosunu İzle](https://www.loom.com/share/e999ccec220a42e2b74a3cf2071246c8)

### Temel Özellikler

1. **Asenkron Web Zafiyet Tarayıcısı ve Çift Dilli PDF Raporlama (`scanner/`):**
   - Anti-SSRF koruması altında HTTPS/TLS geçerliliğini, SSL sertifika bitiş süresini, güvenlik başlıklarını (CSP, HSTS, X-Frame-Options), çerez güvenliğini ve açık dizinleri denetler.
   - **0–100 Güvenlik Skoru** (`A`–`F` risk derecesi) hesaplar ve yönetici özetli PDF denetim raporlarını **İngilizce** veya **Türkçe** olarak dışa aktarır.
2. **Aktif Micro-WAF Reverse Proxy ve Honeypot Otomatik IP Yasaklama (`waf_shield/`):**
   - Gelen `/shield/*` trafiğini (1 MB DoS gövde korumasıyla) Unicode NFKC normalizasyonundan geçirerek SQLi, NoSQLi, XSS, SSTI, Log4Shell/JNDI, XXE, Path Traversal, CMDi ve SSRF imzalarına karşı denetler.
   - Kayan pencereli hız sınırlaması (rate limiting) uygular ve tuzak uç noktaları (`/.env`, `/wp-login.php`, `/.git/config`) tarayan saldırganların IP adreslerini otomatik yasaklar.
3. **Dosya Bütünlüğü (FIM) ve Webshell Zararlı Kod Ajanı (`fim_agent/`):**
   - Web dizinlerinde SHA-256 kriptografik parmak izi takibi yapar; büyük dosyalarda Head+Tail taraması dahil PHP, Python, Node.js ve PowerShell arka kapı imzalarını yakalar.
4. **Gerçek Zamanlı Telegram SOC Uyarı Sistemi (`alerts/`):**
   - Kritik saldırı tespitlerinde soğuma süresi (cooldown) korumalı uyarıları doğrudan Telegram SOC kanallarına iletir.
5. **Kurumsal SOC Kontrol Merkezi (`dashboard/`):**
   - Açık temalı, varsayılan olarak **İngilizce** açılan ve sol menüden tek tıkla **Türkçe** diline geçebilen (iki dili aynı anda göstermeyen), CSV formül enjeksiyonu korumalı Streamlit arayüzü sunar.

### Hızlı Kurulum (Yerel Geliştirme ve Docker)

```bash
git clone https://github.com
cd Aegis_Shield
python -m venv .venv
# Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env

# Terminal 1 (Backend & Micro-WAF): python -m uvicorn backend.main:app --reload --port 8000
# Terminal 2 (SOC Kontrol Paneli): python -m streamlit run dashboard/app.py --server.port 8501
# Docker Compose ile Başlatma:    docker compose up --build -d
# Otomatik Pytest Test Paketi:    python -m pytest -v
```

### Yasal ve Etik Kullanım Uyarısı

Bu platform yalnızca **sahibi olduğunuz veya test etmek için açık yazılı yetkiniz bulunan varlıklar üzerinde yetkili güvenlik değerlendirmeleri, savunma amaçlı izleme ve eğitim testleri** için tasarlanmıştır. Üçüncü taraf sistemlere izinsiz tarama yapılması kesinlikle yasaktır.

### Commit Standardı

Bu depo [Conventional Commits](https://conventionalcommits.org) (`feat:`, `fix:`, `security:`, `test:`, `docs:`, `chore:`) standardını takip eder.
