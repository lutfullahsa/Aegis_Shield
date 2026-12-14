# 🛡️ AegisShield Security Suite

[![CI](https://github.com)](https://github.com)
![Python 3.12](https://shields.io)
![FastAPI](https://shields.io)
![Streamlit](https://shields.io)

**AegisShield Security Suite** is a commercial-grade web security auditing, active Micro-WAF reverse proxy, and file integrity monitoring (FIM) platform built for security consultants, agencies, and SaaS teams.

> 🎬 **Product Walkthrough (60–90s Loom Demo):** `[Insert Loom Video Link Here — Live Audit, PDF Generation & Active WAF Blocking Demo]`

---

## Key Capabilities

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

---

## System Architecture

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
---

## Quick Start (Local Development)

1. **Clone and create a virtual environment:**
   ```bash
   git clone https://github.com
   cd AegisShield-Security-Suite
   python -m venv .venv
   # Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Configure environment variables:**
   ```bash
   cp .env.example .env
   ```
   Set a strong random `ADMIN_API_KEY` and configure `DEMO_MODE=false` before production deployment.

3. **Start the FastAPI Backend & Micro-WAF (Terminal 1):**
   ```bash
   uvicorn backend.main:app --reload --port 8000
   ```

4. **Start the Streamlit SOC Dashboard (Terminal 2):**
   ```bash
   streamlit run dashboard/app.py --server.port 8501
   ```
   - **SOC Dashboard:** `http://127.0.0.1:8501`
   - **Interactive API Docs (Swagger):** `http://127.0.0`

---

## Quick Start (Hardened Docker Compose)

```bash
cp .env.example .env
docker compose up --build -d
```

---

## Running Automated Tests

```bash
pytest -v
```

---

## Legal & Ethical Usage Disclaimer

This platform is designed strictly for **authorized security assessments, defensive monitoring, and educational testing** on assets you own or have explicit written permission to evaluate. Unauthorized scanning or active probing of third-party infrastructure is strictly prohibited.

## Commit Convention

This repository follows [Conventional Commits](https://conventionalcommits.org) (`feat:`, `fix:`, `security:`, `test:`, `docs:`, `chore:`).
