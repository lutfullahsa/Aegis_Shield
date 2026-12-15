from pathlib import Path
from backend.config import get_settings

API_HEADERS = {"X-API-Key": "test-secret-admin-key"}

def test_health_security_headers_and_api_key_auth(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers.get("X-Content-Type-Options") == "nosniff"
    assert health.headers.get("X-Frame-Options") == "DENY"

    unauth = client.get("/api/metrics", headers={"X-API-Key": "wrong-invalid-key"})
    assert unauth.status_code == 401

    auth = client.get("/api/metrics", headers=API_HEADERS)
    assert auth.status_code == 200
    assert auth.headers.get("Cache-Control") == "no-store"

def test_fim_baseline_modification_and_modern_webshells(client):
    watch_root = Path(get_settings().FIM_WATCH_DIR)
    clean_php = watch_root / "index.php"
    clean_php.write_text("<?php echo 'AegisShield Protected'; ?>", encoding="utf-8")

    base_res = client.post("/api/fim/baseline", headers=API_HEADERS)
    assert base_res.status_code == 200
    assert base_res.json()["tracked_files"] == 1

    clean_check = client.post("/api/fim/check", headers=API_HEADERS)
    assert clean_check.status_code == 200
    assert clean_check.json()["violations"] == []

    backtick_shell = watch_root / "backtick.php"
    backtick_shell.write_text("<?php echo `$_GET['c']`; ?>", encoding="utf-8")

    node_shell = watch_root / "worker.js"
    node_shell.write_text("const cp = require('child_process'); cp.exec('id');", encoding="utf-8")

    alert_check = client.post("/api/fim/check", headers=API_HEADERS)
    assert alert_check.status_code == 200
    violations = alert_check.json()["violations"]
    violation_types = {v["violation_type"] for v in violations}
    assert "MALWARE_SIGNATURE" in violation_types
    assert "UNAUTHORIZED_NEW_FILE" in violation_types

def test_fim_detects_webshell_appended_to_large_file_head_tail(client):
    watch_root = Path(get_settings().FIM_WATCH_DIR)
    padded_shell = watch_root / "padded.php"
    padding = "// benign comment\n" * 70_000
    padded_shell.write_text(padding + "\n<?php system($_POST['cmd']); ?>", encoding="utf-8")

    res = client.post("/api/fim/check", headers=API_HEADERS)
    assert res.status_code == 200
    assert any(v["violation_type"] == "MALWARE_SIGNATURE" for v in res.json()["violations"])

def test_fim_blocks_path_traversal_outside_workspace(client):
    res = client.post("/api/fim/baseline", json={"watch_dir": "/etc"}, headers=API_HEADERS)
    assert res.status_code == 400

def test_scanner_demo_audit_and_bilingual_pdf_export(client):
    scan_res = client.post(
        "/api/scanner/run",
        json={"target_url": "https://example.com", "authorized": True},
        headers=API_HEADERS,
    )
    assert scan_res.status_code == 200
    report_id = scan_res.json()["id"]
    assert 0 <= scan_res.json()["security_score"] <= 100

    for lang in ("en", "tr"):
        pdf_res = client.get(
            f"/api/scanner/reports/{report_id}/pdf",
            params={"lang": lang},
            headers=API_HEADERS,
        )
        assert pdf_res.status_code == 200
        assert pdf_res.headers["content-type"] == "application/pdf"
        assert pdf_res.content.startswith(b"%PDF")

def test_manual_ip_ban_validation_and_unban_lifecycle(client):
    invalid = client.post(
        "/api/waf/bans",
        json={"ip_address": "not-a-valid-ip", "reason": "Bad input"},
        headers=API_HEADERS,
    )
    assert invalid.status_code == 422

    ban_res = client.post(
        "/api/waf/bans",
        json={"ip_address": "203.0.113.99", "reason": "Automated test block"},
        headers=API_HEADERS,
    )
    assert ban_res.status_code == 200

    unban_res = client.delete("/api/waf/bans/203.0.113.99", headers=API_HEADERS)
    assert unban_res.status_code == 200
    assert unban_res.json()["status"] == "unbanned"
