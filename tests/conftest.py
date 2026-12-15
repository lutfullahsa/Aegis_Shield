import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from alerts.telegram_notifier import reset_alert_cooldowns
from backend.config import get_settings
from backend.database import Base, get_db
from waf_shield.honeypot import clear_banned_ip_cache
from waf_shield.rate_limiter import rate_limiter

@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test_aegisshield.db"
    reports_dir = tmp_path / "reports"
    watch_dir = tmp_path / "watched_web"
    watch_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("REPORTS_DIR", str(reports_dir))
    monkeypatch.setenv("FIM_WATCH_DIR", str(watch_dir))
    monkeypatch.setenv("ADMIN_API_KEY", "test-secret-admin-key")
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("TELEGRAM_ENABLED", "false")
    get_settings.cache_clear()

    from backend.main import app

    reset_alert_cooldowns()
    clear_banned_ip_cache()
    rate_limiter.reset()

    test_engine = create_engine(
        f"sqlite:///{db_path}", connect_args={"check_same_thread": False}
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    test_engine.dispose()
    get_settings.cache_clear()
