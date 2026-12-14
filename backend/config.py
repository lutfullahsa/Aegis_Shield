from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "AegisShield Security Suite"
    APP_ENV: str = "development"
    DEMO_MODE: bool = True
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000
    ADMIN_API_KEY: str = "aegis-local-dev-key-change-in-prod"

    DATABASE_URL: str = "sqlite:///./aegis_shield.db"

    REQUIRE_SCAN_AUTHORIZATION: bool = True
    BLOCK_PRIVATE_NETWORK_SCANS: bool = True
    SCAN_TIMEOUT_SECONDS: float = 10.0
    REPORTS_DIR: str = "./reports"

    TARGET_UPSTREAM_URL: str = "http://localhost:8080"
    RATE_LIMIT_REQUESTS: int = 60
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    REDIS_URL: str = ""

    FIM_WATCH_DIR: str = "./sample_webroot"

    TELEGRAM_ENABLED: bool = False
    TELEGRAM_BOT_TOKEN: str = ""
    TELEGRAM_CHAT_ID: str = ""
    ALERT_COOLDOWN_SECONDS: int = 300

    HONEYPOT_PATHS: tuple[str, ...] = (
        "/admin-backup.zip",
        "/wp-login-old.php",
        "/config.bak",
        "/.env.backup",
    )
    SENSITIVE_PROBE_PATHS: tuple[str, ...] = (
        "/.env",
        "/.git/config",
        "/backup.zip",
        "/phpinfo.php",
        "/wp-config.php.bak",
    )
    FIM_WATCH_EXTENSIONS: tuple[str, ...] = (
        ".php",
        ".js",
        ".html",
        ".env",
        ".json",
        ".py",
    )

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def ensure_runtime_dirs(self) -> None:
        Path(self.REPORTS_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.FIM_WATCH_DIR).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    instance = Settings()
    instance.ensure_runtime_dirs()
    return instance


def clear_settings_cache() -> None:
    get_settings.cache_clear()
