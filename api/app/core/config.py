"""Cấu hình ứng dụng Lá Chắn Số sử dụng pydantic-settings."""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

API_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    app_name: str = "Lá Chắn Số AI API"
    app_version: str = "100.0.0-visef-v3.0"
    app_env: str = "development"
    rate_limit_enabled: bool = True
    trust_cloudflare_proxy: bool = False

    # Cấp 11: Giám sát Certificate Transparency Logs (CT Logs / CertStream)
    ct_auto_start_worker: bool = False
    ct_certstream_url: str = "wss://certstream.calidog.io/"
    ct_max_alerts_stored: int = 500

    database_path: str = "data/lachanso.db"
    # Cấp 12: CSDL bền vững miễn phí Turso libSQL (chống Render Free xóa SQLite khi ngủ/redeploy)
    turso_database_url: str = ""
    turso_auth_token: str = ""
    turso_async_replication: bool = True
    feed_sync_stale_minutes: int = 180
    auto_sync_on_startup: bool = True

    max_redirect_hops: int = 10
    http_timeout_seconds: float = 7.0
    ssl_timeout_seconds: float = 5.0
    rdap_timeout_seconds: float = 5.0

    # Hộp cát Playwright (Cấp 3–4) & Chế độ Xem trước Ảnh Siêu nhẹ trên Cloud Free (512MB RAM)
    sandbox_enabled: bool = True
    sandbox_timeout_ms: int = 12000
    cloud_preview_enabled: bool = True
    # Cấp 18–20: Tra cứu làm giàu hạ tầng (ASN/Quốc gia/NS, SPF/DMARC, Wayback Machine)
    infra_enrichment_enabled: bool = True

    # Chế độ AI 2 tầng: "free" (0đ lúc phát triển) -> "paid" (Gemini 4 Carbon & Neon lúc đi thi ViSEF)
    ai_tier: str = "free"
    ai_code_model_override: str = ""
    ai_vision_model_override: str = ""
    ai_xai_model_override: str = ""
    ai_tts_model_override: str = ""

    google_safe_browsing_api_key: str = ""
    virustotal_api_key: str = ""
    gemini_api_key: str = ""
    telegram_bot_token: str = ""
    telegram_webhook_secret: str = ""

    cors_origins: str = (
        "http://localhost:3000,http://127.0.0.1:3000,"
        "http://127.0.0.1:8000,http://localhost:8000"
    )

    model_config = SettingsConfigDict(
        env_file=str(API_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def resolved_db_path(self) -> Path:
        p = Path(self.database_path)
        return p if p.is_absolute() else (API_ROOT / p)

    @property
    def data_dir(self) -> Path:
        return API_ROOT / "data"

    @property
    def previews_dir(self) -> Path:
        return self.data_dir / "previews"

    @property
    def repo_root(self) -> Path:
        return API_ROOT.parent

    @property
    def static_dir(self) -> Path:
        return API_ROOT / "static"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
