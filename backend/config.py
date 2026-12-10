"""Environment and application configuration for Satark AI."""

from __future__ import annotations

import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


@dataclass(frozen=True)
class Settings:
    """Immutable application settings loaded from environment variables."""

    app_name: str = "Satark AI"
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    safe_browsing_api_key: str = os.getenv("SAFE_BROWSING_API_KEY", "").strip()
    secret_key: str = (
        os.getenv("SATARK_AI_SECRET_KEY", "").strip()
        or os.getenv("SCAMSATHI_SECRET_KEY", "").strip()
        or secrets.token_urlsafe(32)
    )
    db_path: Path = Path(
        os.getenv("SATARK_AI_DB_PATH")
        or os.getenv("SCAMSATHI_DB_PATH")
        or (
            str(Path(tempfile.gettempdir()) / "satark_ai.db")
            if os.getenv("VERCEL")
            else str(BASE_DIR / "data" / "satark_ai.db")
        )
    )
    max_image_bytes: int = 5 * 1024 * 1024  # 5 MB
    max_audio_bytes: int = 10 * 1024 * 1024  # 10 MB
    max_text_chars: int = 6000
    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60

    @property
    def ai_live_enabled(self) -> bool:
        return bool(self.gemini_api_key)

    @property
    def safe_browsing_enabled(self) -> bool:
        return bool(self.safe_browsing_api_key)


settings = Settings()
