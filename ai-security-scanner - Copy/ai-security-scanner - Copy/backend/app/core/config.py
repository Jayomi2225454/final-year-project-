"""
Application configuration using pydantic-settings.
Loads from environment variables and optional .env file.
"""

import os
from pathlib import Path
from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Gemini Configuration
    # Optional so the API can still boot and serve rule-based scans even when
    # the LLM key has not been configured yet.
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash-exp"
    VERTEX_AI_PROJECT: str = ""
    VERTEX_AI_LOCATION: str = "us-central1"

    # Logging
    LOG_LEVEL: str = "INFO"

    # App
    APP_TITLE: str = "AI Security Scanner"
    APP_VERSION: str = "1.0.0"

    # CORS
    ALLOWED_ORIGINS: list[str] = ["*"]

    # File limits
    MAX_FILE_SIZE_MB: int = 10

    # Reports
    REPORT_DIR: str = "static/reports"

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": True,
        "extra": "ignore",
    }


    def model_post_init(self, __context) -> None:
        """
        Print startup diagnostics.
        """
        import sys

        # 1. Startup Diagnostics (Safe Logging)
        print("-" * 60)
        print(f"I: Startup Diagnostics - CWD: {os.getcwd()}")
        
        env_path = Path(".env")
        if env_path.exists():
             print(f"I: Found .env file at {env_path.absolute()}")
        else:
             print("W: No .env file found in CWD. Relying on system env vars.")

        print(f"I: GEMINI_MODEL={self.GEMINI_MODEL}")

        if self.GEMINI_API_KEY:
            print("I: GEMINI_API_KEY is configured.")
        else:
            print("W: GEMINI_API_KEY is not set. LLM scans will fall back if no other auth is available.")
            
        print("-" * 60)


@lru_cache()
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()


# Convenience export
settings = get_settings()
