import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict
import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
DATA_DIR = BASE_DIR / "data"
EXPORT_DIR = DATA_DIR / "exports"
SNAPSHOT_DIR = DATA_DIR / "snapshots"
ATTACHMENT_DIR = DATA_DIR / "attachments"
AUDIT_ANCHOR_PATH = DATA_DIR / "audit_anchor.json"
AUDIT_BACKUP_ANCHOR_PATH = BASE_DIR / ".audit_anchor_backup.json"

DATA_DIR.mkdir(parents=True, exist_ok=True)
EXPORT_DIR.mkdir(parents=True, exist_ok=True)
SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
ATTACHMENT_DIR.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=16)
def load_yaml_config(filename: str) -> Dict[str, Any]:
    path = CONFIG_DIR / filename
    if not path.exists():
        raise FileNotFoundError(f"Required config file not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=str(BASE_DIR / ".env"), extra="ignore")

    app_name: str = "SentinelTrace — Evidence-Grade Agentic Honeypot"
    app_host: str = os.getenv("APP_HOST", "127.0.0.1")
    app_port: int = int(os.getenv("APP_PORT", "8000"))
    public_base_url: str = os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:8000")
    database_url: str = os.getenv("DATABASE_URL", f"sqlite:///{(DATA_DIR / 'honeypot.db').as_posix()}")

    # Optional external LLM (falls back to deterministic/hybrid engine if unset)
    llm_api_key: str = os.getenv("LLM_API_KEY", "")
    llm_base_url: str = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1")
    llm_model: str = os.getenv("LLM_MODEL", "gpt-4o-mini")

    # Optional locally hosted model for sensitive cases
    local_llm_base_url: str = os.getenv("LOCAL_LLM_BASE_URL", "")
    local_llm_model: str = os.getenv("LOCAL_LLM_MODEL", "qwen3.5:4b")
    llm_timeout_seconds: float = float(os.getenv("LLM_TIMEOUT_SECONDS", "90"))

    # Auth / RBAC (ON by default)
    auth_required: bool = os.getenv("AUTH_REQUIRED", "true").lower() == "true"
    auth_secret: str = os.getenv("AUTH_SECRET", "")
    auth_token_ttl_seconds: int = int(os.getenv("AUTH_TOKEN_TTL_SECONDS", "3600"))
    auth_max_failed_attempts: int = int(os.getenv("AUTH_MAX_FAILED_ATTEMPTS", "5"))
    auth_lockout_seconds: int = int(os.getenv("AUTH_LOCKOUT_SECONDS", "300"))
    auth_investigator_password: str = os.getenv("AUTH_INVESTIGATOR_PASSWORD", "")
    auth_supervisor_password: str = os.getenv("AUTH_SUPERVISOR_PASSWORD", "")
    auth_viewer_password: str = os.getenv("AUTH_VIEWER_PASSWORD", "")

    # Web Agent allowed domains
    allowed_web_domains: str = os.getenv("ALLOWED_WEB_DOMAINS", "127.0.0.1:8000,localhost:8000")

    # Live platform credentials & endpoints
    telegram_bot_token: str = os.getenv("TELEGRAM_BOT_TOKEN", "")
    telegram_api_base_url: str = os.getenv("TELEGRAM_API_BASE_URL", "")
    discord_bot_token: str = os.getenv("DISCORD_BOT_TOKEN", "")
    discord_channel_id: str = os.getenv("DISCORD_CHANNEL_ID", "")
    discord_api_base_url: str = os.getenv("DISCORD_API_BASE_URL", "")
    email_address: str = os.getenv("EMAIL_ADDRESS", "")
    email_app_password: str = os.getenv("EMAIL_APP_PASSWORD", "")
    email_imap_host: str = os.getenv("EMAIL_IMAP_HOST", "imap.gmail.com")
    email_smtp_host: str = os.getenv("EMAIL_SMTP_HOST", "smtp.gmail.com")
    email_smtp_port: int = int(os.getenv("EMAIL_SMTP_PORT", "587"))
    whatsapp_access_token: str = os.getenv("WHATSAPP_ACCESS_TOKEN", "")
    whatsapp_phone_number_id: str = os.getenv("WHATSAPP_PHONE_NUMBER_ID", "")
    whatsapp_verify_token: str = os.getenv("WHATSAPP_VERIFY_TOKEN", "")
    whatsapp_app_secret: str = os.getenv("WHATSAPP_APP_SECRET", "")
    whatsapp_graph_api_base_url: str = os.getenv("WHATSAPP_GRAPH_API_BASE_URL", "")

    # Optional Messenger / Instagram / X credentials
    meta_verify_token: str = os.getenv("META_VERIFY_TOKEN", "")
    meta_app_secret: str = os.getenv("META_APP_SECRET", "")
    messenger_page_token: str = os.getenv("MESSENGER_PAGE_TOKEN", "")
    instagram_access_token: str = os.getenv("INSTAGRAM_ACCESS_TOKEN", "")
    x_user_access_token: str = os.getenv("X_USER_ACCESS_TOKEN", "") or os.getenv("X_BEARER_TOKEN", "")

    global_kill_switch: bool = False


settings = Settings()

# A missing or blank AUTH_SECRET must not be empty (forgeable) or change per restart (breaks the audit chain).
if not settings.auth_secret.strip():
    _secret_file = DATA_DIR / "auth_secret"
    if not _secret_file.exists():
        _secret_file.write_text(secrets.token_hex(32), encoding="utf-8")
    settings.auth_secret = _secret_file.read_text(encoding="utf-8").strip()
