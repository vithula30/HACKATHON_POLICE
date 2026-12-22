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

DATA_DIR.mkdir(parents=True, exist_ok=True)
EXPORT_DIR.mkdir(parents=True, exist_ok=True)
SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)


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

    # Optional locally hosted model for sensitive cases (Sec 3.6)
    local_llm_base_url: str = os.getenv("LOCAL_LLM_BASE_URL", "")
    local_llm_model: str = os.getenv("LOCAL_LLM_MODEL", "llama3.1")

    # Auth / RBAC (Sec 3.6 & 6) — configure secrets & passwords in .env
    auth_required: bool = os.getenv("AUTH_REQUIRED", "false").lower() == "true"
    auth_secret: str = os.getenv("AUTH_SECRET", "") or secrets.token_hex(32)
    auth_investigator_password: str = os.getenv("AUTH_INVESTIGATOR_PASSWORD", "")
    auth_supervisor_password: str = os.getenv("AUTH_SUPERVISOR_PASSWORD", "")
    auth_viewer_password: str = os.getenv("AUTH_VIEWER_PASSWORD", "")

    # Live platform credentials & endpoints (configure in .env; connectors report honest status if unset)
    telegram_bot_token: str = os.getenv("TELEGRAM_BOT_TOKEN", "")
    telegram_api_base_url: str = os.getenv("TELEGRAM_API_BASE_URL", "")
    whatsapp_access_token: str = os.getenv("WHATSAPP_ACCESS_TOKEN", "")
    whatsapp_phone_number_id: str = os.getenv("WHATSAPP_PHONE_NUMBER_ID", "")
    whatsapp_verify_token: str = os.getenv("WHATSAPP_VERIFY_TOKEN", "")
    whatsapp_graph_api_base_url: str = os.getenv("WHATSAPP_GRAPH_API_BASE_URL", "")

    global_kill_switch: bool = False


settings = Settings()
