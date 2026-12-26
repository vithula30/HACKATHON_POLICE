import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.config as cfg
import app.database as db_mod
import app.main as main_mod
import app.connectors.web_agent as web_mod
import app.services.audit_service as audit_mod
import app.services.evidence_service as ev_mod
from app.services.auth_service import create_token


@pytest.fixture(scope="session", autouse=True)
def isolated_test_storage(tmp_path_factory):
    """Give tests an isolated temporary SQLite DB, audit anchors, exports, and snapshots."""
    test_dir = tmp_path_factory.mktemp("sentinel_test_data")
    exp_dir = test_dir / "exports"
    snap_dir = test_dir / "snapshots"
    att_dir = test_dir / "attachments"
    exp_dir.mkdir(parents=True, exist_ok=True)
    snap_dir.mkdir(parents=True, exist_ok=True)
    att_dir.mkdir(parents=True, exist_ok=True)

    anchor = test_dir / "audit_anchor.json"
    backup_anchor = test_dir / ".audit_anchor_backup.json"

    test_engine = create_engine(f"sqlite:///{(test_dir / 'test_honeypot.db').as_posix()}", connect_args={"check_same_thread": False})

    # Reconfigure the shared SessionLocal and engine in-place so all module-level imports use the temp DB
    db_mod.engine = test_engine
    db_mod.SessionLocal.configure(bind=test_engine)

    cfg.EXPORT_DIR = exp_dir
    ev_mod.EXPORT_DIR = exp_dir
    cfg.SNAPSHOT_DIR = snap_dir
    web_mod.SNAPSHOT_DIR = snap_dir
    cfg.ATTACHMENT_DIR = att_dir
    main_mod.ATTACHMENT_DIR = att_dir

    cfg.AUDIT_ANCHOR_PATH = anchor
    cfg.AUDIT_BACKUP_ANCHOR_PATH = backup_anchor
    audit_mod.AUDIT_ANCHOR_PATH = anchor
    audit_mod.AUDIT_BACKUP_ANCHOR_PATH = backup_anchor

    db_mod.Base.metadata.create_all(bind=test_engine)
    # Tests must not call a real model or platform even when the developer's .env configures them
    for name in ("local_llm_base_url", "llm_api_key", "telegram_bot_token", "discord_bot_token", "email_app_password", "whatsapp_access_token"):
        setattr(cfg.settings, name, "")
    yield


def auth_headers(role: str = "supervisor") -> dict:
    username = {"supervisor": "supervisor", "investigator": "investigator", "viewer": "viewer"}.get(role, "supervisor")
    token = create_token(username, role)
    return {"Authorization": f"Bearer {token}"}
