from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

from app.config import settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False},
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_ref = Column(String(64), unique=True, nullable=False, index=True)
    title = Column(String(200), nullable=False)
    category = Column(String(100), nullable=False)
    known_identifiers_json = Column(Text, default="{}")
    background_notes = Column(Text, default="")
    prior_intel_refs = Column(Text, default="")
    engagement_objective = Column(Text, default="Gather verifiable contact and payment identifiers within approved scope.")
    permitted_scope_json = Column(Text, default="{}")
    approval_status = Column(String(32), default="Pending")  # Pending, Approved, Revoked
    approved_by = Column(String(100), default="")
    created_at = Column(DateTime, default=utcnow)

    conversations = relationship("Conversation", back_populates="case", cascade="all, delete-orphan")


class PlatformConnection(Base):
    __tablename__ = "platform_connections"

    id = Column(Integer, primary_key=True, index=True)
    platform = Column(String(64), nullable=False, unique=True)
    account_identifier = Column(String(160), default="Not configured")
    status = Column(String(32), default="Pending Approval")  # Connected, Restricted, Pending Approval, Error
    is_live = Column(Boolean, default=False)
    permissions_summary = Column(Text, default="")
    outstanding_requirements = Column(Text, default="")
    last_error = Column(Text, default="")
    last_checked = Column(DateTime, default=utcnow)


class Conversation(Base):
    __tablename__ = "conversations"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    platform = Column(String(64), nullable=False)
    account_identifier = Column(String(160), nullable=False)
    suspect_handle = Column(String(160), nullable=False)
    status = Column(String(32), default="Active")  # Active, Paused, Completed, Failed
    autonomy_mode = Column(String(32), default="auto-within-scope")  # suggest-only, auto-within-scope, paused
    gap_map_json = Column(Text, default="{}")
    last_reasoning = Column(Text, default="")
    pending_draft = Column(Text, default="")
    created_at = Column(DateTime, default=utcnow)

    case = relationship("Case", back_populates="conversations")
    messages = relationship("Message", back_populates="conversation", cascade="all, delete-orphan")


class Message(Base):
    """Immutable original conversation record, separated from AI annotations."""
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False)
    direction = Column(String(16), nullable=False)  # incoming, outgoing
    sender = Column(String(120), nullable=False)
    content = Column(Text, nullable=False)
    external_msg_id = Column(String(128), default="")
    delivery_status = Column(String(32), default="delivered")
    error_detail = Column(Text, default="")
    attachment_ref = Column(String(300), default="")
    attachment_sha256 = Column(String(64), default="")
    sha256_hash = Column(String(64), nullable=False)
    timestamp = Column(DateTime, default=utcnow)

    conversation = relationship("Conversation", back_populates="messages")


class PolicyReceipt(Base):
    __tablename__ = "policy_receipts"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=True)
    proposed_text = Column(Text, nullable=False)
    decision = Column(String(24), nullable=False)  # allowed, blocked, escalated
    triggered_rule = Column(String(120), nullable=False)
    classifier_flag = Column(String(120), default="none")
    reason = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=utcnow)


class ExtractedIndicator(Base):
    __tablename__ = "extracted_indicators"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False)
    message_id = Column(Integer, ForeignKey("messages.id"), nullable=False)
    indicator_type = Column(String(64), nullable=False)  # phone, upi_id, email, url, domain, crypto_wallet, ifsc, bank_account, name_alias, location, product_scheme
    raw_value = Column(String(256), nullable=False)
    normalized_value = Column(String(256), nullable=False, index=True)
    classification = Column(String(40), nullable=False)  # directly_observed, unverified_claim, ai_inference
    validator_status = Column(String(64), default="validated")
    confidence = Column(Float, default=0.95)
    human_status = Column(String(24), default="Pending")  # Pending, Accepted, Rejected
    created_at = Column(DateTime, default=utcnow)


class CorrelationLink(Base):
    __tablename__ = "correlation_links"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    source_conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False)
    target_conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False)
    source_account = Column(String(160), nullable=False)
    target_account = Column(String(160), nullable=False)
    tier = Column(String(16), nullable=False)  # Tier 1, Tier 2, Tier 3
    shared_indicator = Column(String(256), nullable=False)
    evidence_summary = Column(Text, nullable=False)
    innocent_explanation = Column(Text, nullable=False)
    human_status = Column(String(24), default="Pending")  # Pending, Accepted, Rejected
    created_at = Column(DateTime, default=utcnow)


class SuspectProfile(Base):
    __tablename__ = "suspect_profiles"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False, unique=True)
    suspect_handle = Column(String(160), nullable=False)
    platform = Column(String(64), nullable=False)
    fraud_classification = Column(String(120), default="Unclassified")
    behavioural_findings = Column(Text, default="")
    contradictions_json = Column(Text, default="[]")
    ai_assessment = Column(Text, default="")
    investigator_remarks = Column(Text, default="")
    verification_status = Column(String(32), default="Pending")
    updated_at = Column(DateTime, default=utcnow)


class WebInteraction(Base):
    __tablename__ = "web_interactions"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=True)
    url = Column(String(500), nullable=False)
    site_fingerprint = Column(String(128), nullable=False)
    layout_adapted = Column(Boolean, default=False)
    status = Column(String(32), default="Success")  # Success, HardStop_CAPTCHA, HardStop_Login, Error
    extracted_json = Column(Text, default="{}")
    dom_sha256 = Column(String(64), nullable=False)
    snapshot_path = Column(String(300), default="")
    screenshot_path = Column(String(300), default="")
    screenshot_sha256 = Column(String(64), default="")
    created_at = Column(DateTime, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    seq = Column(Integer, nullable=False, unique=True)
    action_type = Column(String(64), nullable=False)
    actor = Column(String(64), nullable=False)
    entity_type = Column(String(64), nullable=False)
    entity_id = Column(String(64), nullable=False)
    payload_json = Column(Text, nullable=False)
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False)
    entry_mac = Column(String(64), default="")
    timestamp = Column(DateTime, default=utcnow)


class SystemState(Base):
    __tablename__ = "system_state"

    key = Column(String(64), primary_key=True)
    value = Column(Text, default="")
    updated_at = Column(DateTime, default=utcnow)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    Base.metadata.create_all(bind=engine)
    # Lightweight migration for new columns on existing SQLite DBs
    with engine.connect() as conn:
        cols = [row[1] for row in conn.exec_driver_sql("PRAGMA table_info(web_interactions)").fetchall()]
        if "screenshot_path" not in cols:
            conn.exec_driver_sql("ALTER TABLE web_interactions ADD COLUMN screenshot_path VARCHAR(300) DEFAULT ''")
        if "screenshot_sha256" not in cols:
            conn.exec_driver_sql("ALTER TABLE web_interactions ADD COLUMN screenshot_sha256 VARCHAR(64) DEFAULT ''")
        audit_cols = [row[1] for row in conn.exec_driver_sql("PRAGMA table_info(audit_logs)").fetchall()]
        if "entry_mac" not in audit_cols:
            conn.exec_driver_sql("ALTER TABLE audit_logs ADD COLUMN entry_mac VARCHAR(64) DEFAULT ''")
        msg_cols = [row[1] for row in conn.exec_driver_sql("PRAGMA table_info(messages)").fetchall()]
        if "attachment_ref" not in msg_cols:
            conn.exec_driver_sql("ALTER TABLE messages ADD COLUMN attachment_ref VARCHAR(300) DEFAULT ''")
        if "attachment_sha256" not in msg_cols:
            conn.exec_driver_sql("ALTER TABLE messages ADD COLUMN attachment_sha256 VARCHAR(64) DEFAULT ''")
        conn.commit()
