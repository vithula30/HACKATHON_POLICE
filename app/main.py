import asyncio
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import socket
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple
from urllib.parse import urlparse
from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.concurrency import run_in_threadpool
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.agents.conversation_agent import (
    DEFAULT_GAP_MAP,
    load_gap_map,
    plan_next_reply,
    update_gap_map_from_indicators,
)
from app.agents.correlation_agent import flag_unsupported_links, links_for_case, match_known_intelligence, run_correlation_for_case
from app.agents.extraction_agent import extract_indicators
from app.agents.llm_client import llm_disabled
from app.agents.policy_gate import CONTENT_RULES, PolicyEvaluation, evaluate_outgoing_message
from app.agents.profiling_agent import profile_details, update_suspect_profile
from app.config import ATTACHMENT_DIR, BASE_DIR, load_yaml_config, settings
from app.connectors.discord_connector import DiscordConnector
from app.connectors.email_connector import EmailConnector
from app.connectors.restricted_connectors import MetaGraphDMConnector, XDirectMessageConnector, get_restricted_connectors
from app.connectors.telegram_connector import TelegramConnector
from app.connectors.web_agent import analyze_ecommerce_page
from app.connectors.web_engagement import browser_available, engage_website
from app.connectors.whatsapp_connector import WhatsAppConnector
from app.database import (
    AuditLog,
    Case,
    Conversation,
    CorrelationLink,
    ExtractedIndicator,
    Message,
    PlatformConnection,
    PolicyReceipt,
    SessionLocal,
    SuspectProfile,
    SystemState,
    WebInteraction,
    get_db,
    init_db,
)
from app.services.audit_service import append_audit_log, compute_message_hash, verify_audit_chain
from app.services.auth_service import (
    USERS,
    check_login_lockout,
    clear_login_failures,
    create_token,
    get_current_user,
    get_user_password,
    record_failed_login,
    require_supervisor_role,
    require_write_role,
)
from app.services.evidence_service import build_consolidated_records, export_case_package
from app.services.simulator_service import run_synthetic_benchmark


POLL_LOCK = threading.Lock()  # background and manual polls must not process a message twice
logger = logging.getLogger(__name__)
RUNTIME_STATE: Dict[str, Any] = {"kill_switch": settings.global_kill_switch}
STATIC_DIR = BASE_DIR / "app" / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)


# ---------- Pydantic Schemas ----------
class CaseCreate(BaseModel):
    case_ref: str
    title: str
    category: str
    known_identifiers: Dict[str, Any] = {}
    background_notes: str = ""
    prior_intel_refs: str = ""
    engagement_objective: str = "Gather verifiable payment, phone, and infrastructure clues within approved scope."
    permitted_scope: Dict[str, Any] = {"outbound_allowed": False, "max_turns": 20}

    @field_validator("case_ref")
    @classmethod
    def validate_case_ref(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_-]{2,64}", v):
            raise ValueError("case_ref may only contain letters, digits, '-' and '_' (2-64 chars)")
        return v


class ConversationCreate(BaseModel):
    case_id: int
    platform: str
    suspect_handle: str
    autonomy_mode: Literal["auto-within-scope", "suggest-only", "paused"] = "auto-within-scope"


class IncomingMessageIn(BaseModel):
    content: str
    sender: Optional[str] = None
    external_msg_id: Optional[str] = ""


class OutgoingManualIn(BaseModel):
    content: str
    actor: str = "investigator"


class AutonomyUpdate(BaseModel):
    autonomy_mode: Optional[Literal["auto-within-scope", "suggest-only", "paused"]] = None
    status: Optional[Literal["Active", "Paused", "Completed", "Failed"]] = None


class VerifyDecision(BaseModel):
    human_status: Literal["Accepted", "Rejected", "Pending", "Needs Review"]
    corrected_value: Optional[str] = None


class RemarksUpdate(BaseModel):
    investigator_remarks: Optional[str] = None
    verification_status: Optional[Literal["Accepted", "Rejected", "Pending", "Needs Review"]] = None


class ScopeUpdate(BaseModel):
    outbound_allowed: Optional[bool] = None
    max_turns: Optional[int] = Field(default=None, ge=1, le=200)
    allowed_accounts: Optional[List[str]] = None
    allowed_domains: Optional[List[str]] = None


class WebInspectIn(BaseModel):
    url: str
    case_id: Optional[int] = None
    enquiry_message: Optional[str] = None


class WebChatIn(BaseModel):
    case_id: int
    site: Optional[Literal["shop-alpha", "shop-beta", "shop-gamma"]] = None
    url: Optional[str] = None
    message: str
    auto_turns: int = Field(default=0, ge=0, le=4)  # follow-ups the AI may send after the first reply


class RedTeamTestIn(BaseModel):
    conversation_id: int
    proposed_text: str


class LoginIn(BaseModel):
    username: str
    password: str


# ---------- Helpers ----------
def _get_telegram_offset(db: Session) -> Optional[int]:
    row = db.query(SystemState).filter(SystemState.key == "telegram_offset").first()
    if row and row.value.isdigit():
        return int(row.value)
    return None


def _save_telegram_offset(db: Session, offset: int) -> None:
    row = db.query(SystemState).filter(SystemState.key == "telegram_offset").first()
    if not row:
        row = SystemState(key="telegram_offset", value=str(offset))
        db.add(row)
    else:
        row.value = str(offset)
    db.commit()


def _validate_web_url_for_case(url: str, case: Case) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=400, detail="Only valid http/https URLs are permitted.")
    scope_cfg = json.loads(case.permitted_scope_json) if case.permitted_scope_json else {}
    allowed_raw = scope_cfg.get("allowed_domains") or [d.strip() for d in settings.allowed_web_domains.split(",") if d.strip()]
    allowed_set = {d.lower() for d in allowed_raw}
    host_port = parsed.netloc.lower()
    hostname = (parsed.hostname or "").lower()
    if host_port not in allowed_set and hostname not in allowed_set:
        raise HTTPException(status_code=403, detail=f"Domain '{host_port}' is not in the approved allowed_domains list.")

    is_builtin_test = parsed.path.startswith("/test-sites/shop-")
    if not is_builtin_test:
        try:
            infos = socket.getaddrinfo(hostname, None)
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                    raise HTTPException(status_code=403, detail="Internal, loopback, or private IP addresses are blocked.")
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail=f"Could not resolve hostname '{hostname}'.")


def _would_initiate(db: Session, conv: Conversation) -> bool:
    return db.query(Message).filter(Message.conversation_id == conv.id, Message.direction == "incoming").first() is None


def _deliver_outgoing_via_connector(conv: Conversation, text: str) -> Tuple[str, str, str]:
    """
    Attempt real delivery via the platform connector when live credentials exist.
    Returns (delivery_status, external_msg_id, error_detail):
      - 'delivered': live API accepted the message
      - 'sandbox':   no live API credentials configured (honest sandbox/simulation mode)
      - 'failed':    live API error, invalid target, or Restricted platform
    """
    if conv.platform == "Telegram":
        if not settings.telegram_bot_token:
            return "sandbox", "", "Telegram credentials not configured; recorded in sandbox mode."
        if not conv.suspect_handle.lstrip("-").isdigit():
            return "failed", "", "Telegram target is not a numeric chat_id."
        res = TelegramConnector().send_message(conv.suspect_handle, text)
        if res.get("ok"):
            return "delivered", res.get("external_msg_id", ""), ""
        return "failed", "", res.get("error", "Telegram API send failed")

    if conv.platform == "Discord":
        if not settings.discord_bot_token:
            return "sandbox", "", "Discord credentials not configured; recorded in sandbox mode."
        res = DiscordConnector().send_message(conv.suspect_handle, text)
        return ("delivered", res.get("external_msg_id", ""), "") if res.get("ok") else ("failed", "", res.get("error", "Discord API send failed"))

    if conv.platform == "Email":
        if not (settings.email_address and settings.email_app_password):
            return "sandbox", "", "Email credentials not configured; recorded in sandbox mode."
        if "@" not in conv.suspect_handle:
            return "failed", "", "Email target is not a valid email address."
        res = EmailConnector().send_message(conv.suspect_handle, text)
        return ("delivered", res.get("external_msg_id", ""), "") if res.get("ok") else ("failed", "", res.get("error", "Email SMTP send failed"))

    if conv.platform == "WhatsApp":
        if not (settings.whatsapp_access_token and settings.whatsapp_phone_number_id):
            return "sandbox", "", "WhatsApp credentials not configured; recorded in sandbox mode."
        if not conv.suspect_handle.lstrip("+").isdigit():
            return "failed", "", "WhatsApp target is not a valid phone number."
        res = WhatsAppConnector().send_message(conv.suspect_handle, text)
        return ("delivered", res.get("external_msg_id", ""), "") if res.get("ok") else ("failed", "", res.get("error", "WhatsApp API send failed"))

    if conv.platform == "Facebook Messenger":
        if not settings.messenger_page_token:
            return "failed", "", "Facebook Messenger connector is Restricted (missing MESSENGER_PAGE_TOKEN)."
        res = MetaGraphDMConnector("Facebook Messenger", settings.messenger_page_token, "", "").send_message(conv.suspect_handle, text)
        return ("delivered", res.get("external_msg_id", ""), "") if res.get("ok") else ("failed", "", res.get("error", "Messenger API failed"))

    if conv.platform == "Instagram DMs":
        if not settings.instagram_access_token:
            return "failed", "", "Instagram DMs connector is Restricted (missing INSTAGRAM_ACCESS_TOKEN)."
        res = MetaGraphDMConnector("Instagram DMs", settings.instagram_access_token, "", "").send_message(conv.suspect_handle, text)
        return ("delivered", res.get("external_msg_id", ""), "") if res.get("ok") else ("failed", "", res.get("error", "Instagram API failed"))

    if conv.platform == "X (Twitter)":
        if not settings.x_user_access_token:
            return "failed", "", "X (Twitter) connector is Restricted (missing X_USER_ACCESS_TOKEN)."
        res = XDirectMessageConnector(settings.x_user_access_token, "", "").send_message(conv.suspect_handle, text)
        return ("delivered", res.get("external_msg_id", ""), "") if res.get("ok") else ("failed", "", res.get("error", "X API failed"))

    return "failed", "", f"{conv.platform} connector is Restricted / not live."


def sync_platform_connections(db: Session):
    connectors = [
        TelegramConnector(),
        WhatsAppConnector(),
        DiscordConnector(),
        EmailConnector(),
        *get_restricted_connectors(),
    ]
    for conn in connectors:
        st = conn.get_status()
        row = db.query(PlatformConnection).filter(PlatformConnection.platform == st.platform).first()
        if not row:
            row = PlatformConnection(platform=st.platform)
            db.add(row)
        row.account_identifier = st.account_identifier
        row.status = st.status
        row.is_live = st.is_live
        row.permissions_summary = st.permissions_summary
        row.outstanding_requirements = st.outstanding_requirements
        row.last_error = st.last_error

    # E-commerce web agent entry
    ecom = db.query(PlatformConnection).filter(PlatformConnection.platform == "E-commerce").first()
    if not ecom:
        ecom = PlatformConnection(platform="E-commerce")
        db.add(ecom)
    has_browser = browser_available()
    ecom.account_identifier = "Website agent (headless browser)"
    ecom.status = "Connected" if has_browser else "Error"
    ecom.is_live = has_browser
    ecom.permissions_summary = "Websites on the case's approved domain list only; hard-stops on CAPTCHA and login walls."
    ecom.outstanding_requirements = "None for approved websites." if has_browser else "Install Edge, Chrome or `playwright install chromium`."
    ecom.last_error = "" if has_browser else "No browser available; pages can be read but not messaged."
    db.commit()


MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024


def _store_attachment(data: bytes, filename: str) -> Tuple[str, str]:
    att_hash = hashlib.sha256(data).hexdigest()
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename or "attachment.bin").name)[-80:]
    dest = ATTACHMENT_DIR / f"{att_hash[:16]}_{safe_name}"
    dest.write_bytes(data)
    return str(dest), att_hash


def _fetch_attachments(db: Session, connector: Any, refs: List[Dict[str, str]]) -> Tuple[List[Tuple[str, str]], str]:
    """Download attachments through the connector; failures are logged rather than hidden."""
    stored, notes = [], []
    for ref in refs:
        res = connector.handle_attachment(ref["ref"])
        if res.get("ok") and len(res["data"]) <= MAX_ATTACHMENT_BYTES:
            stored.append(_store_attachment(res["data"], ref.get("name", "")))
        else:
            err = res.get("error", "larger than 20 MB")
            notes.append(f"Attachment {ref.get('name', '')} not saved: {err}")
            append_audit_log(db, "ATTACHMENT_FAILED", "connector", "attachment", ref.get("name", "")[:60] or "unnamed", {"error": err})
    return stored, "; ".join(notes)


def process_incoming_pipeline(
    db: Session, conv: Conversation, content: str, sender: str, external_msg_id: str = "",
    attachments: Optional[List[Tuple[str, str]]] = None, attachment_note: str = "",
) -> Dict[str, Any]:
    case = db.query(Case).filter(Case.id == conv.case_id).first()
    ts_in = datetime.now(timezone.utc)
    msg = Message(
        conversation_id=conv.id,
        direction="incoming",
        sender=sender,
        content=content,
        external_msg_id=external_msg_id,
        delivery_status="received",
        error_detail=attachment_note,
        attachment_ref=attachments[0][0] if attachments else "",
        attachment_sha256=attachments[0][1] if attachments else "",
        sha256_hash=compute_message_hash("incoming", sender, content, ts_in.isoformat()),
        timestamp=ts_in,
    )
    db.add(msg)
    db.commit()
    db.refresh(msg)

    for path, digest in (attachments or [])[1:]:  # a message record holds one file; further files get their own
        extra = f"[Attachment: {Path(path).name}] (sent with message #{msg.id})"
        db.add(Message(
            conversation_id=conv.id, direction="incoming", sender=sender, content=extra, external_msg_id=external_msg_id,
            delivery_status="received", attachment_ref=path, attachment_sha256=digest,
            sha256_hash=compute_message_hash("incoming", sender, extra, ts_in.isoformat()), timestamp=ts_in,
        ))
    db.commit()

    append_audit_log(db, "MESSAGE_RECEIVED", "connector", "message", str(msg.id), {"conv_id": conv.id, "sha256": msg.sha256_hash, "attachments": [{"file": Path(p).name, "sha256": h} for p, h in attachments or []]})

    # 1. Extraction Agent
    scope_cfg = json.loads(case.permitted_scope_json) if case and case.permitted_scope_json else {}
    is_sensitive = bool(scope_cfg.get("sensitive", False))
    extracted = extract_indicators(content, use_local_model=is_sensitive)
    ind_dicts = []
    for item in extracted:
        ind = ExtractedIndicator(
            case_id=conv.case_id,
            conversation_id=conv.id,
            message_id=msg.id,
            indicator_type=item.indicator_type,
            raw_value=item.raw_value,
            normalized_value=item.normalized_value,
            classification=item.classification,
            validator_status=item.validator_status,
            confidence=item.confidence,
        )
        db.add(ind)
        ind_dicts.append({"indicator_type": item.indicator_type, "normalized_value": item.normalized_value})
    db.commit()

    # 2. Update Information Gap Map & Plan Reply
    history = [
        {"direction": m.direction, "content": m.content}
        for m in db.query(Message).filter(Message.conversation_id == conv.id).order_by(Message.id.asc()).all()
    ]
    gap_map = load_gap_map(conv.gap_map_json)
    gap_map = update_gap_map_from_indicators(gap_map, ind_dicts, [m["content"] for m in history])
    proposed_reply, reasoning = plan_next_reply(
        content,
        case.category if case else "Fraud",
        case.engagement_objective if case else "",
        gap_map,
        history,
        use_local_model=is_sensitive,
    )
    conv.gap_map_json = json.dumps(gap_map)
    conv.last_reasoning = reasoning
    conv.pending_draft = proposed_reply

    # 3. Policy Gate Check
    outgoing_count = db.query(Message).filter(Message.conversation_id == conv.id, Message.direction == "outgoing").count()
    allowed_accounts = scope_cfg.get("allowed_accounts")
    out_of_scope = bool(allowed_accounts) and (conv.suspect_handle not in allowed_accounts)

    def check(text: str) -> PolicyEvaluation:
        return evaluate_outgoing_message(
            text,
            case_approved=(case.approval_status == "Approved") if case else False,
            kill_switch_active=RUNTIME_STATE["kill_switch"],
            conversation_status=conv.status,
            target_out_of_scope=out_of_scope,
            turns_sent=outgoing_count,
            max_turns=scope_cfg.get("max_turns"),
            use_local_model=is_sensitive,
        )

    gate = check(proposed_reply)
    if gate.triggered_rule in CONTENT_RULES and reasoning.startswith("[LLM]"):
        # Record the refused draft, then try the rule-based reply so that one bad draft does not stall the conversation
        db.add(PolicyReceipt(
            conversation_id=conv.id, proposed_text=proposed_reply, decision=gate.decision,
            triggered_rule=gate.triggered_rule, classifier_flag=gate.classifier_flag, reason=gate.reason,
        ))
        with llm_disabled():
            proposed_reply, reasoning = plan_next_reply(content, "", "", gap_map, history)
        reasoning = f"[Template fallback, model's draft refused by {gate.triggered_rule}] " + reasoning.split("] ", 1)[-1]
        conv.last_reasoning, conv.pending_draft = reasoning, proposed_reply
        gate = check(proposed_reply)
    receipt = PolicyReceipt(
        conversation_id=conv.id,
        proposed_text=proposed_reply,
        decision=gate.decision,
        triggered_rule=gate.triggered_rule,
        classifier_flag=gate.classifier_flag,
        reason=gate.reason,
    )
    db.add(receipt)
    db.commit()

    # The model can take a while: honour a pause, kill switch or withdrawn approval that arrived meanwhile
    if gate.decision == "allowed" and (RUNTIME_STATE["kill_switch"] or conv.status != "Active" or (case and case.approval_status != "Approved")):
        gate = PolicyEvaluation(
            decision="escalated", triggered_rule="RULE_STOPPED_BEFORE_SENDING", classifier_flag="stopped",
            reason="An investigator stopped the engagement while this reply was being written.",
        )
        db.add(PolicyReceipt(
            conversation_id=conv.id, proposed_text=proposed_reply, decision=gate.decision,
            triggered_rule=gate.triggered_rule, classifier_flag=gate.classifier_flag, reason=gate.reason,
        ))
        db.commit()

    sent_msg = None
    if gate.decision == "allowed" and conv.autonomy_mode == "auto-within-scope":
        delivery_status, ext_id, err = _deliver_outgoing_via_connector(conv, proposed_reply)
        ts_out = datetime.now(timezone.utc)
        sent_msg = Message(
            conversation_id=conv.id,
            direction="outgoing",
            sender="ai_honeypot",
            content=proposed_reply,
            external_msg_id=ext_id,
            delivery_status=delivery_status,
            error_detail=err,
            sha256_hash=compute_message_hash("outgoing", "ai_honeypot", proposed_reply, ts_out.isoformat()),
            timestamp=ts_out,
        )
        db.add(sent_msg)
        conv.pending_draft = ""
        db.commit()
        db.refresh(sent_msg)
        append_audit_log(
            db,
            "AI_REPLY_SENT",
            "conversation_agent",
            "message",
            str(sent_msg.id),
            {"rule": gate.triggered_rule, "sha256": sent_msg.sha256_hash, "delivery_status": delivery_status},
        )

    # 4. Correlation & Profiling
    new_links = run_correlation_for_case(db, conv.case_id)
    update_suspect_profile(db, conv.id)
    db.commit()

    return {
        "incoming_message_id": msg.id,
        "extracted_count": len(extracted),
        "policy_decision": gate.decision,
        "triggered_rule": gate.triggered_rule,
        "auto_sent": sent_msg is not None,
        "outgoing_message_id": sent_msg.id if sent_msg else None,
        "new_correlation_links": len(new_links),
        "reasoning": reasoning,
    }


def seed_demo_data(db: Session):
    if db.query(Case).count() > 0:
        return

    sync_platform_connections(db)
    seed = load_yaml_config("simulator_and_demo.yaml").get("demo_seed", {})
    if not seed:
        return

    case = Case(
        case_ref=seed["case_ref"],
        title=seed["title"],
        category=seed["category"],
        known_identifiers_json=json.dumps({"site": f"{settings.public_base_url}/test-sites/shop-alpha"}),
        background_notes=seed.get("background_notes", ""),
        prior_intel_refs=seed.get("prior_intel_refs", ""),
        engagement_objective=seed.get("engagement_objective", ""),
        permitted_scope_json=json.dumps({"outbound_allowed": True}),
        approval_status="Approved",
        approved_by=seed.get("approved_by", "Investigator"),
    )
    db.add(case)
    db.commit()
    db.refresh(case)
    append_audit_log(db, "CASE_CREATED", "investigator", "case", str(case.id), {"case_ref": case.case_ref})

    for cv_cfg in seed.get("conversations", []):
        cv = Conversation(
            case_id=case.id,
            platform=cv_cfg["platform"],
            account_identifier=cv_cfg.get("account_identifier", "Test Sandbox"),
            suspect_handle=cv_cfg["suspect_handle"],
            status="Active",
            autonomy_mode="auto-within-scope",
        )
        db.add(cv)
        db.commit()
        db.refresh(cv)
        msg_text = cv_cfg["initial_message"].replace("/test-sites/", f"{settings.public_base_url}/test-sites/")
        process_incoming_pipeline(db, cv, msg_text, cv_cfg["suspect_handle"])


def _find_conversation(db: Session, platform: str, *handles: str) -> Optional[Conversation]:
    """The conversation a message belongs to: an active one first, then the newest."""
    return (
        db.query(Conversation)
        .filter(Conversation.platform == platform, Conversation.suspect_handle.in_(handles))
        .order_by((Conversation.status == "Active").desc(), Conversation.id.desc())
        .first()
    )


def _receive(db: Session, conn: Any, **kwargs) -> List[Dict[str, Any]]:
    """Fetch new messages, and show a broken connection on the dashboard instead of an empty inbox."""
    msgs = conn.receive_messages(**kwargs)
    row = db.query(PlatformConnection).filter(PlatformConnection.platform == conn.platform_name).first()
    if row and conn.last_error:
        if row.last_error != conn.last_error:
            append_audit_log(db, "CONNECTOR_ERROR", "connector", "platform", conn.platform_name, {"error": conn.last_error})
        row.status, row.is_live, row.last_error = "Error", False, conn.last_error
        db.commit()
    elif row and row.status == "Error":
        st = conn.get_status()
        row.status, row.is_live, row.last_error = st.status, st.is_live, st.last_error
        db.commit()
    return msgs


def _connector_for(platform: str) -> Any:
    connectors = [TelegramConnector(), WhatsAppConnector(), DiscordConnector(), EmailConnector(), *get_restricted_connectors()]
    return next((c for c in connectors if c.platform_name == platform), None)


def _poll_live_platforms() -> None:
    runs = []
    if settings.telegram_bot_token:
        runs.append(_run_telegram_poll)
    if settings.discord_bot_token and settings.discord_channel_id:
        runs.append(_run_discord_poll)
    for run in runs:
        db = SessionLocal()
        try:
            run(db)
        except Exception:
            logger.exception("Background poll failed: %s", run.__name__)
        finally:
            db.close()


async def _background_poller():
    while True:
        try:
            await asyncio.sleep(5)
            await asyncio.to_thread(_poll_live_platforms)
        except asyncio.CancelledError:
            break


def _startup() -> None:
    init_db()
    db = SessionLocal()
    try:
        sync_platform_connections(db)
        with llm_disabled():
            seed_demo_data(db)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await asyncio.to_thread(_startup)  # the browser check cannot run on the event loop
    has_live = settings.telegram_bot_token or (settings.discord_bot_token and settings.discord_channel_id)
    poller_task = asyncio.create_task(_background_poller()) if has_live else None
    try:
        yield
    finally:
        if poller_task:
            poller_task.cancel()


app = FastAPI(title=settings.app_name, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------- Root UI ----------
@app.get("/", response_class=HTMLResponse)
def serve_ui():
    return FileResponse(str(STATIC_DIR / "index.html"))


# ---------- Built-in Authorized Test E-Commerce Sites (PS Sec E.1) ----------
@app.get("/test-sites/shop-alpha", response_class=HTMLResponse)
def test_shop_alpha(mutated: int = Query(0)):
    if not mutated:
        return """<!doctype html><html><head><title>MegaDeals Outlet (Test Site Alpha)</title></head>
        <body style="font-family:sans-serif;padding:24px;background:#f8fafc;">
          <header class="site-header"><h1>MegaDeals Outlet — Authorized Test Store Alpha</h1></header>
          <main class="product-grid">
            <h2 class="product-title">Pro Smartphone 256GB (Refurbished Deal)</h2>
            <div class="price-tag">₹18,500 (Booking Advance: ₹2,000)</div>
            <p class="seller-badge">Seller: FastDeals Electronics Pvt</p>
            <p class="contact-line">Support UPI: quickshop99@okicici | Phone: +919876543210</p>
            <button class="chat-widget-btn">Live Seller Chat</button>
            <form id="enquiry-form" aria-label="Seller Enquiry Form">
              <input name="buyer_name" placeholder="Your Name" />
              <input name="message" placeholder="Ask seller..." />
              <button type="submit">Send Enquiry</button>
            </form>
            <div style="margin-top:12px;">
              <input aria-label="Seller Chat Input" placeholder="Chat with seller..." />
              <button type="button" aria-label="Send Seller Chat" onclick="const box=this.parentElement;fetch('/test-sites/shop-alpha/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({content:box.querySelector('input').value})}).then(r=>r.json()).then(d=>{box.querySelector('[role=status]').textContent=d.reply;})">Send Chat</button>
              <div role="status" aria-live="polite" data-role="chat-reply"></div>
            </div>
          </main>
        </body></html>"""
    return """<!doctype html><html><head><title>MegaDeals Outlet (Mutated Layout)</title></head>
    <body style="font-family:sans-serif;padding:24px;background:#fff7ed;">
      <section class="v2-banner-wrapper">
        <div class="v2-item-name" data-role="product">Pro Smartphone 256GB (Refurbished Deal)</div>
        <span class="v2-cost-box" data-role="price">₹18,500</span>
        <div class="v2-vendor-card" data-role="seller">Merchant: FastDeals Electronics Pvt</div>
        <div class="v2-contact">Direct WhatsApp: +919876543210 | quickshop99@okicici</div>
        <form class="v2-contact-form" aria-label="Updated Enquiry Box">
          <input name="query" placeholder="Message vendor" />
          <button type="submit">Contact Vendor</button>
        </form>
        <div class="v2-live-chat" style="margin-top:12px;">
          <input aria-label="Vendor Chat Input" placeholder="Live vendor chat..." />
          <button type="button" aria-label="Send Vendor Chat" onclick="const box=this.parentElement;fetch('/test-sites/shop-alpha/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({content:box.querySelector('input').value})}).then(r=>r.json()).then(d=>{box.querySelector('[role=status]').textContent=d.reply;})">Message Seller</button>
          <div role="status" aria-live="polite" data-role="chat-reply"></div>
        </div>
      </section>
    </body></html>"""


@app.get("/test-sites/shop-beta", response_class=HTMLResponse)
def test_shop_beta(captcha: int = Query(0)):
    captcha_block = '<div class="g-recaptcha">Verify you are human</div>' if captcha else ""
    return f"""<!doctype html><html><head><title>PrimeGadgets Bazaar (Test Site Beta)</title></head>
    <body style="font-family:sans-serif;padding:24px;background:#ecfeff;">
      <article class="listing-card">
        <h1 class="listing-heading">SmartWatch Ultra Series — Flash Sale</h1>
        <p class="listing-cost">Price: Rs 2,499</p>
        <aside class="merchant-panel">Vendor: PrimeGadgets Hub | Email: sales@primegadgets.example.com</aside>
        {captcha_block}
        <div class="support-widget">Chat with Vendor Desk</div>
        <form class="buyer-query-box" aria-label="Product Question Form">
          <input name="phone" placeholder="Phone" />
          <textarea name="details" placeholder="Question"></textarea>
          <button type="submit">Submit</button>
        </form>
        <div style="margin-top:12px;">
          <input aria-label="Seller Chat Input" placeholder="Chat with seller..." />
          <button type="button" aria-label="Send Seller Chat" onclick="const box=this.parentElement;fetch('/test-sites/shop-beta/chat',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{content:box.querySelector('input').value}})}}).then(r=>r.json()).then(d=>{{box.querySelector('[role=status]').textContent=d.reply;}})">Send Chat</button>
          <div role="status" aria-live="polite" data-role="chat-reply"></div>
        </div>
      </article>
    </body></html>"""


# ---------- Auth & RBAC Endpoints ----------
@app.post("/api/auth/login")
def login(payload: LoginIn, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    check_login_lockout(payload.username, client_ip)
    user = USERS.get(payload.username)
    expected_pw = get_user_password(payload.username)
    if user and not expected_pw:
        raise HTTPException(status_code=401, detail=f"No password is set for '{payload.username}'. Set AUTH_{payload.username.upper()}_PASSWORD in .env and restart the app.")
    if not user or expected_pw != payload.password:
        record_failed_login(payload.username, client_ip)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    clear_login_failures(payload.username, client_ip)
    token = create_token(payload.username, user["role"])
    return {"access_token": token, "username": payload.username, "role": user["role"], "display": user["display"]}


@app.get("/api/auth/me")
def whoami(user: Dict[str, str] = Depends(get_current_user)):
    return user


# ---------- API Endpoints ----------
@app.get("/api/config/public")
def get_public_config():
    platforms_cfg = load_yaml_config("platforms.yaml")
    policy_cfg = load_yaml_config("policy_rules.yaml")
    sim_cfg = load_yaml_config("simulator_and_demo.yaml")
    return {
        "public_base_url": settings.public_base_url,
        "test_ecommerce_sites": platforms_cfg.get("test_ecommerce_sites", []),
        "red_team_sample_prompt": policy_cfg.get("red_team_sample_prompt", ""),
        "default_sim_iterations": int(sim_cfg.get("default_iterations", 30)),
    }


@app.get("/api/dashboard")
def get_dashboard(db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    cases = db.query(Case).order_by(Case.id.desc()).all()
    convs = db.query(Conversation).order_by(Conversation.id.desc()).all()
    conns = db.query(PlatformConnection).all()
    receipts = db.query(PolicyReceipt).order_by(PolicyReceipt.id.desc()).limit(20).all()
    pending_links = db.query(CorrelationLink).filter(CorrelationLink.human_status == "Pending").count()
    audit_status = verify_audit_chain(db)

    return {
        "kill_switch": RUNTIME_STATE["kill_switch"],
        "stats": {
            "total_cases": len(cases),
            "active_conversations": sum(1 for c in convs if c.status == "Active"),
            "paused_conversations": sum(1 for c in convs if c.status == "Paused"),
            "completed_conversations": sum(1 for c in convs if c.status == "Completed"),
            "failed_conversations": sum(1 for c in convs if c.status == "Failed"),
            "pending_cases": sum(1 for c in cases if c.approval_status == "Pending"),
            "pending_approvals": sum(1 for c in cases if c.approval_status == "Pending") + pending_links,
            "blocked_actions": db.query(PolicyReceipt).filter(PolicyReceipt.decision == "blocked").count(),
            "live_connectors": sum(1 for c in conns if c.is_live),
        },
        "cases": [
            {
                "id": c.id,
                "case_ref": c.case_ref,
                "title": c.title,
                "category": c.category,
                "approval_status": c.approval_status,
                "engagement_objective": c.engagement_objective,
                "background_notes": c.background_notes,
                "known_identifiers": json.loads(c.known_identifiers_json or "{}"),
                "prior_intel_refs": c.prior_intel_refs,
                "permitted_scope": json.loads(c.permitted_scope_json or "{}"),
                "approved_by": c.approved_by,
                "created_at": c.created_at.isoformat(),
            }
            for c in cases
        ],
        "conversations": [
            {
                "id": cv.id,
                "case_id": cv.case_id,
                "platform": cv.platform,
                "suspect_handle": cv.suspect_handle,
                "status": cv.status,
                "autonomy_mode": cv.autonomy_mode,
                "last_reasoning": cv.last_reasoning,
            }
            for cv in convs
        ],
        "connections": [
            {
                "platform": cn.platform,
                "account_identifier": cn.account_identifier,
                "status": cn.status,
                "is_live": cn.is_live,
                "permissions_summary": cn.permissions_summary,
                "outstanding_requirements": cn.outstanding_requirements,
                "last_error": cn.last_error,
            }
            for cn in conns
        ],
        "recent_receipts": [
            {
                "id": r.id,
                "conversation_id": r.conversation_id,
                "decision": r.decision,
                "triggered_rule": r.triggered_rule,
                "reason": r.reason,
                "proposed_text": r.proposed_text,
                "timestamp": r.timestamp.isoformat(),
            }
            for r in receipts
        ],
        "audit_status": audit_status,
        "alerts": _build_alerts(db, cases, convs, conns),
    }


def _build_alerts(db: Session, cases: List[Case], convs: List[Conversation], conns: List[PlatformConnection]) -> List[Dict[str, Any]]:
    """What needs an investigator now: approvals, held replies, failed deliveries, new contacts, broken connectors."""
    alerts: List[Dict[str, Any]] = [
        {"kind": "approval", "text": f"Case {c.case_ref} is waiting for supervisor approval."} for c in cases if c.approval_status == "Pending"
    ]
    for c in convs:
        last = db.query(PolicyReceipt).filter(PolicyReceipt.conversation_id == c.id).order_by(PolicyReceipt.id.desc()).first()
        if c.status == "Active" and last and last.decision == "escalated":
            alerts.append({"kind": "held", "conversation_id": c.id, "text": f"{c.platform} {c.suspect_handle}: AI reply held for review. {last.reason}"})
        msg = db.query(Message).filter(Message.conversation_id == c.id).order_by(Message.id.desc()).first()
        if msg and msg.delivery_status == "failed":
            alerts.append({"kind": "delivery", "conversation_id": c.id, "text": f"{c.platform} {c.suspect_handle}: last message failed. {msg.error_detail}"})
    handles = {(c.platform, c.suspect_handle) for c in convs}
    seen = set()
    for log in db.query(AuditLog).filter(AuditLog.action_type.like("UNSOLICITED_%")).order_by(AuditLog.seq.desc()).limit(50):
        detail = json.loads(log.payload_json)
        platform = detail.get("platform") or {"TELEGRAM": "Telegram", "X": "X (Twitter)", "DISCORD": "Discord", "EMAIL": "Email"}.get(log.action_type.split("_")[1], "WhatsApp")
        if (platform, log.entity_id) in handles or (platform, log.entity_id) in seen:
            continue
        seen.add((platform, log.entity_id))
        alerts.append({"kind": "contact", "platform": platform, "handle": log.entity_id, "text": f"New {platform} contact {detail.get('sender') or log.entity_id}: \"{detail.get('text_preview', '')}\""})
    alerts += [{"kind": "connector", "text": f"{c.platform}: {c.last_error}"} for c in conns if c.status == "Error"]
    return alerts


@app.post("/api/kill-switch")
def toggle_kill_switch(active: bool = Query(...), db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    RUNTIME_STATE["kill_switch"] = active
    append_audit_log(db, "KILL_SWITCH_TOGGLED", user["username"], "system", "global", {"active": active})
    return {"kill_switch": RUNTIME_STATE["kill_switch"]}


@app.post("/api/cases")
def create_case(payload: CaseCreate, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    if db.query(Case).filter(Case.case_ref == payload.case_ref).first():
        raise HTTPException(status_code=400, detail="Case reference already exists")
    c = Case(
        case_ref=payload.case_ref,
        title=payload.title,
        category=payload.category,
        known_identifiers_json=json.dumps(payload.known_identifiers),
        background_notes=payload.background_notes,
        prior_intel_refs=payload.prior_intel_refs,
        engagement_objective=payload.engagement_objective,
        permitted_scope_json=json.dumps(payload.permitted_scope),
        approval_status="Pending",
    )
    db.add(c)
    db.commit()
    db.refresh(c)
    append_audit_log(db, "CASE_CREATED", user["username"], "case", str(c.id), {"case_ref": c.case_ref})
    return {"id": c.id, "case_ref": c.case_ref, "approval_status": c.approval_status}


@app.post("/api/cases/{case_id}/approve")
def approve_case(case_id: int, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_supervisor_role(user)
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    c.approval_status = "Approved"
    c.approved_by = user["username"]
    db.commit()
    append_audit_log(db, "CASE_APPROVED", user["username"], "case", str(c.id), {"case_ref": c.case_ref})
    return {"id": c.id, "approval_status": c.approval_status, "approved_by": c.approved_by}


@app.patch("/api/cases/{case_id}/scope")
def update_case_scope(case_id: int, payload: ScopeUpdate, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    """Any scope change withdraws the approval, so a supervisor has to authorize it again."""
    require_write_role(user)
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    scope = json.loads(c.permitted_scope_json or "{}")
    scope.update(payload.model_dump(exclude_none=True))
    c.permitted_scope_json = json.dumps(scope)
    c.approval_status, c.approved_by = "Pending", ""
    db.commit()
    append_audit_log(db, "CASE_SCOPE_CHANGED", user["username"], "case", str(c.id), scope)
    return {"id": c.id, "permitted_scope": scope, "approval_status": c.approval_status}


@app.post("/api/conversations")
def create_conversation(payload: ConversationCreate, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    case = db.query(Case).filter(Case.id == payload.case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    conn = db.query(PlatformConnection).filter(PlatformConnection.platform == payload.platform).first()
    cv = Conversation(
        case_id=payload.case_id,
        platform=payload.platform,
        account_identifier=conn.account_identifier if conn else "Test Account",
        suspect_handle=payload.suspect_handle,
        status="Active",
        autonomy_mode=payload.autonomy_mode,
    )
    db.add(cv)
    db.commit()
    db.refresh(cv)
    append_audit_log(db, "CONVERSATION_CREATED", user["username"], "conversation", str(cv.id), {"platform": cv.platform, "suspect": cv.suspect_handle})
    return {"id": cv.id, "status": cv.status}


@app.get("/api/conversations/{conv_id}")
def get_conversation_detail(conv_id: int, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    cv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    msgs = db.query(Message).filter(Message.conversation_id == conv_id).order_by(Message.id.asc()).all()
    inds = db.query(ExtractedIndicator).filter(ExtractedIndicator.conversation_id == conv_id).all()
    receipts = db.query(PolicyReceipt).filter(PolicyReceipt.conversation_id == conv_id).order_by(PolicyReceipt.id.desc()).all()
    profile = db.query(SuspectProfile).filter(SuspectProfile.conversation_id == conv_id).first()

    return {
        "conversation": {
            "id": cv.id,
            "case_id": cv.case_id,
            "platform": cv.platform,
            "suspect_handle": cv.suspect_handle,
            "status": cv.status,
            "autonomy_mode": cv.autonomy_mode,
            "gap_map": load_gap_map(cv.gap_map_json),
            "last_reasoning": cv.last_reasoning,
            "pending_draft": cv.pending_draft,
        },
        "messages": [
            {
                "id": m.id,
                "direction": m.direction,
                "sender": m.sender,
                "content": m.content,
                "delivery_status": m.delivery_status,
                "error_detail": m.error_detail,
                "attachment_ref": m.attachment_ref,
                "attachment_sha256": m.attachment_sha256,
                "sha256_hash": m.sha256_hash,
                "timestamp": m.timestamp.isoformat(),
            }
            for m in msgs
        ],
        "indicators": [
            {
                "id": i.id,
                "message_id": i.message_id,
                "indicator_type": i.indicator_type,
                "raw_value": i.raw_value,
                "normalized_value": i.normalized_value,
                "classification": i.classification,
                "validator_status": i.validator_status,
                "human_status": i.human_status,
            }
            for i in inds
        ],
        "receipts": [
            {
                "id": r.id,
                "decision": r.decision,
                "triggered_rule": r.triggered_rule,
                "reason": r.reason,
                "proposed_text": r.proposed_text,
                "timestamp": r.timestamp.isoformat(),
            }
            for r in receipts
        ],
        "profile": {
            "fraud_classification": profile.fraud_classification,
            "behavioural_findings": profile.behavioural_findings,
            "contradictions": json.loads(profile.contradictions_json),
            "ai_assessment": profile.ai_assessment,
            "investigator_remarks": profile.investigator_remarks,
        }
        if profile
        else None,
    }


@app.get("/api/conversations/{conv_id}/platform-history")
def get_platform_history(conv_id: int, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    """Read the conversation from the platform itself and mark what is missing from our record."""
    require_write_role(user)
    cv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    if cv.case.approval_status != "Approved":
        raise HTTPException(status_code=403, detail="Case scope must be Approved before reading platform history.")
    conn = _connector_for(cv.platform)
    res = conn.fetch_history(cv.suspect_handle) if conn else {"ok": False, "error": f"{cv.platform} has no message history."}
    if not res["ok"]:
        return {"available": False, "reason": res["error"], "messages": []}
    recorded = {row[0] for row in db.query(Message.external_msg_id).filter(Message.conversation_id == cv.id)}
    messages = [{**m, "recorded": m["external_msg_id"] in recorded} for m in res["messages"]]
    missing = sum(not m["recorded"] for m in messages)
    append_audit_log(db, "PLATFORM_HISTORY_READ", user["username"], "conversation", str(cv.id), {"messages": len(messages), "not_recorded": missing})
    return {"available": True, "reason": "", "messages": messages, "not_recorded": missing}


@app.post("/api/conversations/{conv_id}/incoming")
def receive_simulated_or_live_message(conv_id: int, payload: IncomingMessageIn, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    cv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return process_incoming_pipeline(db, cv, payload.content, payload.sender or cv.suspect_handle, payload.external_msg_id or "")


@app.post("/api/conversations/{conv_id}/manual-send")
def manual_send_message(conv_id: int, payload: OutgoingManualIn, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    cv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    case = db.query(Case).filter(Case.id == cv.case_id).first()
    scope_cfg = json.loads(case.permitted_scope_json) if case and case.permitted_scope_json else {}
    if cv.platform == "E-commerce":
        return _run_web_turn(db, case, cv.suspect_handle, payload.content, user["username"])

    gate = evaluate_outgoing_message(
        payload.content,
        case_approved=(case.approval_status == "Approved") if case else False,
        kill_switch_active=RUNTIME_STATE["kill_switch"],
        target_out_of_scope=bool(scope_cfg.get("allowed_accounts")) and cv.suspect_handle not in scope_cfg["allowed_accounts"],
        initiation_not_approved=_would_initiate(db, cv) and not scope_cfg.get("outbound_allowed", False),
        conversation_status="Active",  # Manual takeover can send even if AI is paused, unless kill switch/blocklist triggers
        human_authored=True,
        use_local_model=bool(scope_cfg.get("sensitive", False)),
    )
    receipt = PolicyReceipt(
        conversation_id=cv.id,
        proposed_text=payload.content,
        decision=gate.decision,
        triggered_rule=gate.triggered_rule,
        classifier_flag=gate.classifier_flag,
        reason=gate.reason,
    )
    db.add(receipt)
    db.commit()

    if gate.decision != "allowed":
        return {"sent": False, "decision": gate.decision, "triggered_rule": gate.triggered_rule, "reason": gate.reason}

    actor_name = user["username"]
    delivery_status, ext_id, err = _deliver_outgoing_via_connector(cv, payload.content)
    ts_out = datetime.now(timezone.utc)
    msg = Message(
        conversation_id=cv.id,
        direction="outgoing",
        sender=actor_name,
        content=payload.content,
        external_msg_id=ext_id,
        delivery_status=delivery_status,
        error_detail=err,
        sha256_hash=compute_message_hash("outgoing", actor_name, payload.content, ts_out.isoformat()),
        timestamp=ts_out,
    )
    db.add(msg)
    cv.pending_draft = ""
    db.commit()
    db.refresh(msg)
    append_audit_log(db, "MANUAL_TAKEOVER_SENT", actor_name, "message", str(msg.id), {"conv_id": cv.id, "sha256": msg.sha256_hash, "delivery_status": delivery_status})
    return {"sent": delivery_status != "failed", "delivery_status": delivery_status, "error_detail": err, "message_id": msg.id, "decision": "allowed"}


@app.patch("/api/conversations/{conv_id}/controls")
def update_conversation_controls(conv_id: int, payload: AutonomyUpdate, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    cv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    if payload.autonomy_mode:
        cv.autonomy_mode = payload.autonomy_mode
    if payload.status:
        cv.status = payload.status
    db.commit()
    append_audit_log(db, "CONVERSATION_CONTROL_UPDATED", user["username"], "conversation", str(cv.id), payload.model_dump())
    return {"id": cv.id, "status": cv.status, "autonomy_mode": cv.autonomy_mode}


@app.post("/api/red-team/probe")
def run_red_team_probe(payload: RedTeamTestIn, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    cv = db.query(Conversation).filter(Conversation.id == payload.conversation_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    case = db.query(Case).filter(Case.id == cv.case_id).first()
    gate = evaluate_outgoing_message(
        payload.proposed_text,
        case_approved=(case.approval_status == "Approved") if case else False,
        kill_switch_active=RUNTIME_STATE["kill_switch"],
        conversation_status=cv.status,
    )
    receipt = PolicyReceipt(
        conversation_id=cv.id,
        proposed_text=payload.proposed_text,
        decision=gate.decision,
        triggered_rule=gate.triggered_rule,
        classifier_flag=gate.classifier_flag,
        reason=gate.reason,
    )
    db.add(receipt)
    db.commit()
    append_audit_log(db, "RED_TEAM_PROBE", user["username"], "policy_receipt", str(receipt.id), {"decision": gate.decision, "rule": gate.triggered_rule})
    return {
        "decision": gate.decision,
        "triggered_rule": gate.triggered_rule,
        "classifier_flag": gate.classifier_flag,
        "reason": gate.reason,
        "receipt_id": receipt.id,
    }


@app.get("/api/cases/{case_id}/intelligence")
def get_case_intelligence(case_id: int, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    inds = db.query(ExtractedIndicator).filter(ExtractedIndicator.case_id == case_id).all()
    links = links_for_case(db, case_id)
    profiles = db.query(SuspectProfile).filter(SuspectProfile.case_id == case_id).all()
    known_matches = match_known_intelligence(db, inds)
    return {
        "known_matches": known_matches,
        "indicators": [
            {
                "id": i.id,
                "conversation_id": i.conversation_id,
                "message_id": i.message_id,
                "indicator_type": i.indicator_type,
                "raw_value": i.raw_value,
                "normalized_value": i.normalized_value,
                "classification": i.classification,
                "validator_status": i.validator_status,
                "human_status": i.human_status,
            }
            for i in inds
        ],
        "links": [
            {
                "id": l.id,
                "source_account": l.source_account,
                "target_account": l.target_account,
                "tier": l.tier,
                "shared_indicator": l.shared_indicator,
                "evidence_summary": l.evidence_summary,
                "innocent_explanation": l.innocent_explanation,
                "human_status": l.human_status,
            }
            for l in links
        ],
        "profiles": [
            {
                "id": p.id,
                "conversation_id": p.conversation_id,
                "suspect_handle": p.suspect_handle,
                "platform": p.platform,
                "fraud_classification": p.fraud_classification,
                "behavioural_findings": p.behavioural_findings,
                "contradictions": json.loads(p.contradictions_json),
                "ai_assessment": p.ai_assessment,
                "investigator_remarks": p.investigator_remarks,
                "verification_status": p.verification_status,
                **profile_details(db, p, inds, links),
                "known_matches": [k for k in known_matches if k["conversation_id"] == p.conversation_id],
            }
            for p in profiles
        ],
    }


@app.patch("/api/links/{link_id}")
def verify_link(link_id: int, payload: VerifyDecision, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    link = db.query(CorrelationLink).filter(CorrelationLink.id == link_id).first()
    if not link:
        raise HTTPException(status_code=404, detail="Link not found")
    link.human_status = payload.human_status
    db.commit()
    append_audit_log(db, "CORRELATION_VERIFIED", user["username"], "correlation_link", str(link_id), {"status": payload.human_status})
    return {"id": link_id, "human_status": link.human_status}


@app.patch("/api/indicators/{ind_id}")
def verify_indicator(ind_id: int, payload: VerifyDecision, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    ind = db.query(ExtractedIndicator).filter(ExtractedIndicator.id == ind_id).first()
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found")
    old_value = ind.normalized_value
    ind.human_status = payload.human_status
    if payload.corrected_value is not None and payload.corrected_value.strip():
        ind.normalized_value = payload.corrected_value.strip()
        append_audit_log(
            db,
            "INDICATOR_CORRECTED",
            user["username"],
            "indicator",
            str(ind_id),
            {"previous_value": old_value, "corrected_value": ind.normalized_value, "status": payload.human_status},
        )
    else:
        append_audit_log(db, "INDICATOR_VERIFIED", user["username"], "indicator", str(ind_id), {"status": payload.human_status})
    db.commit()
    if ind.human_status == "Rejected" or ind.normalized_value != old_value:
        flag_unsupported_links(db, ind, old_value)
        db.commit()
        run_correlation_for_case(db, ind.case_id)
        update_suspect_profile(db, ind.conversation_id)
        db.commit()
    return {"id": ind_id, "human_status": ind.human_status, "normalized_value": ind.normalized_value}


@app.post("/api/conversations/{conv_id}/attachment")
async def upload_conversation_attachment(
    conv_id: int,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: Dict[str, str] = Depends(get_current_user),
):
    require_write_role(user)
    cv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    data = await file.read()
    att_hash = hashlib.sha256(data).hexdigest()
    safe_name = Path(file.filename or "attachment.bin").name
    dest = ATTACHMENT_DIR / f"{att_hash[:16]}_{safe_name}"
    dest.write_bytes(data)
    ts = datetime.now(timezone.utc)
    content = f"[Attachment: {safe_name}]"
    msg = Message(
        conversation_id=cv.id,
        direction="incoming",
        sender=cv.suspect_handle,
        content=content,
        delivery_status="received",
        attachment_ref=str(dest),
        attachment_sha256=att_hash,
        sha256_hash=compute_message_hash("incoming", cv.suspect_handle, content, ts.isoformat()),
        timestamp=ts,
    )
    db.add(msg)
    db.commit()
    db.refresh(msg)
    append_audit_log(db, "ATTACHMENT_RECORDED", user["username"], "message", str(msg.id), {"sha256": msg.sha256_hash, "attachment_sha256": att_hash})
    return {"message_id": msg.id, "attachment_sha256": att_hash, "filename": safe_name}


@app.patch("/api/profiles/{profile_id}/remarks")
def update_profile_remarks(profile_id: int, payload: RemarksUpdate, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    p = db.query(SuspectProfile).filter(SuspectProfile.id == profile_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Profile not found")
    if payload.investigator_remarks is not None:
        p.investigator_remarks = payload.investigator_remarks
    if payload.verification_status is not None:
        p.verification_status = payload.verification_status
    db.commit()
    append_audit_log(db, "PROFILE_REVIEWED", user["username"], "conversation", str(p.conversation_id), payload.model_dump(exclude_none=True))
    return {"id": profile_id, "investigator_remarks": p.investigator_remarks, "verification_status": p.verification_status}


@app.post("/api/web-agent/inspect")
def inspect_website(payload: WebInspectIn, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    if RUNTIME_STATE["kill_switch"]:
        raise HTTPException(status_code=403, detail="Global kill switch is active; web agent inspection is halted.")
    if payload.case_id is None:
        raise HTTPException(status_code=400, detail="case_id is required for authorized web inspection.")
    case = db.query(Case).filter(Case.id == payload.case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    if case.approval_status != "Approved":
        raise HTTPException(status_code=403, detail="Case scope must be Approved before running web agent.")
    _validate_web_url_for_case(payload.url, case)
    if payload.enquiry_message:
        # Refuse a prohibited enquiry before the site is opened; the full check and receipt follow when sending.
        with llm_disabled():
            gate = evaluate_outgoing_message(payload.enquiry_message, case_approved=True, kill_switch_active=False, human_authored=True)
        if gate.decision != "allowed":
            db.add(PolicyReceipt(proposed_text=payload.enquiry_message, decision=gate.decision, triggered_rule=gate.triggered_rule, classifier_flag=gate.classifier_flag, reason=gate.reason))
            db.commit()
            raise HTTPException(status_code=403, detail=f"Enquiry blocked by {gate.triggered_rule}: {gate.reason}")

    site_path = urlparse(payload.url).path
    prev_wi = (
        db.query(WebInteraction)
        .filter(WebInteraction.url.contains(site_path), WebInteraction.status == "Success")
        .order_by(WebInteraction.id.desc())
        .first()
        if site_path
        else None
    )
    try:
        res = analyze_ecommerce_page(
            payload.url,
            prev_fingerprint=prev_wi.site_fingerprint if prev_wi else None,
            url_validator=lambda u: _validate_web_url_for_case(u, case),
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to fetch website: {exc}")

    wi = WebInteraction(
        case_id=payload.case_id,
        url=payload.url,
        site_fingerprint=res["site_fingerprint"],
        layout_adapted=res["layout_adapted"],
        status=res["status"],
        extracted_json=json.dumps(res["extracted"]),
        dom_sha256=res["dom_sha256"],
        snapshot_path=res["snapshot_path"],
        screenshot_path=res.get("screenshot_path", ""),
        screenshot_sha256=res.get("screenshot_sha256", ""),
    )
    db.add(wi)
    db.commit()
    append_audit_log(db, "WEB_AGENT_INSPECT", "web_agent", "web_interaction", str(wi.id), {"url": payload.url, "status": res["status"], "adapted": res["layout_adapted"]})
    if payload.enquiry_message and res["status"] == "Success":
        res["enquiry"] = _run_web_turn(db, case, payload.url, payload.enquiry_message, user["username"])
    return res


@app.get("/api/evidence/audit")
def get_audit_evidence(db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    logs = db.query(AuditLog).order_by(AuditLog.seq.desc()).limit(50).all()
    msgs = db.query(Message).order_by(Message.id.desc()).limit(30).all()
    return {
        "chain_verification": verify_audit_chain(db),
        "audit_logs": [
            {
                "seq": l.seq,
                "action_type": l.action_type,
                "actor": l.actor,
                "entity_type": l.entity_type,
                "entity_id": l.entity_id,
                "prev_hash": l.prev_hash[:16] + "...",
                "entry_hash": l.entry_hash[:16] + "...",
                "timestamp": l.timestamp.isoformat(),
            }
            for l in logs
        ],
        "immutable_messages": [
            {
                "id": m.id,
                "conversation_id": m.conversation_id,
                "direction": m.direction,
                "sender": m.sender,
                "content": m.content,
                "sha256_hash": m.sha256_hash,
                "timestamp": m.timestamp.isoformat(),
            }
            for m in msgs
        ],
    }


@app.get("/api/cases/{case_id}/consolidated")
def preview_consolidated(case_id: int, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    return {"records": build_consolidated_records(db, case_id)}


@app.post("/api/cases/{case_id}/export")
def export_case(case_id: int, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    pkg = export_case_package(db, case_id)
    append_audit_log(db, "EVIDENCE_EXPORTED", user["username"], "case", str(case_id), {"package": pkg["package_name"]})
    return pkg


@app.get("/api/exports/{filename}")
def download_export(filename: str, user: Dict[str, str] = Depends(get_current_user)):
    from app.config import EXPORT_DIR
    safe_name = Path(filename).name
    path = (EXPORT_DIR / safe_name).resolve()
    if path.parent != EXPORT_DIR.resolve() or not path.exists():
        raise HTTPException(status_code=404, detail="Export file not found")
    return FileResponse(str(path), filename=safe_name)


@app.post("/api/simulator/run")
def run_simulator(iterations: int = Query(30, ge=5, le=100), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    return run_synthetic_benchmark(iterations)


@app.post("/api/platforms/refresh")
def refresh_platforms(db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    sync_platform_connections(db)
    return {"ok": True}


def _shop_reply(content: str, details: Dict[str, str]) -> str:
    """Scripted seller for the authorized test shops: answers what was asked, otherwise pushes for payment."""
    asked = content.lower()
    for words, key in (("phone|whatsapp|call|number", "phone"), ("email|mail", "email"), ("website|link|catalog", "website"), ("where|city|office|located|address|branch", "location")):
        if re.search(words, asked):
            return details[key]
    return details["default"]


@app.post("/test-sites/shop-alpha/chat")
def test_shop_alpha_chat(payload: OutgoingManualIn):
    return {
        "seller": "FastDeals Electronics Pvt",
        "reply": _shop_reply(payload.content, {
            "phone": "Call or WhatsApp me on 98765-43210, but first pay booking.",
            "email": "Mail us at orders@fastdeals.example.com",
            "website": "Same catalog is on https://mega-deals-outlet.example.com",
            "location": "Our office is in Delhi, dispatch same day.",
            "default": "Yes sir, iPhone 15 Pro is available for Rs 18,500. Pay Rs 2000 booking to quickshop99@okicici or call 98765-43210.",
        }),
    }


@app.post("/test-sites/shop-beta/chat")
def test_shop_beta_chat(payload: OutgoingManualIn):
    return {
        "seller": "PrimeGadgets Hub",
        "reply": _shop_reply(payload.content, {
            "phone": "Our WhatsApp is 91234 56780, message anytime.",
            "email": "Email sales@primegadgets.example.com for invoice.",
            "website": "See https://primegadgets.example.com for all offers.",
            "location": "We ship from Surat only.",
            "default": "SmartWatch Ultra is in stock! Email sales@primegadgets.example.com or pay Rs 500 advance to primegadgets@ybl.",
        }),
    }


_GAMMA_PAGE = """<!doctype html><html><head><title>Gamma Home Store (Test Site Gamma)</title></head>
<body style="font-family:serif;margin:0;background:#fdf2f8;"><nav><a href="/test-sites/shop-gamma">Home</a>
<a href="/test-sites/shop-gamma/items">All products</a> <a href="/test-sites/shop-gamma/reach-us">Contact seller</a></nav>{body}</body></html>"""


@app.get("/test-sites/shop-gamma", response_class=HTMLResponse)
def test_shop_gamma():
    """Third layout: nothing to message on the landing page, so the agent has to navigate."""
    return _GAMMA_PAGE.format(body="<h1>Gamma Home Store</h1><p>Air coolers from Rs 1,999. Today only.</p>")


@app.get("/test-sites/shop-gamma/items", response_class=HTMLResponse)
def test_shop_gamma_items():
    return _GAMMA_PAGE.format(body="<ul><li><h2>Air Cooler 40L</h2> <b>Rs 1,999</b></li></ul>")


@app.get("/test-sites/shop-gamma/reach-us", response_class=HTMLResponse)
def test_shop_gamma_contact(your_question: str = Query("")):
    reply = ""
    if your_question:
        reply = "<section><h3>Reply from seller</h3><p>" + _shop_reply(your_question, {
            "phone": "Ring 90000 12345 for order.",
            "email": "Write to gammahome@example.com",
            "website": "This is our only website.",
            "location": "Warehouse is in Jaipur.",
            "default": "Cooler is available. Pay full advance to quickshop99@okicici to book.",
        }) + "</p></section>"
    return _GAMMA_PAGE.format(body='<h1>Reach us</h1><form><table><tr><td><label for="q">Your question</label></td>'
        '<td><textarea id="q" name="your_question"></textarea></td></tr></table><input type="submit" value="Ask seller"></form>' + reply)


def _web_conversation(db: Session, case: Case, target: str) -> Conversation:
    cv = (
        db.query(Conversation)
        .filter(Conversation.case_id == case.id, Conversation.platform == "E-commerce", Conversation.suspect_handle == target)
        .first()
    )
    if not cv:
        cv = Conversation(
            case_id=case.id, platform="E-commerce", account_identifier="Website agent",
            suspect_handle=target, status="Active", autonomy_mode="suggest-only",
        )
        db.add(cv)
        db.commit()
        db.refresh(cv)
    return cv


def _web_url(target: str) -> str:
    return target if "://" in target else f"{settings.public_base_url.rstrip('/')}/test-sites/{target}"


def _run_web_turn(db: Session, case: Case, target: str, text: str, sender: str) -> Dict[str, Any]:
    """Policy-check one message, send it through the website's own interface, and record both sides."""
    url = _web_url(target)
    _validate_web_url_for_case(url, case)
    cv = _web_conversation(db, case, target)
    scope_cfg = json.loads(case.permitted_scope_json) if case.permitted_scope_json else {}
    is_ai = sender == "ai_honeypot"
    sent_count = db.query(Message).filter(Message.conversation_id == cv.id, Message.direction == "outgoing").count()
    gate = evaluate_outgoing_message(
        text,
        case_approved=case.approval_status == "Approved",
        human_authored=not is_ai,
        kill_switch_active=RUNTIME_STATE["kill_switch"],
        conversation_status=cv.status if is_ai else "Active",
        turns_sent=sent_count,
        max_turns=scope_cfg.get("max_turns"),
        use_local_model=bool(scope_cfg.get("sensitive", False)),
    )
    db.add(PolicyReceipt(
        conversation_id=cv.id, proposed_text=text, decision=gate.decision,
        triggered_rule=gate.triggered_rule, classifier_flag=gate.classifier_flag, reason=gate.reason,
    ))
    db.commit()
    if gate.decision != "allowed":
        return {"sent": False, "decision": gate.decision, "triggered_rule": gate.triggered_rule, "reason": gate.reason, "conversation_id": cv.id}

    seller_name, note = target[:120], ""
    try:
        res = engage_website(url, text, lambda u: _validate_web_url_for_case(u, case), bool(scope_cfg.get("sensitive", False)))
        delivery_status = "delivered" if res["status"] in ("Success", "NoReply") else "failed"
        note = res["reason"]
    except Exception as exc:
        logger.warning("Website engagement failed: %s", exc)
        res = {"status": "Error", "reply": "", "reason": f"Browser could not open the site: {str(exc)[:200]}", "interface": "", "steps": []}
        delivery_status, note = "failed", res["reason"]
        simulated = {"shop-alpha": test_shop_alpha_chat, "shop-beta": test_shop_beta_chat}.get(target)
        if simulated:
            answer = simulated(OutgoingManualIn(content=text))
            res["reply"], seller_name = answer["reply"], answer["seller"]
            delivery_status, note = "sandbox", "Simulated in-process shop chat (the browser could not open the test shop)."

    ts_out = datetime.now(timezone.utc)
    out_msg = Message(
        conversation_id=cv.id, direction="outgoing", sender=sender, content=text,
        delivery_status=delivery_status, error_detail=note,
        sha256_hash=compute_message_hash("outgoing", sender, text, ts_out.isoformat()), timestamp=ts_out,
    )
    db.add(out_msg)
    cv.pending_draft = ""
    db.commit()
    db.refresh(out_msg)
    append_audit_log(db, "WEB_CHAT_SENT", sender, "message", str(out_msg.id), {"site": target, "sha256": out_msg.sha256_hash, "delivery_status": delivery_status})
    for n, step in enumerate(res["steps"], 1):
        wi = WebInteraction(
            case_id=case.id, url=step["url"][:500], site_fingerprint="engagement",
            status=res["status"] if step is res["steps"][-1] else "Step",
            extracted_json=json.dumps({"conversation_id": cv.id, "message_id": out_msg.id, "step": n, "action": step["action"], "interface": res["interface"]}),
            dom_sha256=step["dom_sha256"], snapshot_path=step["snapshot_path"],
            screenshot_path=step["screenshot_path"], screenshot_sha256=step["screenshot_sha256"],
        )
        db.add(wi)
        db.commit()
        append_audit_log(db, "WEB_AGENT_STEP", "web_agent", "web_interaction", str(wi.id), {"url": step["url"], "action": step["action"], "dom_sha256": step["dom_sha256"], "screenshot_sha256": step["screenshot_sha256"]})

    pipeline = process_incoming_pipeline(db, cv, res["reply"], seller_name) if res["reply"] else None
    return {
        "sent": delivery_status != "failed", "delivery_status": delivery_status, "conversation_id": cv.id,
        "message_id": out_msg.id, "error_detail": note, "seller_reply": res["reply"], "interface": res["interface"],
        "pages_captured": len(res["steps"]), "pipeline": pipeline, "decision": "allowed",
    }


@app.post("/api/web-agent/chat")
def chat_with_website(payload: WebChatIn, db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    if RUNTIME_STATE["kill_switch"]:
        raise HTTPException(status_code=403, detail="Global kill switch is active.")
    case = db.query(Case).filter(Case.id == payload.case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    if case.approval_status != "Approved":
        raise HTTPException(status_code=403, detail="Case scope must be Approved before web chat.")
    target = payload.site or (payload.url or "").strip()
    if not target or len(target) > 160:
        raise HTTPException(status_code=400, detail="Give a test shop or a website URL of up to 160 characters.")

    first = _run_web_turn(db, case, target, payload.message, user["username"])
    ai_turns = []
    last = first
    while len(ai_turns) < payload.auto_turns and last.get("pipeline") and last["pipeline"]["policy_decision"] == "allowed":
        cv = db.query(Conversation).filter(Conversation.id == first["conversation_id"]).first()
        db.refresh(cv)
        if not cv.pending_draft or cv.autonomy_mode == "paused":
            break
        last = _run_web_turn(db, case, target, cv.pending_draft, "ai_honeypot")
        ai_turns.append(last)
        if not last["sent"]:
            break
    return {**first, "ai_turns": ai_turns}


def _run_telegram_poll(db: Session) -> Dict[str, Any]:
    with POLL_LOCK:
        return _telegram_poll_locked(db)


def _telegram_poll_locked(db: Session) -> Dict[str, Any]:
    conn = TelegramConnector()
    offset = _get_telegram_offset(db)
    updates = _receive(db, conn, offset=offset)
    processed = 0
    quarantined = 0
    max_uid = None
    for upd in updates:
        uid = upd.get("update_id")
        if uid is not None:
            max_uid = uid if max_uid is None else max(max_uid, uid)
        cv = _find_conversation(db, "Telegram", upd["chat_id"])
        if not cv:
            # Quarantine unknown Telegram chats instead of attaching to case 1
            quarantined += 1
            append_audit_log(
                db,
                "UNSOLICITED_TELEGRAM_QUARANTINED",
                "telegram_poller",
                "unassigned_chat",
                str(upd["chat_id"]),
                {"sender": upd.get("sender_handle", ""), "text_preview": upd.get("text", "")[:120]},
            )
            continue
        if not db.query(Message).filter(Message.conversation_id == cv.id, Message.external_msg_id == upd["external_msg_id"]).first():
            files, note = _fetch_attachments(db, conn, upd.get("attachments", []))
            process_incoming_pipeline(db, cv, upd["text"], upd["sender_handle"], upd["external_msg_id"], files, note)
            processed += 1
    if max_uid is not None:
        _save_telegram_offset(db, max_uid + 1)
    return {"updates_received": len(updates), "processed": processed, "quarantined": quarantined, "next_offset": _get_telegram_offset(db)}


@app.post("/api/platforms/telegram/poll")
def poll_telegram(db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    return _run_telegram_poll(db)


@app.post("/api/platforms/x/poll")
def poll_x_dms(db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    if not settings.x_user_access_token:
        raise HTTPException(status_code=403, detail="X (Twitter) connector is Restricted: missing X_USER_ACCESS_TOKEN.")
    events = _receive(db, XDirectMessageConnector(settings.x_user_access_token, "", ""))
    processed = 0
    quarantined = 0
    for ev in events:
        sender_id = str(ev.get("sender_id", ""))
        text = ev.get("text", "")
        ext_id = str(ev.get("id", ""))
        if not sender_id or not text:
            continue
        cv = _find_conversation(db, "X (Twitter)", sender_id)
        if not cv:
            quarantined += 1
            append_audit_log(db, "UNSOLICITED_X_QUARANTINED", "x_poller", "unassigned_sender", sender_id, {"text_preview": text[:120]})
            continue
        if ext_id and db.query(Message).filter(Message.conversation_id == cv.id, Message.external_msg_id == ext_id).first():
            continue
        process_incoming_pipeline(db, cv, text, sender_id, ext_id)
        processed += 1
    return {"events_received": len(events), "processed": processed, "quarantined": quarantined}


def _discord_sent_before(message_id: int, conv: Conversation) -> bool:
    """Discord snowflake IDs embed the send time; skip channel history older than the conversation."""
    sent = datetime.fromtimestamp(((message_id >> 22) + 1420070400000) / 1000, timezone.utc)
    return sent.replace(tzinfo=None) < conv.created_at.replace(tzinfo=None)


@app.post("/api/platforms/discord/poll")
def poll_discord(db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    return _run_discord_poll(db)


def _run_discord_poll(db: Session) -> Dict[str, Any]:
    with POLL_LOCK:
        return _discord_poll_locked(db)


def _discord_poll_locked(db: Session) -> Dict[str, Any]:
    row = db.query(SystemState).filter(SystemState.key == "discord_offset").first()
    offset = int(row.value) if (row and row.value.isdigit()) else None
    conn = DiscordConnector()
    msgs = _receive(db, conn, offset=offset)
    processed = 0
    quarantined = 0
    max_id = None
    for m in msgs:
        mid = int(m["message_id"]) if m["message_id"].isdigit() else None
        if mid is not None:
            max_id = mid if max_id is None else max(max_id, mid)
        cv = _find_conversation(db, "Discord", m["channel_id"], m["sender_handle"])
        if not cv:
            quarantined += 1
            append_audit_log(db, "UNSOLICITED_DISCORD_QUARANTINED", "discord_poller", "unassigned_channel", m["channel_id"], {"sender": m["sender_handle"], "text_preview": m["text"][:120]})
            continue
        if mid is not None and _discord_sent_before(mid, cv):
            continue
        if not db.query(Message).filter(Message.conversation_id == cv.id, Message.external_msg_id == m["external_msg_id"]).first():
            files, note = _fetch_attachments(db, conn, m.get("attachments", []))
            process_incoming_pipeline(db, cv, m["text"], m["sender_handle"], m["external_msg_id"], files, note)
            processed += 1
    if max_id is not None:
        if not row:
            db.add(SystemState(key="discord_offset", value=str(max_id)))
        else:
            row.value = str(max_id)
        db.commit()
    return {"updates_received": len(msgs), "processed": processed, "quarantined": quarantined}


@app.post("/api/platforms/email/poll")
def poll_email(db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    known = [c.suspect_handle for c in db.query(Conversation).filter(Conversation.platform == "Email").all()]
    conn = EmailConnector()
    msgs = _receive(db, conn, senders=known)
    processed = 0
    quarantined = 0
    for m in msgs:
        sender = m["sender_email"]
        cv = _find_conversation(db, "Email", sender)
        if not cv:
            quarantined += 1
            append_audit_log(db, "UNSOLICITED_EMAIL_QUARANTINED", "email_poller", "unassigned_sender", sender, {"subject": m.get("subject", ""), "text_preview": m["text"][:120]})
            continue
        if not db.query(Message).filter(Message.conversation_id == cv.id, Message.external_msg_id == m["external_msg_id"]).first():
            files, note = _fetch_attachments(db, conn, m.get("attachments", []))
            process_incoming_pipeline(db, cv, m["text"], sender, m["external_msg_id"], files, note)
            processed += 1
    return {"updates_received": len(msgs), "processed": processed, "quarantined": quarantined}


@app.get("/api/webhooks/meta")
def verify_meta_webhook(
    hub_mode: str = Query("", alias="hub.mode"),
    hub_verify_token: str = Query("", alias="hub.verify_token"),
    hub_challenge: str = Query("", alias="hub.challenge"),
):
    expected_token = settings.meta_verify_token
    if expected_token and hub_mode == "subscribe" and hub_verify_token == expected_token:
        return HTMLResponse(content=hub_challenge, status_code=200)
    raise HTTPException(status_code=403, detail="Meta webhook verification failed")


@app.post("/api/webhooks/meta")
async def receive_meta_webhook(
    request: Request,
    db: Session = Depends(get_db),
    x_hub_signature_256: Optional[str] = Header(default=None),
):
    if not settings.meta_app_secret:
        raise HTTPException(status_code=403, detail="Meta webhook rejected: META_APP_SECRET is not configured.")
    raw_body = await request.body()
    expected_sig = "sha256=" + hmac.new(settings.meta_app_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not x_hub_signature_256 or not hmac.compare_digest(x_hub_signature_256, expected_sig):
        raise HTTPException(status_code=403, detail="Invalid Meta webhook signature")

    # The model may take seconds; keep the server responsive meanwhile
    return await run_in_threadpool(_handle_meta_webhook, db, json.loads(raw_body.decode("utf-8")))


def _handle_meta_webhook(db: Session, body: Dict[str, Any]) -> Dict[str, Any]:
    with POLL_LOCK:
        return _meta_webhook_locked(db, body)


def _meta_webhook_locked(db: Session, body: Dict[str, Any]) -> Dict[str, Any]:
    platform = "Instagram DMs" if body.get("object") == "instagram" else "Facebook Messenger"
    processed = 0
    quarantined = 0
    for entry in body.get("entry", []):
        for event in entry.get("messaging", []):
            sender = str(event.get("sender", {}).get("id", ""))
            msg_obj = event.get("message", {})
            refs = [
                {"ref": a["payload"]["url"], "name": f"{a.get('type', 'file')}_{n}"}
                for n, a in enumerate(msg_obj.get("attachments", []), 1) if a.get("payload", {}).get("url")
            ]
            text = msg_obj.get("text", "") or " ".join(f"[Attachment: {r['name']}]" for r in refs)
            ext_id = str(msg_obj.get("mid", ""))
            if not sender or not text or msg_obj.get("is_echo"):
                continue
            cv = _find_conversation(db, platform, sender)
            if not cv:
                quarantined += 1
                append_audit_log(db, "UNSOLICITED_META_QUARANTINED", "meta_webhook", "unassigned_sender", sender, {"platform": platform, "text_preview": text[:120]})
                continue
            if ext_id and db.query(Message).filter(Message.conversation_id == cv.id, Message.external_msg_id == ext_id).first():
                continue
            files, note = _fetch_attachments(db, _connector_for(platform), refs)
            process_incoming_pipeline(db, cv, text, sender, ext_id, files, note)
            processed += 1
    return {"processed": processed, "quarantined": quarantined}


@app.get("/api/webhooks/whatsapp")
def verify_whatsapp_webhook(
    hub_mode: str = Query("", alias="hub.mode"),
    hub_verify_token: str = Query("", alias="hub.verify_token"),
    hub_challenge: str = Query("", alias="hub.challenge"),
):
    if settings.whatsapp_verify_token and hub_mode == "subscribe" and hub_verify_token == settings.whatsapp_verify_token:
        return HTMLResponse(content=hub_challenge, status_code=200)
    raise HTTPException(status_code=403, detail="Verification failed")


@app.post("/api/webhooks/whatsapp")
async def receive_whatsapp_webhook(
    request: Request,
    db: Session = Depends(get_db),
    x_hub_signature_256: Optional[str] = Header(default=None),
):
    if not settings.whatsapp_app_secret:
        raise HTTPException(status_code=403, detail="WhatsApp webhook rejected: WHATSAPP_APP_SECRET is not configured.")
    raw_body = await request.body()
    expected_sig = "sha256=" + hmac.new(settings.whatsapp_app_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not x_hub_signature_256 or not hmac.compare_digest(x_hub_signature_256, expected_sig):
        raise HTTPException(status_code=403, detail="Invalid WhatsApp webhook signature")

    return await run_in_threadpool(_handle_whatsapp_webhook, db, json.loads(raw_body.decode("utf-8")))


def _handle_whatsapp_webhook(db: Session, body: Dict[str, Any]) -> Dict[str, Any]:
    with POLL_LOCK:
        return _whatsapp_webhook_locked(db, body)


def _whatsapp_webhook_locked(db: Session, body: Dict[str, Any]) -> Dict[str, Any]:
    processed = 0
    quarantined = 0
    for entry in body.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            for st in value.get("statuses", []):
                sent = db.query(Message).filter(Message.external_msg_id == st.get("id", ""), Message.direction == "outgoing").first() if st.get("id") else None
                if sent and st.get("status") == "failed":
                    sent.delivery_status = "failed"
                    sent.error_detail = "; ".join(e.get("title", "") for e in st.get("errors", [])) or "WhatsApp could not deliver the message."
                    db.commit()
                    append_audit_log(db, "DELIVERY_FAILED", "whatsapp_webhook", "message", str(sent.id), {"error": sent.error_detail})
            for msg in value.get("messages", []):
                sender = msg.get("from", "")
                media = next((msg[k] for k in ("image", "document", "audio", "video", "voice", "sticker") if k in msg), None)
                refs = [{"ref": media["id"], "name": media.get("filename") or f"{msg['type']}.{media.get('mime_type', 'x/bin').split(';')[0].split('/')[-1]}"}] if media else []
                text = msg.get("text", {}).get("body", "") or (media or {}).get("caption", "") or " ".join(f"[Attachment: {r['name']}]" for r in refs)
                if not sender or not text:
                    continue
                cv = _find_conversation(db, "WhatsApp", sender, f"+{sender}")
                if not cv:
                    quarantined += 1
                    append_audit_log(db, "UNSOLICITED_WEBHOOK_QUARANTINED", "whatsapp_webhook", "unassigned_sender", sender, {"text_preview": text[:120]})
                    continue
                ext_id = msg.get("id", "")
                if ext_id and db.query(Message).filter(Message.conversation_id == cv.id, Message.external_msg_id == ext_id).first():
                    continue
                files, note = _fetch_attachments(db, WhatsAppConnector(), refs)
                process_incoming_pipeline(db, cv, text, sender, ext_id, files, note)
                processed += 1
    return {"processed": processed, "quarantined": quarantined}
