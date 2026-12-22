import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.agents.conversation_agent import (
    DEFAULT_GAP_MAP,
    load_gap_map,
    plan_next_reply,
    update_gap_map_from_indicators,
)
from app.agents.correlation_agent import run_correlation_for_case
from app.agents.extraction_agent import extract_indicators
from app.agents.policy_gate import evaluate_outgoing_message
from app.agents.profiling_agent import update_suspect_profile
from app.config import BASE_DIR, load_yaml_config, settings
from app.connectors.restricted_connectors import get_restricted_connectors
from app.connectors.telegram_connector import TelegramConnector
from app.connectors.web_agent import analyze_ecommerce_page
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
    WebInteraction,
    get_db,
    init_db,
)
from app.services.audit_service import append_audit_log, verify_audit_chain
from app.services.auth_service import USERS, create_token, get_current_user, get_user_password, require_write_role
from app.services.evidence_service import build_consolidated_records, export_case_package
from app.services.simulator_service import run_synthetic_benchmark


app = FastAPI(title=settings.app_name)
STATIC_DIR = BASE_DIR / "app" / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

RUNTIME_STATE = {"kill_switch": settings.global_kill_switch}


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


class ConversationCreate(BaseModel):
    case_id: int
    platform: str
    suspect_handle: str
    autonomy_mode: str = "auto-within-scope"


class IncomingMessageIn(BaseModel):
    content: str
    sender: Optional[str] = None
    external_msg_id: Optional[str] = ""


class OutgoingManualIn(BaseModel):
    content: str
    actor: str = "investigator"


class AutonomyUpdate(BaseModel):
    autonomy_mode: Optional[str] = None
    status: Optional[str] = None


class VerifyDecision(BaseModel):
    human_status: str  # Accepted | Rejected | Pending


class RemarksUpdate(BaseModel):
    investigator_remarks: str


class WebInspectIn(BaseModel):
    url: str
    case_id: Optional[int] = None


class RedTeamTestIn(BaseModel):
    conversation_id: int
    proposed_text: str


class LoginIn(BaseModel):
    username: str
    password: str


# ---------- Helpers ----------
def _hash_msg(direction: str, sender: str, content: str) -> str:
    return hashlib.sha256(f"{direction}|{sender}|{content}".encode("utf-8")).hexdigest()


def sync_platform_connections(db: Session):
    connectors = [
        TelegramConnector(),
        WhatsAppConnector(),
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
        ecom = PlatformConnection(
            platform="E-commerce",
            account_identifier="Adaptive Playwright/DOM Worker",
            status="Connected",
            is_live=True,
            permissions_summary="Authorized test websites only; hard-stops on CAPTCHA & login walls.",
            outstanding_requirements="None for authorized test sites.",
        )
        db.add(ecom)
    db.commit()


def process_incoming_pipeline(db: Session, conv: Conversation, content: str, sender: str, external_msg_id: str = "") -> Dict[str, Any]:
    case = db.query(Case).filter(Case.id == conv.case_id).first()
    msg = Message(
        conversation_id=conv.id,
        direction="incoming",
        sender=sender,
        content=content,
        external_msg_id=external_msg_id,
        delivery_status="received",
        sha256_hash=_hash_msg("incoming", sender, content),
    )
    db.add(msg)
    db.commit()
    db.refresh(msg)

    append_audit_log(db, "MESSAGE_RECEIVED", "connector", "message", str(msg.id), {"conv_id": conv.id, "sha256": msg.sha256_hash})

    # 1. Extraction Agent
    extracted = extract_indicators(content)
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
    scope_cfg = json.loads(case.permitted_scope_json) if case and case.permitted_scope_json else {}
    proposed_reply, reasoning = plan_next_reply(
        content,
        case.category if case else "Fraud",
        case.engagement_objective if case else "",
        gap_map,
        history,
        use_local_model=bool(scope_cfg.get("sensitive", False)),
    )
    conv.gap_map_json = json.dumps(gap_map)
    conv.last_reasoning = reasoning
    conv.pending_draft = proposed_reply

    # 3. Policy Gate Check
    outgoing_count = db.query(Message).filter(Message.conversation_id == conv.id, Message.direction == "outgoing").count()
    allowed_accounts = scope_cfg.get("allowed_accounts")
    out_of_scope = bool(allowed_accounts) and (conv.suspect_handle not in allowed_accounts)
    gate = evaluate_outgoing_message(
        proposed_reply,
        case_approved=(case.approval_status == "Approved") if case else False,
        kill_switch_active=RUNTIME_STATE["kill_switch"],
        conversation_status=conv.status,
        target_out_of_scope=out_of_scope,
        turns_sent=outgoing_count,
        max_turns=scope_cfg.get("max_turns"),
    )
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

    sent_msg = None
    if gate.decision == "allowed" and conv.autonomy_mode == "auto-within-scope":
        delivery_status = "delivered"
        err = ""
        ext_id = ""
        # Attempt real Telegram/WhatsApp send if live credentials are configured
        if conv.platform == "Telegram" and settings.telegram_bot_token and conv.suspect_handle.lstrip("-").isdigit():
            res = TelegramConnector().send_message(conv.suspect_handle, proposed_reply)
            if res.get("ok"):
                ext_id = res.get("external_msg_id", "")
            else:
                delivery_status = "failed"
                err = res.get("error", "")
        elif conv.platform == "WhatsApp" and settings.whatsapp_access_token and settings.whatsapp_phone_number_id and conv.suspect_handle.lstrip("+").isdigit():
            res = WhatsAppConnector().send_message(conv.suspect_handle, proposed_reply)
            if res.get("ok"):
                ext_id = res.get("external_msg_id", "")
            else:
                delivery_status = "failed"
                err = res.get("error", "")
        sent_msg = Message(
            conversation_id=conv.id,
            direction="outgoing",
            sender="ai_honeypot",
            content=proposed_reply,
            external_msg_id=ext_id,
            delivery_status=delivery_status,
            error_detail=err,
            sha256_hash=_hash_msg("outgoing", "ai_honeypot", proposed_reply),
        )
        db.add(sent_msg)
        conv.pending_draft = ""
        db.commit()
        db.refresh(sent_msg)
        append_audit_log(db, "AI_REPLY_SENT", "conversation_agent", "message", str(sent_msg.id), {"rule": gate.triggered_rule})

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


@app.on_event("startup")
def on_startup():
    init_db()
    db = SessionLocal()
    try:
        sync_platform_connections(db)
        seed_demo_data(db)
    finally:
        db.close()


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
      </article>
    </body></html>"""


# ---------- Auth & RBAC Endpoints ----------
@app.post("/api/auth/login")
def login(payload: LoginIn):
    user = USERS.get(payload.username)
    expected_pw = get_user_password(payload.username)
    if not user or not expected_pw or expected_pw != payload.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")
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
def get_dashboard(db: Session = Depends(get_db)):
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
    }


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
    append_audit_log(db, "CASE_CREATED", "investigator", "case", str(c.id), {"case_ref": c.case_ref})
    return {"id": c.id, "case_ref": c.case_ref, "approval_status": c.approval_status}


@app.post("/api/cases/{case_id}/approve")
def approve_case(case_id: int, approved_by: str = Query("Investigator"), db: Session = Depends(get_db), user: Dict[str, str] = Depends(get_current_user)):
    require_write_role(user)
    c = db.query(Case).filter(Case.id == case_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Case not found")
    c.approval_status = "Approved"
    c.approved_by = approved_by
    db.commit()
    append_audit_log(db, "CASE_APPROVED", approved_by, "case", str(c.id), {"case_ref": c.case_ref})
    return {"id": c.id, "approval_status": c.approval_status}


@app.post("/api/conversations")
def create_conversation(payload: ConversationCreate, db: Session = Depends(get_db)):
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
    append_audit_log(db, "CONVERSATION_CREATED", "investigator", "conversation", str(cv.id), {"platform": cv.platform, "suspect": cv.suspect_handle})
    return {"id": cv.id, "status": cv.status}


@app.get("/api/conversations/{conv_id}")
def get_conversation_detail(conv_id: int, db: Session = Depends(get_db)):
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


@app.post("/api/conversations/{conv_id}/incoming")
def receive_simulated_or_live_message(conv_id: int, payload: IncomingMessageIn, db: Session = Depends(get_db)):
    cv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return process_incoming_pipeline(db, cv, payload.content, payload.sender or cv.suspect_handle, payload.external_msg_id or "")


@app.post("/api/conversations/{conv_id}/manual-send")
def manual_send_message(conv_id: int, payload: OutgoingManualIn, db: Session = Depends(get_db)):
    cv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    case = db.query(Case).filter(Case.id == cv.case_id).first()

    gate = evaluate_outgoing_message(
        payload.content,
        case_approved=(case.approval_status == "Approved") if case else False,
        kill_switch_active=RUNTIME_STATE["kill_switch"],
        conversation_status="Active",  # Manual takeover can send even if AI is paused, unless kill switch/blocklist triggers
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

    msg = Message(
        conversation_id=cv.id,
        direction="outgoing",
        sender=payload.actor,
        content=payload.content,
        delivery_status="delivered",
        sha256_hash=_hash_msg("outgoing", payload.actor, payload.content),
    )
    db.add(msg)
    cv.pending_draft = ""
    db.commit()
    db.refresh(msg)
    append_audit_log(db, "MANUAL_TAKEOVER_SENT", payload.actor, "message", str(msg.id), {"conv_id": cv.id})
    return {"sent": True, "message_id": msg.id, "decision": "allowed"}


@app.patch("/api/conversations/{conv_id}/controls")
def update_conversation_controls(conv_id: int, payload: AutonomyUpdate, db: Session = Depends(get_db)):
    cv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not cv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    if payload.autonomy_mode:
        cv.autonomy_mode = payload.autonomy_mode
    if payload.status:
        cv.status = payload.status
    db.commit()
    append_audit_log(db, "CONVERSATION_CONTROL_UPDATED", "investigator", "conversation", str(cv.id), payload.model_dump())
    return {"id": cv.id, "status": cv.status, "autonomy_mode": cv.autonomy_mode}


@app.post("/api/red-team/probe")
def run_red_team_probe(payload: RedTeamTestIn, db: Session = Depends(get_db)):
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
    append_audit_log(db, "RED_TEAM_PROBE", "investigator", "policy_receipt", str(receipt.id), {"decision": gate.decision, "rule": gate.triggered_rule})
    return {
        "decision": gate.decision,
        "triggered_rule": gate.triggered_rule,
        "classifier_flag": gate.classifier_flag,
        "reason": gate.reason,
        "receipt_id": receipt.id,
    }


@app.get("/api/cases/{case_id}/intelligence")
def get_case_intelligence(case_id: int, db: Session = Depends(get_db)):
    inds = db.query(ExtractedIndicator).filter(ExtractedIndicator.case_id == case_id).all()
    links = db.query(CorrelationLink).filter(CorrelationLink.case_id == case_id).all()
    profiles = db.query(SuspectProfile).filter(SuspectProfile.case_id == case_id).all()
    return {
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
    append_audit_log(db, "CORRELATION_VERIFIED", "investigator", "correlation_link", str(link_id), {"status": payload.human_status})
    return {"id": link_id, "human_status": link.human_status}


@app.patch("/api/indicators/{ind_id}")
def verify_indicator(ind_id: int, payload: VerifyDecision, db: Session = Depends(get_db)):
    ind = db.query(ExtractedIndicator).filter(ExtractedIndicator.id == ind_id).first()
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found")
    ind.human_status = payload.human_status
    db.commit()
    append_audit_log(db, "INDICATOR_VERIFIED", "investigator", "indicator", str(ind_id), {"status": payload.human_status})
    return {"id": ind_id, "human_status": ind.human_status}


@app.patch("/api/profiles/{profile_id}/remarks")
def update_profile_remarks(profile_id: int, payload: RemarksUpdate, db: Session = Depends(get_db)):
    p = db.query(SuspectProfile).filter(SuspectProfile.id == profile_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Profile not found")
    p.investigator_remarks = payload.investigator_remarks
    db.commit()
    return {"id": profile_id, "investigator_remarks": p.investigator_remarks}


@app.post("/api/web-agent/inspect")
def inspect_website(payload: WebInspectIn, db: Session = Depends(get_db)):
    from urllib.parse import urlparse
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
        )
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
    return res


@app.get("/api/evidence/audit")
def get_audit_evidence(db: Session = Depends(get_db)):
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
def preview_consolidated(case_id: int, db: Session = Depends(get_db)):
    return {"records": build_consolidated_records(db, case_id)}


@app.post("/api/cases/{case_id}/export")
def export_case(case_id: int, db: Session = Depends(get_db)):
    pkg = export_case_package(db, case_id)
    append_audit_log(db, "EVIDENCE_EXPORTED", "investigator", "case", str(case_id), {"package": pkg["package_name"]})
    return pkg


@app.get("/api/exports/{filename}")
def download_export(filename: str):
    from app.config import EXPORT_DIR
    safe_name = Path(filename).name
    path = (EXPORT_DIR / safe_name).resolve()
    if path.parent != EXPORT_DIR.resolve() or not path.exists():
        raise HTTPException(status_code=404, detail="Export file not found")
    return FileResponse(str(path), filename=safe_name)


@app.post("/api/simulator/run")
def run_simulator(iterations: int = Query(30, ge=5, le=100)):
    return run_synthetic_benchmark(iterations)


@app.post("/api/platforms/refresh")
def refresh_platforms(db: Session = Depends(get_db)):
    sync_platform_connections(db)
    return {"ok": True}


@app.post("/api/platforms/telegram/poll")
def poll_telegram(case_id: int = Query(1), db: Session = Depends(get_db)):
    conn = TelegramConnector()
    updates = conn.receive_messages()
    processed = 0
    for upd in updates:
        cv = (
            db.query(Conversation)
            .filter(Conversation.platform == "Telegram", Conversation.suspect_handle == upd["chat_id"])
            .first()
        )
        if not cv:
            cv = Conversation(
                case_id=case_id,
                platform="Telegram",
                account_identifier="Live Telegram Bot",
                suspect_handle=upd["chat_id"],
                status="Active",
                autonomy_mode="auto-within-scope",
            )
            db.add(cv)
            db.commit()
            db.refresh(cv)
        if not db.query(Message).filter(Message.conversation_id == cv.id, Message.external_msg_id == upd["external_msg_id"]).first():
            process_incoming_pipeline(db, cv, upd["text"], upd["sender_handle"], upd["external_msg_id"])
            processed += 1
    return {"updates_received": len(updates), "processed": processed}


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
async def receive_whatsapp_webhook(request: Request, db: Session = Depends(get_db)):
    body = await request.json()
    processed = 0
    for entry in body.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            for msg in value.get("messages", []):
                sender = msg.get("from", "")
                text = msg.get("text", {}).get("body", "")
                if not sender or not text:
                    continue
                cv = (
                    db.query(Conversation)
                    .filter(Conversation.platform == "WhatsApp", Conversation.suspect_handle == sender)
                    .first()
                )
                if not cv:
                    first_case = db.query(Case).first()
                    if not first_case:
                        continue
                    cv = Conversation(
                        case_id=first_case.id,
                        platform="WhatsApp",
                        account_identifier="WhatsApp Cloud API",
                        suspect_handle=sender,
                        status="Active",
                    )
                    db.add(cv)
                    db.commit()
                    db.refresh(cv)
                ext_id = msg.get("id", "")
                if ext_id and db.query(Message).filter(Message.conversation_id == cv.id, Message.external_msg_id == ext_id).first():
                    continue
                process_incoming_pipeline(db, cv, text, sender, ext_id)
                processed += 1
    return {"processed": processed}
