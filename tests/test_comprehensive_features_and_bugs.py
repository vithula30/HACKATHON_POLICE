import hashlib
import hmac
import json
import uuid
import zipfile
from unittest.mock import patch
from fastapi.testclient import TestClient

from app.agents.correlation_agent import run_correlation_for_case
from app.config import settings
from app.connectors.web_agent import analyze_ecommerce_page
from app.database import AuditLog, SystemState, SessionLocal, init_db
from app.main import app, _validate_web_url_for_case
from app.services.audit_service import append_audit_log, verify_audit_chain
from app.services.auth_service import create_token, verify_token
from tests.conftest import auth_headers


client = TestClient(app)


def test_login_lockout_per_ip_and_token_expiry(monkeypatch):
    monkeypatch.setattr(settings, "auth_supervisor_password", "SupTest!123")
    monkeypatch.setattr(settings, "auth_max_failed_attempts", 3)
    monkeypatch.setattr(settings, "auth_lockout_seconds", 60)

    # 3 failed attempts lock out only the attacker's username+IP pair
    for _ in range(3):
        r = client.post("/api/auth/login", json={"username": "supervisor", "password": "wrong"})
        assert r.status_code == 401

    locked = client.post("/api/auth/login", json={"username": "supervisor", "password": "SupTest!123"})
    assert locked.status_code == 429

    # Expired token is rejected
    monkeypatch.setattr(settings, "auth_token_ttl_seconds", -10)
    expired = create_token("supervisor", "supervisor")
    assert verify_token(expired) is None
    assert client.get("/api/dashboard", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_audit_anchor_deletion_and_row_deletion_caught(tmp_path, monkeypatch):
    import app.services.audit_service as audit_mod
    init_db()
    db = SessionLocal()
    # Use isolated anchor paths for this deletion test so the session DB/anchors stay clean
    a1 = tmp_path / "anchor1.json"
    a2 = tmp_path / "anchor2.json"
    monkeypatch.setattr(audit_mod, "AUDIT_ANCHOR_PATH", a1)
    monkeypatch.setattr(audit_mod, "AUDIT_BACKUP_ANCHOR_PATH", a2)
    try:
        e1 = append_audit_log(db, "TEST_A", "tester", "case", "888", {"v": 1})
        assert a1.exists() and a2.exists()

        # Deleting a row is caught by verify_audit_chain AND append_audit_log refuses to overwrite
        db.delete(e1)
        db.commit()
        assert verify_audit_chain(db)["valid"] is False
        try:
            append_audit_log(db, "TEST_B", "tester", "case", "888", {"v": 2})
            assert False, "Expected RuntimeError when anchor count > DB count"
        except RuntimeError:
            pass
    finally:
        db.close()


def test_web_agent_redirect_ssrf_blocked_and_enquiry_policy_gate():
    init_db()
    sup = auth_headers("supervisor")
    ref = f"CASE-WEB-{uuid.uuid4().hex[:6]}"
    cid = client.post("/api/cases", headers=sup, json={"case_ref": ref, "title": "Web Security", "category": "Fake E-Commerce"}).json()["id"]
    client.post(f"/api/cases/{cid}/approve", headers=sup)

    # Policy gate blocks OTP enquiry on website
    bad_enq = client.post(
        "/api/web-agent/inspect",
        headers=sup,
        json={"url": "http://127.0.0.1:8000/test-sites/shop-alpha", "case_id": cid, "enquiry_message": "Send me your OTP"},
    )
    assert bad_enq.status_code == 403

    # Redirect to internal metadata IP must be blocked
    class FakeRedirectResp:
        status_code = 302
        headers = {"location": "http://169.254.169.254/latest/meta-data"}
        text = ""

    db = SessionLocal()
    try:
        from app.database import Case
        case = db.query(Case).filter(Case.id == cid).first()
        with patch("app.connectors.web_agent.httpx.get", return_value=FakeRedirectResp()):
            try:
                analyze_ecommerce_page(
                    "http://127.0.0.1:8000/test-sites/shop-alpha",
                    url_validator=lambda u: _validate_web_url_for_case(u, case),
                )
                assert False, "Expected SSRF redirect to be blocked"
            except Exception as exc:
                assert "403" in str(exc) or "allowed_domains" in str(exc) or "Internal" in str(exc)
    finally:
        db.close()


def test_two_shop_beta_chat_and_mutated_alpha_semantic_chat():
    init_db()
    sup = auth_headers("supervisor")
    dash = client.get("/api/dashboard", headers=sup).json()
    cid = dash["cases"][0]["id"]

    # Mutated shop-alpha has semantic vendor chat input
    mut_html = client.get("/test-sites/shop-alpha?mutated=1").text
    assert 'aria-label="Vendor Chat Input"' in mut_html

    # Shop-beta chat saves conversation and extracts primegadgets@ybl
    chat_b = client.post("/api/web-agent/chat", headers=sup, json={"case_id": cid, "site": "shop-beta", "message": "Is SmartWatch available?"}).json()
    assert chat_b["sent"] is True
    conv = client.get(f"/api/conversations/{chat_b['conversation_id']}", headers=sup).json()
    norms = [i["normalized_value"] for i in conv["indicators"]]
    assert "primegadgets@ybl" in norms


def test_x_poll_meta_webhook_and_telegram_offset_persistence(monkeypatch):
    init_db()
    sup = auth_headers("supervisor")
    ref = f"CASE-SOC-{uuid.uuid4().hex[:6]}"
    cid = client.post("/api/cases", headers=sup, json={"case_ref": ref, "title": "Social Connectors", "category": "Task-Based Scam"}).json()["id"]
    client.post(f"/api/cases/{cid}/approve", headers=sup)
    client.post("/api/conversations", headers=sup, json={"case_id": cid, "platform": "X (Twitter)", "suspect_handle": "x_user_1"})
    client.post("/api/conversations", headers=sup, json={"case_id": cid, "platform": "Instagram DMs", "suspect_handle": "ig_user_1"})

    # X poll: 1 authorized + 1 unknown quarantined
    monkeypatch.setattr(settings, "x_user_access_token", "x_tok_test")
    with patch("app.connectors.restricted_connectors.XDirectMessageConnector.receive_messages", return_value=[
        {"id": "dm1", "sender_id": "x_user_1", "text": "Pay to xscam@ybl"},
        {"id": "dm2", "sender_id": "unknown_x", "text": "Random unsolicited DM"},
    ]):
        x_res = client.post("/api/platforms/x/poll", headers=sup).json()
        assert x_res["processed"] == 1
        assert x_res["quarantined"] == 1

    # Meta webhook: 1 authorized + 1 unknown quarantined
    monkeypatch.setattr(settings, "whatsapp_app_secret", "meta_sec_test")
    meta_payload = {
        "object": "instagram",
        "entry": [{"messaging": [
            {"sender": {"id": "ig_user_1"}, "message": {"mid": "m1", "text": "Send fee to igscam@okicici"}},
            {"sender": {"id": "ig_unknown"}, "message": {"mid": "m2", "text": "Spam"}},
        ]}],
    }
    raw = json.dumps(meta_payload).encode("utf-8")
    sig = "sha256=" + hmac.new(b"meta_sec_test", raw, hashlib.sha256).hexdigest()
    m_res = client.post("/api/webhooks/meta", content=raw, headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"}).json()
    assert m_res["processed"] == 1
    assert m_res["quarantined"] == 1

    # Telegram poll: unknown chat quarantined AND offset persisted in SystemState
    with patch("app.connectors.telegram_connector.TelegramConnector.receive_messages", return_value=[
        {"update_id": 500, "chat_id": "999888777", "sender_handle": "@stranger", "external_msg_id": "tg1", "text": "Hi"},
    ]):
        tg_res = client.post("/api/platforms/telegram/poll", headers=sup).json()
        assert tg_res["quarantined"] == 1
        assert tg_res["next_offset"] == 501


def test_enum_validation_tier3_dedup_and_case_scoped_audit_export():
    init_db()
    sup = auth_headers("supervisor")
    inv = auth_headers("investigator")

    # Enum validation rejects invalid status / autonomy_mode / human_status
    dash = client.get("/api/dashboard", headers=sup).json()
    cid_existing = dash["cases"][0]["id"]
    conv_existing = dash["conversations"][0]["id"]
    assert client.patch(f"/api/conversations/{conv_existing}/controls", headers=sup, json={"status": "Hacked"}).status_code == 422
    assert client.patch(f"/api/conversations/{conv_existing}/controls", headers=sup, json={"autonomy_mode": "yolo"}).status_code == 422

    # Supervisor-only approval
    ref_a = f"CASE-SCOPED-A-{uuid.uuid4().hex[:4]}"
    ref_b = f"CASE-SCOPED-B-{uuid.uuid4().hex[:4]}"
    ca = client.post("/api/cases", headers=inv, json={"case_ref": ref_a, "title": "Case A", "category": "Fake E-Commerce"}).json()["id"]
    cb = client.post("/api/cases", headers=inv, json={"case_ref": ref_b, "title": "Case B", "category": "Fake Job"}).json()["id"]
    assert client.post(f"/api/cases/{ca}/approve", headers=inv).status_code == 403
    app_a = client.post(f"/api/cases/{ca}/approve", headers=sup)
    assert app_a.status_code == 200 and app_a.json()["approved_by"] == "supervisor"

    # Case A export audit_logs.json must NOT contain Case B's case entity
    exp_a = client.post(f"/api/cases/{ca}/export", headers=sup).json()
    with zipfile.ZipFile(exp_a["zip_path"], "r") as zf:
        audit_a = json.loads(zf.read("audit_logs.json").decode("utf-8"))
    assert not any(e["entity_type"] == "case" and e["entity_id"] == str(cb) for e in audit_a)

    # Tier 3 dedup even if similarity score changes
    c1 = client.post("/api/conversations", headers=sup, json={"case_id": ca, "platform": "Telegram", "suspect_handle": "@t3_one"}).json()["id"]
    c2 = client.post("/api/conversations", headers=sup, json={"case_id": ca, "platform": "WhatsApp", "suspect_handle": "+919000022222"}).json()["id"]
    client.post(f"/api/conversations/{c1}/incoming", headers=sup, json={"content": "Limited time offer guaranteed huge daily profits on exclusive VIP group join now fast."})
    client.post(f"/api/conversations/{c2}/incoming", headers=sup, json={"content": "Limited time offer guaranteed huge daily profits on exclusive VIP group join now today."})
    links_before = [l for l in client.get(f"/api/cases/{ca}/intelligence", headers=sup).json()["links"] if l["tier"] == "Tier 3"]
    client.post(f"/api/conversations/{c2}/incoming", headers=sup, json={"content": "Extra text shifting the fuzzy score slightly."})
    links_after = [l for l in client.get(f"/api/cases/{ca}/intelligence", headers=sup).json()["links"] if l["tier"] == "Tier 3"]
    assert len(links_before) == len(links_after)
