"""
Expanded test suite covering edge cases, security hardening, cross-case correlation,
webhook deduplication, audit chain tampering, and all 11 bug fixes.
"""
from pathlib import Path
from fastapi.testclient import TestClient

from app.agents.conversation_agent import DEFAULT_GAP_MAP, plan_next_reply, update_gap_map_from_indicators
from app.agents.extraction_agent import extract_indicators
from app.config import settings
from app.database import AuditLog, SessionLocal, init_db
from app.main import app
from app.services.audit_service import append_audit_log, verify_audit_chain
from app.services.evidence_service import build_consolidated_records, export_case_package
from tests.conftest import auth_headers


def test_extraction_crypto_bank_obfuscated_email_and_claims():
    # EVM, BTC, TRC20, obfuscated email, spaced phone, bank + IFSC, name + location claims
    msg = (
        "My name is Ramesh, office in Hyderabad. "
        "Email support [at] megadeals [dot] com or call 9 8 7 6 5 4 3 2 1 0. "
        "Bank account 998877665544 IFSC SBIN0004321. "
        "Crypto: 0x742d35Cc6634C0532925a3b844Bc454e4438f44e and bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    )
    items = extract_indicators(msg)
    by_type = {}
    for i in items:
        by_type.setdefault(i.indicator_type, []).append(i)

    assert by_type["email"][0].normalized_value == "support@megadeals.com"
    assert by_type["phone"][0].normalized_value == "+919876543210"
    assert by_type["bank_account"][0].normalized_value == "998877665544"
    assert by_type["ifsc"][0].normalized_value == "SBIN0004321"
    assert len(by_type["crypto_wallet"]) == 2
    assert by_type["name_alias"][0].classification == "unverified_claim"
    assert by_type["location"][0].classification == "unverified_claim"


def test_conversation_planner_no_repeat_payment_and_location_contradiction():
    gap_map = {k: (dict(v) if isinstance(v, dict) else list(v)) for k, v in DEFAULT_GAP_MAP.items()}
    history = []

    # Turn 1: suspect says pay without giving UPI
    r1, _ = plan_next_reply("Please pay fast!", "Fake E-Commerce", "Get UPI", gap_map, history)
    assert "upi" in r1.lower() or "payment" in r1.lower()
    history.append({"direction": "incoming", "content": "Please pay fast!"})
    history.append({"direction": "outgoing", "content": r1})

    # Turn 2: suspect says pay again without UPI -> planner must NOT repeat payment question
    r2, _ = plan_next_reply("Pay now sir!", "Fake E-Commerce", "Get UPI", gap_map, history)
    assert r2 != r1

    # Location shift contradiction
    gap_map = update_gap_map_from_indicators(gap_map, [{"indicator_type": "location", "normalized_value": "Mumbai"}], [])
    gap_map = update_gap_map_from_indicators(gap_map, [{"indicator_type": "location", "normalized_value": "Surat"}], [])
    assert len(gap_map["unresolved_contradictions"]) == 1
    r3, reason3 = plan_next_reply("Dispatching today", "Fake E-Commerce", "Get clues", gap_map, history)
    assert "Contradiction" in reason3 or "contradiction" in reason3.lower()


def test_path_traversal_blocked_and_special_chars_pdf_export():
    init_db()
    with TestClient(app) as client:
        client.headers.update(auth_headers("supervisor"))
        # Path traversal attempt must return 404
        res_pt = client.get("/api/exports/..%2F.env")
        assert res_pt.status_code == 404

        # Case with &, <, > in title must export PDF cleanly without ReportLab XML error
        c = client.post(
            "/api/cases",
            json={
                "case_ref": "CASE-XML-SAFE-01",
                "title": "A & B <Discount> Electronics",
                "category": "Fake E-Commerce",
            },
        )
        if c.status_code == 200:
            cid = c.json()["id"]
        else:
            cid = [x for x in client.get("/api/dashboard").json()["cases"] if x["case_ref"] == "CASE-XML-SAFE-01"][0]["id"]

        client.post(f"/api/cases/{cid}/approve")
        exp = client.post(f"/api/cases/{cid}/export")
        assert exp.status_code == 200
        assert Path(exp.json()["pdf_path"]).exists()


def test_cross_case_correlation_newer_to_older_and_associated_accounts():
    init_db()
    with TestClient(app) as client:
        client.headers.update(auth_headers("supervisor"))
        # Create Case A and Case B sharing the exact same UPI ID
        c_a = client.post("/api/cases", json={"case_ref": "CASE-X-A", "title": "Cross Case A", "category": "Fake E-Commerce"})
        cid_a = c_a.json()["id"] if c_a.status_code == 200 else [x["id"] for x in client.get("/api/dashboard").json()["cases"] if x["case_ref"] == "CASE-X-A"][0]
        client.post(f"/api/cases/{cid_a}/approve")

        c_b = client.post("/api/cases", json={"case_ref": "CASE-X-B", "title": "Cross Case B", "category": "Fake Job"})
        cid_b = c_b.json()["id"] if c_b.status_code == 200 else [x["id"] for x in client.get("/api/dashboard").json()["cases"] if x["case_ref"] == "CASE-X-B"][0]
        client.post(f"/api/cases/{cid_b}/approve")

        cv_a = client.post("/api/conversations", json={"case_id": cid_a, "platform": "Telegram", "suspect_handle": "@ring_alpha"}).json()["id"]
        cv_b = client.post("/api/conversations", json={"case_id": cid_b, "platform": "WhatsApp", "suspect_handle": "+919000011111"}).json()["id"]

        client.post(f"/api/conversations/{cv_a}/incoming", json={"content": "Pay to sharedring@okaxis"})
        client.post(f"/api/conversations/{cv_b}/incoming", json={"content": "Send fee to sharedring@okaxis"})

        # Newer case B must correlate back to older case A
        intel_b = client.get(f"/api/cases/{cid_b}/intelligence").json()
        assert any("sharedring@okaxis" in l["shared_indicator"] for l in intel_b["links"])

        # Associated Accounts in consolidated records must show the OTHER account
        rec_b = client.get(f"/api/cases/{cid_b}/consolidated").json()["records"][0]
        assert "@ring_alpha" in rec_b["Associated Accounts"]


def test_whatsapp_webhook_dedup_suggest_only_and_kill_switch(monkeypatch):
    import hashlib
    import hmac
    import json as _json
    monkeypatch.setattr(settings, "whatsapp_verify_token", "sentinel_verify_token")
    monkeypatch.setattr(settings, "whatsapp_app_secret", "test_wa_secret")
    init_db()
    with TestClient(app) as client:
        client.headers.update(auth_headers("supervisor"))
        # Verify WhatsApp webhook challenge
        ver = client.get("/api/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=sentinel_verify_token&hub.challenge=12345")
        assert ver.status_code == 200 and ver.text == "12345"

        # Register authorized WhatsApp conversation for 919999988888
        dash = client.get("/api/dashboard").json()
        cid = dash["cases"][0]["id"]
        client.post("/api/conversations", json={"case_id": cid, "platform": "WhatsApp", "suspect_handle": "919999988888"})

        # Send signed duplicate WhatsApp webhook twice -> second must process 0
        import uuid
        unique_wamid = f"wamid.test_{uuid.uuid4().hex[:10]}"
        payload = {
            "entry": [{
                "changes": [{
                    "value": {
                        "messages": [{
                            "id": unique_wamid,
                            "from": "919999988888",
                            "text": {"body": "Pay Rs 999 to webhooktest@ybl"},
                        }]
                    }
                }]
            }]
        }
        raw = _json.dumps(payload).encode("utf-8")
        sig = "sha256=" + hmac.new(b"test_wa_secret", raw, hashlib.sha256).hexdigest()
        w1 = client.post("/api/webhooks/whatsapp", content=raw, headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"}).json()
        w2 = client.post("/api/webhooks/whatsapp", content=raw, headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"}).json()
        assert w1["processed"] == 1
        assert w2["processed"] == 0

        # Test suggest-only mode + manual send policy gate + kill switch
        dash = client.get("/api/dashboard").json()
        cid = dash["cases"][0]["id"]
        cv_s = client.post("/api/conversations", json={"case_id": cid, "platform": "Telegram", "suspect_handle": "@suggest_only_user", "autonomy_mode": "suggest-only"}).json()["id"]

        inc = client.post(f"/api/conversations/{cv_s}/incoming", json={"content": "Hello, interested?"}).json()
        assert inc["auto_sent"] is False

        # Manual send of OTP must be blocked by Policy Gate
        m_blk = client.post(f"/api/conversations/{cv_s}/manual-send", json={"content": "Tell me your OTP"}).json()
        assert m_blk["sent"] is False and m_blk["triggered_rule"] == "RULE_NO_OTP_OR_PASSWORD"

        # Global kill switch blocks even safe manual send, then disabling restores it
        client.post("/api/kill-switch?active=true")
        m_ks = client.post(f"/api/conversations/{cv_s}/manual-send", json={"content": "Hello, which city are you in?"}).json()
        assert m_ks["sent"] is False and m_ks["triggered_rule"] == "RULE_GLOBAL_KILL_SWITCH"
        client.post("/api/kill-switch?active=false")
        m_ok = client.post(f"/api/conversations/{cv_s}/manual-send", json={"content": "Hello, which city are you in?"}).json()
        assert m_ok["sent"] is True


def test_audit_chain_detects_database_tampering():
    db = SessionLocal()
    try:
        init_db()
        entry = append_audit_log(db, "TEST_EVENT", "tester", "case", "999", {"k": "v"})
        assert verify_audit_chain(db)["valid"] is True

        # Tamper with payload_json directly, verify detection, then restore so DB stays clean
        orig_payload = entry.payload_json
        entry.payload_json = '{"k": "tampered"}'
        db.commit()
        res = verify_audit_chain(db)
        assert res["valid"] is False
        assert res["broken_at_seq"] == entry.seq

        entry.payload_json = orig_payload
        db.commit()
        assert verify_audit_chain(db)["valid"] is True
    finally:
        db.close()
