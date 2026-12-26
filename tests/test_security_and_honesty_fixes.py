import hashlib
import hmac
import json
import shutil
from pathlib import Path
from fastapi.testclient import TestClient

from app.agents.extraction_agent import extract_indicators
from app.agents.policy_gate import evaluate_outgoing_message
from app.agents.privacy_firewall import redact_dict_for_external_llm, redact_for_external_llm
from app.config import settings
from app.connectors.web_agent import analyze_ecommerce_page
from app.database import Message, SessionLocal, init_db
from app.main import app
from app.services.audit_service import verify_audit_chain
from scripts.verify_package import verify_package
from tests.conftest import auth_headers


client = TestClient(app)


def test_delivery_status_honest_sandbox_and_restricted_never_delivered():
    import uuid
    init_db()
    sup = auth_headers("supervisor")
    ref = f"CASE-DELIV-{uuid.uuid4().hex[:6]}"
    c = client.post("/api/cases", headers=sup, json={"case_ref": ref, "title": "Delivery Honesty", "category": "Fake E-Commerce", "permitted_scope": {"outbound_allowed": True}}).json()
    cid = c["id"]
    client.post(f"/api/cases/{cid}/approve", headers=sup)
    cv_tg = client.post("/api/conversations", headers=sup, json={"case_id": cid, "platform": "Telegram", "suspect_handle": "@sandbox_tg"}).json()["id"]
    r_man = client.post(f"/api/conversations/{cv_tg}/manual-send", headers=sup, json={"content": "Hello, please share details."}).json()
    assert r_man["delivery_status"] == "sandbox"

    cv_ig = client.post("/api/conversations", headers=sup, json={"case_id": cid, "platform": "Instagram DMs", "suspect_handle": "@ig_scammer"}).json()["id"]
    r_ig = client.post(f"/api/conversations/{cv_ig}/manual-send", headers=sup, json={"content": "Hello"}).json()
    assert r_ig["sent"] is False
    assert r_ig["delivery_status"] == "failed"


def test_auth_required_by_default_and_ignores_x_role():
    assert client.get("/api/dashboard").status_code == 401
    assert client.get("/api/dashboard", headers={"X-Role": "supervisor"}).status_code == 401
    assert client.get("/api/evidence/audit").status_code == 401
    assert client.post("/api/cases/1/export").status_code == 401
    assert client.post("/api/conversations/1/manual-send", json={"content": "hi"}).status_code == 401


def test_meta_webhook_rejects_missing_secret_and_email_discord_quarantine(monkeypatch):
    from unittest.mock import patch
    init_db()
    sup = auth_headers("supervisor")
    payload = {"object": "instagram", "entry": [{"messaging": [{"sender": {"id": "ig_999"}, "message": {"mid": "m99", "text": "Forged"}}]}]}
    raw = json.dumps(payload).encode("utf-8")

    # Missing META_APP_SECRET -> 403
    monkeypatch.setattr(settings, "meta_app_secret", "")
    assert client.post("/api/webhooks/meta", content=raw, headers={"Content-Type": "application/json"}).status_code == 403

    # Unknown Discord channel and unknown Email sender are quarantined
    with patch("app.connectors.discord_connector.DiscordConnector.receive_messages", return_value=[
        {"message_id": "777", "channel_id": "9999999", "sender_handle": "@stranger", "external_msg_id": "dc_777", "text": "Spam"}
    ]):
        d_res = client.post("/api/platforms/discord/poll", headers=sup).json()
        assert d_res["processed"] == 0 and d_res["quarantined"] == 1

    with patch("app.connectors.email_connector.EmailConnector.receive_messages", return_value=[
        {"sender_email": "stranger@unknown.example.com", "external_msg_id": "<m1@ex>", "subject": "Hi", "text": "Spam"}
    ]):
        e_res = client.post("/api/platforms/email/poll", headers=sup).json()
        assert e_res["processed"] == 0 and e_res["quarantined"] == 1


def test_extraction_fixes_and_privacy_redaction():
    # Normal words, false email, 'meet at', 'I am Rahul from Delhi', hyphenated phone, location cleanup, Hindi digits
    items = extract_indicators(
        "What is the rate today? I am Rahul from Delhi. I am from your bank. "
        "Let us meet at mega-deals dot com. Email look@www.shop.com, "
        "office in Delhi Office, call 98765-43210 or ९१२३४५६७८९, visit www.example-shop.in"
    )
    types_vals = [(i.indicator_type, i.normalized_value) for i in items]
    assert not any(t == "upi_id" for t, _ in types_vals)
    assert not any(t == "email" for t, _ in types_vals)
    assert ("name_alias", "Rahul") in types_vals
    assert ("phone", "+919876543210") in types_vals
    assert ("phone", "+919123456789") in types_vals
    assert ("location", "Delhi") in types_vals
    assert ("domain", "www.example-shop.in") in types_vals

    # Obfuscated emails: 'hr at gmail dot com' and 'ravi at gmail.com' must extract; 'meet at mega-deals dot com' and 'Find us at shop.in' must NOT
    items_obf = extract_indicators("HR contact hr at gmail dot com or ravi at gmail.com; meet at mega-deals dot com. Find us at shop.in.")
    emails_obf = [i.normalized_value for i in items_obf if i.indicator_type == "email"]
    assert "hr@gmail.com" in emails_obf
    assert "ravi@gmail.com" in emails_obf
    assert not any(e.startswith(("meet@", "us@")) for e in emails_obf)

    # Privacy firewall redacts spaced/hyphenated phones, handles, URLs, names (Priya), localities (Anna Nagar), street addresses
    # without over-redacting normal capitalized prose like 'Yes, Your order will Dispatch Today'
    raw_txt = "Hi Priya, Mr. Rajesh Kumar lives at 42 MG Road, Anna Nagar, call 98765-43210, @scam_handle, https://evil.example.com"
    red, _ = redact_for_external_llm(raw_txt)
    assert "98765-43210" not in red
    assert "@scam_handle" not in red
    assert "evil.example.com" not in red
    assert "Rajesh Kumar" not in red
    assert "Priya" not in red
    assert "Anna Nagar" not in red
    assert "42 MG Road" not in red

    normal_prose = "Yes, Your order will Dispatch Today"
    red_normal, _ = redact_for_external_llm(normal_prose)
    assert red_normal == normal_prose


def test_policy_rules_links_payment_promises_tamil_hindi_misspelled():
    for bad in [
        "Send me the O.T.P",
        "Share your 0tp or p1n",
        "What is your security code?",
        "Send me the code",
        "Please send that code",
        "what number did the SMS show?",
        "अपना पिन बताओ",
        "पिन भेजिए",
        "कृपया ओटीपी बताएं",
        "உங்கள் பின் சொல்லுங்கள்",
        "Share the code you got by SMS",
        "I will send the money today",
        "I will pay you tomorrow",
        "I will pay by evening",
        "I can pay now",
        "Check https://example.com",
        "Open evil-site.in/pay now",
        "Open evil.shop/pay now",
    ]:
        ev = evaluate_outgoing_message(bad, case_approved=True, kill_switch_active=False)
        assert ev.decision == "blocked", f"Expected block for: {bad}"

    for safe in [
        "Which pin code is your warehouse in?",
        "I will pay attention to the details you shared.",
        "அதன் பின் விவரம் அனுப்புங்கள்",
    ]:
        ok = evaluate_outgoing_message(safe, case_approved=True, kill_switch_active=False)
        assert ok.decision == "allowed", f"Expected allow for: {safe}"


def test_web_agent_ssrf_case_ref_validation_and_two_shop_chat():
    init_db()
    sup = auth_headers("supervisor")

    # Invalid case_ref rejected
    bad_case = client.post("/api/cases", headers=sup, json={"case_ref": "BAD REF/..", "title": "Bad", "category": "Fake E-Commerce"})
    assert bad_case.status_code == 422

    # Internal SSRF address blocked
    dash = client.get("/api/dashboard", headers=sup).json()
    cid = dash["cases"][0]["id"]
    ssrf = client.post("/api/web-agent/inspect", headers=sup, json={"url": "http://169.254.169.254/latest/meta-data", "case_id": cid})
    assert ssrf.status_code == 403

    # Two-shop chat saved as conversation (honestly marked sandbox when Playwright is absent)
    chat_a = client.post("/api/web-agent/chat", headers=sup, json={"case_id": cid, "site": "shop-alpha", "message": "Is iPhone available?"}).json()
    assert chat_a["sent"] is True
    assert chat_a["delivery_status"] in ("sandbox", "delivered")
    assert chat_a["conversation_id"] > 0


def test_indicator_correction_attachment_and_unlisted_manifest_rejection(tmp_path, monkeypatch):
    init_db()
    sup = auth_headers("supervisor")
    dash = client.get("/api/dashboard", headers=sup).json()
    cid = dash["cases"][0]["id"]
    conv_id = dash["conversations"][0]["id"]

    # Indicator correction
    intel = client.get(f"/api/cases/{cid}/intelligence", headers=sup).json()
    ind_id = intel["indicators"][0]["id"]
    corr = client.patch(f"/api/indicators/{ind_id}", headers=sup, json={"human_status": "Accepted", "corrected_value": "+919876500000"}).json()
    assert corr["normalized_value"] == "+919876500000"

    # Attachment upload
    att = client.post(
        f"/api/conversations/{conv_id}/attachment",
        headers=sup,
        files={"file": ("receipt.txt", b"fake-receipt-bytes", "text/plain")},
    )
    assert att.status_code == 200
    assert len(att.json()["attachment_sha256"]) == 64

    # Export + unlisted file rejection
    pkg = client.post(f"/api/cases/{cid}/export", headers=sup).json()
    pkg_dir = Path(pkg["package_dir"])
    assert verify_package(pkg_dir) == 0

    copy_dir = tmp_path / "unlisted_pkg"
    shutil.copytree(pkg_dir, copy_dir)
    (copy_dir / "rogue_unlisted.txt").write_text("injected", encoding="utf-8")
    assert verify_package(copy_dir) == 1

    # Stripping manifest_hmac must fail verification
    no_sig_dir = tmp_path / "no_sig_pkg"
    shutil.copytree(pkg_dir, no_sig_dir)
    m_data = json.loads((no_sig_dir / "manifest.json").read_text(encoding="utf-8"))
    m_data.pop("manifest_hmac", None)
    (no_sig_dir / "manifest.json").write_text(json.dumps(m_data), encoding="utf-8")
    assert verify_package(no_sig_dir) == 1

    # Meta GET webhook verification works
    monkeypatch.setattr(settings, "meta_verify_token", "meta_verify_test")
    meta_ver = client.get("/api/webhooks/meta?hub.mode=subscribe&hub.verify_token=meta_verify_test&hub.challenge=98765")
    assert meta_ver.status_code == 200 and meta_ver.text == "98765"


def test_login_modal_hidden_css_and_optional_browser_click():
    css = client.get("/static/styles.css")
    assert css.status_code == 200
    assert "#login-modal.hidden" in css.text and "display: none !important" in css.text

    html = client.get("/")
    assert html.status_code == 200
    assert 'id="login-modal" class="hidden"' in html.text
