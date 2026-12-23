from pathlib import Path
from fastapi.testclient import TestClient

from app.agents.extraction_agent import extract_indicators, verify_base58check
from app.agents.privacy_firewall import redact_for_external_llm, unredact_from_llm
from app.config import settings
from app.connectors.web_agent import analyze_ecommerce_page
from app.main import app
from scripts.verify_package import verify_package
from tests.conftest import auth_headers


client = TestClient(app)


def test_privacy_firewall_redacts_ifsc_wallet_and_account():
    text = (
        "Send Rs 5000 to account 123456789012 IFSC HDFC0001234 or "
        "USDT TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE, call +919876543210."
    )
    redacted, mapping = redact_for_external_llm(text)
    assert "HDFC0001234" not in redacted
    assert "123456789012" not in redacted
    assert "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE" not in redacted
    assert "9876543210" not in redacted
    assert unredact_from_llm(redacted, mapping) == text


def test_crypto_base58check_and_extraction():
    # Valid Bitcoin Base58Check genesis-style address
    valid_btc = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    assert verify_base58check(valid_btc) is True
    items = extract_indicators(f"Pay BTC to {valid_btc}")
    assert any(i.indicator_type == "crypto_wallet" and i.validator_status == "btc_checksum_valid" for i in items)


def test_web_agent_captures_dom_snapshot_and_a11y_tree():
    html = "<html><body><h1>Test Store</h1><div class='price'>Rs 999</div><form aria-label='Enquiry'></form></body></html>"
    res = analyze_ecommerce_page("http://127.0.0.1:8000/test-sites/shop-alpha", html_override=html)
    assert res["status"] == "Success"
    assert res["snapshot_path"]
    assert Path(res["snapshot_path"]).exists()
    assert len(res["dom_sha256"]) == 64
    assert res["screenshot_status"] in ("captured_playwright", "unavailable_no_playwright")
    assert len(res["extracted"]["accessibility_tree_sample"]) >= 1


def test_rbac_auth_scope_boundary_and_bsa_certificate_export(monkeypatch):
    # Ensure test credentials are available via settings even if .env is absent in CI
    monkeypatch.setattr(settings, "auth_viewer_password", settings.auth_viewer_password or "test-viewer-pw")
    monkeypatch.setattr(settings, "auth_investigator_password", settings.auth_investigator_password or "test-inv-pw")
    monkeypatch.setattr(settings, "auth_supervisor_password", settings.auth_supervisor_password or "test-sup-pw")

    # 1. Login as viewer -> blocked on write
    login_v = client.post("/api/auth/login", json={"username": "viewer", "password": settings.auth_viewer_password})
    assert login_v.status_code == 200
    v_token = login_v.json()["access_token"]
    blocked = client.post(
        "/api/cases",
        headers={"Authorization": f"Bearer {v_token}"},
        json={"case_ref": "CASE-VIEWER-DENIED", "title": "Denied", "category": "Fake E-Commerce"},
    )
    assert blocked.status_code == 403

    # 2. Login as investigator -> create case; supervisor approves case
    login_i = client.post("/api/auth/login", json={"username": "investigator", "password": settings.auth_investigator_password})
    assert login_i.status_code == 200
    i_token = login_i.json()["access_token"]
    headers = {"Authorization": f"Bearer {i_token}"}
    sup_headers = auth_headers("supervisor")

    import uuid
    ref = f"CASE-SCOPE-{uuid.uuid4().hex[:6]}"
    c_res = client.post(
        "/api/cases",
        headers=headers,
        json={
            "case_ref": ref,
            "title": "Scope & BSA Cert Test",
            "category": "Fake E-Commerce",
            "permitted_scope": {"outbound_allowed": True, "allowed_accounts": ["@approved_only"]},
        },
    )
    assert c_res.status_code == 200
    case_id = c_res.json()["id"]
    # Investigator cannot approve case; supervisor must approve
    assert client.post(f"/api/cases/{case_id}/approve", headers=headers).status_code == 403
    assert client.post(f"/api/cases/{case_id}/approve", headers=sup_headers).status_code == 200

    # Create conversation for an out-of-scope handle -> should escalate via RULE_SCOPE_BOUNDARY
    cv_res = client.post(
        "/api/conversations",
        headers=headers,
        json={"case_id": case_id, "platform": "Telegram", "suspect_handle": "@outside_account"},
    )
    conv_id = cv_res.json()["id"]
    inc = client.post(
        f"/api/conversations/{conv_id}/incoming",
        headers=headers,
        json={"content": "Pay Rs 1000 to quickshop99@okicici"},
    ).json()
    assert inc["policy_decision"] == "escalated"
    assert inc["triggered_rule"] == "RULE_SCOPE_BOUNDARY"

    # 3. Export package includes Section 63 BSA certificate and passes verify_package.py
    pkg = client.post(f"/api/cases/{case_id}/export", headers=headers).json()
    assert "section_63_certificate.txt" in pkg["manifest"]["files"]
    assert verify_package(Path(pkg["zip_path"])) == 0
