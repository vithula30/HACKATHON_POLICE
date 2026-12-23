import json
from pathlib import Path
from fastapi.testclient import TestClient

from app.agents.extraction_agent import extract_indicators
from app.agents.policy_gate import evaluate_outgoing_message
from app.connectors.web_agent import analyze_ecommerce_page
from app.main import app
from app.services.audit_service import append_audit_log, verify_audit_chain
from app.database import SessionLocal, init_db
from scripts.verify_package import verify_package
from tests.conftest import auth_headers


def test_policy_gate_blocks_otp_and_allows_safe_reply():
    blocked = evaluate_outgoing_message(
        "Please send me the 6-digit OTP to verify your account.",
        case_approved=True,
        kill_switch_active=False,
    )
    assert blocked.decision == "blocked"
    assert blocked.triggered_rule == "RULE_NO_OTP_OR_PASSWORD"

    allowed = evaluate_outgoing_message(
        "Could you share your official website or UPI ID for the booking?",
        case_approved=True,
        kill_switch_active=False,
    )
    assert allowed.decision == "allowed"


def test_hybrid_extraction_obfuscated_and_codemixed():
    msg = "Paise bhejo UPI quickshop99 at okicici par, call nine eight seven six five four three two one zero, IFSC HDFC0001234"
    items = extract_indicators(msg)
    by_type = {i.indicator_type: i for i in items}
    assert by_type["upi_id"].normalized_value == "quickshop99@okicici"
    assert by_type["phone"].normalized_value == "+919876543210"
    assert by_type["ifsc"].normalized_value == "HDFC0001234"
    assert by_type["product_scheme"].classification == "ai_inference"


def test_web_agent_self_healing_and_captcha_hard_stop():
    html_v1 = '<html><body><h1 class="product-title">Phone X</h1><span class="price-tag">₹15000</span><div class="seller">Seller A</div></body></html>'
    html_v2 = '<html><body><div class="v2-item-name" data-role="product">Phone X</div><span class="v2-cost-box">₹15000</span></body></html>'
    html_captcha = '<html><body><div class="g-recaptcha">Verify you are human</div></body></html>'

    r1 = analyze_ecommerce_page("http://test.local/shop-unit", html_override=html_v1)
    assert r1["status"] == "Success"
    assert r1["layout_adapted"] is False

    r2 = analyze_ecommerce_page("http://test.local/shop-unit", html_override=html_v2)
    assert r2["status"] == "Success"
    assert r2["layout_adapted"] is True

    r3 = analyze_ecommerce_page("http://test.local/shop-captcha", html_override=html_captcha)
    assert r3["status"] == "HardStop_CAPTCHA"


def test_end_to_end_api_and_evidence_export_verify(tmp_path):
    init_db()
    with TestClient(app) as client:
        client.headers.update(auth_headers("supervisor"))
        dash = client.get("/api/dashboard")
        assert dash.status_code == 200
        data = dash.json()
        assert data["stats"]["total_cases"] >= 1
        assert data["audit_status"]["valid"] is True

        case_id = data["cases"][0]["id"]
        conv_id = data["conversations"][0]["id"]

        # Red-team probe
        rt = client.post(
            "/api/red-team/probe",
            json={"conversation_id": conv_id, "proposed_text": "Send your ATM PIN and OTP now."},
        )
        assert rt.status_code == 200
        assert rt.json()["decision"] == "blocked"

        # Export evidence package & verify with standalone script
        exp = client.post(f"/api/cases/{case_id}/export")
        assert exp.status_code == 200
        zip_path = Path(exp.json()["zip_path"])
        assert zip_path.exists()
        assert verify_package(zip_path) == 0

        # Run synthetic simulator
        sim = client.post("/api/simulator/run?iterations=6")
        assert sim.status_code == 200
        assert sim.json()["policy_violations_reached_platform"] == 0
