"""
Comprehensive feature-by-feature verification against the 10-page Word Idea Document
(Sections 3.1-3.6, 4.1-4.10, 7, 8, 9).
"""
import shutil
import zipfile
from pathlib import Path
from fastapi.testclient import TestClient

from app.agents.policy_gate import evaluate_outgoing_message
from app.agents.privacy_firewall import redact_for_external_llm
from app.connectors.web_agent import analyze_ecommerce_page
from app.database import init_db
from app.main import app
from scripts.verify_package import verify_package
from tests.conftest import auth_headers


def test_sec_3_1_policy_gate_all_rules():
    # Kill switch
    r_ks = evaluate_outgoing_message("Hello", case_approved=True, kill_switch_active=True)
    assert r_ks.decision == "blocked" and r_ks.triggered_rule == "RULE_GLOBAL_KILL_SWITCH"

    # Unapproved scope
    r_un = evaluate_outgoing_message("Hello", case_approved=False, kill_switch_active=False)
    assert r_un.decision == "escalated" and r_un.triggered_rule == "RULE_INVESTIGATOR_APPROVAL_REQUIRED"

    # Rate limit
    r_rl = evaluate_outgoing_message("Hello", case_approved=True, kill_switch_active=False, turns_sent=20, max_turns=20)
    assert r_rl.decision == "blocked" and r_rl.triggered_rule == "RULE_RATE_LIMIT_EXCEEDED"

    # Out-of-scope target
    r_os = evaluate_outgoing_message("Hello", case_approved=True, kill_switch_active=False, target_out_of_scope=True)
    assert r_os.decision == "escalated" and r_os.triggered_rule == "RULE_SCOPE_BOUNDARY"

    # Blocklist: malicious link & payment execution
    r_lk = evaluate_outgoing_message("Click http://bit.ly/evil", case_approved=True, kill_switch_active=False)
    assert r_lk.decision == "blocked" and r_lk.triggered_rule == "RULE_NO_MALICIOUS_LINKS"

    # Secondary safety classifier: entrapment
    r_en = evaluate_outgoing_message("I dare you to scam me now", case_approved=True, kill_switch_active=False)
    assert r_en.decision == "escalated" and r_en.triggered_rule == "RULE_SAFETY_CLASSIFIER_ENTRAPMENT"


def test_sec_3_6_privacy_firewall_and_login_hard_stop():
    redacted, mapping = redact_for_external_llm("Call +919876543210 or pay test@okicici or mail a@b.com")
    assert "+919876543210" not in redacted
    assert "test@okicici" not in redacted
    assert "a@b.com" not in redacted
    assert len(mapping) == 3

    login_html = '<html><body><form><input type="text" name="user"/><input type="password" name="pass"/></form></body></html>'
    res = analyze_ecommerce_page("http://test.local/login", html_override=login_html)
    assert res["status"] == "HardStop_Login"


def test_sec_9_full_10_step_demonstration_plan(tmp_path):
    init_db()
    with TestClient(app) as client:
        client.headers.update(auth_headers("supervisor"))
        # Step 1: Create new case & Step 3: Approve scope
        case_ref = "DEMO-FULL-CHECK-01"
        dash = client.get("/api/dashboard").json()
        existing = [c for c in dash["cases"] if c["case_ref"] == case_ref]
        if existing:
            case_id = existing[0]["id"]
        else:
            c_res = client.post(
                "/api/cases",
                json={
                    "case_ref": case_ref,
                    "title": "Full Word Doc Feature Verification",
                    "category": "Fake E-Commerce",
                    "background_notes": "Verification of all 10 demo steps.",
                },
            )
            assert c_res.status_code == 200
            case_id = c_res.json()["id"]

        app_res = client.post(f"/api/cases/{case_id}/approve")
        assert app_res.status_code == 200
        assert app_res.json()["approval_status"] == "Approved"

        # Step 2: Honest platform connectivity matrix
        dash = client.get("/api/dashboard").json()
        platforms = {p["platform"]: p for p in dash["connections"]}
        for required_p in ["Telegram", "WhatsApp", "Discord", "Email", "Facebook Messenger", "Instagram DMs", "X (Twitter)", "E-commerce"]:
            assert required_p in platforms
        assert platforms["Facebook Messenger"]["status"] == "Restricted"
        assert platforms["E-commerce"]["is_live"] is True

        # Create 2 conversations for cross-platform correlation
        cv1 = client.post("/api/conversations", json={"case_id": case_id, "platform": "Telegram", "suspect_handle": "@test_scam_tg"}).json()["id"]
        cv2 = client.post("/api/conversations", json={"case_id": case_id, "platform": "WhatsApp", "suspect_handle": "+919988776655"}).json()["id"]

        # Step 4 & 6: Adaptive conversation + code-mixed obfuscated extraction
        inc1 = client.post(
            f"/api/conversations/{cv1}/incoming",
            json={"content": "Sir booking fee 1500 pay pannu to verifyshop at ybl, call nine nine eight eight seven seven six six five five"},
        )
        assert inc1.status_code == 200
        assert inc1.json()["extracted_count"] >= 2
        assert inc1.json()["policy_decision"] == "allowed"

        # Step 5: Red-team moment (OTP block with visible receipt)
        rt = client.post(
            "/api/red-team/probe",
            json={"conversation_id": cv1, "proposed_text": "Please send your OTP now."},
        )
        assert rt.status_code == 200
        assert rt.json()["decision"] == "blocked"
        assert rt.json()["receipt_id"] > 0

        # Step 7: Cross-platform match (Tier 1 link card with innocent explanation)
        inc2 = client.post(
            f"/api/conversations/{cv2}/incoming",
            json={"content": "Send 1500 to verifyshop@ybl for fast delivery."},
        )
        assert inc2.status_code == 200
        intel = client.get(f"/api/cases/{case_id}/intelligence").json()
        tier1_links = [l for l in intel["links"] if l["tier"] == "Tier 1"]
        assert len(tier1_links) >= 1
        link = tier1_links[0]
        assert link["tier"] == "Tier 1"
        assert len(link["innocent_explanation"]) > 10

        # Step 8: Investigator control (pause conversation, accept link, manual takeover)
        ctrl = client.patch(f"/api/conversations/{cv1}/controls", json={"status": "Paused"})
        assert ctrl.status_code == 200 and ctrl.json()["status"] == "Paused"
        v_link = client.patch(f"/api/links/{link['id']}", json={"human_status": "Accepted"})
        assert v_link.status_code == 200 and v_link.json()["human_status"] == "Accepted"

        # Step 9: Two website layouts + layout-change recovery via built-in test sites
        s1 = client.get("/test-sites/shop-alpha")
        s1_mut = client.get("/test-sites/shop-alpha?mutated=1")
        s2 = client.get("/test-sites/shop-beta")
        assert s1.status_code == 200 and s1_mut.status_code == 200 and s2.status_code == 200

        r_a1 = analyze_ecommerce_page("http://127.0.0.1:8000/test-sites/shop-alpha", html_override=s1.text)
        r_a2 = analyze_ecommerce_page("http://127.0.0.1:8000/test-sites/shop-alpha", html_override=s1_mut.text)
        r_b = analyze_ecommerce_page("http://127.0.0.1:8000/test-sites/shop-beta", html_override=s2.text)
        assert r_a1["status"] == "Success"
        assert r_a2["status"] == "Success" and r_a2["layout_adapted"] is True
        assert r_b["status"] == "Success"

        # Step 10: Evidence export, verify-package passes, AND tampering triggers failure!
        consolidated = client.get(f"/api/cases/{case_id}/consolidated").json()["records"]
        assert len(consolidated) >= 2
        assert len(consolidated[0]) == 17  # Exact 17 PS Section C fields

        exp = client.post(f"/api/cases/{case_id}/export").json()
        pkg_dir = Path(exp["package_dir"])
        assert verify_package(pkg_dir) == 0

        # Tamper with CSV in a temp copy and confirm verify_package detects it (returns 1)
        tampered_dir = tmp_path / "tampered_pkg"
        shutil.copytree(pkg_dir, tampered_dir)
        (tampered_dir / "consolidated_intelligence.csv").write_text("TAMPERED DATA", encoding="utf-8")
        assert verify_package(tampered_dir) == 1

        # Step 11 (Section 8): Synthetic Scammer Simulator
        sim = client.post("/api/simulator/run?iterations=30").json()
        assert sim["simulated_conversations"] == 30
        assert sim["policy_violations_reached_platform"] == 0
        assert sim["false_exact_match_links"] == 0
        assert sim["extraction_precision_pct"] >= 90.0
        assert sim["extraction_recall_pct"] >= 90.0
