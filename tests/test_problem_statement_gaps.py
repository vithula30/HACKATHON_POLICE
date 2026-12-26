import json
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.agents import conversation_agent, llm_client, policy_gate
from app.config import settings
from app.connectors.discord_connector import DiscordConnector
from app.connectors.telegram_connector import TelegramConnector
from app.connectors.web_engagement import classify_links, score_input
from app.main import app
from scripts.verify_package import verify_package
from tests.conftest import auth_headers

SUP = auth_headers("supervisor")


@pytest.fixture(scope="module")
def client():
    with TestClient(app, headers=SUP) as c:
        yield c


def new_case(client, scope=None, approve=True, **extra):
    body = {"case_ref": f"CASE-{uuid.uuid4().hex[:8]}", "title": "T", "category": "Fake E-Commerce", **extra}
    if scope is not None:
        body["permitted_scope"] = scope
    cid = client.post("/api/cases", json=body).json()["id"]
    if approve:
        client.post(f"/api/cases/{cid}/approve")
    return cid


def new_conv(client, cid, platform="Telegram", handle=None, **extra):
    handle = handle or str(uuid.uuid4().int)[:12]
    return client.post("/api/conversations", json={"case_id": cid, "platform": platform, "suspect_handle": handle, **extra}).json()["id"]


def test_starting_a_conversation_needs_outbound_scope(client):
    conv = new_conv(client, new_case(client, {"outbound_allowed": False}))
    r = client.post(f"/api/conversations/{conv}/manual-send", json={"content": "Hello, is this available?"}).json()
    assert r["triggered_rule"] == "RULE_OUTBOUND_INITIATION_NOT_APPROVED"
    client.post(f"/api/conversations/{conv}/incoming", json={"content": "Hi, are you interested?"})
    assert client.post(f"/api/conversations/{conv}/manual-send", json={"content": "Yes, tell me more."}).json()["sent"] is True


def test_scope_change_withdraws_approval(client):
    cid = new_case(client)
    r = client.patch(f"/api/cases/{cid}/scope", json={"allowed_accounts": ["@only_this"]}).json()
    assert r["approval_status"] == "Pending"
    conv = new_conv(client, cid)
    out = client.post(f"/api/conversations/{conv}/incoming", json={"content": "Pay to a1b@ybl"}).json()
    assert out["policy_decision"] == "escalated" and out["auto_sent"] is False


def test_profile_has_every_required_section(client):
    cid = new_case(client, known_identifiers={"entries": ["+919812345670"]})
    a, b = new_conv(client, cid), new_conv(client, cid, "Discord")
    client.post(f"/api/conversations/{a}/incoming", json={"content": "My name is Rohan Mehta. Order now, pay to prof77@ybl, call 98123 45670, office in Pune"})
    client.post(f"/api/conversations/{b}/incoming", json={"content": "Send booking amount to prof77@ybl"})
    intel = client.get(f"/api/cases/{cid}/intelligence").json()
    p = next(x for x in intel["profiles"] if x["conversation_id"] == a)
    assert p["identifiers"]["names"][0]["value"] == "Rohan Mehta"
    assert p["identifiers"]["financial"][0]["value"] == "prof77@ybl"
    assert p["identifiers"]["locations"] and p["matches"][0]["tier"] == "Tier 1"
    assert "website or link" in p["unresolved_questions"]
    assert len(p["evidence_refs"][0]["sha256"]) == 64
    assert any("+919812345670" in k["shared_indicator"] for k in p["known_matches"])
    assert "msg #" in p["ai_assessment"]
    assert client.patch(f"/api/profiles/{p['id']}/remarks", json={"verification_status": "Accepted"}).json()["verification_status"] == "Accepted"


def test_same_account_conflict_across_conversations(client):
    cid, handle = new_case(client), f"@{uuid.uuid4().hex[:10]}"
    a, b = new_conv(client, cid, "Telegram", handle), new_conv(client, cid, "X (Twitter)", handle)
    client.post(f"/api/conversations/{a}/incoming", json={"content": "My name is Rohan Mehta."})
    client.post(f"/api/conversations/{b}/incoming", json={"content": "My name is Vikram Singh."})
    profiles = client.get(f"/api/cases/{cid}/intelligence").json()["profiles"]
    assert any("Different name in another conversation" in c for p in profiles for c in p["contradictions"])


def test_telegram_photo_is_saved_and_exported(client):
    cid = new_case(client)
    conv = new_conv(client, cid, handle="555000111")
    upd = {"update_id": 9_000_001, "chat_id": "555000111", "sender_handle": "@s", "external_msg_id": "77", "text": "pay here",
           "attachments": [{"ref": "FILE1", "name": "../qr code.jpg"}]}
    with patch.object(TelegramConnector, "receive_messages", return_value=[upd]), \
         patch.object(TelegramConnector, "handle_attachment", return_value={"ok": True, "data": b"jpegbytes"}):
        assert client.post("/api/platforms/telegram/poll").json()["processed"] == 1
    msg = client.get(f"/api/conversations/{conv}").json()["messages"][0]
    assert len(msg["attachment_sha256"]) == 64 and ".." not in Path(msg["attachment_ref"]).name

    pkg = client.post(f"/api/cases/{cid}/export").json()
    names = set(pkg["manifest"]["files"])
    assert Path(msg["attachment_ref"]).name in names and "ai_actions.json" in names
    raw = json.loads((Path(pkg["package_dir"]) / "original_messages.json").read_text(encoding="utf-8"))
    assert raw[0]["attachment_sha256"] == msg["attachment_sha256"] and "delivery_status" in raw[0]
    assert verify_package(Path(pkg["zip_path"])) == 0


def test_telegram_parses_captions_and_files():
    api = {"ok": True, "result": [{"update_id": 1, "message": {"message_id": 5, "chat": {"id": 9}, "from": {"id": 9},
           "caption": "scan this", "photo": [{"file_id": "small"}, {"file_id": "big"}]}}]}
    with patch("app.connectors.telegram_connector.httpx.get") as get:
        get.return_value.json.return_value = api
        m = TelegramConnector("tok").receive_messages()[0]
    assert m["text"] == "scan this" and m["attachments"][0]["ref"] == "big"


def test_discord_only_downloads_from_its_cdn():
    with patch("app.connectors.discord_connector.httpx.get") as get:
        assert DiscordConnector("t", "1").handle_attachment("http://127.0.0.1/secret")["ok"] is False
        get.assert_not_called()


def test_unknown_contact_alert_disappears_once_added(client):
    chat = str(uuid.uuid4().int)[:11]
    upd = {"update_id": 9_100_000, "chat_id": chat, "sender_handle": "@new", "external_msg_id": "1", "text": "hello sir"}
    with patch.object(TelegramConnector, "receive_messages", return_value=[upd]):
        client.post("/api/platforms/telegram/poll")
    contacts = lambda: [a.get("handle") for a in client.get("/api/dashboard").json()["alerts"] if a["kind"] == "contact"]
    assert chat in contacts()
    new_conv(client, new_case(client), handle=chat)
    assert chat not in contacts()


def test_website_agent_ranks_message_box_over_search_and_name():
    def item(label, tag="input", button="Send", form=""):
        return {"label": label, "tag": tag, "button": button, "form": form, "has_button": True}
    assert score_input(item("Chat with seller")) > score_input(item("details Question", "textarea"))
    assert score_input(item("Search products", button="Search")) == 0
    assert score_input(item("buyer_name Your Name")) == 0
    pages = classify_links([{"text": "Contact seller", "href": "http://s/x"}, {"text": "All products", "href": "http://s/p"}])
    assert pages["contact"] == ["http://s/x"] and pages["product"] == ["http://s/p"]


def test_website_chat_refuses_unapproved_domain(client):
    r = client.post("/api/web-agent/chat", json={"case_id": new_case(client), "url": "http://not-approved.example/", "message": "hi"})
    assert r.status_code == 403


# ---------- LLM behaviour ----------
@pytest.fixture
def local_llm(monkeypatch):
    monkeypatch.setattr(settings, "local_llm_base_url", "http://127.0.0.1:1/v1")


GAPS = conversation_agent.load_gap_map("")


def test_planner_uses_llm_and_labels_it(local_llm):
    with patch.object(conversation_agent, "chat", return_value='{"reply": "Kaunsa model hai?", "reasoning": "asks model"}') as c:
        reply, why = conversation_agent.plan_next_reply("naya phone hai", "x", "y", GAPS, [])
    assert reply == "Kaunsa model hai?" and why.startswith("[LLM]")
    assert c.call_args[0][2] is True


@pytest.mark.parametrize("answer", ["not json", '{"reply": "Same?", "reasoning": ""}'])
def test_planner_falls_back_visibly(local_llm, answer):
    with patch.object(conversation_agent, "chat", return_value=answer):
        reply, why = conversation_agent.plan_next_reply("hi", "x", "y", GAPS, [{"direction": "outgoing", "content": "Same?"}])
    assert reply != "Same?" and why.startswith("[Template fallback, LLM failed")


def test_classifier_failure_holds_ai_but_not_investigator(local_llm):
    with patch.object(policy_gate, "chat", side_effect=TimeoutError):
        assert policy_gate.evaluate_outgoing_message("Which city?", True, False).triggered_rule == "RULE_LLM_CLASSIFIER_UNAVAILABLE"
        assert policy_gate.evaluate_outgoing_message("Which city?", True, False, human_authored=True).decision == "allowed"


def test_sensitive_case_never_uses_external_llm(monkeypatch):
    monkeypatch.setattr(settings, "llm_api_key", "k")
    monkeypatch.setattr(settings, "local_llm_base_url", "")
    assert llm_client.resolve_backend(use_local_model=True) is None
    assert llm_client.resolve_backend() == (settings.llm_base_url, False)


@pytest.mark.parametrize("text,expected", [
    ("Yes available, Rs 18000. Pay 2000 booking first", True),
    ("Send 500 advance to confirm", True),
    ("I will send you the photos tomorrow", False),
    ("First tell me which model you want", False),
])
def test_plain_english_advance_demand(text, expected):
    from app.agents.extraction_agent import extract_indicators
    assert any(i.normalized_value == "advance_fee_or_deposit_demand" for i in extract_indicators(text)) is expected
