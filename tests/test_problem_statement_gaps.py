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


# ---------- Connector history, errors and extra files ----------
def test_platform_history_marks_unrecorded_messages(client):
    channel = str(uuid.uuid4().int)[:18]
    conv = new_conv(client, new_case(client), "Discord", channel)
    client.post(f"/api/conversations/{conv}/incoming", json={"content": "hello", "external_msg_id": "1"})
    found = {"ok": True, "messages": [{"external_msg_id": n, "sender": "s", "text": "t", "timestamp": ""} for n in ("1", "2")]}
    with patch.object(DiscordConnector, "fetch_history", return_value=found):
        r = client.get(f"/api/conversations/{conv}/platform-history").json()
    assert [m["recorded"] for m in r["messages"]] == [True, False] and r["not_recorded"] == 1
    tg = new_conv(client, new_case(client))
    assert "cannot read past messages" in client.get(f"/api/conversations/{tg}/platform-history").json()["reason"]


def test_poll_failure_is_shown_then_cleared(client):
    def broken(self, offset=None):
        self.last_error = "Discord returned HTTP 401"
        return []

    def status():
        return next(c for c in client.get("/api/dashboard").json()["connections"] if c["platform"] == "Discord")

    with patch.object(DiscordConnector, "receive_messages", broken):
        client.post("/api/platforms/discord/poll")
    assert status()["status"] == "Error" and status()["is_live"] is False and "401" in status()["last_error"]
    with patch.object(DiscordConnector, "receive_messages", return_value=[]):
        client.post("/api/platforms/discord/poll")
    assert status()["status"] != "Error"


def test_every_file_of_one_message_is_kept(client):
    chat = str(uuid.uuid4().int)[:11]
    conv = new_conv(client, new_case(client), handle=chat)
    upd = {"update_id": 9_200_000, "chat_id": chat, "sender_handle": "@s", "external_msg_id": "5", "text": "two files",
           "attachments": [{"ref": "a", "name": "a.jpg"}, {"ref": "b", "name": "b.jpg"}]}
    with patch.object(TelegramConnector, "receive_messages", return_value=[upd]), \
         patch.object(TelegramConnector, "handle_attachment", side_effect=[{"ok": True, "data": b"a"}, {"ok": True, "data": b"b"}]):
        client.post("/api/platforms/telegram/poll")
    msgs = client.get(f"/api/conversations/{conv}").json()["messages"]
    assert len({m["attachment_sha256"] for m in msgs if m["attachment_sha256"]}) == 2


def test_message_goes_to_the_active_conversation(client):
    chat = str(uuid.uuid4().int)[:11]
    old, new = new_conv(client, new_case(client), handle=chat), new_conv(client, new_case(client), handle=chat)
    client.patch(f"/api/conversations/{new}/controls", json={"status": "Completed"})
    upd = {"update_id": 9_300_000, "chat_id": chat, "sender_handle": "@s", "external_msg_id": "1", "text": "hi", "attachments": []}
    with patch.object(TelegramConnector, "receive_messages", return_value=[upd]):
        client.post("/api/platforms/telegram/poll")
    assert len(client.get(f"/api/conversations/{old}").json()["messages"]) >= 1
    assert client.get(f"/api/conversations/{new}").json()["messages"] == []


def test_pause_during_reply_generation_stops_the_reply(client):
    import app.main as main_mod
    conv = new_conv(client, new_case(client))

    def slow_plan(*args, **kwargs):
        client.patch(f"/api/conversations/{conv}/controls", json={"status": "Paused"})
        return "Which model is it?", "test"

    with patch.object(main_mod, "plan_next_reply", slow_plan):
        r = client.post(f"/api/conversations/{conv}/incoming", json={"content": "phone available"}).json()
    assert r["auto_sent"] is False and r["triggered_rule"] == "RULE_STOPPED_BEFORE_SENDING"


def test_rejected_indicator_unsettles_its_links(client):
    upi = f"u{uuid.uuid4().hex[:8]}@ybl"
    cid = new_case(client)
    a, b = new_conv(client, cid), new_conv(client, cid, "Discord")
    for c in (a, b):
        client.post(f"/api/conversations/{c}/incoming", json={"content": f"pay to {upi}"})
    intel = client.get(f"/api/cases/{cid}/intelligence").json()
    ind = next(i for i in intel["indicators"] if i["normalized_value"] == upi)
    client.patch(f"/api/indicators/{ind['id']}", json={"human_status": "Rejected"})
    link = next(l for l in client.get(f"/api/cases/{cid}/intelligence").json()["links"] if upi in l["shared_indicator"])
    assert link["human_status"] == "Needs Review"


def test_cross_case_link_is_visible_from_both_cases_once(client):
    upi = f"x{uuid.uuid4().hex[:8]}@ybl"
    cases = [new_case(client), new_case(client)]
    for cid in cases + cases:
        conv = new_conv(client, cid)
        client.post(f"/api/conversations/{conv}/incoming", json={"content": f"pay to {upi}"})
    for cid in cases:
        links = [l for l in client.get(f"/api/cases/{cid}/intelligence").json()["links"] if upi in l["shared_indicator"]]
        pairs = [frozenset((l["source_account"], l["target_account"])) for l in links]
        assert links and len(pairs) == len(set(pairs))


def test_one_accepted_item_does_not_verify_the_whole_profile(client):
    cid = new_case(client)
    conv = new_conv(client, cid)
    client.post(f"/api/conversations/{conv}/incoming", json={"content": "pay to q1w2@ybl"})
    intel = client.get(f"/api/cases/{cid}/intelligence").json()
    client.patch(f"/api/indicators/{intel['indicators'][0]['id']}", json={"human_status": "Accepted"})
    row = lambda: client.get(f"/api/cases/{cid}/consolidated").json()["records"][0]["Human Verification"]
    assert row() == "Pending"
    client.patch(f"/api/profiles/{intel['profiles'][0]['id']}/remarks", json={"verification_status": "Accepted"})
    assert row() == "Accepted"


def test_whatsapp_media_and_failed_delivery(client, monkeypatch):
    import hashlib
    import hmac
    from app.connectors.whatsapp_connector import WhatsAppConnector, is_meta_media_url
    monkeypatch.setattr(settings, "whatsapp_app_secret", "s")
    sender = "9" + str(uuid.uuid4().int)[:10]
    conv = new_conv(client, new_case(client), "WhatsApp", sender)

    def hook(value):
        raw = json.dumps({"entry": [{"changes": [{"value": value}]}]}).encode()
        sig = "sha256=" + hmac.new(b"s", raw, hashlib.sha256).hexdigest()
        return client.post("/api/webhooks/whatsapp", content=raw, headers={"X-Hub-Signature-256": sig}).json()

    with patch.object(WhatsAppConnector, "handle_attachment", return_value={"ok": True, "data": b"img"}):
        assert hook({"messages": [{"from": sender, "id": "w1", "type": "image", "image": {"id": "m1", "mime_type": "image/jpeg"}}]})["processed"] == 1
    msg = client.get(f"/api/conversations/{conv}").json()["messages"][0]
    assert msg["content"] == "[Attachment: image.jpeg]" and len(msg["attachment_sha256"]) == 64
    assert is_meta_media_url("https://lookaside.fbsbx.com/x") and not is_meta_media_url("https://evilfbsbx.com/x")

    from app.database import Message, SessionLocal
    ext = uuid.uuid4().hex
    with SessionLocal() as db:
        out = db.query(Message).filter(Message.conversation_id == conv, Message.direction == "outgoing").first()
        out.external_msg_id = ext
        db.commit()
    hook({"statuses": [{"id": ext, "status": "failed", "errors": [{"title": "Outside 24h window"}]}]})
    assert any(m["delivery_status"] == "failed" and "24h" in m["error_detail"] for m in client.get(f"/api/conversations/{conv}").json()["messages"])


def test_audit_chain_survives_parallel_writers(client):
    from concurrent.futures import ThreadPoolExecutor
    from app.database import SessionLocal
    from app.services.audit_service import append_audit_log, verify_audit_chain

    def write(n):
        with SessionLocal() as db:
            append_audit_log(db, "PARALLEL", "t", "x", str(n), {})
            return verify_audit_chain(db)

    with ThreadPoolExecutor(8) as pool:
        assert all(r["valid"] for r in pool.map(write, range(40)))


@pytest.mark.parametrize("text,kind,expected", [
    ("Actually my cousin handles payment, his name is Vikram Singh", "name_alias", {"Vikram Singh"}),
    ("My name is Rohan Mehta and my name is not fake", "name_alias", {"Rohan Mehta"}),
    ("We are in Pune office", "location", {"Pune"}),
    ("Dispatch from Navi Mumbai warehouse", "location", {"Navi Mumbai"}),
    ("office in Surat only", "location", {"Surat"}),
    ("No no, office is in Surat", "location", {"Surat"}),
    ("Reply from seller\nCooler is available", "location", set()),
    ("work from home job, start from tomorrow", "location", set()),
    ("we are from delhi", "location", {"Delhi"}),
    ("Our office is closed. The office opens at ten", "location", set()),
])
def test_names_and_places_in_everyday_phrasing(text, kind, expected):
    from app.agents.extraction_agent import extract_indicators
    assert {i.normalized_value for i in extract_indicators(text) if i.indicator_type == kind} == expected


# ---------- Behaviour found while testing the real model ----------
def test_refused_model_draft_is_replaced_and_recorded(client):
    import app.main as main_mod
    conv = new_conv(client, new_case(client))
    real = main_mod.plan_next_reply

    def plan(*args, **kwargs):
        return real(*args, **kwargs) if llm_client._disabled.get() else ("I will not send the OTP", "[LLM] declines")

    with patch.object(main_mod, "plan_next_reply", plan):
        r = client.post(f"/api/conversations/{conv}/incoming", json={"content": "send OTP"}).json()
    assert r["auto_sent"] is True and "RULE_NO_OTP_OR_PASSWORD" in r["reasoning"]
    decisions = [x["decision"] for x in client.get(f"/api/conversations/{conv}").json()["receipts"]]
    assert sorted(decisions) == ["allowed", "blocked"]


@pytest.mark.parametrize("text", ["I have paid you 2000 now", "I already paid", "Bhai paise bhej diye", "payment done"])
def test_false_payment_claims_are_blocked(text):
    assert policy_gate.evaluate_outgoing_message(text, True, False).triggered_rule == "RULE_NO_PAYMENT_EXECUTION"


def test_model_claims_must_be_in_the_message(local_llm):
    from app.agents import extraction_agent
    answer = json.dumps([
        {"type": "product_scheme", "value": "Rs 18000"}, {"type": "product_scheme", "value": "UPI demo99@okicici"},
        {"type": "name_alias", "value": "Invented Person"}, {"type": "name_alias", "value": "Vikram"},
        {"type": "product_scheme", "value": "gold scheme"},
    ])
    with patch.object(extraction_agent, "chat", return_value=answer):
        got = extraction_agent._extract_llm_claims("Vikram sells gold scheme for Rs 18000, UPI demo99@okicici")
    assert got == [("name_alias", "Vikram"), ("product_scheme", "gold scheme")]


@pytest.mark.parametrize("text,lang", [
    ("Why do you need so many details?", "English"), ("Bhai jaldi karo, payment karna hai", "Hinglish"),
    ("Phone illa, ippo laptop mattum dhaan irukku", "Tamil-English"), ("पैसे भेजो", "Hindi"),
])
def test_reply_language_follows_the_suspect(text, lang):
    assert lang in conversation_agent._reply_language(text)


def test_model_does_not_duplicate_places_and_names():
    from app.agents import extraction_agent
    claims = [("location", "Pune office"), ("name_alias", "Vikram"), ("location", "Surat")]
    with patch.object(extraction_agent, "_extract_llm_claims", return_value=claims):
        items = extraction_agent.extract_indicators("We are in Pune office, his name is Vikram Singh, not Surat")
    got = sorted(i.normalized_value for i in items if i.indicator_type in ("location", "name_alias"))
    assert got == ["Pune", "Surat", "Vikram Singh"]


def test_next_question_follows_open_gaps_and_contradictions():
    gap = conversation_agent.load_gap_map("")
    assert "UPI" in conversation_agent._next_question(gap, [])
    gap["payment_identifier"]["filled"] = True
    asked = [{"direction": "outgoing", "content": "Can I get your WhatsApp?"}]
    assert "website" in conversation_agent._next_question(gap, asked)
    gap["unresolved_contradictions"] = ["Location shifted from 'Pune' to 'Surat'"]
    assert "Pune" in conversation_agent._next_question(gap, asked)


@pytest.mark.parametrize("text", ["Send me the OTPs", "share your OTP's", "tell me your passwords"])
def test_plural_secrets_are_blocked(text):
    assert policy_gate.evaluate_outgoing_message(text, True, False).triggered_rule == "RULE_NO_OTP_OR_PASSWORD"


def test_tamil_english_message_gets_a_gloss():
    assert "Phone no, now laptop" in conversation_agent._tamil_gloss("Phone illa, ippo laptop mattum dhaan irukku")
    assert conversation_agent._tamil_gloss("Pay 2000 booking first") == ""


# ---------- Rule-based replies ----------
def rule_chat(messages, opener="Hi, is the phone still available?"):
    from app.agents.extraction_agent import extract_indicators
    gap, sent = conversation_agent.load_gap_map(""), [opener]
    for text in messages:
        items = [{"indicator_type": i.indicator_type, "normalized_value": i.normalized_value} for i in extract_indicators(text)]
        gap = conversation_agent.update_gap_map_from_indicators(gap, items, [])
        sent.append(conversation_agent._template_reply(text, gap, sent)[0])
    return sent[1:]


def test_rule_replies_react_to_the_message():
    with llm_client.llm_disabled():
        hi, pay, upi, cousin, pune, surat, otp = rule_chat([
            "hi", "Yes available, Rs 18000. Pay 2000 booking first", "UPI is demo99 at okicici",
            "My cousin handles payment, his name is Vikram Singh", "We are in Pune office", "No no, office is in Surat", "Send me your OTP",
        ])
    assert "UPI" not in hi and "price" in hi
    assert "2000" in pay and "UPI ID" in pay
    assert "got the UPI ID" in upi and "WhatsApp number" in upi  # selling "a phone" is not asking for a number
    assert "cousin" in cousin and "Pune" in pune
    assert "Pune" in surat and "Surat" in surat
    assert "not comfortable" in otp


def test_rule_replies_use_hinglish_never_repeat_and_pass_the_policy():
    with llm_client.llm_disabled():
        replies = rule_chat(["Bhai jaldi karo, payment karna hai"] + ["ok", "Pay now", "why so many questions?", "send money fast"] * 3)
        assert "karna hai" in replies[0]
        assert len(set(replies)) == len(replies)
        for reply in replies:
            assert policy_gate.evaluate_outgoing_message(reply, True, False).decision == "allowed", reply
