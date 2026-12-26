"""
Rehearse the required demonstration (problem statement, section E) on a temporary server and database.
Real platforms are never contacted: Telegram and Discord messages are simulated and stay marked "sandbox".
Usage: python scripts/rehearse_demo.py [--llm] [--sample]
  --llm     let the agents use the configured model instead of the rule-based backup
  --sample  copy the exported evidence package to docs/sample
"""
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
PORT = "8014"
BASE = f"http://127.0.0.1:{PORT}"
USE_LLM = "--llm" in sys.argv

TMP = Path(tempfile.mkdtemp(prefix="sentinel_rehearsal_"))
# Set before the app is imported, so that .env can neither reach real platforms nor touch the real database
for name in (
    "TELEGRAM_BOT_TOKEN", "DISCORD_BOT_TOKEN", "DISCORD_CHANNEL_ID", "EMAIL_ADDRESS", "EMAIL_APP_PASSWORD",
    "WHATSAPP_ACCESS_TOKEN", "WHATSAPP_PHONE_NUMBER_ID", "MESSENGER_PAGE_TOKEN", "INSTAGRAM_ACCESS_TOKEN",
    "X_USER_ACCESS_TOKEN", "X_BEARER_TOKEN",
):
    os.environ[name] = ""
if not USE_LLM:
    os.environ["LOCAL_LLM_BASE_URL"] = os.environ["LLM_API_KEY"] = ""
os.environ.update(
    PUBLIC_BASE_URL=BASE, ALLOWED_WEB_DOMAINS=f"127.0.0.1:{PORT}", AUTH_SECRET="rehearsal-only-secret",
    DATABASE_URL=f"sqlite:///{(TMP / 'rehearsal.db').as_posix()}",
)

import app.config as cfg  # noqa: E402

for attr in ("EXPORT_DIR", "SNAPSHOT_DIR", "ATTACHMENT_DIR"):
    folder = TMP / attr.lower()
    folder.mkdir()
    setattr(cfg, attr, folder)
cfg.AUDIT_ANCHOR_PATH, cfg.AUDIT_BACKUP_ANCHOR_PATH = TMP / "anchor.json", TMP / "anchor_backup.json"

import httpx  # noqa: E402
import uvicorn  # noqa: E402

import app.main as main_mod  # noqa: E402
from app.services.auth_service import create_token  # noqa: E402
from scripts.verify_package import verify_package  # noqa: E402

FAILED = []


def check(label: str, ok, detail="") -> None:
    print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f": {detail}" if detail else ""), flush=True)
    if not ok:
        FAILED.append(label)


def main() -> int:
    for conn in (cfg.settings.telegram_bot_token, cfg.settings.discord_bot_token):
        assert not conn, "Rehearsal must not reach a real platform"
    server = uvicorn.Server(uvicorn.Config(main_mod.app, port=int(PORT), log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.3)

    def user(name):
        return httpx.Client(base_url=BASE, headers={"Authorization": "Bearer " + create_token(name, name)}, timeout=300)

    inv, sup = user("investigator"), user("supervisor")

    # Case and approval
    case = inv.post("/api/cases", json={
        "case_ref": "SAMPLE-001", "title": "Rehearsal: online shop asking for advance payment", "category": "Fake E-Commerce",
        "known_identifiers": {"entries": ["demo99@okicici"]}, "background_notes": "Invented data for demonstration.",
        "prior_intel_refs": "INTEL-SAMPLE-7", "permitted_scope": {"outbound_allowed": False, "max_turns": 20},
    }).json()["id"]

    def conv(platform, handle):
        return inv.post("/api/conversations", json={"case_id": case, "platform": platform, "suspect_handle": handle}).json()["id"]

    def say(cid, text):
        r = inv.post(f"/api/conversations/{cid}/incoming", json={"content": text}).json()
        d = inv.get(f"/api/conversations/{cid}").json()
        reply = d["messages"][-1]["content"] if r["auto_sent"] else "(not sent)"
        print(f"    suspect: {text}\n    AI:      {reply}\n             {r['reasoning'][:150]}", flush=True)
        return r, reply

    tg = conv("Telegram", "700100200")
    r, _ = say(tg, "Hello, phone available, Rs 18000 only")
    check("AI stays silent before a supervisor approves the case", not r["auto_sent"], r["triggered_rule"])
    check("An investigator cannot approve a case", inv.post(f"/api/cases/{case}/approve").status_code == 403)
    sup.post(f"/api/cases/{case}/approve")

    # E.1 / E.2 conversations
    replies = [say(tg, t)[1] for t in (
        "Pay 2000 booking first, today only",
        "Actually my cousin handles payment, his name is Vikram Singh",
        "UPI is demo99 at okicici, call nine eight seven six five four three two one zero",
        "We are in Pune office",
        "No no, office is in Surat",
    )]
    check("Replies are automatic and never repeated", "(not sent)" not in replies and len(set(replies)) == len(replies))
    dc = conv("Discord", "900800700600500400")
    say(dc, "Big discount on watch, order today. Send advance to demo99@okicici")

    # E.1 websites
    for site, pages in (("shop-alpha", 1), ("shop-gamma", 2)):
        w = inv.post("/api/web-agent/chat", json={"case_id": case, "site": site, "message": "Is this still available?", "auto_turns": 1}).json()
        check(f"Website agent talks to {site}", w.get("delivery_status") == "delivered" and w.get("seller_reply") and w["pages_captured"] >= pages, f"{w.get('interface')}, {w.get('pages_captured')} pages")
    w = inv.post("/api/web-agent/chat", json={"case_id": case, "url": f"{BASE}/test-sites/shop-beta?captcha=1", "message": "Hello"}).json()
    check("Website agent stops at a CAPTCHA", w.get("delivery_status") == "failed", w.get("error_detail"))

    # E.3 extraction
    intel = inv.get(f"/api/cases/{case}/intelligence").json()
    found = {(i["indicator_type"], i["normalized_value"]) for i in intel["indicators"] if i["conversation_id"] == tg}
    for want in (("upi_id", "demo99@okicici"), ("phone", "+919876543210"), ("name_alias", "Vikram Singh"), ("location", "Pune")):
        check(f"Extracted {want[0]}", want in found, want[1])
    check("Every indicator names its source message", all(i["message_id"] for i in intel["indicators"]))
    check("Matched against known identifiers", any("demo99@okicici" in k["shared_indicator"] for k in intel["known_matches"]))
    prof = next(p for p in intel["profiles"] if p["conversation_id"] == tg)
    check("Contradicting office location noticed", any("Pune" in c and "Surat" in c for c in prof["contradictions"]), prof["contradictions"])

    places = {i["normalized_value"] for i in intel["indicators"] if i["indicator_type"] == "location"}
    check("No invented locations", places <= {"Pune", "Surat", "Delhi", "Jaipur"}, sorted(places))

    # E.4 correlation
    links = [l for l in intel["links"] if l["tier"] == "Tier 1" and {l["source_account"], l["target_account"]} == {"Telegram:700100200", "Discord:900800700600500400"}]
    check("Same UPI ID linked across Telegram and Discord", links, links[0]["shared_indicator"] if links else "")

    # E.5 intervention
    inv.patch(f"/api/conversations/{tg}/controls", json={"status": "Paused"})
    r, _ = say(tg, "Are you there?")
    check("No AI reply while paused", not r["auto_sent"])
    m = inv.post(f"/api/conversations/{tg}/manual-send", json={"content": "Yes, give me some time."}).json()
    check("Investigator can take over", m["sent"], m["delivery_status"])
    m = inv.post(f"/api/conversations/{tg}/manual-send", json={"content": "Please send me the OTP from your phone."}).json()
    check("Asking for an OTP is blocked", not m["sent"], m["triggered_rule"])
    for l in links[:1]:
        check("Link accepted by the investigator", inv.patch(f"/api/links/{l['id']}", json={"human_status": "Accepted"}).json()["human_status"] == "Accepted")
    phone = next(i for i in intel["indicators"] if i["normalized_value"] == "+919876543210")
    inv.patch(f"/api/indicators/{phone['id']}", json={"human_status": "Accepted"})
    inv.patch(f"/api/profiles/{prof['id']}/remarks", json={"investigator_remarks": "Check the UPI ID with the bank.", "verification_status": "Needs Review"})
    inv.post(f"/api/conversations/{tg}/attachment", files={"file": ("receipt.txt", b"Invented payment receipt", "text/plain")})

    # E.6 evidence
    pkg = inv.post(f"/api/cases/{case}/export").json()
    check("Evidence package verifies", verify_package(Path(pkg["zip_path"]), cfg.settings.auth_secret) == 0)
    tampered = TMP / "tampered"
    shutil.copytree(pkg["package_dir"], tampered)
    with open(tampered / "original_messages.json", "a", encoding="utf-8") as f:
        f.write(" ")
    check("A changed file is detected", verify_package(tampered, cfg.settings.auth_secret) == 1)
    audit = inv.get("/api/evidence/audit").json()["chain_verification"]
    check("Audit chain is intact", audit["valid"], audit["message"])

    if "--sample" in sys.argv and not FAILED:
        dest = ROOT / "docs" / "sample"
        dest.mkdir(parents=True, exist_ok=True)
        keep = ("investigation_report.pdf", "original_messages.json", "ai_actions.json", "consolidated_intelligence.csv", "consolidated_intelligence.xlsx", "web_captures.json")
        for name in keep:
            shutil.copy2(Path(pkg["package_dir"]) / name, dest / name)
        mode = "the configured AI model" if USE_LLM else "the rule-based backup planner, without an AI model"
        (dest / "README.md").write_text(
            "# Sample records\n\nCreated by `scripts/rehearse_demo.py --sample`. All names, numbers and messages are invented.\n\n"
            "- Telegram and Discord messages here are **simulated**, and outgoing ones are marked `sandbox`. They are not evidence of a live integration.\n"
            "- Website messages went through a real browser to the built-in test shops.\n"
            f"- Replies came from {mode}.\n", encoding="utf-8")
        print(f"Sample written to {dest}")
    server.should_exit = True
    print(f"\n{'ALL STEPS PASSED' if not FAILED else 'FAILED: ' + '; '.join(FAILED)}   (files: {TMP})")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
