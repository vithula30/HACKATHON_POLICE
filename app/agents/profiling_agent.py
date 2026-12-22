import json
import re
from typing import List
from sqlalchemy.orm import Session

from app.agents.conversation_agent import load_gap_map
from app.config import load_yaml_config
from app.database import Conversation, ExtractedIndicator, Message, SuspectProfile


MO_RULES = [
    (item["label"], re.compile(item["pattern"], re.I))
    for item in load_yaml_config("agents.yaml").get("profiling_mo_rules", [])
]


def update_suspect_profile(db: Session, conversation_id: int) -> SuspectProfile:
    conv = db.query(Conversation).filter(Conversation.id == conversation_id).first()
    if not conv:
        raise ValueError("Conversation not found")

    incoming_msgs = (
        db.query(Message)
        .filter(Message.conversation_id == conversation_id, Message.direction == "incoming")
        .order_by(Message.id.asc())
        .all()
    )
    indicators = (
        db.query(ExtractedIndicator)
        .filter(ExtractedIndicator.conversation_id == conversation_id)
        .all()
    )

    combined_text = " ".join(m.content for m in incoming_msgs)
    fraud_cat = "Unclassified Financial Fraud"
    for label, pattern in MO_RULES:
        if pattern.search(combined_text):
            fraud_cat = label
            break

    findings: List[str] = []
    if any(i.indicator_type in ("upi_id", "bank_account", "crypto_wallet") for i in indicators):
        findings.append("Solicited direct digital payment identifier during engagement.")
    if any("deobfuscated" in i.validator_status for i in indicators):
        findings.append("Used obfuscated contact/payment formatting (word-digits or spaced characters).")
    if re.search(r"\b(urgent|hurry|limited|jaldi|immediately|today only)\b", combined_text, re.I):
        findings.append("Applied artificial urgency / time-pressure cues.")
    if not findings:
        findings.append("Standard conversational engagement; awaiting additional behavioural cues.")

    gap_map = load_gap_map(conv.gap_map_json)
    contradictions = gap_map.get("unresolved_contradictions", [])

    # Also check multiple distinct locations or names
    names = {i.normalized_value for i in indicators if i.indicator_type == "name_alias"}
    if len(names) > 1:
        contradictions.append(f"Multiple claimed names/aliases: {', '.join(sorted(names))}")

    assessment = (
        f"Suspect account {conv.suspect_handle} on {conv.platform} exhibits indicators consistent with "
        f"{fraud_cat}. Extracted {len(indicators)} source-linked indicator(s). "
        f"Treated as investigative intelligence pending human verification."
    )

    profile = db.query(SuspectProfile).filter(SuspectProfile.conversation_id == conversation_id).first()
    if not profile:
        profile = SuspectProfile(
            case_id=conv.case_id,
            conversation_id=conversation_id,
            suspect_handle=conv.suspect_handle,
            platform=conv.platform,
        )
        db.add(profile)

    profile.fraud_classification = fraud_cat
    profile.behavioural_findings = " | ".join(findings)
    profile.contradictions_json = json.dumps(list(dict.fromkeys(contradictions)))
    profile.ai_assessment = assessment
    db.commit()
    db.refresh(profile)
    return profile
