import json
import re
from typing import Dict, List
from sqlalchemy.orm import Session

from app.agents.conversation_agent import load_gap_map
from app.config import load_yaml_config
from app.database import Conversation, CorrelationLink, ExtractedIndicator, Message, SuspectProfile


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
    # Best-supported category wins; the supporting messages are cited in the assessment
    fraud_cat, support, best = "Unclassified Financial Fraud", [], 0
    for label, pattern in MO_RULES:
        hits = {h.lower() for m in incoming_msgs for h in pattern.findall(m.content)}
        if len(hits) > best:
            fraud_cat, best = label, len(hits)
            support = [m.id for m in incoming_msgs if pattern.search(m.content)]

    def cite(ids) -> str:
        return " (" + ", ".join(f"msg #{i}" for i in sorted(set(ids))) + ")"

    findings: List[str] = []
    checks = [
        ("Solicited direct digital payment identifier during engagement", [i.message_id for i in indicators if i.indicator_type in ("upi_id", "bank_account", "crypto_wallet")]),
        ("Used obfuscated contact/payment formatting (word-digits or spaced characters)", [i.message_id for i in indicators if "deobfuscated" in i.validator_status]),
        ("Applied artificial urgency / time-pressure cues", [m.id for m in incoming_msgs if re.search(r"\b(urgent|hurry|limited|jaldi|immediately|today only)\b", m.content, re.I)]),
        ("Demanded money up front", [i.message_id for i in indicators if i.normalized_value == "advance_fee_or_deposit_demand"]),
    ]
    for text, ids in checks:
        if ids:
            findings.append(text + cite(ids))
    payments = {}
    for i in indicators:
        if i.indicator_type in ("upi_id", "bank_account", "crypto_wallet"):
            payments.setdefault(i.normalized_value, i.message_id)
    if len(payments) > 1:
        findings.append("Gave more than one payment destination" + cite(payments.values()))
    if not findings:
        findings.append("Standard conversational engagement; awaiting additional behavioural cues.")

    gap_map = load_gap_map(conv.gap_map_json)
    contradictions = list(gap_map.get("unresolved_contradictions", []))

    # Also check multiple distinct locations or names
    names = {i.normalized_value for i in indicators if i.indicator_type == "name_alias"}
    if len(names) > 1:
        contradictions.append(f"Multiple claimed names/aliases: {', '.join(sorted(names))}")

    # Same account, other conversations: conflicting names or locations
    other_ids = [c.id for c in db.query(Conversation).filter(Conversation.suspect_handle == conv.suspect_handle, Conversation.id != conv.id)]
    if other_ids:
        others = db.query(ExtractedIndicator).filter(ExtractedIndicator.conversation_id.in_(other_ids)).all()
        for kind, label in (("name_alias", "name"), ("location", "location")):
            here = {i.normalized_value for i in indicators if i.indicator_type == kind}
            there = {i.normalized_value for i in others if i.indicator_type == kind}
            if here and there and not here & there:
                contradictions.append(f"Different {label} in another conversation: {', '.join(sorted(here))} vs {', '.join(sorted(there))}")

    assessment = (
        f"Suspect account {conv.suspect_handle} on {conv.platform} exhibits indicators consistent with "
        f"{fraud_cat}{cite(support) if support else ''}. Extracted {len(indicators)} source-linked indicator(s). "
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


def profile_details(db: Session, profile: SuspectProfile, indicators: List[ExtractedIndicator], links: List[CorrelationLink]) -> Dict:
    """Identifiers, matches, open questions and evidence references behind one profile."""
    cid = profile.conversation_id
    conv = db.query(Conversation).filter(Conversation.id == cid).first()
    groups = {
        "names": ("name_alias",),
        "contact": ("phone", "email", "social_handle"),
        "financial": ("upi_id", "bank_account", "ifsc", "crypto_wallet"),
        "websites": ("url", "domain"),
        "locations": ("location",),
        "organisations_and_schemes": ("organisation", "product_scheme"),
    }
    mine = [i for i in indicators if i.conversation_id == cid]
    gaps = load_gap_map(conv.gap_map_json if conv else "")
    return {
        "identifiers": {
            name: [
                {"type": i.indicator_type, "value": i.normalized_value, "message_id": i.message_id, "classification": i.classification, "human_status": i.human_status}
                for i in mine if i.indicator_type in kinds
            ]
            for name, kinds in groups.items()
        },
        "matches": [
            {
                "account": l.target_account if l.source_conversation_id == cid else l.source_account,
                "tier": l.tier, "shared_indicator": l.shared_indicator, "human_status": l.human_status,
            }
            for l in links if cid in (l.source_conversation_id, l.target_conversation_id)
        ],
        "unresolved_questions": [k.replace("_", " ") for k, v in gaps.items() if isinstance(v, dict) and not v.get("filled")],
        "evidence_refs": [
            {"message_id": m.id, "sha256": m.sha256_hash}
            for m in db.query(Message).filter(Message.conversation_id == cid).order_by(Message.id.asc())
        ],
    }
