import json
from typing import List, Dict
from rapidfuzz import fuzz
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.agents.extraction_agent import extract_indicators
from app.agents.llm_client import llm_disabled
from app.config import load_yaml_config
from app.database import Case, Conversation, CorrelationLink, ExtractedIndicator, Message


_CORR_CFG = load_yaml_config("agents.yaml").get("correlation", {})
INNOCENT_EXPLANATIONS = _CORR_CFG.get("innocent_explanations", {})
TIER3_THRESHOLD = float(_CORR_CFG.get("tier3_similarity_threshold", 62))


def match_known_intelligence(db: Session, indicators: List[ExtractedIndicator]) -> List[Dict]:
    """Compare extracted indicators with identifiers investigators already recorded on any case."""
    known: Dict[tuple, List[str]] = {}
    for case in db.query(Case).all():
        text = " \n ".join(flatten_values(json.loads(case.known_identifiers_json or "{}")))
        with llm_disabled():
            for item in extract_indicators(text):
                known.setdefault((item.indicator_type, item.normalized_value.lower()), []).append(case.case_ref)
    return [
        {
            "conversation_id": i.conversation_id, "message_id": i.message_id, "case_refs": sorted(set(refs)),
            "shared_indicator": f"{i.indicator_type}: {i.normalized_value}",
        }
        for i in indicators
        if i.human_status != "Rejected" and (refs := known.get((i.indicator_type, i.normalized_value.lower())))
    ]


def flatten_values(value) -> List[str]:
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return [s for v in value for s in flatten_values(v)]
    return [str(value)] if value else []


def links_for_case(db: Session, case_id: int) -> List[CorrelationLink]:
    """Links found from this case, plus links another case found to this one."""
    ids = [row[0] for row in db.query(Conversation.id).filter(Conversation.case_id == case_id)]
    return (
        db.query(CorrelationLink)
        .filter(or_(
            CorrelationLink.case_id == case_id,
            CorrelationLink.source_conversation_id.in_(ids),
            CorrelationLink.target_conversation_id.in_(ids),
        ))
        .order_by(CorrelationLink.id.asc())
        .all()
    )


def flag_unsupported_links(db: Session, indicator: ExtractedIndicator, old_value: str) -> None:
    """A rejected or corrected indicator no longer supports its links, so a human has to look again."""
    still_there = (
        db.query(ExtractedIndicator)
        .filter(
            ExtractedIndicator.conversation_id == indicator.conversation_id,
            ExtractedIndicator.indicator_type == indicator.indicator_type,
            ExtractedIndicator.normalized_value == old_value,
            ExtractedIndicator.human_status != "Rejected",
        )
        .first()
    )
    if still_there:
        return
    for link in db.query(CorrelationLink).filter(
        CorrelationLink.shared_indicator == f"{indicator.indicator_type}: {old_value}",
        or_(CorrelationLink.source_conversation_id == indicator.conversation_id, CorrelationLink.target_conversation_id == indicator.conversation_id),
    ):
        link.human_status = "Needs Review"
        note = " [Supporting indicator was rejected or corrected.]"
        if note not in link.evidence_summary:
            link.evidence_summary += note


def run_correlation_for_case(db: Session, case_id: int) -> List[CorrelationLink]:
    """Compare indicators and narratives across conversations/cases with confidence tiers."""
    case_indicators = (
        db.query(ExtractedIndicator)
        .filter(ExtractedIndicator.case_id == case_id, ExtractedIndicator.human_status != "Rejected")
        .all()
    )
    all_other_indicators = (
        db.query(ExtractedIndicator)
        .filter(ExtractedIndicator.human_status != "Rejected")
        .all()
    )

    existing_keys = {
        (
            min(link.source_conversation_id, link.target_conversation_id),
            max(link.source_conversation_id, link.target_conversation_id),
            link.tier,
            "" if link.tier == "Tier 3" else link.shared_indicator,
        )
        for link in links_for_case(db, case_id)
    }

    conv_map: Dict[int, Conversation] = {
        c.id: c for c in db.query(Conversation).all()
    }
    msg_map: Dict[int, Message] = {
        m.id: m for m in db.query(Message).all()
    }

    created_links: List[CorrelationLink] = []

    # Tier 1 & Tier 2: Indicator matching across different conversations (same-case and cross-case)
    for ind in case_indicators:
        if ind.indicator_type in ("name_alias", "location", "product_scheme"):
            continue
        for other in all_other_indicators:
            if ind.conversation_id == other.conversation_id:
                continue
            if other.case_id == case_id and ind.conversation_id > other.conversation_id:
                continue
            if ind.indicator_type != other.indicator_type:
                continue
            if ind.normalized_value.lower() != other.normalized_value.lower():
                continue

            src_conv = conv_map.get(ind.conversation_id)
            tgt_conv = conv_map.get(other.conversation_id)
            if not src_conv or not tgt_conv:
                continue

            tier = "Tier 2" if ind.indicator_type in ("domain", "url", "ifsc") else "Tier 1"
            shared = f"{ind.indicator_type}: {ind.normalized_value}"
            key = (min(src_conv.id, tgt_conv.id), max(src_conv.id, tgt_conv.id), tier, shared)
            if key in existing_keys:
                continue
            existing_keys.add(key)

            src_msg = msg_map.get(ind.message_id)
            tgt_msg = msg_map.get(other.message_id)
            evidence = (
                f"[{src_conv.platform} / {src_conv.suspect_handle}] \"{src_msg.content[:120] if src_msg else ''}\" "
                f"↔ [{tgt_conv.platform} / {tgt_conv.suspect_handle}] \"{tgt_msg.content[:120] if tgt_msg else ''}\""
            )
            innocent = INNOCENT_EXPLANATIONS.get(
                ind.indicator_type,
                "Shared technical indicators do not prove single-person ownership without subscriber/KYC verification.",
            )

            link = CorrelationLink(
                case_id=case_id,
                source_conversation_id=src_conv.id,
                target_conversation_id=tgt_conv.id,
                source_account=f"{src_conv.platform}:{src_conv.suspect_handle}",
                target_account=f"{tgt_conv.platform}:{tgt_conv.suspect_handle}",
                tier=tier,
                shared_indicator=shared,
                evidence_summary=evidence,
                innocent_explanation=innocent,
                human_status="Pending",
            )
            db.add(link)
            created_links.append(link)

    # Tier 3: Weak narrative similarity across conversations (same-case and cross-case)
    case_convs = [c for c in conv_map.values() if c.case_id == case_id]
    all_convs = list(conv_map.values())
    for c1 in case_convs:
        for c2 in all_convs:
            if c1.id == c2.id:
                continue
            if c2.case_id == case_id and c1.id > c2.id:
                continue
            txt1 = " ".join(m.content for m in msg_map.values() if m.conversation_id == c1.id and m.direction == "incoming")
            txt2 = " ".join(m.content for m in msg_map.values() if m.conversation_id == c2.id and m.direction == "incoming")
            if len(txt1) < 25 or len(txt2) < 25:
                continue
            score = fuzz.token_set_ratio(txt1, txt2)
            if score >= TIER3_THRESHOLD:
                shared = f"narrative_similarity ({score:.0f}%)"
                key = (min(c1.id, c2.id), max(c1.id, c2.id), "Tier 3", "")
                if key in existing_keys:
                    continue
                existing_keys.add(key)
                link = CorrelationLink(
                    case_id=case_id,
                    source_conversation_id=c1.id,
                    target_conversation_id=c2.id,
                    source_account=f"{c1.platform}:{c1.suspect_handle}",
                    target_account=f"{c2.platform}:{c2.suspect_handle}",
                    tier="Tier 3",
                    shared_indicator=shared,
                    evidence_summary=f"Incoming message phrasing overlap ({score:.0f}% token-set similarity) between {c1.suspect_handle} and {c2.suspect_handle}.",
                    innocent_explanation=INNOCENT_EXPLANATIONS["weak_similarity"],
                    human_status="Pending",
                )
                db.add(link)
                created_links.append(link)

    db.commit()
    return created_links
