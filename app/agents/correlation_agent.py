from typing import List, Dict
from rapidfuzz import fuzz
from sqlalchemy.orm import Session

from app.config import load_yaml_config
from app.database import Conversation, CorrelationLink, ExtractedIndicator, Message


_CORR_CFG = load_yaml_config("agents.yaml").get("correlation", {})
INNOCENT_EXPLANATIONS = _CORR_CFG.get("innocent_explanations", {})
TIER3_THRESHOLD = float(_CORR_CFG.get("tier3_similarity_threshold", 62))


def run_correlation_for_case(db: Session, case_id: int) -> List[CorrelationLink]:
    """Compare indicators and narratives across conversations/cases with confidence tiers."""
    case_indicators = (
        db.query(ExtractedIndicator)
        .filter(ExtractedIndicator.case_id == case_id)
        .all()
    )
    all_other_indicators = (
        db.query(ExtractedIndicator)
        .filter(ExtractedIndicator.conversation_id.isnot(None))
        .all()
    )

    existing_keys = {
        (
            min(link.source_conversation_id, link.target_conversation_id),
            max(link.source_conversation_id, link.target_conversation_id),
            link.tier,
            "" if link.tier == "Tier 3" else link.shared_indicator,
        )
        for link in db.query(CorrelationLink).filter(CorrelationLink.case_id == case_id).all()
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
