import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.database import AuditLog


GENESIS_HASH = "0" * 64


def compute_entry_hash(seq: int, action_type: str, actor: str, entity_type: str, entity_id: str, payload_json: str, prev_hash: str) -> str:
    raw = f"{seq}|{action_type}|{actor}|{entity_type}|{entity_id}|{payload_json}|{prev_hash}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def append_audit_log(
    db: Session,
    action_type: str,
    actor: str,
    entity_type: str,
    entity_id: str,
    payload: Dict[str, Any],
) -> AuditLog:
    last = db.query(AuditLog).order_by(AuditLog.seq.desc()).first()
    seq = (last.seq + 1) if last else 1
    prev_hash = last.entry_hash if last else GENESIS_HASH
    payload_json = json.dumps(payload, sort_keys=True, default=str)
    entry_hash = compute_entry_hash(seq, action_type, actor, entity_type, entity_id, payload_json, prev_hash)

    entry = AuditLog(
        seq=seq,
        action_type=action_type,
        actor=actor,
        entity_type=entity_type,
        entity_id=str(entity_id),
        payload_json=payload_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        timestamp=datetime.now(timezone.utc),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    entries: List[AuditLog] = db.query(AuditLog).order_by(AuditLog.seq.asc()).all()
    if not entries:
        return {"valid": True, "total_entries": 0, "broken_at_seq": None, "message": "Audit chain is empty (valid genesis state)."}

    expected_prev = GENESIS_HASH
    for e in entries:
        if e.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_seq": e.seq,
                "message": f"Hash chain break at seq {e.seq}: prev_hash mismatch.",
            }
        recomputed = compute_entry_hash(
            e.seq, e.action_type, e.actor, e.entity_type, e.entity_id, e.payload_json, e.prev_hash
        )
        if e.entry_hash != recomputed:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_seq": e.seq,
                "message": f"Tampering detected at seq {e.seq}: entry_hash mismatch.",
            }
        expected_prev = e.entry_hash

    return {
        "valid": True,
        "total_entries": len(entries),
        "broken_at_seq": None,
        "head_hash": expected_prev,
        "message": f"All {len(entries)} hash-chained audit entries verified intact.",
    }
