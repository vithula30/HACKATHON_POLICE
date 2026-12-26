import hashlib
import hmac
import json
import threading
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.config import AUDIT_ANCHOR_PATH, AUDIT_BACKUP_ANCHOR_PATH, settings
from app.database import AuditLog, Message


GENESIS_HASH = "0" * 64
_CHAIN_LOCK = threading.RLock()  # the poller and API requests share one chain and one anchor


def _locked(func):
    @wraps(func)
    def inner(*args, **kwargs):
        with _CHAIN_LOCK:
            return func(*args, **kwargs)
    return inner


def compute_entry_hash(seq: int, action_type: str, actor: str, entity_type: str, entity_id: str, payload_json: str, prev_hash: str) -> str:
    raw = f"{seq}|{action_type}|{actor}|{entity_type}|{entity_id}|{payload_json}|{prev_hash}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_entry_mac(entry_hash: str) -> str:
    return hmac.new(settings.auth_secret.encode("utf-8"), entry_hash.encode("ascii"), hashlib.sha256).hexdigest()


def compute_message_hash(direction: str, sender: str, content: str, timestamp_iso: str = "") -> str:
    norm_ts = timestamp_iso.split(".")[0].replace("+00:00", "").replace("Z", "") if timestamp_iso else ""
    return hashlib.sha256(f"{direction}|{sender}|{content}|{norm_ts}".encode("utf-8")).hexdigest()


def _anchor_mac(count: int, head_seq: int, head_hash: str) -> str:
    payload = f"{count}|{head_seq}|{head_hash}"
    return hmac.new(settings.auth_secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _load_valid_anchor(path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    expected = _anchor_mac(int(data["count"]), int(data["head_seq"]), str(data["head_hash"]))
    if not hmac.compare_digest(data.get("mac", ""), expected):
        raise ValueError(f"Audit anchor MAC mismatch at {path}")
    return data


def _write_anchor(count: int, head_seq: int, head_hash: str) -> None:
    obj = {"count": count, "head_seq": head_seq, "head_hash": head_hash, "mac": _anchor_mac(count, head_seq, head_hash)}
    raw = json.dumps(obj, indent=2)
    AUDIT_ANCHOR_PATH.write_text(raw, encoding="utf-8")
    AUDIT_BACKUP_ANCHOR_PATH.write_text(raw, encoding="utf-8")


@_locked
def append_audit_log(
    db: Session,
    action_type: str,
    actor: str,
    entity_type: str,
    entity_id: str,
    payload: Dict[str, Any],
) -> AuditLog:
    current_count = db.query(AuditLog).count()
    last = db.query(AuditLog).order_by(AuditLog.seq.desc()).first()

    # Check existing anchors BEFORE overwriting to prevent hiding prior deletions
    for apath in (AUDIT_ANCHOR_PATH, AUDIT_BACKUP_ANCHOR_PATH):
        if apath.exists():
            prev_anchor = _load_valid_anchor(apath)
            if prev_anchor and current_count < int(prev_anchor["count"]):
                raise RuntimeError("Audit log deletion detected; refusing to overwrite anchor.")

    seq = (last.seq + 1) if last else 1
    prev_hash = last.entry_hash if last else GENESIS_HASH
    payload_json = json.dumps(payload, sort_keys=True, default=str)
    entry_hash = compute_entry_hash(seq, action_type, actor, entity_type, entity_id, payload_json, prev_hash)
    entry_mac = compute_entry_mac(entry_hash)

    entry = AuditLog(
        seq=seq,
        action_type=action_type,
        actor=actor,
        entity_type=entity_type,
        entity_id=str(entity_id),
        payload_json=payload_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        entry_mac=entry_mac,
        timestamp=datetime.now(timezone.utc),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    _write_anchor(current_count + 1, entry.seq, entry.entry_hash)
    return entry


@_locked
def verify_audit_chain(db: Session) -> Dict[str, Any]:
    entries: List[AuditLog] = db.query(AuditLog).order_by(AuditLog.seq.asc()).all()
    messages: List[Message] = db.query(Message).order_by(Message.id.asc()).all()
    msg_map = {m.id: m for m in messages}

    # 1. Verify every stored Message against its immutable timestamped SHA-256 content hash
    for m in messages:
        ts_iso = m.timestamp.isoformat() if m.timestamp else ""
        expected_ts_hash = compute_message_hash(m.direction, m.sender, m.content, ts_iso)
        expected_legacy_hash = compute_message_hash(m.direction, m.sender, m.content, "")
        if m.sha256_hash not in (expected_ts_hash, expected_legacy_hash):
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_seq": None,
                "message": f"Tampering detected in Message #{m.id}: content/timestamp/sender hash mismatch.",
            }

    # 2. Verify BOTH primary and backup external anchors when audit entries exist
    if entries:
        if not AUDIT_ANCHOR_PATH.exists() or not AUDIT_BACKUP_ANCHOR_PATH.exists():
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_seq": None,
                "message": "Audit anchor file missing (possible deletion/tampering).",
            }
        try:
            a1 = _load_valid_anchor(AUDIT_ANCHOR_PATH)
            a2 = _load_valid_anchor(AUDIT_BACKUP_ANCHOR_PATH)
            if a1 != a2:
                return {"valid": False, "total_entries": len(entries), "broken_at_seq": None, "message": "Primary and backup audit anchors diverge."}
            if len(entries) != int(a1["count"]) or entries[-1].entry_hash != a1["head_hash"]:
                return {
                    "valid": False,
                    "total_entries": len(entries),
                    "broken_at_seq": None,
                    "message": f"Audit log mismatch against anchor: expected {a1['count']} entries, found {len(entries)}.",
                }
        except Exception as exc:
            return {"valid": False, "total_entries": len(entries), "broken_at_seq": None, "message": f"Audit anchor error: {exc}"}

    if not entries and (AUDIT_ANCHOR_PATH.exists() or AUDIT_BACKUP_ANCHOR_PATH.exists()):
        return {"valid": False, "total_entries": 0, "broken_at_seq": None, "message": "Audit log is empty but an anchor exists (all entries deleted)."}

    if not entries:
        return {"valid": True, "total_entries": 0, "broken_at_seq": None, "message": "Audit chain is empty (valid genesis state)."}

    # 3. Verify hash-chained AuditLog + mandatory HMAC seal + message cross-check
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
        if not e.entry_mac:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_seq": e.seq,
                "message": f"Missing mandatory HMAC seal at seq {e.seq}.",
            }
        expected_mac = compute_entry_mac(e.entry_hash)
        if not hmac.compare_digest(e.entry_mac, expected_mac):
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_seq": e.seq,
                "message": f"Tampering detected at seq {e.seq}: HMAC seal mismatch (audit log rewritten).",
            }
        if e.entity_type == "message" and e.entity_id.isdigit():
            m = msg_map.get(int(e.entity_id))
            if not m:
                return {
                    "valid": False,
                    "total_entries": len(entries),
                    "broken_at_seq": e.seq,
                    "message": f"Tampering detected at seq {e.seq}: referenced Message #{e.entity_id} missing.",
                }
            try:
                p = json.loads(e.payload_json)
                if "sha256" in p and p["sha256"] != m.sha256_hash:
                    return {
                        "valid": False,
                        "total_entries": len(entries),
                        "broken_at_seq": e.seq,
                        "message": f"Tampering detected at seq {e.seq}: Message #{m.id} audit hash mismatch.",
                    }
            except Exception:
                pass

        expected_prev = e.entry_hash

    return {
        "valid": True,
        "total_entries": len(entries),
        "broken_at_seq": None,
        "head_hash": expected_prev,
        "message": f"All {len(entries)} hash-chained audit entries and {len(messages)} message records verified intact.",
    }
