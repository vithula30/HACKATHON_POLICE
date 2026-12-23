import base64
import hashlib
import hmac
import json
import time
from typing import Dict, Optional
from fastapi import Header, HTTPException

from app.config import settings

USERS = {
    "investigator": {"role": "investigator", "display": "Inspector R. Sharma"},
    "supervisor": {"role": "supervisor", "display": "ACP V. Nair"},
    "viewer": {"role": "viewer", "display": "Audit Observer"},
}

# In-memory login lockout tracker keyed by (client_ip, username): {(ip, user): {"count": int, "locked_until": float}}
_LOGIN_ATTEMPTS: Dict[tuple, Dict[str, float]] = {}


def get_user_password(username: str) -> str:
    return {
        "investigator": settings.auth_investigator_password,
        "supervisor": settings.auth_supervisor_password,
        "viewer": settings.auth_viewer_password,
    }.get(username, "")


def check_login_lockout(username: str, client_ip: str = "unknown") -> None:
    rec = _LOGIN_ATTEMPTS.get((client_ip, username))
    if rec and rec.get("locked_until", 0) > time.time():
        remaining = int(rec["locked_until"] - time.time())
        raise HTTPException(status_code=429, detail=f"Too many failed attempts from this IP. Try again in {remaining}s.")


def record_failed_login(username: str, client_ip: str = "unknown") -> None:
    key = (client_ip, username)
    rec = _LOGIN_ATTEMPTS.setdefault(key, {"count": 0, "locked_until": 0})
    rec["count"] += 1
    if rec["count"] >= settings.auth_max_failed_attempts:
        rec["locked_until"] = time.time() + settings.auth_lockout_seconds
        rec["count"] = 0


def clear_login_failures(username: str, client_ip: str = "unknown") -> None:
    _LOGIN_ATTEMPTS.pop((client_ip, username), None)


def create_token(username: str, role: str) -> str:
    now = int(time.time())
    payload = json.dumps(
        {"sub": username, "role": role, "iat": now, "exp": now + settings.auth_token_ttl_seconds},
        separators=(",", ":"),
    ).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii")
    sig = hmac.new(settings.auth_secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_token(token: str) -> Optional[Dict[str, str]]:
    try:
        b64, sig = token.split(".", 1)
        expected = hmac.new(settings.auth_secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(base64.urlsafe_b64decode(b64).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        return {"username": data["sub"], "role": data["role"]}
    except Exception:
        return None


def get_current_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, str]:
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        user = verify_token(token)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid or expired auth token")
        return user

    if settings.auth_required:
        raise HTTPException(status_code=401, detail="Authentication required")

    return {"username": "investigator", "role": "investigator"}


def require_write_role(user: Dict[str, str]) -> Dict[str, str]:
    if user.get("role") not in ("investigator", "supervisor"):
        raise HTTPException(status_code=403, detail="Insufficient permissions: viewer role is read-only")
    return user


def require_supervisor_role(user: Dict[str, str]) -> Dict[str, str]:
    if user.get("role") != "supervisor":
        raise HTTPException(status_code=403, detail="Supervisor role required for case approval")
    return user
