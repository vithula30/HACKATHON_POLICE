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


def get_user_password(username: str) -> str:
    return {
        "investigator": settings.auth_investigator_password,
        "supervisor": settings.auth_supervisor_password,
        "viewer": settings.auth_viewer_password,
    }.get(username, "")


def create_token(username: str, role: str) -> str:
    payload = json.dumps({"sub": username, "role": role, "iat": int(time.time())}, separators=(",", ":")).encode("utf-8")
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
        return {"username": data["sub"], "role": data["role"]}
    except Exception:
        return None


def get_current_user(
    authorization: Optional[str] = Header(default=None),
    x_role: Optional[str] = Header(default=None),
) -> Dict[str, str]:
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        user = verify_token(token)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid or expired auth token")
        return user

    if settings.auth_required:
        raise HTTPException(status_code=401, detail="Authentication required")

    if x_role and x_role in ("investigator", "supervisor", "viewer"):
        return {"username": f"demo-{x_role}", "role": x_role}

    return {"username": "investigator", "role": "investigator"}


def require_write_role(user: Dict[str, str]) -> Dict[str, str]:
    if user.get("role") not in ("investigator", "supervisor"):
        raise HTTPException(status_code=403, detail="Insufficient permissions: viewer role is read-only")
    return user
