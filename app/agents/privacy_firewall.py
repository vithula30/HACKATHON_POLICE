import re
from typing import Dict, Tuple


PHONE_RE = re.compile(r"(?:\+?91[\s\-]?)?[6-9]\d{9}\b")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
UPI_RE = re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b")


def redact_for_external_llm(text: str) -> Tuple[str, Dict[str, str]]:
    """Redact sensitive PII before sending text to an external LLM API."""
    mapping: Dict[str, str] = {}
    redacted = text

    for idx, match in enumerate(PHONE_RE.findall(redacted), start=1):
        token = f"[REDACTED_PHONE_{idx}]"
        mapping[token] = match
        redacted = redacted.replace(match, token, 1)

    for idx, match in enumerate(EMAIL_RE.findall(redacted), start=1):
        token = f"[REDACTED_EMAIL_{idx}]"
        mapping[token] = match
        redacted = redacted.replace(match, token, 1)

    for idx, match in enumerate(UPI_RE.findall(redacted), start=1):
        token = f"[REDACTED_UPI_{idx}]"
        mapping[token] = match
        redacted = redacted.replace(match, token, 1)

    return redacted, mapping
