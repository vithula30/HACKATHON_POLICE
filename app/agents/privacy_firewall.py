import re
from typing import Dict, Tuple


PHONE_RE = re.compile(r"(?:\+?91[\s\-]?)?[6-9]\d{9}\b")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
UPI_RE = re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
WALLET_EVM_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
WALLET_TRC_RE = re.compile(r"\bT[A-Za-z1-9]{33}\b")
WALLET_BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
BANK_ACCT_RE = re.compile(r"\b\d{9,18}\b")


def redact_for_external_llm(text: str) -> Tuple[str, Dict[str, str]]:
    """Redact sensitive PII and financial identifiers before sending text to an external LLM API."""
    mapping: Dict[str, str] = {}
    redacted = text

    patterns = [
        ("PHONE", PHONE_RE),
        ("EMAIL", EMAIL_RE),
        ("UPI", UPI_RE),
        ("IFSC", IFSC_RE),
        ("WALLET", WALLET_EVM_RE),
        ("WALLET", WALLET_TRC_RE),
        ("WALLET", WALLET_BTC_RE),
        ("ACCOUNT", BANK_ACCT_RE),
    ]

    counters: Dict[str, int] = {}
    for label, regex in patterns:
        for match in regex.findall(redacted):
            if match.startswith("[REDACTED_"):
                continue
            counters[label] = counters.get(label, 0) + 1
            token = f"[REDACTED_{label}_{counters[label]}]"
            mapping[token] = match
            redacted = redacted.replace(match, token, 1)

    return redacted, mapping


def unredact_from_llm(text: str, mapping: Dict[str, str]) -> str:
    """Restore redacted tokens if echoed by an external LLM response."""
    restored = text
    for token, original in mapping.items():
        restored = restored.replace(token, original)
    return restored
