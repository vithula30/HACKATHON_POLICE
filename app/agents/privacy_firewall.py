import re
from typing import Dict, Tuple


PHONE_RE = re.compile(r"(?:\+?91[\s\-]?)?[6-9](?:[\s\-]?\d){9}\b")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
UPI_RE = re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b")
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
HANDLE_RE = re.compile(r"(?:(?<=\s)|^)@[a-zA-Z0-9_]{3,32}\b")
NAME_RE = re.compile(r"\b(?:my name is|i am|this is|naam)\s+(?!from\b|in\b|at\b)([A-Z][a-z]+(?:\s+(?!from\b|in\b|at\b)[A-Z][a-z]+)?)", re.I)
HONORIFIC_NAME_RE = re.compile(r"\b(?:Mr|Mrs|Ms|Shri|Smt|Dr)\.?\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?")
GREETING_NAME_RE = re.compile(r"\b(?:Hi|Hello|Dear)\s+([A-Z][a-z]{2,20})\b")
LOCALITY_ADDR_RE = re.compile(
    r"\b[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\s+(?:Nagar|Colony|Road|Rd|Street|St|Market|Puram|Layout|Extension|Enclave|Vihar|Park|Bagh|Sector|Marg|Chowk)\b",
)
ADDR_RE = re.compile(r"\b(?:address|located in|office in|branch in)\s+([A-Za-z0-9,.\-\s]{3,40})", re.I)
STREET_ADDR_RE = re.compile(
    r"\b\d{1,5}[,\s]+[A-Za-z0-9\s]{2,25}\b(?:Road|Rd|Street|St|Nagar|Colony|Market|Sector|Block|Floor|Plaza|Lane|Avenue|Ave|Marg|Chowk)\b(?:[,\s]+[A-Za-z\s]{2,20})?",
    re.I,
)
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
WALLET_EVM_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
WALLET_TRC_RE = re.compile(r"\bT[A-Za-z1-9]{33}\b")
WALLET_BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
BANK_ACCT_RE = re.compile(r"\b\d{9,18}\b")


def redact_for_external_llm(text: str) -> Tuple[str, Dict[str, str]]:
    """Redact sensitive PII, handles, URLs, explicit names, localities, and financial identifiers before external LLM calls."""
    mapping: Dict[str, str] = {}
    redacted = text

    patterns = [
        ("URL", URL_RE),
        ("PHONE", PHONE_RE),
        ("EMAIL", EMAIL_RE),
        ("UPI", UPI_RE),
        ("HANDLE", HANDLE_RE),
        ("IFSC", IFSC_RE),
        ("WALLET", WALLET_EVM_RE),
        ("WALLET", WALLET_TRC_RE),
        ("WALLET", WALLET_BTC_RE),
        ("ACCOUNT", BANK_ACCT_RE),
        ("ADDRESS", STREET_ADDR_RE),
        ("ADDRESS", LOCALITY_ADDR_RE),
        ("ADDRESS", ADDR_RE),
        ("NAME", HONORIFIC_NAME_RE),
        ("NAME", GREETING_NAME_RE),
        ("NAME", NAME_RE),
    ]

    counters: Dict[str, int] = {}
    for label, regex in patterns:
        for match in regex.findall(redacted):
            val = match if isinstance(match, str) else match[0]
            if not val or val.startswith("[REDACTED_"):
                continue
            counters[label] = counters.get(label, 0) + 1
            token = f"[REDACTED_{label}_{counters[label]}]"
            mapping[token] = val
            redacted = redacted.replace(val, token, 1)

    return redacted, mapping


def unredact_from_llm(text: str, mapping: Dict[str, str]) -> str:
    """Restore redacted tokens if echoed by an external LLM response."""
    restored = text
    for token, original in mapping.items():
        restored = restored.replace(token, original)
    return restored


def redact_dict_for_external_llm(data: Dict) -> Dict:
    """Recursively redact sensitive string values inside a dict/list (e.g. Gap Map) before external LLM calls."""
    out: Dict = {}
    for k, v in data.items():
        if isinstance(v, dict):
            out[k] = redact_dict_for_external_llm(v)
        elif isinstance(v, list):
            out[k] = [redact_for_external_llm(str(item))[0] for item in v]
        elif isinstance(v, str):
            out[k] = redact_for_external_llm(v)[0]
        else:
            out[k] = v
    return out
