import hashlib
import json
import re
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
import httpx

from app.config import SNAPSHOT_DIR


class SemanticDOMParser(HTMLParser):
    """Extracts semantic elements (headings, forms, buttons, links, text blocks) without hard-coded site selectors."""

    def __init__(self):
        super().__init__()
        self.text_blocks: List[Tuple[str, str, Dict[str, str]]] = []
        self.forms: List[Dict[str, str]] = []
        self.inputs: List[Dict[str, str]] = []
        self.buttons: List[str] = []
        self.links: List[str] = []
        self._current_tag = ""
        self._current_attrs: Dict[str, str] = {}
        self._buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        attr_dict = {k.lower(): (v or "") for k, v in attrs}
        self._current_tag = tag.lower()
        self._current_attrs = attr_dict
        self._buf = []

        if self._current_tag == "form":
            self.forms.append(attr_dict)
        elif self._current_tag in ("input", "textarea"):
            self.inputs.append(attr_dict)
        elif self._current_tag == "a" and "href" in attr_dict:
            self.links.append(attr_dict["href"])

    def handle_data(self, data: str):
        stripped = data.strip()
        if stripped:
            self._buf.append(stripped)

    def handle_endtag(self, tag: str):
        txt = " ".join(self._buf).strip()
        if txt:
            self.text_blocks.append((tag.lower(), txt, self._current_attrs))
            if tag.lower() == "button":
                self.buttons.append(txt)
        self._buf = []
        self._current_tag = ""


# In-memory site fingerprint registry to detect layout mutations and trigger self-healing
SITE_FINGERPRINTS: Dict[str, str] = {}


def analyze_ecommerce_page(
    url: str,
    html_override: Optional[str] = None,
    prev_fingerprint: Optional[str] = None,
) -> Dict:
    """
    Adaptive website analyzer:
    - Fetches approved URL (or uses provided HTML for unit tests)
    - Detects CAPTCHA / login walls and hard-stops immediately
    - Computes semantic interface fingerprint and adapts if layout changed
    - Captures hashed DOM snapshot for evidence preservation
    """
    if html_override is None:
        resp = httpx.get(url, timeout=8.0, follow_redirects=True)
        html = resp.text
    else:
        html = html_override

    dom_sha256 = hashlib.sha256(html.encode("utf-8")).hexdigest()
    snapshot_file = SNAPSHOT_DIR / f"{dom_sha256[:16]}.html"
    snapshot_file.write_text(html, encoding="utf-8")

    lower_html = html.lower()

    # Hard-stop checks (PS Section B.b & D.5)
    if any(tok in lower_html for tok in ("g-recaptcha", "h-captcha", "captcha-challenge", "verify you are human")):
        return {
            "url": url,
            "status": "HardStop_CAPTCHA",
            "site_fingerprint": "blocked",
            "layout_adapted": False,
            "dom_sha256": dom_sha256,
            "snapshot_path": str(snapshot_file),
            "extracted": {"reason": "CAPTCHA / anti-bot gate detected. Halted per policy (no bypass)."},
        }

    parser = SemanticDOMParser()
    parser.feed(html)

    if any(inp.get("type", "").lower() == "password" for inp in parser.inputs) and "enquiry" not in lower_html:
        return {
            "url": url,
            "status": "HardStop_Login",
            "site_fingerprint": "login_wall",
            "layout_adapted": False,
            "dom_sha256": dom_sha256,
            "snapshot_path": str(snapshot_file),
            "extracted": {"reason": "Authentication / login wall detected. Halted per policy."},
        }

    # Semantic role extraction (works across differing DOM structures & mutated layouts)
    product_title = ""
    price = ""
    seller_info = ""
    contact_clues: List[str] = []
    chat_widgets: List[str] = []
    enquiry_forms: List[str] = []

    for tag, txt, attrs in parser.text_blocks:
        role_hint = f"{tag} {attrs.get('class', '')} {attrs.get('id', '')} {attrs.get('aria-label', '')} {attrs.get('data-role', '')}".lower()
        if not product_title and (tag in ("h1", "h2") or "product" in role_hint or "title" in role_hint or "item-name" in role_hint):
            product_title = txt
        if not price and ("₹" in txt or "rs" in txt.lower() or "price" in role_hint or "cost" in role_hint):
            price = txt
        if not seller_info and any(k in role_hint for k in ("seller", "merchant", "vendor", "store", "dealer")):
            seller_info = txt
        if any(k in role_hint for k in ("chat", "widget", "support", "whatsapp-btn")):
            chat_widgets.append(txt)
        if re.search(r"(\+?\d{10}|@[a-zA-Z]{2,}|[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", txt):
            contact_clues.append(txt)

    for form in parser.forms:
        enquiry_forms.append(form.get("aria-label") or form.get("id") or form.get("class") or "enquiry-form")

    # Compute structural fingerprint from tag+class skeleton
    skeleton = "|".join(f"{t}:{a.get('class','')}" for t, _, a in parser.text_blocks[:12])
    new_fp = hashlib.sha256(skeleton.encode("utf-8")).hexdigest()[:16]
    site_key = urlparse(url).path or urlparse(url).netloc

    stored_fp = prev_fingerprint if prev_fingerprint is not None else SITE_FINGERPRINTS.get(site_key)
    layout_adapted = stored_fp is not None and stored_fp != new_fp
    SITE_FINGERPRINTS[site_key] = new_fp

    return {
        "url": url,
        "status": "Success",
        "site_fingerprint": new_fp,
        "layout_adapted": layout_adapted,
        "dom_sha256": dom_sha256,
        "snapshot_path": str(snapshot_file),
        "extracted": {
            "product_title": product_title or "Detected via fallback heading",
            "price": price,
            "seller_info": seller_info,
            "contact_clues": list(dict.fromkeys(contact_clues)),
            "chat_widgets": list(dict.fromkeys(chat_widgets)),
            "enquiry_forms": enquiry_forms,
            "input_fields": [i.get("name") or i.get("placeholder") or i.get("type", "text") for i in parser.inputs],
        },
    }
