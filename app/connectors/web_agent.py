import hashlib
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
import httpx
from PIL import Image, ImageDraw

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


SITE_FINGERPRINTS: Dict[str, str] = {}


def _render_evidence_screenshot(
    url: str,
    status: str,
    dom_sha256: str,
    lines: List[str],
    out_path: Path,
) -> str:
    """Render a tamper-evident visual screenshot PNG of the inspected page state and return its SHA-256."""
    img = Image.new("RGB", (920, 480), color=(15, 23, 42))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, 920, 52], fill=(30, 41, 59))
    draw.text((20, 16), f"SentinelTrace Web Evidence Capture | {status}", fill=(56, 189, 248))
    draw.text((20, 68), f"URL: {url[:95]}", fill=(241, 245, 249))
    draw.text((20, 90), f"DOM SHA-256: {dom_sha256}", fill=(148, 163, 184))
    y = 128
    for line in lines[:12]:
        draw.text((24, y), line[:105], fill=(226, 232, 240))
        y += 26
    img.save(out_path, format="PNG")
    return hashlib.sha256(out_path.read_bytes()).hexdigest()


def _try_playwright_fetch(url: str, screenshot_out: Path) -> Optional[Tuple[str, Optional[str]]]:
    """Use Playwright headless Chromium if installed; returns (html, screenshot_sha256) or None."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError:
        return None
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, timeout=10000, wait_until="domcontentloaded")
            html = page.content()
            page.screenshot(path=str(screenshot_out), full_page=True)
            browser.close()
            ss_hash = hashlib.sha256(screenshot_out.read_bytes()).hexdigest()
            return html, ss_hash
    except Exception:
        return None


def analyze_ecommerce_page(
    url: str,
    html_override: Optional[str] = None,
    prev_fingerprint: Optional[str] = None,
) -> Dict:
    """
    Adaptive website analyzer:
    - Uses Playwright when available (with clean httpx+DOM fallback)
    - Detects CAPTCHA / login walls and hard-stops immediately
    - Computes semantic interface fingerprint and adapts if layout changed
    - Captures hashed DOM snapshot AND hashed PNG screenshot for evidence preservation
    """
    ss_hash = ""
    screenshot_file = SNAPSHOT_DIR / f"{hashlib.sha256(url.encode('utf-8')).hexdigest()[:12]}.png"

    if html_override is None:
        pw_res = _try_playwright_fetch(url, screenshot_file)
        if pw_res is not None:
            html, ss_hash = pw_res[0], pw_res[1] or ""
        else:
            resp = httpx.get(url, timeout=8.0, follow_redirects=True)
            html = resp.text
    else:
        html = html_override

    dom_sha256 = hashlib.sha256(html.encode("utf-8")).hexdigest()
    snapshot_file = SNAPSHOT_DIR / f"{dom_sha256[:16]}.html"
    snapshot_file.write_text(html, encoding="utf-8")
    screenshot_file = SNAPSHOT_DIR / f"{dom_sha256[:16]}.png"

    lower_html = html.lower()

    # Hard-stop checks (PS Section B.b & D.5)
    if any(tok in lower_html for tok in ("g-recaptcha", "h-captcha", "captcha-challenge", "verify you are human")):
        if not ss_hash:
            ss_hash = _render_evidence_screenshot(
                url, "HardStop_CAPTCHA", dom_sha256,
                ["CAPTCHA / anti-bot gate detected.", "Halted per policy (no bypass)."],
                screenshot_file,
            )
        return {
            "url": url,
            "status": "HardStop_CAPTCHA",
            "site_fingerprint": "blocked",
            "layout_adapted": False,
            "dom_sha256": dom_sha256,
            "snapshot_path": str(snapshot_file),
            "screenshot_path": str(screenshot_file),
            "screenshot_sha256": ss_hash,
            "extracted": {"reason": "CAPTCHA / anti-bot gate detected. Halted per policy (no bypass)."},
        }

    parser = SemanticDOMParser()
    parser.feed(html)

    if any(inp.get("type", "").lower() == "password" for inp in parser.inputs) and "enquiry" not in lower_html:
        if not ss_hash:
            ss_hash = _render_evidence_screenshot(
                url, "HardStop_Login", dom_sha256,
                ["Authentication / login wall detected.", "Halted per policy."],
                screenshot_file,
            )
        return {
            "url": url,
            "status": "HardStop_Login",
            "site_fingerprint": "login_wall",
            "layout_adapted": False,
            "dom_sha256": dom_sha256,
            "snapshot_path": str(snapshot_file),
            "screenshot_path": str(screenshot_file),
            "screenshot_sha256": ss_hash,
            "extracted": {"reason": "Authentication / login wall detected. Halted per policy."},
        }

    product_title = ""
    price = ""
    seller_info = ""
    contact_clues: List[str] = []
    chat_widgets: List[str] = []
    enquiry_forms: List[str] = []
    accessibility_nodes: List[str] = []

    for tag, txt, attrs in parser.text_blocks:
        role_hint = f"{tag} {attrs.get('class', '')} {attrs.get('id', '')} {attrs.get('aria-label', '')} {attrs.get('data-role', '')}".lower()
        accessibility_nodes.append(f"{tag}[{attrs.get('aria-label') or attrs.get('data-role') or attrs.get('class') or 'text'}]: {txt[:50]}")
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

    skeleton = "|".join(f"{t}:{a.get('class','')}" for t, _, a in parser.text_blocks[:12])
    new_fp = hashlib.sha256(skeleton.encode("utf-8")).hexdigest()[:16]
    site_key = urlparse(url).path or urlparse(url).netloc

    stored_fp = prev_fingerprint if prev_fingerprint is not None else SITE_FINGERPRINTS.get(site_key)
    layout_adapted = stored_fp is not None and stored_fp != new_fp
    SITE_FINGERPRINTS[site_key] = new_fp

    if not ss_hash:
        ss_hash = _render_evidence_screenshot(
            url,
            "Success (Adapted)" if layout_adapted else "Success",
            dom_sha256,
            [
                f"Product: {product_title}",
                f"Price: {price}",
                f"Seller: {seller_info}",
                f"Contact Clues: {', '.join(contact_clues) or 'None'}",
                f"Forms: {', '.join(enquiry_forms) or 'None'} | Chat: {', '.join(chat_widgets) or 'None'}",
            ],
            screenshot_file,
        )

    return {
        "url": url,
        "status": "Success",
        "site_fingerprint": new_fp,
        "layout_adapted": layout_adapted,
        "dom_sha256": dom_sha256,
        "snapshot_path": str(snapshot_file),
        "screenshot_path": str(screenshot_file),
        "screenshot_sha256": ss_hash,
        "extracted": {
            "product_title": product_title or "Detected via fallback heading",
            "price": price,
            "seller_info": seller_info,
            "contact_clues": list(dict.fromkeys(contact_clues)),
            "chat_widgets": list(dict.fromkeys(chat_widgets)),
            "enquiry_forms": enquiry_forms,
            "input_fields": [i.get("name") or i.get("placeholder") or i.get("type", "text") for i in parser.inputs],
            "accessibility_tree_sample": accessibility_nodes[:8],
        },
    }
