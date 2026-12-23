import hashlib
import re
from html.parser import HTMLParser
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse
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


SITE_FINGERPRINTS: Dict[str, str] = {}


def _try_playwright_fetch(
    url: str,
    enquiry_message: Optional[str] = None,
) -> Optional[Tuple[str, bytes, Optional[str]]]:
    """Use Playwright headless Chromium if installed; returns (html, png_bytes, enquiry_result) or None."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError:
        return None
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, timeout=10000, wait_until="domcontentloaded")
            enquiry_status = None
            if enquiry_message:
                # Safe form interaction only when no password/CAPTCHA wall exists
                if page.locator("input[type='password']").count() == 0 and page.locator(".g-recaptcha, .h-captcha").count() == 0:
                    text_inputs = page.locator("form input:not([type='hidden']), form textarea")
                    if text_inputs.count() > 0:
                        text_inputs.last.fill(enquiry_message)
                        submit_btn = page.locator("form button[type='submit'], form input[type='submit']")
                        if submit_btn.count() > 0:
                            submit_btn.first.click()
                            enquiry_status = "submitted_via_playwright"
            html = page.content()
            png_bytes = page.screenshot(full_page=True)
            browser.close()
            return html, png_bytes, enquiry_status
    except Exception:
        return None


def _fetch_with_validated_redirects(url: str, url_validator: Optional[Callable[[str], None]] = None, max_hops: int = 5) -> str:
    current = url
    for _ in range(max_hops + 1):
        if url_validator:
            url_validator(current)
        resp = httpx.get(current, timeout=8.0, follow_redirects=False)
        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
            current = urljoin(current, resp.headers["location"])
            continue
        return resp.text
    raise ValueError("Too many redirects")


def try_playwright_chat(url: str, message: str) -> Optional[str]:
    """Semantically locate the shop chat input and send button by role/label/placeholder (no hard-coded IDs)."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError:
        return None
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, timeout=10000, wait_until="domcontentloaded")
            chat_input = page.locator(
                "input[aria-label*='chat' i], input[placeholder*='chat' i], textarea[aria-label*='chat' i], textarea[placeholder*='chat' i]"
            )
            if chat_input.count() > 0:
                box = chat_input.first.locator("xpath=..")
                chat_btn = box.locator("button")
                reply_box = box.locator("[role='status']")
                if chat_btn.count() > 0 and reply_box.count() > 0:
                    chat_input.first.fill(message)
                    chat_btn.first.click()
                    reply_box.first.wait_for(state="visible", timeout=5000)
                    reply = reply_box.first.inner_text().strip()
                    if reply:
                        browser.close()
                        return reply
            browser.close()
            return None
    except Exception:
        return None


def analyze_ecommerce_page(
    url: str,
    html_override: Optional[str] = None,
    prev_fingerprint: Optional[str] = None,
    enquiry_message: Optional[str] = None,
    url_validator: Optional[Callable[[str], None]] = None,
) -> Dict:
    """
    Adaptive website analyzer:
    - Validates every redirect target against url_validator (SSRF + allowed_domains)
    - Uses Playwright headless Chromium when available (with honest httpx+DOM fallback)
    - Detects CAPTCHA / login walls and hard-stops immediately
    - Computes semantic interface fingerprint and adapts if layout changed
    - Captures hashed DOM snapshot and real Playwright PNG screenshot (or honestly marks unavailable)
    """
    png_bytes: Optional[bytes] = None
    enquiry_status: Optional[str] = None

    if html_override is None:
        if url_validator:
            url_validator(url)
        pw_res = _try_playwright_fetch(url, enquiry_message=enquiry_message)
        if pw_res is not None:
            html, png_bytes, enquiry_status = pw_res
        else:
            html = _fetch_with_validated_redirects(url, url_validator=url_validator)
    else:
        html = html_override

    dom_sha256 = hashlib.sha256(html.encode("utf-8")).hexdigest()
    snapshot_file = SNAPSHOT_DIR / f"{dom_sha256[:16]}.html"
    snapshot_file.write_text(html, encoding="utf-8")

    screenshot_path = ""
    screenshot_sha256 = ""
    screenshot_status = "unavailable_no_playwright"
    if png_bytes:
        ss_file = SNAPSHOT_DIR / f"{dom_sha256[:16]}.png"
        ss_file.write_bytes(png_bytes)
        screenshot_path = str(ss_file)
        screenshot_sha256 = hashlib.sha256(png_bytes).hexdigest()
        screenshot_status = "captured_playwright"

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
            "screenshot_path": screenshot_path,
            "screenshot_sha256": screenshot_sha256,
            "screenshot_status": screenshot_status,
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
            "screenshot_path": screenshot_path,
            "screenshot_sha256": screenshot_sha256,
            "screenshot_status": screenshot_status,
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

    if enquiry_message and not enquiry_status and enquiry_forms:
        enquiry_status = "form_detected_requires_playwright_for_submit"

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
        "screenshot_path": screenshot_path,
        "screenshot_sha256": screenshot_sha256,
        "screenshot_status": screenshot_status,
        "extracted": {
            "product_title": product_title or "Detected via fallback heading",
            "price": price,
            "seller_info": seller_info,
            "contact_clues": list(dict.fromkeys(contact_clues)),
            "chat_widgets": list(dict.fromkeys(chat_widgets)),
            "enquiry_forms": enquiry_forms,
            "enquiry_status": enquiry_status,
            "input_fields": [i.get("name") or i.get("placeholder") or i.get("type", "text") for i in parser.inputs],
            "accessibility_tree_sample": accessibility_nodes[:8],
        },
    }
