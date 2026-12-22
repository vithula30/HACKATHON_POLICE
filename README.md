# SentinelTrace — Evidence-Grade Agentic AI Cybercrime Investigation Platform

Built for the **Agentic AI-Powered Interactive Honeypots for Cybercrime Suspect Identification and Profiling** problem statement.

## Key Capabilities
- **Policy-as-Code Guardrail Layer:** Deterministic rules (no OTP/password solicitation, no payment execution, no malicious links, kill switch, scope boundaries) + semantic safety classifier + visible decision receipts.
- **Goal-Driven Conversation Planner:** Maintains an **Information Gap Map** per conversation, avoids repeated questions, adapts to contradictions, and exposes a **"Why this question?"** reasoning panel.
- **Hybrid Information Extraction:** Combines NLP/LLM with deterministic validators (UPI VPA, IFSC, E.164 phone, crypto wallets, URLs), obfuscation decoding (`nine eight...`, `at`/`dot`, spaced digits), and Hinglish/Tamil-English cues, strictly classified into `directly_observed`, `unverified_claim`, and `ai_inference`.
- **Explainable Correlation (Tier 1–3):** Generates link cards with source quotes and **plausible innocent explanations**; never auto-merges identities.
- **Tamper-Evident Evidence Chain:** Immutable original messages separated from AI annotations, SHA-256 hash-chained audit log, PDF/CSV/XLSX export mapped 1:1 to all **17 PS Section C fields**, and `scripts/verify_package.py`.
- **Self-Healing E-Commerce Web Agent:** Adaptive semantic DOM analysis across differently structured sites (`/test-sites/shop-alpha` and `/test-sites/shop-beta`), layout-mutation recovery, and hard-stops on CAPTCHA/login walls.

## Quick Start
```powershell
python -m pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
Open `http://127.0.0.1:8000` in your browser.

## Optional Live API Configuration (Environment Variables)
- `TELEGRAM_BOT_TOKEN` — Activates live Telegram Bot API (`getMe`, `getUpdates`, `sendMessage`).
- `WHATSAPP_ACCESS_TOKEN` & `WHATSAPP_PHONE_NUMBER_ID` — Activates live Meta WhatsApp Business Cloud API.
- `LLM_API_KEY` (plus optional `LLM_BASE_URL`, `LLM_MODEL`) — Enables external LLM planning behind the PII Privacy Firewall (offline hybrid planner runs automatically if unset).

## Verify Exported Evidence Integrity
```powershell
python scripts/verify_package.py data\exports\<CASE_REF>_<TIMESTAMP>.zip
```

## Run Automated Tests
```powershell
pytest -v
```
