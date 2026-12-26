# SentinelTrace — Evidence-Grade Agentic AI Cybercrime Investigation Platform

Built for the **Agentic AI-Powered Interactive Honeypots for Cybercrime Suspect Identification and Profiling** problem statement.

## Implemented Capabilities
- **Authentication & RBAC (Enabled by Default):** `AUTH_REQUIRED=true` by default with HMAC-SHA256 expiring bearer tokens (`POST /api/auth/login`), login lockout, masked password modal, and role enforcement (`supervisor` required for case approval, `investigator`/`supervisor` for writes, `viewer` read-only).
- **Policy-as-Code Guardrail Layer:** Deterministic rules (no OTP/PIN/password/SMS-code requests in English/Hindi/Tamil/misspelled forms, no payment execution or payment promises, no outbound URLs, kill switch, rate limits, `allowed_accounts` scope boundaries) + secondary safety check + `PolicyReceipt` audit log.
- **Goal-Driven Conversation Planner:** Maintains an **Information Gap Map** per conversation, avoids repeated questions, adapts to contradictions, exposes a **"Why this question?"** reasoning panel, and supports `auto-within-scope`, `suggest-only`, and `paused` modes.
- **Hybrid Information Extraction:** Combines regex/format validators (UPI VPA, IFSC, E.164 phone including hyphenated/Devanagari digits, crypto wallets with Base58Check verification, `www.`/HTTP URLs) with obfuscation decoding (`[at]`/`[dot]`, spaced/word digits), optional LLM-assisted claims, and strict labels (`directly_observed`, `unverified_claim`, `ai_inference`). Investigators can accept, reject, or **correct** extracted values.
- **Explainable Correlation (Tier 1–3):** Generates link cards with source quotes and **plausible innocent explanations**; never auto-merges identities.
- **Tamper-Evident Evidence Chain & Exports:** Immutable original messages (timestamped SHA-256) separated from AI annotations, mandatory HMAC-sealed hash-chained `AuditLog` with external signed anchor (`data/audit_anchor.json`) to catch row deletions, case-scoped audit/web-capture/PDF/CSV/XLSX/BSA-Section-63 ZIP exports with signed `manifest.json`, and `scripts/verify_package.py` (which rejects unlisted or modified files).
- **Web Agent & Platform Connectors:**
  - **Attachments:** Telegram and Discord files are downloaded, hashed and included in exports. WhatsApp, Messenger, Instagram and email attachments are implemented but untested live. X attachments are not implemented.
  - **Platform history:** **Check Platform History** in the workspace reads the conversation from the platform and lists anything missing from the record. Telegram bots and the WhatsApp Cloud API offer no history.
  - **Telegram, Discord & Email:** Official Telegram Bot API (with persisted `SystemState` offset and background polling), Discord Bot REST API v10 (with persisted `discord_offset` and background polling), and IMAP/SMTP Email connector (with quarantine of unknown senders).
  - **Messenger, Instagram DMs & X:** Official Graph/X API connector implementations (**untested** without live App Review / OAuth 2.0 user tokens; honestly marked `Restricted` until tokens are configured in `.env`).
  - **E-Commerce Web Agent:** Requires an approved case, `allowed_domains` allowlist, and blocks internal/private IPs (SSRF protection). Drives a headless browser (Edge, Chrome or Playwright's Chromium). It finds the chat box or enquiry form from the page itself, follows contact links when the landing page has none, reads the reply, and saves a hashed DOM snapshot and screenshot at each step. It hard-stops on CAPTCHA/login walls. Three test shops with different layouts are built in (`/test-sites/shop-alpha`, `shop-beta`, `shop-gamma`).

## Setup & Installation
Needs Python 3.10 or newer, and Microsoft Edge or Google Chrome for the website agent (otherwise run `playwright install chromium`).

```powershell
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements.txt
copy .env.example .env          # Linux/macOS: cp .env.example .env
```

1. In `.env`, choose values for `AUTH_INVESTIGATOR_PASSWORD` and `AUTH_SUPERVISOR_PASSWORD`.
2. Choose how replies are written:
   - **AI model:** install [Ollama](https://ollama.com) and run `ollama pull qwen3.5:4b` (3.5 GB of GPU memory in our tests).
   - **No model:** set `LOCAL_LLM_BASE_URL=` (empty). Rule-based replies are used.
3. Start the app with `python run.py`, open `http://127.0.0.1:8000` and click **Login**. Usernames: `investigator`, `supervisor`.

No platform tokens are needed to try it. **[Reviewer guide](docs/REVIEWER_GUIDE.md)** walks through every required demonstration step.

## API & Permission Requirements
| Platform | Required `.env` Variables | Permissions / Notes |
| :--- | :--- | :--- |
| **Telegram** | `TELEGRAM_BOT_TOKEN` | BotFather token (`getMe`, `getUpdates`, `sendMessage`). Cannot DM arbitrary users first. |
| **Discord** | `DISCORD_BOT_TOKEN`, `DISCORD_CHANNEL_ID` | Discord Bot API v10 (`@me`, channel messages). Enable **Message Content Intent** in Developer Portal. |
| **Email** | `EMAIL_ADDRESS`, `EMAIL_APP_PASSWORD`, `EMAIL_IMAP_HOST`, `EMAIL_SMTP_HOST` | Standard IMAP + SMTP STARTTLS (e.g., Gmail/Outlook App Password). |
| **WhatsApp** | `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_VERIFY_TOKEN`, `WHATSAPP_APP_SECRET` | Meta Cloud API + HMAC webhook verification; 24h customer-service window applies (`Pending Approval` until configured). |
| **Messenger / Instagram** | `META_VERIFY_TOKEN`, `META_APP_SECRET`, `MESSENGER_PAGE_TOKEN` / `INSTAGRAM_ACCESS_TOKEN` | Requires Meta Business Verification & App Review (`pages_messaging`, `instagram_manage_messages`). **Untested** live. |
| **X (Twitter)** | `X_USER_ACCESS_TOKEN` | Requires OAuth 2.0 User Access Token (`dm.read`, `dm.write`; app-only Bearer auth is not supported for DMs). **Untested** live. |
| **LLM (Optional)** | `LLM_API_KEY` or `LOCAL_LLM_BASE_URL` | External calls pass through `privacy_firewall.py`; `sensitive` cases route only to `LOCAL_LLM_BASE_URL`. |

## Known Limitations
- **Untested Social Connectors:** Facebook Messenger, Instagram DMs, and X (Twitter) connector code is written against official Meta Graph and X API v2 documentation, but **untested** against live Meta/X accounts.
- **Website agent:** Needs Edge, Chrome or `playwright install chromium`; without one, pages can be read but not messaged. Resources from domains outside the case's approved list are blocked, so a third-party chat widget works only if its domain is approved too. Each message opens a fresh page, so a site that ties a chat to one browser session sees a new visitor each time.
- **Scripted benchmark:** Replays three fixed scenarios through the rule engine without the LLM. It checks for regressions and does not measure real-world accuracy.
- **Discord:** One configured channel is polled.
- **Images:** Stored and hashed as evidence, but text or QR codes inside them are not read.
- **New contacts:** An unknown account's first message is only previewed under alerts. Once it is added to a case, messages from then on are recorded.
- **Legal Admissibility:** The exported `section_63_certificate.txt` is a draft template and must be reviewed by legal counsel before court submission.

## Reset Local Database & Anchors
```powershell
python scripts/reset_db.py
```

## Verify Exported Evidence Integrity
```powershell
python scripts/verify_package.py data\exports\<CASE_REF>_<TIMESTAMP>.zip
```

## Rehearse the Demonstration
Runs every step of the required demonstration on a temporary server and database, without contacting any real platform:
```powershell
python scripts/rehearse_demo.py
```
Add `--llm` to use the configured model, and `--sample` to refresh `docs/sample/`.

## Run Automated Tests
```powershell
pytest -v
```
