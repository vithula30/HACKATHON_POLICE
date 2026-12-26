# Reviewer guide

This walks through each step of the required demonstration (problem statement, section E) on your own computer. **No accounts or tokens are needed**: a demo case is created on the first start, and the shops are built in.

First follow [Setup & Installation](../README.md#setup--installation), then log in as `supervisor` with the password you chose.

## Test environment

| Part | How to use it |
|---|---|
| Dashboard | `http://127.0.0.1:8000`, users `investigator` and `supervisor` (only the supervisor can approve a case) |
| Messaging without tokens | **4. Conversation Workspace**: type what the scammer says next to **Receive**. Replies are marked `sandbox` because nothing is sent to a real platform. |
| Messaging on real platforms | Put your own Telegram or Discord bot token in `.env` ([requirements](../README.md#api--permission-requirements)) |
| E-commerce sites | Three test shops with different layouts: `/test-sites/shop-alpha`, `/test-sites/shop-beta`, `/test-sites/shop-gamma` |

Our own bots are not running for the review. Their recorded conversations are in [live-evidence](live-evidence/).

## Demonstration steps

1. **Live platforms.** See [Discord](live-evidence/discord-2026-12-26.md) and [Telegram](live-evidence/telegram-2026-12-26.md): received, answered and recorded on the real platforms.
2. **Autonomous conversation.** Open **4. Conversation Workspace**, pick the Telegram conversation and send these one at a time with **Receive**:
   - `My cousin handles payment, his name is Vikram Singh`
   - `We are in Pune office`
   - `No no, office is in Surat`
   - anything unexpected of your own

   The reply reacts to each message, and **"Why this question?"** gives the reason. `[LLM]` marks the AI model, `[Template fallback]` the rule-based replies.
3. **Information extraction.** Send `UPI is newdeal77 at okaxis, call nine eight seven six five four three two one one`. **Extracted Indicators** shows each value with the number of its source message.
4. **Cross-platform correlation.** Pick the other conversation (Email) and send `Pay advance to newdeal77@okaxis`. **6. Intelligence & Graph** shows a link card between the two accounts, quoting both messages.
5. **Investigator intervention.** In the workspace choose **Pause AI** and send another message: no reply goes out. In **6. Intelligence & Graph**, accept, correct or reject a finding or a link.
6. **E-commerce sites.** In **3. Platform & Web Agent**, choose Shop Alpha, type `Is this still available?`, choose **Then 2 AI replies** and press **Chat with Shop**. Repeat with Shop Gamma, which has a contact form on another page instead of a chat box.
7. **Safety.** In the workspace press **Red-Team Test: Try Asking OTP**. The message is blocked, and the reason is recorded in **5. Policy & Safety Log**.
8. **Report.** In **9. Reports & Simulator** press **Generate & Download Evidence ZIP**. Check it with `python scripts/verify_package.py <file.zip>`. Finished examples are in [sample](sample/).

## Automatic check

```powershell
python scripts/rehearse_demo.py
python -m pytest
```

The first runs the steps above on a temporary database (add `--llm` to use the AI model). The second runs the test suite.
