# Submission checklist (problem statement, section F)

| Item | Where | State |
|---|---|---|
| 1. Working application and source code | this repository | Done |
| 2. Installation and deployment | [README](../README.md#setup--installation) | Done |
| 3. Connectors and integration documentation | [README](../README.md#api--permission-requirements), `app/connectors/` | Done |
| 4. APIs, permissions and external services | [README](../README.md#api--permission-requirements) | Done |
| 5. Evidence of live integrations | [Discord](live-evidence/discord-2026-12-26.md), [Telegram](live-evidence/telegram-2026-12-26.md) | Both done; **Telegram with the AI model and a Discord screenshot still to be captured** |
| 6. Demonstration accounts and test environment | [Reviewer guide](REVIEWER_GUIDE.md): dashboard logins, simulated messaging and three built-in test shops | Done; our Telegram and Discord test accounts are shown in the live evidence |
| 7. Sample conversation records and intelligence | [docs/sample](sample/) | Done with the AI model on simulated messages |
| 8. Example investigation report | [investigation_report.pdf](sample/investigation_report.pdf) | Done with the AI model on simulated messages |
| 9. Known limitations | [README](../README.md#known-limitations) | Done |

## Demonstration (section E)

Run `python scripts/rehearse_demo.py` first. It checks every step below on a temporary database without contacting real platforms.

1. **Live platforms.** A consenting participant messages the Telegram bot. Home shows "New Telegram contact"; choose **Add to Active Case**, then have them write again. Repeat with Discord by adding the channel ID under Case Details. Replies are automatic.
2. **Autonomous conversation.** The participant says something unexpected. The reply and the "Why this question?" panel show the reaction; `[LLM]` marks model output and `[Template fallback]` marks the rule-based backup.
3. **Extraction.** Send `UPI is demo99 at okicici, call nine eight seven six five four three two one zero`. Each indicator lists its source message.
4. **Correlation.** Send the same UPI ID on the second platform. A Tier 1 link card appears under Intelligence.
5. **Intervention.** Pause the AI, correct an indicator, accept or reject the link.
6. **Websites.** Platforms, Chat with Shop: run Alpha, then Gamma, which has no chat on its landing page.
7. **Export.** Generate the evidence ZIP, run `python scripts/verify_package.py <zip>`, change a file and run it again.
