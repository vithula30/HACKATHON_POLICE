from typing import Any, Dict, List, Optional
import httpx

from app.config import load_yaml_config, settings
from app.connectors.base import ConnectorStatus, PlatformConnector


_TG_CFG = load_yaml_config("platforms.yaml").get("telegram", {})


class TelegramConnector(PlatformConnector):
    platform_name = "Telegram"

    def __init__(self, bot_token: Optional[str] = None):
        self.bot_token = (bot_token if bot_token is not None else settings.telegram_bot_token).strip()
        api_base = (settings.telegram_api_base_url or _TG_CFG.get("api_base_url", "https://api.telegram.org")).rstrip("/")
        self.timeout = float(_TG_CFG.get("timeout_seconds", 8.0))
        self.base_url = f"{api_base}/bot{self.bot_token}" if self.bot_token else ""

    def authenticate(self) -> ConnectorStatus:
        return self.get_status()

    def get_status(self) -> ConnectorStatus:
        if not self.bot_token:
            return ConnectorStatus(
                platform="Telegram",
                account_identifier="Not configured",
                status="Pending Approval",
                is_live=False,
                permissions_summary="Bot API receive/send for authorized test chats once bot token is supplied.",
                outstanding_requirements="Set TELEGRAM_BOT_TOKEN (from @BotFather) to activate live end-to-end messaging.",
                last_error="Missing TELEGRAM_BOT_TOKEN",
            )
        try:
            resp = httpx.get(f"{self.base_url}/getMe", timeout=self.timeout)
            data = resp.json()
            if resp.status_code == 200 and data.get("ok"):
                username = data["result"].get("username", "telegram_bot")
                return ConnectorStatus(
                    platform="Telegram",
                    account_identifier=f"@{username}",
                    status="Connected",
                    is_live=True,
                    permissions_summary="Official Telegram Bot API: getUpdates, sendMessage, attachments.",
                    outstanding_requirements="None (live test bot connected).",
                )
            return ConnectorStatus(
                platform="Telegram",
                account_identifier="Invalid token",
                status="Error",
                is_live=False,
                permissions_summary="Telegram Bot API",
                outstanding_requirements="Provide a valid TELEGRAM_BOT_TOKEN.",
                last_error=data.get("description", f"HTTP {resp.status_code}"),
            )
        except Exception as exc:
            return ConnectorStatus(
                platform="Telegram",
                account_identifier="Connection failed",
                status="Error",
                is_live=False,
                permissions_summary="Telegram Bot API",
                outstanding_requirements="Verify network access to api.telegram.org and valid token.",
                last_error=str(exc),
            )

    def receive_messages(self, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        if not self.bot_token:
            return []
        params = {"timeout": 1}
        if offset is not None:
            params["offset"] = offset
        resp = httpx.get(f"{self.base_url}/getUpdates", params=params, timeout=self.timeout)
        data = resp.json()
        if not data.get("ok"):
            return []
        results = []
        for upd in data.get("result", []):
            msg = upd.get("message") or upd.get("edited_message")
            if not msg or "text" not in msg:
                continue
            chat = msg.get("chat", {})
            sender = msg.get("from", {})
            results.append(
                {
                    "update_id": upd["update_id"],
                    "chat_id": str(chat.get("id")),
                    "sender_handle": f"@{sender.get('username')}" if sender.get("username") else str(sender.get("id")),
                    "external_msg_id": str(msg.get("message_id")),
                    "text": msg["text"],
                }
            )
        return results

    def send_message(self, recipient_id: str, text: str) -> Dict[str, Any]:
        if not self.bot_token:
            return {"ok": False, "error": "Missing TELEGRAM_BOT_TOKEN"}
        try:
            resp = httpx.post(
                f"{self.base_url}/sendMessage",
                json={"chat_id": recipient_id, "text": text},
                timeout=self.timeout,
            )
            data = resp.json()
            if resp.status_code == 200 and data.get("ok"):
                return {"ok": True, "external_msg_id": str(data["result"]["message_id"])}
            return {"ok": False, "error": data.get("description", f"HTTP {resp.status_code}")}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def fetch_history(self, conversation_id: str) -> List[Dict[str, Any]]:
        return []  # Telegram Bot API only delivers updates via webhook/getUpdates

    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        return {"supported": True, "note": "Telegram getFile API supported for authorized media."}

    def report_limits(self) -> str:
        return "Telegram Bot API cannot initiate DMs to arbitrary users; test participant must message the bot first."
