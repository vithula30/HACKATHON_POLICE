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
        try:
            data = httpx.get(f"{self.base_url}/getUpdates", params=params, timeout=self.timeout).json()
        except Exception as exc:
            self.last_error = f"Could not read Telegram: {type(exc).__name__}"
            return []
        if not data.get("ok"):
            self.last_error = f"Telegram refused the request: {data.get('description', 'unknown error')}"
            return []
        results = []
        for upd in data.get("result", []):
            msg = upd.get("message") or upd.get("edited_message")
            if not msg:
                continue
            files = [
                {"ref": f["file_id"], "name": f.get("file_name", f"{kind}_{msg.get('message_id')}{ext}")}
                for kind, ext in (("photo", ".jpg"), ("document", ""), ("audio", ".mp3"), ("voice", ".ogg"), ("video", ".mp4"))
                if (f := msg.get(kind) if kind != "photo" else (msg.get("photo") or [None])[-1])
            ]
            text = msg.get("text") or msg.get("caption") or " ".join(f"[Attachment: {f['name']}]" for f in files)
            if not text:
                text = "[Unsupported Telegram message type]"
            chat = msg.get("chat", {})
            sender = msg.get("from", {})
            results.append(
                {
                    "update_id": upd["update_id"],
                    "chat_id": str(chat.get("id")),
                    "sender_handle": f"@{sender.get('username')}" if sender.get("username") else str(sender.get("id")),
                    "external_msg_id": str(msg.get("message_id")),
                    "text": text,
                    "attachments": files,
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

    def fetch_history(self, conversation_id: str) -> Dict[str, Any]:
        return {"ok": False, "error": "Telegram bots cannot read past messages; only new ones are delivered."}

    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        """Download one received file by its file_id."""
        try:
            info = httpx.get(f"{self.base_url}/getFile", params={"file_id": attachment_ref}, timeout=self.timeout).json()
            if not info.get("ok"):
                return {"ok": False, "error": info.get("description", "getFile failed")}
            url = self.base_url.replace("/bot", "/file/bot", 1) + "/" + info["result"]["file_path"]
            resp = httpx.get(url, timeout=30.0)
            resp.raise_for_status()
            return {"ok": True, "data": resp.content}
        except Exception as exc:
            return {"ok": False, "error": type(exc).__name__}  # the message could contain the bot token

    def report_limits(self) -> str:
        return "Telegram Bot API cannot initiate DMs to arbitrary users; test participant must message the bot first."
