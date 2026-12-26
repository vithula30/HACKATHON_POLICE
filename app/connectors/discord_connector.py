from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import httpx

from app.config import load_yaml_config, settings
from app.connectors.base import ConnectorStatus, PlatformConnector


_DC_CFG = load_yaml_config("platforms.yaml").get("discord", {})


class DiscordConnector(PlatformConnector):
    platform_name = "Discord"

    def __init__(self, bot_token: Optional[str] = None, channel_id: Optional[str] = None):
        self.bot_token = (bot_token if bot_token is not None else settings.discord_bot_token).strip()
        self.channel_id = (channel_id if channel_id is not None else settings.discord_channel_id).strip()
        self.api_base = (settings.discord_api_base_url or _DC_CFG.get("api_base_url", "https://discord.com/api/v10")).rstrip("/")
        self.timeout = float(_DC_CFG.get("timeout_seconds", 8.0))

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bot {self.bot_token}"}

    def authenticate(self) -> ConnectorStatus:
        return self.get_status()

    def get_status(self) -> ConnectorStatus:
        if not self.bot_token:
            return ConnectorStatus(
                platform="Discord",
                account_identifier="Not configured",
                status="Pending Approval",
                is_live=False,
                permissions_summary="Discord Bot REST API v10: channel messages receive/send for authorized test channels.",
                outstanding_requirements="Set DISCORD_BOT_TOKEN and DISCORD_CHANNEL_ID in .env to activate live messaging.",
                last_error="Missing DISCORD_BOT_TOKEN",
            )
        try:
            resp = httpx.get(f"{self.api_base}/users/@me", headers=self._headers(), timeout=self.timeout)
            data = resp.json()
            if resp.status_code == 200 and data.get("id"):
                uname = data.get("username", "discord_bot")
                return ConnectorStatus(
                    platform="Discord",
                    account_identifier=f"@{uname}",
                    status="Connected",
                    is_live=True,
                    permissions_summary="Discord Bot API v10: read channel messages, send replies, attachments.",
                    outstanding_requirements="None (live Discord bot connected).",
                )
            return ConnectorStatus(
                platform="Discord",
                account_identifier="Invalid token",
                status="Error",
                is_live=False,
                permissions_summary="Discord Bot API v10",
                outstanding_requirements="Provide a valid DISCORD_BOT_TOKEN.",
                last_error=data.get("message", f"HTTP {resp.status_code}"),
            )
        except Exception as exc:
            return ConnectorStatus(
                platform="Discord",
                account_identifier="Connection failed",
                status="Error",
                is_live=False,
                permissions_summary="Discord Bot API v10",
                outstanding_requirements="Verify network access to discord.com and valid token.",
                last_error=str(exc),
            )

    def receive_messages(self, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        if not self.bot_token or not self.channel_id:
            return []
        params: Dict[str, Any] = {"limit": 25}
        if offset is not None:
            params["after"] = str(offset)
        try:
            resp = httpx.get(
                f"{self.api_base}/channels/{self.channel_id}/messages",
                headers=self._headers(),
                params=params,
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                self.last_error = f"Discord returned HTTP {resp.status_code} when reading the channel."
                return []
            msgs = resp.json()
            results = []
            # Discord returns newest first; process oldest first
            for m in reversed(msgs):
                author = m.get("author", {})
                if author.get("bot"):
                    continue
                files = [{"ref": a["url"], "name": a.get("filename", "file")} for a in m.get("attachments", [])]
                text = (m.get("content") or "").strip() or " ".join(f"[Attachment: {f['name']}]" for f in files)
                if not text:
                    continue
                results.append(
                    {
                        "message_id": str(m["id"]),
                        "channel_id": str(m.get("channel_id", self.channel_id)),
                        "sender_handle": f"@{author.get('username', author.get('id', 'discord_user'))}",
                        "external_msg_id": str(m["id"]),
                        "text": text,
                        "attachments": files,
                    }
                )
            return results
        except Exception as exc:
            self.last_error = f"Could not read Discord: {type(exc).__name__}"
            return []

    def send_message(self, recipient_id: str, text: str) -> Dict[str, Any]:
        if not self.bot_token:
            return {"ok": False, "error": "Missing DISCORD_BOT_TOKEN"}
        target_channel = recipient_id if recipient_id.isdigit() else self.channel_id
        if not target_channel or not target_channel.isdigit():
            return {"ok": False, "error": "Discord target must be a numeric channel_id (or set DISCORD_CHANNEL_ID)."}
        try:
            resp = httpx.post(
                f"{self.api_base}/channels/{target_channel}/messages",
                headers=self._headers(),
                json={"content": text},
                timeout=self.timeout,
            )
            data = resp.json()
            if resp.status_code in (200, 201) and data.get("id"):
                return {"ok": True, "external_msg_id": str(data["id"])}
            return {"ok": False, "error": data.get("message", f"HTTP {resp.status_code}")}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def fetch_history(self, conversation_id: str) -> Dict[str, Any]:
        """Latest 50 messages of the channel, including the bot's own."""
        channel = conversation_id if conversation_id.isdigit() else self.channel_id
        if not self.bot_token or not channel:
            return {"ok": False, "error": "Discord is not configured."}
        try:
            resp = httpx.get(f"{self.api_base}/channels/{channel}/messages", headers=self._headers(), params={"limit": 50}, timeout=self.timeout)
            if resp.status_code != 200:
                return {"ok": False, "error": f"Discord returned HTTP {resp.status_code}"}
            return {"ok": True, "messages": [
                {
                    "external_msg_id": str(m["id"]), "sender": m.get("author", {}).get("username", ""),
                    "text": m.get("content") or " ".join(f"[Attachment: {a.get('filename', 'file')}]" for a in m.get("attachments", [])),
                    "timestamp": m.get("timestamp", ""),
                }
                for m in reversed(resp.json())
            ]}
        except Exception as exc:
            return {"ok": False, "error": type(exc).__name__}

    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        """Download one received file; only Discord's own CDN hosts are fetched."""
        if urlparse(attachment_ref).hostname not in ("cdn.discordapp.com", "media.discordapp.net"):
            return {"ok": False, "error": "Not a Discord CDN address"}
        try:
            resp = httpx.get(attachment_ref, timeout=30.0)
            resp.raise_for_status()
            return {"ok": True, "data": resp.content}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def report_limits(self) -> str:
        return "Requires Message Content Intent enabled in Discord Developer Portal for reading message text."
