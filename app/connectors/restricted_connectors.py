from typing import Any, Dict, List, Optional
import httpx
from app.config import load_yaml_config, settings
from app.connectors.base import ConnectorStatus, PlatformConnector


class MetaGraphDMConnector(PlatformConnector):
    """Official Meta Graph API connector for Facebook Messenger and Instagram DMs."""

    def __init__(self, platform_name: str, token: str, permissions_summary: str, outstanding_requirements: str):
        self.platform_name = platform_name
        self.token = token.strip()
        self._permissions = permissions_summary
        self._requirements = outstanding_requirements
        self.graph_base = (settings.whatsapp_graph_api_base_url or "https://graph.facebook.com/v19.0").rstrip("/")

    def authenticate(self) -> ConnectorStatus:
        return self.get_status()

    def get_status(self) -> ConnectorStatus:
        if not self.token:
            return ConnectorStatus(
                platform=self.platform_name,
                account_identifier="Awaiting App Review",
                status="Restricted",
                is_live=False,
                permissions_summary=self._permissions,
                outstanding_requirements=self._requirements,
                last_error="Platform API access requires Meta Business Verification & App Review.",
            )
        try:
            resp = httpx.get(f"{self.graph_base}/me", params={"access_token": self.token}, timeout=8.0)
            data = resp.json()
            if resp.status_code == 200 and data.get("id"):
                return ConnectorStatus(
                    platform=self.platform_name,
                    account_identifier=data.get("name") or data["id"],
                    status="Connected",
                    is_live=True,
                    permissions_summary=self._permissions,
                    outstanding_requirements="None (Meta Graph token verified).",
                )
            return ConnectorStatus(
                platform=self.platform_name,
                account_identifier="Invalid Token",
                status="Error",
                is_live=False,
                permissions_summary=self._permissions,
                outstanding_requirements=self._requirements,
                last_error=data.get("error", {}).get("message", f"HTTP {resp.status_code}"),
            )
        except Exception as exc:
            return ConnectorStatus(
                platform=self.platform_name,
                account_identifier="Connection failed",
                status="Error",
                is_live=False,
                permissions_summary=self._permissions,
                outstanding_requirements=self._requirements,
                last_error=str(exc),
            )

    def receive_messages(self, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        return []  # Delivered via Meta Webhook

    def send_message(self, recipient_id: str, text: str) -> Dict[str, Any]:
        if not self.token:
            return {"ok": False, "error": f"{self.platform_name} connector is Restricted: {self._requirements}"}
        try:
            resp = httpx.post(
                f"{self.graph_base}/me/messages",
                params={"access_token": self.token},
                json={"recipient": {"id": recipient_id}, "message": {"text": text}},
                timeout=8.0,
            )
            data = resp.json()
            if resp.status_code == 200 and data.get("message_id"):
                return {"ok": True, "external_msg_id": data["message_id"]}
            return {"ok": False, "error": data.get("error", {}).get("message", f"HTTP {resp.status_code}")}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def fetch_history(self, conversation_id: str) -> List[Dict[str, Any]]:
        return []

    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        return {"supported": bool(self.token), "note": self._requirements}

    def report_limits(self) -> str:
        return self._requirements


class XDirectMessageConnector(PlatformConnector):
    """Official X API v2 Direct Message connector."""

    platform_name = "X (Twitter)"

    def __init__(self, token: str, permissions_summary: str, outstanding_requirements: str):
        self.token = token.strip()
        self._permissions = permissions_summary
        self._requirements = outstanding_requirements

    def authenticate(self) -> ConnectorStatus:
        return self.get_status()

    def get_status(self) -> ConnectorStatus:
        if not self.token:
            return ConnectorStatus(
                platform=self.platform_name,
                account_identifier="Awaiting App Review",
                status="Restricted",
                is_live=False,
                permissions_summary=self._permissions,
                outstanding_requirements=self._requirements,
                last_error="X API v2 DM endpoints require elevated OAuth2/Basic+ tier.",
            )
        try:
            resp = httpx.get(
                "https://api.x.com/2/users/me",
                headers={"Authorization": f"Bearer {self.token}"},
                timeout=8.0,
            )
            data = resp.json()
            if resp.status_code == 200 and data.get("data"):
                return ConnectorStatus(
                    platform=self.platform_name,
                    account_identifier=f"@{data['data'].get('username', 'x_user')}",
                    status="Connected",
                    is_live=True,
                    permissions_summary=self._permissions,
                    outstanding_requirements="None (X API token verified).",
                )
            return ConnectorStatus(
                platform=self.platform_name,
                account_identifier="Invalid Token",
                status="Error",
                is_live=False,
                permissions_summary=self._permissions,
                outstanding_requirements=self._requirements,
                last_error=data.get("detail", f"HTTP {resp.status_code}"),
            )
        except Exception as exc:
            return ConnectorStatus(
                platform=self.platform_name,
                account_identifier="Connection failed",
                status="Error",
                is_live=False,
                permissions_summary=self._permissions,
                outstanding_requirements=self._requirements,
                last_error=str(exc),
            )

    def receive_messages(self, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        if not self.token:
            return []
        try:
            resp = httpx.get(
                "https://api.x.com/2/dm_events",
                headers={"Authorization": f"Bearer {self.token}"},
                params={"dm_event.fields": "id,text,sender_id,created_at"},
                timeout=8.0,
            )
            if resp.status_code != 200:
                return []
            return resp.json().get("data", [])
        except Exception:
            return []

    def send_message(self, recipient_id: str, text: str) -> Dict[str, Any]:
        if not self.token:
            return {"ok": False, "error": f"{self.platform_name} connector is Restricted: {self._requirements}"}
        try:
            resp = httpx.post(
                f"https://api.x.com/2/dm_conversations/with/{recipient_id}/messages",
                headers={"Authorization": f"Bearer {self.token}"},
                json={"text": text},
                timeout=8.0,
            )
            data = resp.json()
            if resp.status_code in (200, 201) and data.get("data"):
                return {"ok": True, "external_msg_id": data["data"].get("dm_event_id", "")}
            return {"ok": False, "error": data.get("detail", f"HTTP {resp.status_code}")}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def fetch_history(self, conversation_id: str) -> List[Dict[str, Any]]:
        return []

    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        return {"supported": bool(self.token), "note": self._requirements}

    def report_limits(self) -> str:
        return self._requirements


def get_restricted_connectors() -> List[PlatformConnector]:
    items = {i["platform_name"]: i for i in load_yaml_config("platforms.yaml").get("restricted_platforms", [])}
    fb = items.get("Facebook Messenger", {})
    ig = items.get("Instagram DMs", {})
    x_cfg = items.get("X (Twitter)", {})
    return [
        MetaGraphDMConnector(
            "Facebook Messenger",
            settings.messenger_page_token,
            fb.get("permissions_summary", ""),
            fb.get("outstanding_requirements", ""),
        ),
        MetaGraphDMConnector(
            "Instagram DMs",
            settings.instagram_access_token,
            ig.get("permissions_summary", ""),
            ig.get("outstanding_requirements", ""),
        ),
        XDirectMessageConnector(
            settings.x_user_access_token,
            x_cfg.get("permissions_summary", ""),
            x_cfg.get("outstanding_requirements", ""),
        ),
    ]
