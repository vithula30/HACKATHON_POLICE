from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import httpx

from app.config import load_yaml_config, settings
from app.connectors.base import ConnectorStatus, PlatformConnector


_WA_CFG = load_yaml_config("platforms.yaml").get("whatsapp", {})


META_MEDIA_HOSTS = ("fbsbx.com", "fbcdn.net", "cdninstagram.com", "whatsapp.net")


def is_meta_media_url(url: str) -> bool:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    return parsed.scheme == "https" and any(host == h or host.endswith("." + h) for h in META_MEDIA_HOSTS)


class WhatsAppConnector(PlatformConnector):
    platform_name = "WhatsApp"

    def __init__(
        self,
        access_token: Optional[str] = None,
        phone_number_id: Optional[str] = None,
    ):
        self.access_token = (access_token if access_token is not None else settings.whatsapp_access_token).strip()
        self.phone_number_id = (phone_number_id if phone_number_id is not None else settings.whatsapp_phone_number_id).strip()
        self.graph_base = (settings.whatsapp_graph_api_base_url or _WA_CFG.get("graph_api_base_url", "https://graph.facebook.com/v19.0")).rstrip("/")
        self.timeout = float(_WA_CFG.get("timeout_seconds", 8.0))

    def authenticate(self) -> ConnectorStatus:
        return self.get_status()

    def get_status(self) -> ConnectorStatus:
        if not self.access_token or not self.phone_number_id:
            return ConnectorStatus(
                platform="WhatsApp",
                account_identifier="Not configured",
                status="Pending Approval",
                is_live=False,
                permissions_summary="WhatsApp Business Cloud API (Meta Graph v19.0) — session replies & webhooks.",
                outstanding_requirements="Provide WHATSAPP_ACCESS_TOKEN, WHATSAPP_PHONE_NUMBER_ID, and WHATSAPP_APP_SECRET from Meta Developer Console.",
                last_error="Missing WhatsApp Cloud API credentials",
            )
        try:
            resp = httpx.get(
                f"{self.graph_base}/{self.phone_number_id}",
                headers={"Authorization": f"Bearer {self.access_token}"},
                timeout=self.timeout,
            )
            data = resp.json()
            if resp.status_code == 200:
                display = data.get("display_phone_number", self.phone_number_id)
                return ConnectorStatus(
                    platform="WhatsApp",
                    account_identifier=display,
                    status="Connected",
                    is_live=True,
                    permissions_summary="Meta Cloud API: inbound webhook + 24h customer-service window replies.",
                    outstanding_requirements="None (test business number active).",
                )
            return ConnectorStatus(
                platform="WhatsApp",
                account_identifier=self.phone_number_id,
                status="Error",
                is_live=False,
                permissions_summary="WhatsApp Business Cloud API",
                outstanding_requirements="Refresh Meta access token / verify phone_number_id.",
                last_error=data.get("error", {}).get("message", f"HTTP {resp.status_code}"),
            )
        except Exception as exc:
            return ConnectorStatus(
                platform="WhatsApp",
                account_identifier=self.phone_number_id,
                status="Error",
                is_live=False,
                permissions_summary="WhatsApp Business Cloud API",
                outstanding_requirements="Check network connectivity to graph.facebook.com.",
                last_error=str(exc),
            )

    def receive_messages(self, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        return []  # Delivered via webhook (/api/webhooks/whatsapp)

    def send_message(self, recipient_id: str, text: str) -> Dict[str, Any]:
        if not self.access_token or not self.phone_number_id:
            return {"ok": False, "error": "Missing WhatsApp Cloud API credentials"}
        try:
            resp = httpx.post(
                f"{self.graph_base}/{self.phone_number_id}/messages",
                headers={"Authorization": f"Bearer {self.access_token}"},
                json={
                    "messaging_product": "whatsapp",
                    "to": recipient_id,
                    "type": "text",
                    "text": {"body": text},
                },
                timeout=self.timeout,
            )
            data = resp.json()
            if resp.status_code in (200, 201) and data.get("messages"):
                return {"ok": True, "external_msg_id": data["messages"][0]["id"]}
            return {"ok": False, "error": data.get("error", {}).get("message", f"HTTP {resp.status_code}")}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def fetch_history(self, conversation_id: str) -> Dict[str, Any]:
        return {"ok": False, "error": "The WhatsApp Cloud API has no message history; messages arrive by webhook only."}

    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        """Download received media: look up its address by media ID, then fetch it with the same token."""
        if not self.access_token:
            return {"ok": False, "error": "Missing WhatsApp Cloud API credentials"}
        headers = {"Authorization": f"Bearer {self.access_token}"}
        try:
            url = httpx.get(f"{self.graph_base}/{attachment_ref}", headers=headers, timeout=self.timeout).json().get("url", "")
            if not is_meta_media_url(url):
                return {"ok": False, "error": "No valid Meta media address returned"}
            resp = httpx.get(url, headers=headers, timeout=30.0)
            resp.raise_for_status()
            return {"ok": True, "data": resp.content}
        except Exception as exc:
            return {"ok": False, "error": type(exc).__name__}

    def report_limits(self) -> str:
        return "24-hour customer service window applies; outbound initiation outside 24h requires approved Meta message templates."
