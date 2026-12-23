from typing import Any, Dict, List, Optional
import httpx

from app.config import load_yaml_config, settings
from app.connectors.base import ConnectorStatus, PlatformConnector


_WA_CFG = load_yaml_config("platforms.yaml").get("whatsapp", {})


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
                outstanding_requirements="Provide WHATSAPP_ACCESS_TOKEN and WHATSAPP_PHONE_NUMBER_ID from Meta Developer Console.",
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
        # WhatsApp Cloud API delivers inbound messages via webhook (/api/webhooks/whatsapp)
        return []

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

    def fetch_history(self, conversation_id: str) -> List[Dict[str, Any]]:
        return []

    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        return {"supported": True, "note": "Media ID download supported via Meta Graph Media endpoint."}

    def report_limits(self) -> str:
        return "24-hour customer service window applies; outbound initiation outside 24h requires approved Meta message templates."
