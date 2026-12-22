from typing import Any, Dict, List, Optional
from app.config import load_yaml_config
from app.connectors.base import ConnectorStatus, PlatformConnector


class RestrictedPlatformConnector(PlatformConnector):
    """
    Honest connector implementation for platforms requiring Meta/X App Review
    or elevated business permissions. Never reports as live without real API auth.
    """

    def __init__(self, platform_name: str, permissions_summary: str, outstanding_requirements: str):
        self.platform_name = platform_name
        self._permissions = permissions_summary
        self._requirements = outstanding_requirements

    def authenticate(self) -> ConnectorStatus:
        return self.get_status()

    def get_status(self) -> ConnectorStatus:
        return ConnectorStatus(
            platform=self.platform_name,
            account_identifier="Awaiting App Review",
            status="Restricted",
            is_live=False,
            permissions_summary=self._permissions,
            outstanding_requirements=self._requirements,
            last_error="Platform API access requires organizer/vendor App Review.",
        )

    def receive_messages(self, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        return []

    def send_message(self, recipient_id: str, text: str) -> Dict[str, Any]:
        return {
            "ok": False,
            "error": f"{self.platform_name} connector is Restricted: {self._requirements}",
        }

    def fetch_history(self, conversation_id: str) -> List[Dict[str, Any]]:
        return []

    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        return {"supported": False, "note": self._requirements}

    def report_limits(self) -> str:
        return self._requirements


def get_restricted_connectors() -> List[RestrictedPlatformConnector]:
    items = load_yaml_config("platforms.yaml").get("restricted_platforms", [])
    return [
        RestrictedPlatformConnector(
            platform_name=item["platform_name"],
            permissions_summary=item["permissions_summary"],
            outstanding_requirements=item["outstanding_requirements"],
        )
        for item in items
    ]
