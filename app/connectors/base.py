from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class ConnectorStatus:
    platform: str
    account_identifier: str
    status: str  # Connected | Restricted | Pending Approval | Error
    is_live: bool
    permissions_summary: str
    outstanding_requirements: str
    last_error: str = ""


class PlatformConnector(ABC):
    """Standardized connector interface independent of AI modules."""

    last_error: str = ""  # why the latest receive_messages() call failed

    platform_name: str = ""

    @abstractmethod
    def authenticate(self) -> ConnectorStatus:
        ...

    @abstractmethod
    def receive_messages(self, offset: Optional[int] = None) -> List[Dict[str, Any]]:
        ...

    @abstractmethod
    def send_message(self, recipient_id: str, text: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    def fetch_history(self, conversation_id: str) -> Dict[str, Any]:
        """Returns {"ok": True, "messages": [...]} oldest first, or {"ok": False, "error": why}."""
        ...

    @abstractmethod
    def get_status(self) -> ConnectorStatus:
        ...

    @abstractmethod
    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    def report_limits(self) -> str:
        ...
