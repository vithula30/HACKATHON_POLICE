import email
from email.message import EmailMessage
from email.utils import parseaddr
import imaplib
import re
import smtplib
from typing import Any, Dict, List, Optional

from app.config import load_yaml_config, settings
from app.connectors.base import ConnectorStatus, PlatformConnector


_EM_CFG = load_yaml_config("platforms.yaml").get("email", {})


class EmailConnector(PlatformConnector):
    platform_name = "Email"

    def __init__(
        self,
        email_address: Optional[str] = None,
        app_password: Optional[str] = None,
        imap_host: Optional[str] = None,
        smtp_host: Optional[str] = None,
        smtp_port: Optional[int] = None,
    ):
        self.email_address = (email_address if email_address is not None else settings.email_address).strip()
        self.app_password = (app_password if app_password is not None else settings.email_app_password).strip()
        self.imap_host = (imap_host if imap_host is not None else settings.email_imap_host or _EM_CFG.get("imap_host", "imap.gmail.com")).strip()
        self.smtp_host = (smtp_host if smtp_host is not None else settings.email_smtp_host or _EM_CFG.get("smtp_host", "smtp.gmail.com")).strip()
        self.smtp_port = int(smtp_port if smtp_port is not None else settings.email_smtp_port or _EM_CFG.get("smtp_port", 587))
        self.timeout = float(_EM_CFG.get("timeout_seconds", 10.0))
        self._files: Dict[str, bytes] = {}  # attachments of the mail fetched by this instance

    def authenticate(self) -> ConnectorStatus:
        return self.get_status()

    def get_status(self) -> ConnectorStatus:
        if not self.email_address or not self.app_password:
            return ConnectorStatus(
                platform="Email",
                account_identifier="Not configured",
                status="Pending Approval",
                is_live=False,
                permissions_summary="IMAP/SMTP Email connector (Gmail/Outlook App Password).",
                outstanding_requirements="Set EMAIL_ADDRESS and EMAIL_APP_PASSWORD in .env to activate live email.",
                last_error="Missing Email credentials",
            )
        try:
            with imaplib.IMAP4_SSL(self.imap_host, timeout=self.timeout) as imap:
                imap.login(self.email_address, self.app_password)
                imap.logout()
            return ConnectorStatus(
                platform="Email",
                account_identifier=self.email_address,
                status="Connected",
                is_live=True,
                permissions_summary="IMAP inbox polling + SMTP STARTTLS replies.",
                outstanding_requirements="None (live email account connected).",
            )
        except Exception as exc:
            return ConnectorStatus(
                platform="Email",
                account_identifier=self.email_address,
                status="Error",
                is_live=False,
                permissions_summary="IMAP/SMTP Email connector",
                outstanding_requirements="Verify EMAIL_ADDRESS, EMAIL_APP_PASSWORD, and IMAP access.",
                last_error=str(exc),
            )

    def receive_messages(self, offset: Optional[int] = None, senders: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """Reads only mail from the given case contacts, and leaves it unread in the mailbox."""
        if not self.email_address or not self.app_password or not senders:
            return []
        results: List[Dict[str, Any]] = []
        try:
            with imaplib.IMAP4_SSL(self.imap_host, timeout=self.timeout) as imap:
                imap.login(self.email_address, self.app_password)
                imap.select("INBOX")
                msg_nums = []
                for addr in senders:
                    if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", addr):
                        continue
                    status, data = imap.search(None, "UNSEEN", "FROM", f'"{addr}"')
                    if status == "OK" and data and data[0]:
                        msg_nums += data[0].split()[-20:]
                for num in msg_nums:
                    res, msg_data = imap.fetch(num, "(BODY.PEEK[])")
                    if res != "OK" or not msg_data or not msg_data[0]:
                        continue
                    raw_bytes = msg_data[0][1]
                    if not isinstance(raw_bytes, bytes):
                        continue
                    parsed = email.message_from_bytes(raw_bytes)
                    _, sender_addr = parseaddr(parsed.get("From", ""))
                    if not sender_addr:
                        continue
                    subject = parsed.get("Subject", "").strip()
                    msg_id = (parsed.get("Message-ID") or num.decode()).strip()
                    body = ""
                    if parsed.is_multipart():
                        for part in parsed.walk():
                            if part.get_content_type() == "text/plain" and not part.get("Content-Disposition"):
                                payload = part.get_payload(decode=True)
                                if payload:
                                    body = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                                    break
                    else:
                        payload = parsed.get_payload(decode=True)
                        if payload:
                            body = payload.decode(parsed.get_content_charset() or "utf-8", errors="replace")
                    files = []
                    for part in parsed.walk():
                        data = part.get_payload(decode=True) if part.get_filename() else None
                        if data:
                            ref = f"{msg_id}#{len(files)}"
                            self._files[ref] = data
                            files.append({"ref": ref, "name": part.get_filename()})
                    full_text = f"[{subject}] {body}".strip() if subject else body.strip()
                    full_text = full_text or " ".join(f"[Attachment: {f['name']}]" for f in files)
                    if full_text:
                        results.append(
                            {
                                "sender_email": sender_addr.lower(),
                                "external_msg_id": msg_id,
                                "subject": subject,
                                "text": full_text,
                                "attachments": files,
                            }
                        )
        except Exception as exc:
            self.last_error = f"Could not read the mailbox: {type(exc).__name__}"
            return []
        return results

    def send_message(self, recipient_id: str, text: str) -> Dict[str, Any]:
        if not self.email_address or not self.app_password:
            return {"ok": False, "error": "Missing Email credentials"}
        if "@" not in recipient_id:
            return {"ok": False, "error": "Recipient must be a valid email address."}
        try:
            msg = EmailMessage()
            msg["From"] = self.email_address
            msg["To"] = recipient_id
            msg["Subject"] = "Re: Enquiry Details"
            msg.set_content(text)
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=self.timeout) as smtp:
                smtp.starttls()
                smtp.login(self.email_address, self.app_password)
                smtp.send_message(msg)
            return {"ok": True, "external_msg_id": msg.get("Message-ID", "")}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def fetch_history(self, conversation_id: str) -> Dict[str, Any]:
        """Latest 20 inbox messages from this contact (headers only)."""
        if not self.email_address or not self.app_password:
            return {"ok": False, "error": "Email is not configured."}
        if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", conversation_id):
            return {"ok": False, "error": "Contact is not a valid email address."}
        try:
            out = []
            with imaplib.IMAP4_SSL(self.imap_host, timeout=self.timeout) as imap:
                imap.login(self.email_address, self.app_password)
                imap.select("INBOX", readonly=True)
                _, data = imap.search(None, "FROM", f'"{conversation_id}"')
                for num in (data[0].split() if data and data[0] else [])[-20:]:
                    _, got = imap.fetch(num, "(BODY.PEEK[HEADER])")
                    head = email.message_from_bytes(got[0][1])
                    out.append({
                        "external_msg_id": (head.get("Message-ID") or num.decode()).strip(), "sender": conversation_id,
                        "text": head.get("Subject", ""), "timestamp": head.get("Date", ""),
                    })
            return {"ok": True, "messages": out}
        except Exception as exc:
            return {"ok": False, "error": type(exc).__name__}

    def handle_attachment(self, attachment_ref: str) -> Dict[str, Any]:
        data = self._files.pop(attachment_ref, None)
        return {"ok": True, "data": data} if data else {"ok": False, "error": "Attachment is no longer available"}

    def report_limits(self) -> str:
        return "Requires IMAP enabled and an App Password (e.g., Google App Password for Gmail)."
