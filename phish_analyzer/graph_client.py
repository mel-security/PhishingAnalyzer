"""Microsoft Graph API client for mailbox access and email sending."""

from __future__ import annotations

import logging
import time
from typing import Any, Optional

import msal
import requests

logger = logging.getLogger(__name__)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPES_APP = ["https://graph.microsoft.com/.default"]
GRAPH_SCOPES_DELEGATED = ["https://graph.microsoft.com/Mail.Read",
                          "https://graph.microsoft.com/Mail.Send"]


class GraphClient:
    """Thin wrapper around Microsoft Graph API using MSAL for auth."""

    def __init__(self, settings: dict[str, Any]) -> None:
        az = settings["azure"]
        self._tenant_id: str = az["tenant_id"]
        self._client_id: str = az["client_id"]
        self._client_secret: str = az["client_secret"]
        self._auth_mode: str = az.get("auth_mode", "client_credentials")
        self._username: str = az.get("username", "")
        self._password: str = az.get("password", "")
        self._token_cache: Optional[dict] = None
        self._token_expires: float = 0

        authority = f"https://login.microsoftonline.com/{self._tenant_id}"

        if self._auth_mode == "ropc":
            # Delegated permissions via ROPC (Resource Owner Password Credentials)
            self._app = msal.PublicClientApplication(
                client_id=self._client_id,
                authority=authority,
            )
        else:
            # Application permissions (client_credentials)
            self._app = msal.ConfidentialClientApplication(
                client_id=self._client_id,
                client_credential=self._client_secret,
                authority=authority,
            )

    # ------------------------------------------------------------------
    # Token management
    # ------------------------------------------------------------------

    def _acquire_token(self) -> str:
        """Acquire or refresh an access token. Returns the bearer token string."""
        now = time.time()
        if self._token_cache and now < self._token_expires - 60:
            return self._token_cache["access_token"]

        if self._auth_mode == "ropc":
            result = self._app.acquire_token_by_username_password(
                username=self._username,
                password=self._password,
                scopes=GRAPH_SCOPES_DELEGATED,
            )
        else:
            result = self._app.acquire_token_for_client(
                scopes=GRAPH_SCOPES_APP,
            )

        if "access_token" not in result:
            error = result.get("error_description", result.get("error", "unknown"))
            raise RuntimeError(f"Failed to acquire Graph token: {error}")

        self._token_cache = result
        self._token_expires = now + result.get("expires_in", 3600)
        logger.debug("Graph token acquired (mode=%s).", self._auth_mode)
        return result["access_token"]

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._acquire_token()}",
            "Content-Type": "application/json",
        }

    # ------------------------------------------------------------------
    # Mail reading
    # ------------------------------------------------------------------

    def list_messages(
        self,
        mailbox: str,
        folder: str = "Inbox",
        unread_only: bool = True,
        top: int = 10,
    ) -> list[dict[str, Any]]:
        """List messages in *mailbox*/*folder*.

        Returns a list of Graph message objects (id, subject, from, hasAttachments, …).
        """
        url = f"{GRAPH_BASE}/users/{mailbox}/mailFolders/{folder}/messages"
        params: dict[str, str] = {
            "$top": str(top),
            "$orderby": "receivedDateTime desc",
            "$select": "id,subject,from,receivedDateTime,hasAttachments,isRead,body",
        }
        if unread_only:
            params["$filter"] = "isRead eq false"

        resp = requests.get(url, headers=self._headers(), params=params, timeout=30)
        resp.raise_for_status()
        return resp.json().get("value", [])

    def get_attachments(self, mailbox: str, message_id: str) -> list[dict[str, Any]]:
        """Return all attachments for a given message."""
        url = f"{GRAPH_BASE}/users/{mailbox}/messages/{message_id}/attachments"
        params = {"$top": "25"}
        resp = requests.get(url, headers=self._headers(), params=params, timeout=30)
        resp.raise_for_status()
        return resp.json().get("value", [])

    def mark_as_read(self, mailbox: str, message_id: str) -> None:
        """Mark a message as read."""
        url = f"{GRAPH_BASE}/users/{mailbox}/messages/{message_id}"
        resp = requests.patch(
            url, headers=self._headers(), json={"isRead": True}, timeout=15,
        )
        resp.raise_for_status()
        logger.debug("Message %s marked as read.", message_id)

    def get_message_raw(self, mailbox: str, message_id: str) -> bytes:
        """Download raw MIME content of a message (useful as fallback)."""
        url = f"{GRAPH_BASE}/users/{mailbox}/messages/{message_id}/$value"
        headers = self._headers()
        headers["Content-Type"] = "application/octet-stream"
        resp = requests.get(url, headers=headers, timeout=30)
        resp.raise_for_status()
        return resp.content

    # ------------------------------------------------------------------
    # Mail sending
    # ------------------------------------------------------------------

    def send_mail(
        self,
        from_address: str,
        to_addresses: list[str],
        subject: str,
        html_body: str,
        importance: str = "normal",
    ) -> None:
        """Send an email via Graph API.

        Parameters
        ----------
        from_address : str
            Must be a mailbox the app has SendAs permission on.
        to_addresses : list[str]
            Recipient email addresses.
        subject, html_body : str
            Email content.
        importance : str
            "low", "normal", or "high".
        """
        url = f"{GRAPH_BASE}/users/{from_address}/sendMail"
        payload = {
            "message": {
                "subject": subject,
                "body": {"contentType": "HTML", "content": html_body},
                "toRecipients": [
                    {"emailAddress": {"address": a}} for a in to_addresses
                ],
                "importance": importance,
            },
            "saveToSentItems": False,
        }
        resp = requests.post(url, headers=self._headers(), json=payload, timeout=30)
        resp.raise_for_status()
        logger.info("Email sent to %s (subject=%r).", to_addresses, subject)

    def reply_to_message(
        self,
        mailbox: str,
        message_id: str,
        html_body: str,
    ) -> None:
        """Reply to an existing message."""
        url = f"{GRAPH_BASE}/users/{mailbox}/messages/{message_id}/reply"
        payload = {
            "message": {
                "body": {"contentType": "HTML", "content": html_body},
            },
        }
        resp = requests.post(url, headers=self._headers(), json=payload, timeout=30)
        resp.raise_for_status()
        logger.info("Reply sent for message %s.", message_id)
