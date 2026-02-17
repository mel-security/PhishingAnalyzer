"""Mailbox listener: polls an Office 365 mailbox via Microsoft Graph for phishing reports."""

from __future__ import annotations

import base64
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .graph_client import GraphClient
from .utils import ensure_directory, write_temp_file

logger = logging.getLogger(__name__)


@dataclass
class IncomingReport:
    """Represents a phishing report received from the O365 Report button."""
    message_id: str                     # Graph message ID
    subject: str
    reporter_email: str                 # who clicked the phishing button
    received_at: str
    eml_paths: list[Path] = field(default_factory=list)       # extracted .eml files
    attachment_paths: list[Path] = field(default_factory=list) # other attachments from the .eml
    raw_body: str = ""


class MailboxListener:
    """Polls an O365 mailbox for new phishing report messages."""

    def __init__(self, graph: GraphClient, settings: dict[str, Any]) -> None:
        self._graph = graph
        mb = settings["mailbox"]
        self._address: str = mb["address"]
        self._folder: str = mb.get("folder", "Inbox")
        self._poll_interval: int = int(mb.get("poll_interval_seconds", 30))
        self._mark_read: bool = bool(mb.get("mark_read_after_processing", True))
        self._batch_size: int = int(mb.get("batch_size", 10))

        work_dir = settings.get("paths", {}).get("work_dir", "/tmp/phish-analyzer/work")
        self._work_dir = ensure_directory(work_dir)

    def poll_once(self) -> list[IncomingReport]:
        """Check for new unread messages, extract .eml attachments, return reports."""
        try:
            messages = self._graph.list_messages(
                mailbox=self._address,
                folder=self._folder,
                unread_only=True,
                top=self._batch_size,
            )
        except Exception as exc:
            logger.error("Failed to list messages: %s", exc)
            return []

        if not messages:
            logger.debug("No new messages.")
            return []

        logger.info("Found %d new message(s) in %s.", len(messages), self._address)
        reports: list[IncomingReport] = []

        for msg in messages:
            try:
                report = self._process_message(msg)
                if report:
                    reports.append(report)
            except Exception as exc:
                logger.error("Error processing message %s: %s", msg.get("id", "?"), exc)

        return reports

    def poll_loop(self):
        """Infinite polling generator yielding IncomingReport batches."""
        while True:
            reports = self.poll_once()
            if reports:
                yield reports
            time.sleep(self._poll_interval)

    def _process_message(self, msg: dict[str, Any]) -> IncomingReport | None:
        """Extract .eml attachments from a Graph message object."""
        msg_id = msg["id"]
        subject = msg.get("subject", "(no subject)")
        from_obj = msg.get("from", {}).get("emailAddress", {})
        reporter = from_obj.get("address", "unknown")
        received = msg.get("receivedDateTime", "")

        logger.info("Processing message: %s from %s (subject=%r)", msg_id[:12], reporter, subject)

        # Fetch attachments
        try:
            attachments = self._graph.get_attachments(self._address, msg_id)
        except Exception as exc:
            logger.error("Failed to get attachments for %s: %s", msg_id[:12], exc)
            return None

        report = IncomingReport(
            message_id=msg_id,
            subject=subject,
            reporter_email=reporter,
            received_at=received,
        )

        for att in attachments:
            name = att.get("name", "")
            content_bytes_b64 = att.get("contentBytes", "")
            content_type = att.get("contentType", "")

            if not content_bytes_b64:
                logger.debug("Attachment %r has no contentBytes, skipping.", name)
                continue

            try:
                raw = base64.b64decode(content_bytes_b64)
            except Exception:
                logger.warning("Failed to decode attachment %r.", name)
                continue

            # .eml attachments are the reported phishing emails
            if name.lower().endswith(".eml") or content_type == "message/rfc822":
                path = write_temp_file(raw, suffix=".eml", directory=self._work_dir)
                report.eml_paths.append(path)
                logger.info("Extracted .eml attachment: %s (%d bytes)", name, len(raw))
            else:
                # Other attachments from the report envelope
                suffix = Path(name).suffix if name else ".bin"
                path = write_temp_file(raw, suffix=suffix, directory=self._work_dir)
                report.attachment_paths.append(path)

        # If no .eml found, try to download the raw MIME of the message itself
        # (some report configurations embed inline rather than as attachment)
        if not report.eml_paths:
            logger.info("No .eml attachment found, downloading raw MIME for message %s.", msg_id[:12])
            try:
                raw_mime = self._graph.get_message_raw(self._address, msg_id)
                path = write_temp_file(raw_mime, suffix=".eml", directory=self._work_dir)
                report.eml_paths.append(path)
            except Exception as exc:
                logger.warning("Failed to download raw MIME for %s: %s", msg_id[:12], exc)

        # Mark as read
        if self._mark_read:
            try:
                self._graph.mark_as_read(self._address, msg_id)
            except Exception as exc:
                logger.warning("Failed to mark message %s as read: %s", msg_id[:12], exc)

        if not report.eml_paths:
            logger.warning("No analyzable content in message %s.", msg_id[:12])
            return None

        return report
