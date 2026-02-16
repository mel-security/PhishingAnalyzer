"""EML parser: extracts headers, body parts, and attachment metadata."""

from __future__ import annotations

import email
import email.policy
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .utils import safe_decode

logger = logging.getLogger(__name__)

# Safety limits
MAX_BODY_BYTES = 1_048_576  # 1 MB per body part
MAX_ATTACHMENTS = 20


@dataclass
class AttachmentInfo:
    filename: Optional[str]
    content_type: str
    size: int  # bytes


@dataclass
class ParsedEmail:
    # Raw header values (may be None when absent)
    from_: str = ""
    to: str = ""
    cc: str = ""
    subject: str = ""
    date: str = ""
    message_id: str = ""
    return_path: str = ""
    reply_to: str = ""
    sender: str = ""
    received: list[str] = field(default_factory=list)
    mime_version: str = ""
    content_type: str = ""
    user_agent: str = ""
    x_mailer: str = ""
    authentication_results: list[str] = field(default_factory=list)
    arc_authentication_results: list[str] = field(default_factory=list)

    # Body content (decoded text)
    body_plain: str = ""
    body_html: str = ""

    # Attachments metadata (no raw content stored)
    attachments: list[AttachmentInfo] = field(default_factory=list)


def parse_eml(path: str | Path) -> ParsedEmail:
    """Parse an .eml file and return a :class:`ParsedEmail`.

    Raises
    ------
    FileNotFoundError
        If *path* does not exist.
    ValueError
        If the file cannot be parsed as an email message.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"EML file not found: {path}")

    raw = path.read_bytes()
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
    except Exception as exc:
        raise ValueError(f"Failed to parse EML: {exc}") from exc

    result = ParsedEmail()

    # ---- Headers ----
    result.from_ = msg.get("From", "") or ""
    result.to = msg.get("To", "") or ""
    result.cc = msg.get("Cc", "") or ""
    result.subject = msg.get("Subject", "") or ""
    result.date = msg.get("Date", "") or ""
    result.message_id = msg.get("Message-ID", "") or ""
    result.return_path = msg.get("Return-Path", "") or ""
    result.reply_to = msg.get("Reply-To", "") or ""
    result.sender = msg.get("Sender", "") or ""
    result.mime_version = msg.get("MIME-Version", "") or ""
    result.content_type = msg.get("Content-Type", "") or ""
    result.user_agent = msg.get("User-Agent", "") or ""
    result.x_mailer = msg.get("X-Mailer", "") or ""

    # Multi-valued headers
    result.received = [v for v in msg.get_all("Received", []) if v]
    result.authentication_results = [
        v for v in msg.get_all("Authentication-Results", []) if v
    ]
    result.arc_authentication_results = [
        v for v in msg.get_all("ARC-Authentication-Results", []) if v
    ]

    # ---- Body parts & attachments ----
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachment_count = 0

    for part in msg.walk():
        ct = part.get_content_type()
        disposition = str(part.get("Content-Disposition", ""))

        # Attachment detection
        if part.is_attachment() or "attachment" in disposition.lower():
            if attachment_count >= MAX_ATTACHMENTS:
                logger.warning("Attachment limit (%d) reached, skipping rest.", MAX_ATTACHMENTS)
                break
            fname = part.get_filename()
            payload = part.get_payload(decode=True)
            size = len(payload) if payload else 0
            result.attachments.append(
                AttachmentInfo(filename=fname, content_type=ct, size=size)
            )
            attachment_count += 1
            continue

        # Inline body parts
        if ct == "text/plain":
            text = _decode_part(part)
            if text:
                plain_parts.append(text[:MAX_BODY_BYTES])
        elif ct == "text/html":
            text = _decode_part(part)
            if text:
                html_parts.append(text[:MAX_BODY_BYTES])
        elif part.get_content_maintype() not in ("multipart",):
            # Treat other non-multipart inline parts as attachments
            if attachment_count < MAX_ATTACHMENTS:
                fname = part.get_filename()
                payload = part.get_payload(decode=True)
                size = len(payload) if payload else 0
                result.attachments.append(
                    AttachmentInfo(filename=fname, content_type=ct, size=size)
                )
                attachment_count += 1

    result.body_plain = "\n".join(plain_parts)[:MAX_BODY_BYTES]
    result.body_html = "\n".join(html_parts)[:MAX_BODY_BYTES]

    logger.info(
        "Parsed EML: subject=%r, attachments=%d, plain_len=%d, html_len=%d",
        result.subject,
        len(result.attachments),
        len(result.body_plain),
        len(result.body_html),
    )
    return result


def _decode_part(part: email.message.Message) -> str:
    """Safely decode a MIME part payload to string."""
    payload = part.get_payload(decode=True)
    if payload is None:
        return ""
    charset = part.get_content_charset()
    return safe_decode(payload, charset)
