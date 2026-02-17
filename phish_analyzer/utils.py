"""Utility helpers: domain extraction, safe decoding, URL parsing, temp file management."""

from __future__ import annotations

import logging
import os
import re
import tempfile
from email.utils import parseaddr
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Domain helpers
# ---------------------------------------------------------------------------

def extract_email_address(header_value: str) -> str:
    """Return the bare email address from a header value like 'Name <a@b.com>'."""
    if not header_value:
        return ""
    _, addr = parseaddr(header_value)
    return addr.lower().strip()


def domain_from_email(address: str) -> str:
    """Return the domain part of an email address (lowercase)."""
    addr = extract_email_address(address) if "<" in address or " " in address else address.lower().strip()
    if "@" in addr:
        return addr.split("@", 1)[1]
    return ""


def registrable_domain(domain: str) -> str:
    """Best-effort registrable domain without network lookups.

    Simple heuristic: return last two labels (e.g. 'mail.example.com' -> 'example.com').
    Known limitation: does not handle multi-part TLDs like .co.uk correctly.
    """
    if not domain:
        return ""
    parts = domain.rstrip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------

# Regex to capture http(s) URLs in free text.  Intentionally liberal.
_URL_RE = re.compile(
    r"https?://[^\s\"'>)\]\}]+",
    re.IGNORECASE,
)


def extract_urls(text: str) -> list[str]:
    """Extract all http/https URLs from *text* (plain-text or raw HTML)."""
    if not text:
        return []
    urls = _URL_RE.findall(text)
    cleaned: list[str] = []
    for u in urls:
        u = u.rstrip(".,;:!?')\"}>]")
        if u:
            cleaned.append(u)
    return cleaned


def url_domain(url: str) -> str:
    """Return the hostname from a URL (lowercase), empty string on failure."""
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower()
    except Exception:
        return ""


def count_subdomains(hostname: str) -> int:
    """Count the number of labels in *hostname* minus 2 (the registrable part)."""
    if not hostname:
        return 0
    parts = hostname.rstrip(".").split(".")
    return max(0, len(parts) - 2)


_IP_HOST_RE = re.compile(
    r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
)


def is_ip_address(hostname: str) -> bool:
    """Return True if *hostname* looks like a bare IPv4 address."""
    return bool(_IP_HOST_RE.match(hostname or ""))


# ---------------------------------------------------------------------------
# Safe decode
# ---------------------------------------------------------------------------

def safe_decode(payload: bytes, charset: Optional[str] = None) -> str:
    """Decode *payload* trying *charset* first, then utf-8, then latin-1."""
    for enc in (charset, "utf-8", "latin-1"):
        if enc is None:
            continue
        try:
            return payload.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return payload.decode("latin-1", errors="replace")


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------

def ensure_directory(path: str | Path) -> Path:
    """Create directory (and parents) if it does not exist. Returns Path."""
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def write_temp_file(data: bytes, suffix: str = ".eml", directory: str | Path | None = None) -> Path:
    """Write *data* to a temporary file and return its Path.

    Caller is responsible for deleting the file when done.
    """
    dir_str = str(directory) if directory else None
    fd, path = tempfile.mkstemp(suffix=suffix, dir=dir_str)
    os.write(fd, data)
    os.close(fd)
    return Path(path)
