"""Feature extraction: header checks, body analysis, attachment scoring."""

from __future__ import annotations

import logging
import re
from html.parser import HTMLParser
from typing import NamedTuple

from .parser import AttachmentInfo, ParsedEmail
from .utils import (
    count_subdomains,
    domain_from_email,
    extract_urls,
    is_ip_address,
    registrable_domain,
    url_domain,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


class FeatureHit(NamedTuple):
    """Single scored indicator."""
    feature: str   # machine-readable key
    points: int    # contribution (positive = suspicious, negative = legit)
    reason: str    # human-readable explanation


# ---------------------------------------------------------------------------
# Configurable sets / lists
# ---------------------------------------------------------------------------

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly",
    "goo.gl", "buff.ly", "rb.gy", "shorturl.at", "tiny.cc",
})

SUSPECT_TLDS = frozenset({
    "xyz", "top", "buzz", "club", "work", "click", "loan", "gq",
    "ml", "cf", "ga", "tk", "cam", "rest", "icu", "surf",
})

DANGEROUS_EXTENSIONS = frozenset({
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd",
    ".ps1", ".msi", ".dll", ".com", ".pif", ".wsf", ".wsh",
})

SHORTCUT_EXTENSIONS = frozenset({".lnk", ".url"})

MACRO_OFFICE_EXTENSIONS = frozenset({".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"})

CLASSIC_OFFICE_EXTENSIONS = frozenset({".doc", ".xls", ".ppt", ".dot", ".xlt", ".pot"})

ARCHIVE_EXTENSIONS = frozenset({".zip", ".rar", ".7z", ".iso", ".img", ".tar", ".gz", ".bz2"})

HTML_EXTENSIONS = frozenset({".html", ".htm", ".shtml", ".hta"})

PHISHING_KEYWORDS = [
    r"\burgent\b", r"\bverify\b", r"\bsuspended\b", r"\baccount\b",
    r"\bpassword\b", r"\bmot de passe\b", r"\bvérifier\b", r"\bpaiement\b",
    r"\binvoice\b", r"\bfacture\b", r"\bcolis\b", r"\bdhl\b",
    r"\bla poste\b", r"\bmicrosoft\b", r"\bgoogle\b", r"\bsécurité\b",
    r"\bconfirmer\b", r"\bcliquez ici\b", r"\bclick here\b",
    r"\bsign in\b", r"\blog in\b", r"\bconfirm your\b",
    r"\bupdate your\b", r"\bexpired\b", r"\blocked\b",
    r"\bunauthorized\b", r"\baction required\b",
]

_KEYWORD_PATTERNS = [re.compile(kw, re.IGNORECASE) for kw in PHISHING_KEYWORDS]

GENERIC_SALUTATIONS = [
    re.compile(r"\bdear\s+customer\b", re.IGNORECASE),
    re.compile(r"\bcher\s+client\b", re.IGNORECASE),
    re.compile(r"\bdear\s+user\b", re.IGNORECASE),
    re.compile(r"\bdear\s+sir\b", re.IGNORECASE),
    re.compile(r"\bdear\s+madam\b", re.IGNORECASE),
    re.compile(r"\bdear\s+valued\b", re.IGNORECASE),
    re.compile(r"\bdear\s+account\s+holder\b", re.IGNORECASE),
]


# ---------------------------------------------------------------------------
# Header features
# ---------------------------------------------------------------------------

def check_authentication_results(parsed: ParsedEmail) -> list[FeatureHit]:
    """Inspect Authentication-Results and ARC-Authentication-Results headers."""
    hits: list[FeatureHit] = []
    all_results = " ".join(parsed.authentication_results + parsed.arc_authentication_results).lower()

    if not all_results.strip():
        hits.append(FeatureHit("auth_results_missing", 5, "No Authentication-Results header present"))
        return hits

    # SPF
    if re.search(r"\bspf\s*=\s*(fail|softfail|neutral)", all_results):
        hits.append(FeatureHit("spf_fail", 15, "SPF check failed or softfailed"))
    elif re.search(r"\bspf\s*=\s*pass", all_results):
        hits.append(FeatureHit("spf_pass", -5, "SPF passed"))

    # DKIM
    if re.search(r"\bdkim\s*=\s*fail", all_results):
        hits.append(FeatureHit("dkim_fail", 15, "DKIM signature verification failed"))
    elif re.search(r"\bdkim\s*=\s*pass", all_results):
        hits.append(FeatureHit("dkim_pass", -5, "DKIM passed"))

    # DMARC
    if re.search(r"\bdmarc\s*=\s*fail", all_results):
        hits.append(FeatureHit("dmarc_fail", 20, "DMARC policy check failed"))
    elif re.search(r"\bdmarc\s*=\s*pass", all_results):
        hits.append(FeatureHit("dmarc_pass", -5, "DMARC passed"))

    return hits


def check_header_domain_mismatches(parsed: ParsedEmail) -> list[FeatureHit]:
    """Check for domain mismatches between From, Return-Path, Reply-To, Message-ID."""
    hits: list[FeatureHit] = []
    from_domain = registrable_domain(domain_from_email(parsed.from_))

    if not from_domain:
        return hits

    # Return-Path
    rp_domain = registrable_domain(domain_from_email(parsed.return_path))
    if rp_domain and rp_domain != from_domain:
        hits.append(FeatureHit(
            "return_path_mismatch", 10,
            f"Return-Path domain ({rp_domain}) differs from From domain ({from_domain})",
        ))

    # Reply-To
    rt_domain = registrable_domain(domain_from_email(parsed.reply_to))
    if rt_domain and rt_domain != from_domain:
        hits.append(FeatureHit(
            "reply_to_mismatch", 10,
            f"Reply-To domain ({rt_domain}) differs from From domain ({from_domain})",
        ))

    # Message-ID
    mid = parsed.message_id.strip("<>")
    mid_domain = registrable_domain(domain_from_email(mid)) if "@" in mid else ""
    if mid_domain and mid_domain != from_domain:
        hits.append(FeatureHit(
            "message_id_mismatch", 5,
            f"Message-ID domain ({mid_domain}) differs from From domain ({from_domain})",
        ))

    return hits


def check_header_anomalies(parsed: ParsedEmail) -> list[FeatureHit]:
    """Flag missing or anomalous headers."""
    hits: list[FeatureHit] = []

    if not parsed.date:
        hits.append(FeatureHit("no_date", 5, "Date header is missing"))

    if not parsed.subject.strip():
        hits.append(FeatureHit("empty_subject", 3, "Subject is empty"))

    if not parsed.user_agent and not parsed.x_mailer:
        hits.append(FeatureHit("no_mailer", 1, "No User-Agent or X-Mailer header (weak signal)"))

    received_count = len(parsed.received)
    if received_count <= 1:
        hits.append(FeatureHit(
            "short_received_chain", 5,
            f"Very short Received chain ({received_count} hop(s))",
        ))

    return hits


# ---------------------------------------------------------------------------
# Body / URL features
# ---------------------------------------------------------------------------

def check_urls(parsed: ParsedEmail) -> list[FeatureHit]:
    """Analyse URLs extracted from body (plain + HTML)."""
    hits: list[FeatureHit] = []
    all_text = (parsed.body_plain or "") + "\n" + (parsed.body_html or "")
    urls = extract_urls(all_text)
    unique_urls = list(dict.fromkeys(urls))  # deduplicate, preserve order

    if len(unique_urls) >= 10:
        hits.append(FeatureHit("many_urls", 10, f"Email contains {len(unique_urls)} unique URLs"))
    elif len(unique_urls) >= 5:
        hits.append(FeatureHit("several_urls", 5, f"Email contains {len(unique_urls)} unique URLs"))

    ip_seen = False
    punycode_seen = False
    at_seen = False
    shortener_seen = False
    subdomain_seen = False
    suspect_tld_seen = False

    for u in unique_urls:
        host = url_domain(u)
        if not host:
            continue

        if not ip_seen and is_ip_address(host):
            hits.append(FeatureHit("url_ip_host", 12, f"URL uses IP address as host: {host}"))
            ip_seen = True

        if not punycode_seen and "xn--" in host:
            hits.append(FeatureHit("url_punycode", 10, f"URL contains punycode domain: {host}"))
            punycode_seen = True

        if not at_seen and "@" in u.split("//", 1)[-1]:
            hits.append(FeatureHit("url_at_sign", 8, f"URL contains '@' sign: {u[:80]}"))
            at_seen = True

        if not shortener_seen and host in URL_SHORTENERS:
            hits.append(FeatureHit("url_shortener", 8, f"URL uses known shortener: {host}"))
            shortener_seen = True

        if not subdomain_seen and count_subdomains(host) >= 4:
            hits.append(FeatureHit("url_many_subdomains", 6, f"URL has many subdomains: {host}"))
            subdomain_seen = True

        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if not suspect_tld_seen and tld in SUSPECT_TLDS:
            hits.append(FeatureHit("url_suspect_tld", 4, f"URL has suspect TLD: .{tld}"))
            suspect_tld_seen = True

    return hits


class _LinkParser(HTMLParser):
    """Minimal HTML parser to extract <a href> vs display text, and <form>/<input> tags."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []  # (href, display_text)
        self._current_href: str | None = None
        self._current_text: list[str] = []
        self.has_form = False
        self.has_password_input = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_dict = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a":
            self._current_href = attr_dict.get("href", "")
            self._current_text = []
        if tag == "form":
            self.has_form = True
        if tag == "input":
            input_type = attr_dict.get("type", "").lower()
            input_name = attr_dict.get("name", "").lower()
            if input_type == "password" or "password" in input_name or "login" in input_name:
                self.has_password_input = True

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._current_href is not None:
            display = "".join(self._current_text).strip()
            self.links.append((self._current_href, display))
            self._current_href = None
            self._current_text = []


def check_html_content(parsed: ParsedEmail) -> list[FeatureHit]:
    """Inspect HTML body for forms, password fields, and misleading links."""
    hits: list[FeatureHit] = []
    html = parsed.body_html
    if not html:
        return hits

    try:
        lp = _LinkParser()
        lp.feed(html)
    except Exception:
        logger.debug("HTML parsing failed, skipping HTML content checks.")
        return hits

    if lp.has_form or lp.has_password_input:
        hits.append(FeatureHit(
            "html_form_or_password", 15,
            "HTML body contains a form or password/login input field",
        ))

    # Check for misleading link text
    _URL_LIKE = re.compile(r"^https?://", re.IGNORECASE)
    for href, display in lp.links:
        if not display or not href:
            continue
        # Only flag if the display text itself looks like a URL
        if _URL_LIKE.match(display):
            href_domain = registrable_domain(url_domain(href))
            display_domain = registrable_domain(url_domain(display))
            if href_domain and display_domain and href_domain != display_domain:
                hits.append(FeatureHit(
                    "html_misleading_link", 10,
                    f"Link text shows '{display_domain}' but href points to '{href_domain}'",
                ))
                break  # one hit is enough

    return hits


def check_phishing_keywords(parsed: ParsedEmail) -> list[FeatureHit]:
    """Scan body for phishing-related keywords. Cumulative score capped at 10."""
    hits: list[FeatureHit] = []
    text = ((parsed.body_plain or "") + " " + (parsed.body_html or "") + " " + (parsed.subject or "")).lower()
    matched: list[str] = []
    total = 0
    for pat in _KEYWORD_PATTERNS:
        if pat.search(text):
            matched.append(pat.pattern)
            total += 2
            if total >= 10:
                break

    if matched:
        capped = min(total, 10)
        hits.append(FeatureHit(
            "phishing_keywords", capped,
            f"Phishing keywords detected ({len(matched)} matches, capped at {capped}pts): "
            + ", ".join(m.strip("\\b") for m in matched[:5])
            + ("..." if len(matched) > 5 else ""),
        ))
    return hits


def check_generic_salutations(parsed: ParsedEmail) -> list[FeatureHit]:
    """Detect generic greetings."""
    text = (parsed.body_plain or "") + " " + (parsed.body_html or "")
    for pat in GENERIC_SALUTATIONS:
        if pat.search(text):
            return [FeatureHit("generic_salutation", 5, f"Generic salutation detected: {pat.pattern}")]
    return []


# ---------------------------------------------------------------------------
# Attachment features
# ---------------------------------------------------------------------------

def _extension(filename: str | None) -> str:
    """Return lowercased extension including the dot, or '' if none."""
    if not filename:
        return ""
    idx = filename.rfind(".")
    return filename[idx:].lower() if idx != -1 else ""


def _has_double_extension(filename: str | None) -> bool:
    """Return True if filename has a double extension like 'file.pdf.exe'."""
    if not filename:
        return False
    parts = filename.rsplit(".", 2)
    return len(parts) >= 3 and len(parts[-1]) <= 5 and len(parts[-2]) <= 5


def _ext_from_content_type(ct: str) -> str:
    """Rough mapping of content-type to expected extension family."""
    ct = ct.lower().split(";")[0].strip()
    mapping = {
        "application/pdf": ".pdf",
        "application/zip": ".zip",
        "application/x-zip-compressed": ".zip",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
        "application/msword": ".doc",
        "application/vnd.ms-excel": ".xls",
        "application/vnd.ms-powerpoint": ".ppt",
        "text/html": ".html",
        "application/x-msdownload": ".exe",
        "application/x-executable": ".exe",
        "application/javascript": ".js",
        "text/javascript": ".js",
        "image/jpeg": ".jpg",
        "image/png": ".png",
    }
    return mapping.get(ct, "")


def check_attachments(parsed: ParsedEmail) -> list[FeatureHit]:
    """Score attachments by type, extension, and consistency."""
    hits: list[FeatureHit] = []

    for att in parsed.attachments:
        ext = _extension(att.filename)
        fname = att.filename or "(unnamed)"

        if ext in DANGEROUS_EXTENSIONS:
            hits.append(FeatureHit(
                "att_dangerous_ext", 25,
                f"Dangerous executable/script attachment: {fname}",
            ))
        elif ext in SHORTCUT_EXTENSIONS:
            hits.append(FeatureHit(
                "att_shortcut", 20,
                f"Shortcut file attachment: {fname}",
            ))
        elif ext in MACRO_OFFICE_EXTENSIONS:
            hits.append(FeatureHit(
                "att_macro_office", 15,
                f"Macro-enabled Office attachment: {fname}",
            ))
        elif ext in ARCHIVE_EXTENSIONS:
            hits.append(FeatureHit(
                "att_archive", 10,
                f"Archive attachment: {fname}",
            ))
        elif ext in HTML_EXTENSIONS:
            hits.append(FeatureHit(
                "att_html", 12,
                f"HTML file attachment: {fname}",
            ))
        elif ext in CLASSIC_OFFICE_EXTENSIONS:
            hits.append(FeatureHit(
                "att_classic_office", 8,
                f"Classic Office format (may contain macros): {fname}",
            ))
        elif ext == ".pdf":
            hits.append(FeatureHit(
                "att_pdf", 3,
                f"PDF attachment (weak signal): {fname}",
            ))

        # Double extension
        if _has_double_extension(att.filename):
            hits.append(FeatureHit(
                "att_double_ext", 15,
                f"Double extension detected: {fname}",
            ))

        # Content-type vs extension mismatch
        if ext and att.content_type:
            expected_ext = _ext_from_content_type(att.content_type)
            if expected_ext and ext != expected_ext:
                # Only flag clear mismatches, not just different-but-compatible types
                hits.append(FeatureHit(
                    "att_ct_mismatch", 8,
                    f"Content-Type ({att.content_type}) inconsistent with extension ({ext}): {fname}",
                ))

    return hits


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------

def extract_all_features(parsed: ParsedEmail) -> list[FeatureHit]:
    """Run all feature extractors and return combined hit list."""
    all_hits: list[FeatureHit] = []
    all_hits.extend(check_authentication_results(parsed))
    all_hits.extend(check_header_domain_mismatches(parsed))
    all_hits.extend(check_header_anomalies(parsed))
    all_hits.extend(check_urls(parsed))
    all_hits.extend(check_html_content(parsed))
    all_hits.extend(check_phishing_keywords(parsed))
    all_hits.extend(check_generic_salutations(parsed))
    all_hits.extend(check_attachments(parsed))
    return all_hits
