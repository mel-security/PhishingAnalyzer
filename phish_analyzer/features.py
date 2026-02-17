"""Feature extraction: header checks, body analysis, attachment scoring.

All point values are read from a weights dict (see config.py / scoring_weights.yaml).
When *weights* is ``None``, built-in defaults from ``config.DEFAULT_WEIGHTS`` are used.
"""

from __future__ import annotations

import logging
import re
from html.parser import HTMLParser
from typing import Any, NamedTuple

from .config import DEFAULT_WEIGHTS, w
from .parser import ParsedEmail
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
# Configurable sets / lists (loaded from weights or defaults)
# ---------------------------------------------------------------------------

_DEFAULT_URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly",
    "goo.gl", "buff.ly", "rb.gy", "shorturl.at", "tiny.cc",
})

_DEFAULT_SUSPECT_TLDS = frozenset({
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

_DEFAULT_KEYWORDS = [
    "urgent", "verify", "suspended", "account", "password",
    "mot de passe", "vérifier", "paiement", "invoice", "facture",
    "colis", "dhl", "la poste", "microsoft", "google",
    "sécurité", "confirmer", "cliquez ici", "click here",
    "sign in", "log in", "confirm your", "update your",
    "expired", "locked", "unauthorized", "action required",
]

GENERIC_SALUTATIONS = [
    re.compile(r"\bdear\s+customer\b", re.IGNORECASE),
    re.compile(r"\bcher\s+client\b", re.IGNORECASE),
    re.compile(r"\bdear\s+user\b", re.IGNORECASE),
    re.compile(r"\bdear\s+sir\b", re.IGNORECASE),
    re.compile(r"\bdear\s+madam\b", re.IGNORECASE),
    re.compile(r"\bdear\s+valued\b", re.IGNORECASE),
    re.compile(r"\bdear\s+account\s+holder\b", re.IGNORECASE),
]


def _get_sets(weights: dict[str, Any]) -> tuple[frozenset[str], frozenset[str], list[re.Pattern]]:
    """Build URL-shortener set, suspect-TLD set, and keyword patterns from weights."""
    shorteners = frozenset(weights.get("url_shorteners", _DEFAULT_URL_SHORTENERS))
    tlds = frozenset(weights.get("suspect_tlds", _DEFAULT_SUSPECT_TLDS))

    kw_list = weights.get("phishing_keywords", _DEFAULT_KEYWORDS)
    patterns = [re.compile(rf"\b{re.escape(kw)}\b", re.IGNORECASE) for kw in kw_list]

    return shorteners, tlds, patterns


# ---------------------------------------------------------------------------
# Header features
# ---------------------------------------------------------------------------

def check_authentication_results(parsed: ParsedEmail, weights: dict[str, Any]) -> list[FeatureHit]:
    hits: list[FeatureHit] = []
    all_results = " ".join(parsed.authentication_results + parsed.arc_authentication_results).lower()

    if not all_results.strip():
        hits.append(FeatureHit("auth_results_missing", w(weights, "authentication", "auth_results_missing"),
                               "No Authentication-Results header present"))
        return hits

    if re.search(r"\bspf\s*=\s*(fail|softfail|neutral)", all_results):
        hits.append(FeatureHit("spf_fail", w(weights, "authentication", "spf_fail"), "SPF check failed or softfailed"))
    elif re.search(r"\bspf\s*=\s*pass", all_results):
        hits.append(FeatureHit("spf_pass", w(weights, "authentication", "spf_pass"), "SPF passed"))

    if re.search(r"\bdkim\s*=\s*fail", all_results):
        hits.append(FeatureHit("dkim_fail", w(weights, "authentication", "dkim_fail"), "DKIM signature verification failed"))
    elif re.search(r"\bdkim\s*=\s*pass", all_results):
        hits.append(FeatureHit("dkim_pass", w(weights, "authentication", "dkim_pass"), "DKIM passed"))

    if re.search(r"\bdmarc\s*=\s*fail", all_results):
        hits.append(FeatureHit("dmarc_fail", w(weights, "authentication", "dmarc_fail"), "DMARC policy check failed"))
    elif re.search(r"\bdmarc\s*=\s*pass", all_results):
        hits.append(FeatureHit("dmarc_pass", w(weights, "authentication", "dmarc_pass"), "DMARC passed"))

    return hits


def check_header_domain_mismatches(parsed: ParsedEmail, weights: dict[str, Any]) -> list[FeatureHit]:
    hits: list[FeatureHit] = []
    from_domain = registrable_domain(domain_from_email(parsed.from_))
    if not from_domain:
        return hits

    rp_domain = registrable_domain(domain_from_email(parsed.return_path))
    if rp_domain and rp_domain != from_domain:
        hits.append(FeatureHit("return_path_mismatch", w(weights, "header_mismatch", "return_path_mismatch"),
                               f"Return-Path domain ({rp_domain}) differs from From domain ({from_domain})"))

    rt_domain = registrable_domain(domain_from_email(parsed.reply_to))
    if rt_domain and rt_domain != from_domain:
        hits.append(FeatureHit("reply_to_mismatch", w(weights, "header_mismatch", "reply_to_mismatch"),
                               f"Reply-To domain ({rt_domain}) differs from From domain ({from_domain})"))

    mid = parsed.message_id.strip("<>")
    mid_domain = registrable_domain(domain_from_email(mid)) if "@" in mid else ""
    if mid_domain and mid_domain != from_domain:
        hits.append(FeatureHit("message_id_mismatch", w(weights, "header_mismatch", "message_id_mismatch"),
                               f"Message-ID domain ({mid_domain}) differs from From domain ({from_domain})"))
    return hits


def check_header_anomalies(parsed: ParsedEmail, weights: dict[str, Any]) -> list[FeatureHit]:
    hits: list[FeatureHit] = []
    if not parsed.date:
        hits.append(FeatureHit("no_date", w(weights, "header_anomalies", "no_date"), "Date header is missing"))
    if not parsed.subject.strip():
        hits.append(FeatureHit("empty_subject", w(weights, "header_anomalies", "empty_subject"), "Subject is empty"))
    if not parsed.user_agent and not parsed.x_mailer:
        hits.append(FeatureHit("no_mailer", w(weights, "header_anomalies", "no_mailer"),
                               "No User-Agent or X-Mailer header (weak signal)"))
    if len(parsed.received) <= 1:
        hits.append(FeatureHit("short_received_chain", w(weights, "header_anomalies", "short_received_chain"),
                               f"Very short Received chain ({len(parsed.received)} hop(s))"))
    return hits


# ---------------------------------------------------------------------------
# Body / URL features
# ---------------------------------------------------------------------------

def check_urls(parsed: ParsedEmail, weights: dict[str, Any]) -> list[FeatureHit]:
    hits: list[FeatureHit] = []
    shorteners, suspect_tlds, _ = _get_sets(weights)
    all_text = (parsed.body_plain or "") + "\n" + (parsed.body_html or "")
    urls = extract_urls(all_text)
    unique_urls = list(dict.fromkeys(urls))

    if len(unique_urls) >= 10:
        hits.append(FeatureHit("many_urls", w(weights, "urls", "many_urls"),
                               f"Email contains {len(unique_urls)} unique URLs"))
    elif len(unique_urls) >= 5:
        hits.append(FeatureHit("several_urls", w(weights, "urls", "several_urls"),
                               f"Email contains {len(unique_urls)} unique URLs"))

    ip_seen = punycode_seen = at_seen = shortener_seen = subdomain_seen = tld_seen = False

    for u in unique_urls:
        host = url_domain(u)
        if not host:
            continue
        if not ip_seen and is_ip_address(host):
            hits.append(FeatureHit("url_ip_host", w(weights, "urls", "url_ip_host"),
                                   f"URL uses IP address as host: {host}"))
            ip_seen = True
        if not punycode_seen and "xn--" in host:
            hits.append(FeatureHit("url_punycode", w(weights, "urls", "url_punycode"),
                                   f"URL contains punycode domain: {host}"))
            punycode_seen = True
        if not at_seen and "@" in u.split("//", 1)[-1]:
            hits.append(FeatureHit("url_at_sign", w(weights, "urls", "url_at_sign"),
                                   f"URL contains '@' sign: {u[:80]}"))
            at_seen = True
        if not shortener_seen and host in shorteners:
            hits.append(FeatureHit("url_shortener", w(weights, "urls", "url_shortener"),
                                   f"URL uses known shortener: {host}"))
            shortener_seen = True
        if not subdomain_seen and count_subdomains(host) >= 4:
            hits.append(FeatureHit("url_many_subdomains", w(weights, "urls", "url_many_subdomains"),
                                   f"URL has many subdomains: {host}"))
            subdomain_seen = True
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if not tld_seen and tld in suspect_tlds:
            hits.append(FeatureHit("url_suspect_tld", w(weights, "urls", "url_suspect_tld"),
                                   f"URL has suspect TLD: .{tld}"))
            tld_seen = True

    return hits


class _LinkParser(HTMLParser):
    """Minimal HTML parser to extract <a href> vs display text, and <form>/<input> tags."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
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


def check_html_content(parsed: ParsedEmail, weights: dict[str, Any]) -> list[FeatureHit]:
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
        hits.append(FeatureHit("html_form_or_password", w(weights, "html", "html_form_or_password"),
                               "HTML body contains a form or password/login input field"))

    _URL_LIKE = re.compile(r"^https?://", re.IGNORECASE)
    for href, display in lp.links:
        if not display or not href:
            continue
        if _URL_LIKE.match(display):
            href_domain = registrable_domain(url_domain(href))
            display_domain = registrable_domain(url_domain(display))
            if href_domain and display_domain and href_domain != display_domain:
                hits.append(FeatureHit("html_misleading_link", w(weights, "html", "html_misleading_link"),
                                       f"Link text shows '{display_domain}' but href points to '{href_domain}'"))
                break
    return hits


def check_phishing_keywords(parsed: ParsedEmail, weights: dict[str, Any]) -> list[FeatureHit]:
    hits: list[FeatureHit] = []
    _, _, kw_patterns = _get_sets(weights)
    text = ((parsed.body_plain or "") + " " + (parsed.body_html or "") + " " + (parsed.subject or "")).lower()

    per_match = w(weights, "keywords", "per_match") or 2
    cap = w(weights, "keywords", "cap") or 10
    matched: list[str] = []
    total = 0

    for pat in kw_patterns:
        if pat.search(text):
            matched.append(pat.pattern)
            total += per_match
            if total >= cap:
                break

    if matched:
        capped = min(total, cap)
        hits.append(FeatureHit(
            "phishing_keywords", capped,
            f"Phishing keywords detected ({len(matched)} matches, capped at {capped}pts): "
            + ", ".join(m.strip("\\b").replace("\\b", "") for m in matched[:5])
            + ("..." if len(matched) > 5 else ""),
        ))
    return hits


def check_generic_salutations(parsed: ParsedEmail, weights: dict[str, Any]) -> list[FeatureHit]:
    text = (parsed.body_plain or "") + " " + (parsed.body_html or "")
    pts = w(weights, "salutations", "generic_salutation")
    for pat in GENERIC_SALUTATIONS:
        if pat.search(text):
            return [FeatureHit("generic_salutation", pts, f"Generic salutation detected: {pat.pattern}")]
    return []


# ---------------------------------------------------------------------------
# Attachment features
# ---------------------------------------------------------------------------

def _extension(filename: str | None) -> str:
    if not filename:
        return ""
    idx = filename.rfind(".")
    return filename[idx:].lower() if idx != -1 else ""


def _has_double_extension(filename: str | None) -> bool:
    if not filename:
        return False
    parts = filename.rsplit(".", 2)
    return len(parts) >= 3 and len(parts[-1]) <= 5 and len(parts[-2]) <= 5


def _ext_from_content_type(ct: str) -> str:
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


def check_attachments(parsed: ParsedEmail, weights: dict[str, Any]) -> list[FeatureHit]:
    hits: list[FeatureHit] = []
    att_w = weights.get("attachments", {})

    for att in parsed.attachments:
        ext = _extension(att.filename)
        fname = att.filename or "(unnamed)"

        if ext in DANGEROUS_EXTENSIONS:
            hits.append(FeatureHit("att_dangerous_ext", int(att_w.get("dangerous_ext", 25)),
                                   f"Dangerous executable/script attachment: {fname}"))
        elif ext in SHORTCUT_EXTENSIONS:
            hits.append(FeatureHit("att_shortcut", int(att_w.get("shortcut_ext", 20)),
                                   f"Shortcut file attachment: {fname}"))
        elif ext in MACRO_OFFICE_EXTENSIONS:
            hits.append(FeatureHit("att_macro_office", int(att_w.get("macro_office", 15)),
                                   f"Macro-enabled Office attachment: {fname}"))
        elif ext in ARCHIVE_EXTENSIONS:
            hits.append(FeatureHit("att_archive", int(att_w.get("archive", 10)),
                                   f"Archive attachment: {fname}"))
        elif ext in HTML_EXTENSIONS:
            hits.append(FeatureHit("att_html", int(att_w.get("html_file", 12)),
                                   f"HTML file attachment: {fname}"))
        elif ext in CLASSIC_OFFICE_EXTENSIONS:
            hits.append(FeatureHit("att_classic_office", int(att_w.get("classic_office", 8)),
                                   f"Classic Office format (may contain macros): {fname}"))
        elif ext == ".pdf":
            hits.append(FeatureHit("att_pdf", int(att_w.get("pdf", 3)),
                                   f"PDF attachment (weak signal): {fname}"))

        if _has_double_extension(att.filename):
            hits.append(FeatureHit("att_double_ext", int(att_w.get("double_extension", 15)),
                                   f"Double extension detected: {fname}"))

        if ext and att.content_type:
            expected_ext = _ext_from_content_type(att.content_type)
            if expected_ext and ext != expected_ext:
                hits.append(FeatureHit("att_ct_mismatch", int(att_w.get("content_type_mismatch", 8)),
                                       f"Content-Type ({att.content_type}) inconsistent with extension ({ext}): {fname}"))
    return hits


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------

def extract_all_features(parsed: ParsedEmail, weights: dict[str, Any] | None = None) -> list[FeatureHit]:
    """Run all feature extractors and return combined hit list."""
    if weights is None:
        weights = DEFAULT_WEIGHTS
    all_hits: list[FeatureHit] = []
    all_hits.extend(check_authentication_results(parsed, weights))
    all_hits.extend(check_header_domain_mismatches(parsed, weights))
    all_hits.extend(check_header_anomalies(parsed, weights))
    all_hits.extend(check_urls(parsed, weights))
    all_hits.extend(check_html_content(parsed, weights))
    all_hits.extend(check_phishing_keywords(parsed, weights))
    all_hits.extend(check_generic_salutations(parsed, weights))
    all_hits.extend(check_attachments(parsed, weights))
    return all_hits
