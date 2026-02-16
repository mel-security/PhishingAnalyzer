"""Scoring engine: aggregate feature hits into a phishing confidence score."""

from __future__ import annotations

import logging
from typing import Any

from .features import FeatureHit, extract_all_features
from .parser import ParsedEmail
from .utils import domain_from_email, extract_urls, url_domain

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Verdict thresholds (easily adjustable)
# ---------------------------------------------------------------------------

THRESHOLD_LIKELY_PHISHING = 60
THRESHOLD_SUSPICIOUS = 30


def compute_verdict(score: int) -> str:
    """Map a 0-100 score to a verdict string."""
    if score > THRESHOLD_LIKELY_PHISHING:
        return "likely_phishing"
    if score >= THRESHOLD_SUSPICIOUS:
        return "suspicious"
    return "likely_legit"


# ---------------------------------------------------------------------------
# Extracted data (for the JSON output)
# ---------------------------------------------------------------------------

def _extract_metadata(parsed: ParsedEmail) -> dict[str, Any]:
    """Build the 'extracted' block of the output JSON."""
    all_text = (parsed.body_plain or "") + "\n" + (parsed.body_html or "")
    urls = list(dict.fromkeys(extract_urls(all_text)))  # unique, ordered

    domains_in_urls = list(dict.fromkeys(
        url_domain(u) for u in urls if url_domain(u)
    ))

    attachment_types = [
        {"filename": a.filename, "content_type": a.content_type, "size": a.size}
        for a in parsed.attachments
    ]

    auth_results = parsed.authentication_results + parsed.arc_authentication_results

    return {
        "from": parsed.from_,
        "return_path": parsed.return_path,
        "reply_to": parsed.reply_to,
        "subject": parsed.subject,
        "date": parsed.date,
        "message_id": parsed.message_id,
        "from_domain": domain_from_email(parsed.from_),
        "domains_in_urls": domains_in_urls[:50],
        "urls": urls[:50],
        "attachment_types": attachment_types,
        "auth_results": auth_results,
        "received_hops": len(parsed.received),
    }


# ---------------------------------------------------------------------------
# Main scoring function
# ---------------------------------------------------------------------------

def analyze(parsed: ParsedEmail) -> dict[str, Any]:
    """Run full analysis on a parsed email and return the result dict.

    Returns a dict with keys:
        phishing_confidence, verdict, reasons, breakdown, extracted
    """
    hits = extract_all_features(parsed)

    # Compute raw score
    positive = sum(h.points for h in hits if h.points > 0)
    negative = sum(h.points for h in hits if h.points < 0)
    raw_score = positive + negative  # negative values reduce the score
    score = max(0, min(100, raw_score))

    verdict = compute_verdict(score)

    # Build breakdown: feature -> points
    breakdown: dict[str, int] = {}
    for h in hits:
        breakdown[h.feature] = breakdown.get(h.feature, 0) + h.points

    # Build reasons: sorted by absolute contribution, descending
    sorted_hits = sorted(hits, key=lambda h: abs(h.points), reverse=True)
    reasons = [
        {"feature": h.feature, "points": h.points, "reason": h.reason}
        for h in sorted_hits[:10]
    ]

    extracted = _extract_metadata(parsed)

    logger.info("Score: %d (raw=%d, pos=%d, neg=%d) -> %s", score, raw_score, positive, negative, verdict)

    return {
        "phishing_confidence": score,
        "verdict": verdict,
        "reasons": reasons,
        "breakdown": breakdown,
        "extracted": extracted,
    }
