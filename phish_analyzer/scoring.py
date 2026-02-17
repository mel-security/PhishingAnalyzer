"""Scoring engine: aggregate feature hits into a phishing confidence score."""

from __future__ import annotations

import logging
from typing import Any

from .config import DEFAULT_WEIGHTS
from .features import FeatureHit, extract_all_features
from .parser import ParsedEmail
from .sandbox import SandboxVerdict
from .utils import domain_from_email, extract_urls, url_domain

logger = logging.getLogger(__name__)


def compute_verdict(score: int, weights: dict[str, Any] | None = None) -> str:
    """Map a 0-100 score to a verdict string."""
    if weights is None:
        weights = DEFAULT_WEIGHTS
    thresholds = weights.get("thresholds", {})
    phish_thresh = int(thresholds.get("likely_phishing", 60))
    susp_thresh = int(thresholds.get("suspicious", 30))

    if score > phish_thresh:
        return "likely_phishing"
    if score >= susp_thresh:
        return "suspicious"
    return "likely_legit"


def _extract_metadata(parsed: ParsedEmail) -> dict[str, Any]:
    """Build the 'extracted' block of the output JSON."""
    all_text = (parsed.body_plain or "") + "\n" + (parsed.body_html or "")
    urls = list(dict.fromkeys(extract_urls(all_text)))
    domains_in_urls = list(dict.fromkeys(url_domain(u) for u in urls if url_domain(u)))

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


def analyze(
    parsed: ParsedEmail,
    weights: dict[str, Any] | None = None,
    sandbox_verdicts: list[SandboxVerdict] | None = None,
) -> dict[str, Any]:
    """Run full analysis on a parsed email and return the result dict.

    Parameters
    ----------
    parsed : ParsedEmail
        The parsed email to analyse.
    weights : dict, optional
        Scoring weights (from load_weights). Uses defaults if None.
    sandbox_verdicts : list[SandboxVerdict], optional
        Results from CAPEv2 sandbox analysis of attachments.

    Returns
    -------
    dict with keys: phishing_confidence, verdict, reasons, breakdown, extracted,
                    and optionally sandbox_results.
    """
    if weights is None:
        weights = DEFAULT_WEIGHTS

    hits = extract_all_features(parsed, weights)

    # Sandbox scoring
    sandbox_w = weights.get("sandbox", {})
    sandbox_results: list[dict[str, Any]] = []
    if sandbox_verdicts:
        for sv in sandbox_verdicts:
            sandbox_results.append(sv.to_dict())
            if sv.level == "malicious":
                pts = int(sandbox_w.get("malicious", 30))
                hits.append(FeatureHit("sandbox_malicious", pts,
                                       f"Sandbox detected malicious behavior (task {sv.task_id}, score {sv.score})"))
            elif sv.level == "suspicious":
                pts = int(sandbox_w.get("suspicious", 15))
                hits.append(FeatureHit("sandbox_suspicious", pts,
                                       f"Sandbox flagged suspicious behavior (task {sv.task_id}, score {sv.score})"))
            elif sv.level == "clean":
                pts = int(sandbox_w.get("clean", -5))
                hits.append(FeatureHit("sandbox_clean", pts,
                                       f"Sandbox analysis clean (task {sv.task_id})"))

    # Compute score
    positive = sum(h.points for h in hits if h.points > 0)
    negative = sum(h.points for h in hits if h.points < 0)
    raw_score = positive + negative
    score = max(0, min(100, raw_score))

    verdict = compute_verdict(score, weights)

    breakdown: dict[str, int] = {}
    for h in hits:
        breakdown[h.feature] = breakdown.get(h.feature, 0) + h.points

    sorted_hits = sorted(hits, key=lambda h: abs(h.points), reverse=True)
    reasons = [
        {"feature": h.feature, "points": h.points, "reason": h.reason}
        for h in sorted_hits[:10]
    ]

    extracted = _extract_metadata(parsed)

    logger.info("Score: %d (raw=%d, pos=%d, neg=%d) -> %s", score, raw_score, positive, negative, verdict)

    result: dict[str, Any] = {
        "phishing_confidence": score,
        "verdict": verdict,
        "reasons": reasons,
        "breakdown": breakdown,
        "extracted": extracted,
    }
    if sandbox_results:
        result["sandbox_results"] = sandbox_results

    return result
