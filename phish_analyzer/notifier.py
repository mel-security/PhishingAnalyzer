"""Notification module: send analysis results by email and/or webhook."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import requests

from .graph_client import GraphClient

logger = logging.getLogger(__name__)

# Load HTML template at import time (or fall back to inline)
_TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"


def _load_template() -> str:
    path = _TEMPLATE_DIR / "report_email.html"
    if path.is_file():
        return path.read_text(encoding="utf-8")
    # Minimal fallback
    return (
        "<html><body>"
        "<h2>Phishing Analysis Report</h2>"
        "<p><b>Subject:</b> {subject}</p>"
        "<p><b>Reported by:</b> {reporter}</p>"
        "<p><b>Score:</b> {score}/100 — <b>{verdict}</b></p>"
        "<h3>Top reasons</h3><ul>{reasons_html}</ul>"
        "<h3>Breakdown</h3><pre>{breakdown_json}</pre>"
        "</body></html>"
    )


def _render_report(
    result: dict[str, Any],
    reporter: str = "",
    original_subject: str = "",
) -> str:
    """Render analysis result into an HTML email body."""
    template = _load_template()

    score = result["phishing_confidence"]
    verdict = result["verdict"]
    reasons = result.get("reasons", [])
    breakdown = result.get("breakdown", {})
    extracted = result.get("extracted", {})
    sandbox_results = result.get("sandbox_results", [])

    # Color
    if verdict == "likely_phishing":
        verdict_color = "#d32f2f"
        verdict_label = "PHISHING PROBABLE"
    elif verdict == "suspicious":
        verdict_color = "#f57c00"
        verdict_label = "SUSPECT"
    else:
        verdict_color = "#388e3c"
        verdict_label = "PROBABLEMENT LEGITIME"

    reasons_html = ""
    for r in reasons:
        sign = "+" if r["points"] > 0 else ""
        reasons_html += f'<li><b>{r["feature"]}</b> ({sign}{r["points"]}pts): {r["reason"]}</li>\n'

    sandbox_html = ""
    if sandbox_results:
        sandbox_html = "<h3>Sandbox Results</h3><ul>"
        for sr in sandbox_results:
            sandbox_html += f'<li>Task {sr["task_id"]}: <b>{sr["level"]}</b> (score {sr["score"]})'
            if sr.get("signatures"):
                sandbox_html += f' — signatures: {", ".join(sr["signatures"][:5])}'
            sandbox_html += "</li>"
        sandbox_html += "</ul>"

    return (
        template
        .replace("{subject}", _esc(extracted.get("subject", original_subject)))
        .replace("{reporter}", _esc(reporter))
        .replace("{score}", str(score))
        .replace("{verdict}", verdict_label)
        .replace("{verdict_color}", verdict_color)
        .replace("{from}", _esc(extracted.get("from", "")))
        .replace("{return_path}", _esc(extracted.get("return_path", "")))
        .replace("{reply_to}", _esc(extracted.get("reply_to", "")))
        .replace("{date}", _esc(extracted.get("date", "")))
        .replace("{auth_results}", _esc(", ".join(extracted.get("auth_results", []))))
        .replace("{reasons_html}", reasons_html)
        .replace("{breakdown_json}", _esc(json.dumps(breakdown, indent=2, ensure_ascii=False)))
        .replace("{sandbox_html}", sandbox_html)
        .replace("{urls_list}", _esc(", ".join(extracted.get("urls", [])[:10])))
    )


def _esc(text: str) -> str:
    """Basic HTML escaping."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Notifier:
    """Sends analysis notifications via email (Graph API) and/or webhook (n8n)."""

    def __init__(self, graph: GraphClient, settings: dict[str, Any]) -> None:
        self._graph = graph
        notif = settings.get("notification", {})
        self._enabled: bool = bool(notif.get("enabled", False))
        self._send_from: str = notif.get("send_from", "")
        self._notify_addresses: list[str] = list(notif.get("notify_addresses", []))
        self._reply_to_reporter: bool = bool(notif.get("reply_to_reporter", True))
        self._notify_threshold: int = int(notif.get("notify_threshold", 0))

        n8n = settings.get("n8n", {})
        self._n8n_enabled: bool = bool(n8n.get("enabled", False))
        self._n8n_webhook: str = n8n.get("webhook_url", "")

    def notify(
        self,
        result: dict[str, Any],
        reporter_email: str = "",
        original_subject: str = "",
        message_id: str = "",
    ) -> None:
        """Send notifications for an analysis result."""
        score = result.get("phishing_confidence", 0)

        if not self._enabled and not self._n8n_enabled:
            logger.debug("Notifications disabled, skipping.")
            return

        if score < self._notify_threshold:
            logger.info("Score %d below notification threshold %d, skipping.", score, self._notify_threshold)
            return

        # Send to n8n webhook
        if self._n8n_enabled and self._n8n_webhook:
            self._send_webhook(result, reporter_email)

        # Send email notification
        if self._enabled:
            self._send_email_report(result, reporter_email, original_subject, message_id)

    def _send_email_report(
        self,
        result: dict[str, Any],
        reporter_email: str,
        original_subject: str,
        message_id: str,
    ) -> None:
        """Send HTML report to security team and optionally reply to reporter."""
        html = _render_report(result, reporter=reporter_email, original_subject=original_subject)
        verdict = result.get("verdict", "unknown")
        score = result.get("phishing_confidence", 0)
        email_subject = f"[PhishAnalyzer] {verdict.upper()} ({score}%) — {original_subject[:60]}"

        # Notify security team
        if self._notify_addresses:
            try:
                self._graph.send_mail(
                    from_address=self._send_from,
                    to_addresses=self._notify_addresses,
                    subject=email_subject,
                    html_body=html,
                    importance="high" if verdict == "likely_phishing" else "normal",
                )
                logger.info("Security team notified: %s", self._notify_addresses)
            except Exception as exc:
                logger.error("Failed to send notification to security team: %s", exc)

        # Reply to reporter
        if self._reply_to_reporter and reporter_email and message_id:
            reporter_html = self._build_reporter_reply(result)
            try:
                self._graph.reply_to_message(
                    mailbox=self._send_from,
                    message_id=message_id,
                    html_body=reporter_html,
                )
                logger.info("Reporter %s notified via reply.", reporter_email)
            except Exception as exc:
                logger.error("Failed to reply to reporter: %s", exc)

    def _build_reporter_reply(self, result: dict[str, Any]) -> str:
        """Build a short reply for the person who reported the phishing."""
        verdict = result.get("verdict", "unknown")
        score = result.get("phishing_confidence", 0)

        if verdict == "likely_phishing":
            msg = (
                "<p>Merci pour votre signalement. Notre analyse indique que cet email est "
                "<b style='color:#d32f2f'>probablement du phishing</b> "
                f"(confiance : {score}%).</p>"
                "<p>L'email a ete transmis a l'equipe securite pour traitement.</p>"
            )
        elif verdict == "suspicious":
            msg = (
                "<p>Merci pour votre signalement. Notre analyse indique que cet email est "
                "<b style='color:#f57c00'>suspect</b> "
                f"(confiance : {score}%).</p>"
                "<p>L'equipe securite va l'examiner plus en detail.</p>"
            )
        else:
            msg = (
                "<p>Merci pour votre signalement. Notre analyse indique que cet email semble "
                "<b style='color:#388e3c'>probablement legitime</b> "
                f"(confiance : {score}%).</p>"
                "<p>En cas de doute, n'hesitez pas a contacter l'equipe securite.</p>"
            )

        return f"<html><body>{msg}<p><i>— PhishAnalyzer (automatique)</i></p></body></html>"

    def _send_webhook(self, result: dict[str, Any], reporter_email: str) -> None:
        """POST result to n8n webhook."""
        payload = {
            "reporter": reporter_email,
            "analysis": result,
        }
        try:
            resp = requests.post(self._n8n_webhook, json=payload, timeout=15)
            resp.raise_for_status()
            logger.info("Webhook notification sent to %s.", self._n8n_webhook)
        except Exception as exc:
            logger.error("Failed to send webhook: %s", exc)
