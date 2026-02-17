"""Main service orchestrator: listen -> parse -> sandbox -> score -> notify."""

from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import load_settings, load_weights
from .graph_client import GraphClient
from .listener import IncomingReport, MailboxListener
from .notifier import Notifier
from .parser import parse_eml
from .sandbox import CAPESandbox, SandboxError, SandboxVerdict
from .scoring import analyze
from .utils import ensure_directory

logger = logging.getLogger(__name__)


class Orchestrator:
    """Coordinates the full phishing analysis pipeline."""

    def __init__(self, settings_path: str, weights_path: str | None = None) -> None:
        self._settings = load_settings(settings_path)

        # Resolve weights path: explicit arg > settings > default
        if not weights_path:
            weights_path = self._settings.get("paths", {}).get("scoring_weights", "")
        self._weights = load_weights(weights_path or None)

        self._graph = GraphClient(self._settings)
        self._sandbox = CAPESandbox(self._settings)
        self._listener = MailboxListener(self._graph, self._settings)
        self._notifier = Notifier(self._graph, self._settings)

        archive_dir = self._settings.get("paths", {}).get("archive_dir", "/tmp/phish-analyzer/archive")
        self._archive_dir = ensure_directory(archive_dir)

        self._running = True
        signal.signal(signal.SIGTERM, self._handle_signal)
        signal.signal(signal.SIGINT, self._handle_signal)

    def _handle_signal(self, signum: int, frame: Any) -> None:
        logger.info("Received signal %d, shutting down gracefully.", signum)
        self._running = False

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------

    def run(self) -> None:
        """Start the polling loop. Blocks until SIGTERM/SIGINT."""
        logger.info("PhishAnalyzer orchestrator starting.")
        logger.info("Monitoring mailbox: %s", self._settings["mailbox"]["address"])
        logger.info("Sandbox enabled: %s", self._sandbox.enabled)
        logger.info("Notifications enabled: %s", self._settings["notification"]["enabled"])

        poll_interval = int(self._settings["mailbox"].get("poll_interval_seconds", 30))

        while self._running:
            try:
                reports = self._listener.poll_once()
                for report in reports:
                    self._process_report(report)
            except Exception as exc:
                logger.error("Unhandled error in poll cycle: %s", exc, exc_info=True)

            # Interruptible sleep
            deadline = time.monotonic() + poll_interval
            while self._running and time.monotonic() < deadline:
                time.sleep(1)

        logger.info("Orchestrator stopped.")

    # ------------------------------------------------------------------
    # Per-report processing
    # ------------------------------------------------------------------

    def _process_report(self, report: IncomingReport) -> None:
        """Process one phishing report: parse, sandbox, score, notify."""
        logger.info(
            "=== Processing report from %s (msg=%s, %d .eml files) ===",
            report.reporter_email, report.message_id[:12], len(report.eml_paths),
        )

        for eml_path in report.eml_paths:
            try:
                result = self._analyze_eml(eml_path, report)
                self._archive_result(report, eml_path, result)
                self._notifier.notify(
                    result=result,
                    reporter_email=report.reporter_email,
                    original_subject=report.subject,
                    message_id=report.message_id,
                )
            except Exception as exc:
                logger.error("Failed to analyze %s: %s", eml_path, exc, exc_info=True)
            finally:
                self._cleanup(eml_path)

        # Cleanup other attachment temp files
        for p in report.attachment_paths:
            self._cleanup(p)

    def _analyze_eml(self, eml_path: Path, report: IncomingReport) -> dict[str, Any]:
        """Parse an .eml file, optionally sandbox attachments, compute score."""
        parsed = parse_eml(eml_path)

        # Sandbox submission for attachments inside the reported .eml
        sandbox_verdicts: list[SandboxVerdict] = []
        if self._sandbox.enabled and parsed.attachments:
            sandbox_verdicts = self._run_sandbox(eml_path, parsed)

        result = analyze(parsed, weights=self._weights, sandbox_verdicts=sandbox_verdicts or None)

        # Enrich result with report metadata
        result["report_metadata"] = {
            "reporter": report.reporter_email,
            "reported_subject": report.subject,
            "received_at": report.received_at,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }

        logger.info(
            "Analysis complete: score=%d verdict=%s subject=%r",
            result["phishing_confidence"], result["verdict"],
            parsed.subject,
        )
        return result

    def _run_sandbox(self, eml_path: Path, parsed: Any) -> list[SandboxVerdict]:
        """Submit qualifying attachments to CAPEv2 and collect verdicts."""
        verdicts: list[SandboxVerdict] = []

        # Re-extract raw attachment bytes from the .eml for submission
        import email as email_mod
        import email.policy
        raw = eml_path.read_bytes()
        msg = email_mod.message_from_bytes(raw, policy=email_mod.policy.default)

        for part in msg.walk():
            if not part.is_attachment() and "attachment" not in str(part.get("Content-Disposition", "")).lower():
                continue

            fname = part.get_filename() or ""
            payload = part.get_payload(decode=True)
            if not payload:
                continue

            if not self._sandbox.should_submit(fname, len(payload)):
                continue

            # Write to temp file for submission
            from .utils import write_temp_file
            work_dir = self._settings.get("paths", {}).get("work_dir", "/tmp/phish-analyzer/work")
            suffix = Path(fname).suffix if fname else ".bin"
            tmp_path = write_temp_file(payload, suffix=suffix, directory=work_dir)

            try:
                task_id = self._sandbox.submit_file(tmp_path, filename=fname)
                report = self._sandbox.wait_for_result(task_id)
                verdict = self._sandbox.extract_verdict(report)
                verdicts.append(verdict)
                logger.info("Sandbox verdict for %s: %s (score=%s)", fname, verdict.level, verdict.score)
            except SandboxError as exc:
                logger.warning("Sandbox error for %s: %s", fname, exc)
            finally:
                self._cleanup(tmp_path)

        return verdicts

    def _archive_result(self, report: IncomingReport, eml_path: Path, result: dict[str, Any]) -> None:
        """Save analysis result and original .eml to archive directory."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_reporter = report.reporter_email.replace("@", "_at_").replace(".", "_")[:40]
        folder = self._archive_dir / f"{ts}_{safe_reporter}"
        folder.mkdir(parents=True, exist_ok=True)

        # Copy .eml
        try:
            shutil.copy2(eml_path, folder / "reported.eml")
        except Exception as exc:
            logger.warning("Failed to archive .eml: %s", exc)

        # Save JSON result
        json_path = folder / "analysis.json"
        try:
            json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception as exc:
            logger.warning("Failed to write analysis JSON: %s", exc)

        logger.debug("Archived to %s.", folder)

    def _cleanup(self, path: Path) -> None:
        """Remove temp file, ignoring errors."""
        try:
            if path.is_file():
                os.unlink(path)
        except OSError:
            pass
