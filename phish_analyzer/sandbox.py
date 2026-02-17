"""CAPEv2 Sandbox integration: submit files, poll results, extract verdicts."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any, Optional

import requests

logger = logging.getLogger(__name__)


class SandboxError(Exception):
    """Raised when sandbox interaction fails."""


class CAPESandbox:
    """Client for the CAPEv2 REST API."""

    def __init__(self, settings: dict[str, Any]) -> None:
        sb = settings["sandbox"]
        self._base_url: str = sb["cape_url"].rstrip("/")
        self._token: str = sb.get("api_token", "")
        self._timeout: int = int(sb.get("timeout_seconds", 300))
        self._poll_interval: int = int(sb.get("poll_interval_seconds", 15))
        self._submit_extensions: set[str] = set(sb.get("submit_extensions", []))
        self._max_file_size: int = int(sb.get("max_file_size", 52428800))
        self._enabled: bool = bool(sb.get("enabled", False))

    @property
    def enabled(self) -> bool:
        return self._enabled

    def _headers(self) -> dict[str, str]:
        h: dict[str, str] = {}
        if self._token:
            h["Authorization"] = f"Token {self._token}"
        return h

    # ------------------------------------------------------------------
    # Submission
    # ------------------------------------------------------------------

    def should_submit(self, filename: str | None, size: int) -> bool:
        """Return True if this attachment should be submitted to sandbox."""
        if not self._enabled:
            return False
        if size > self._max_file_size:
            logger.info("File too large for sandbox (%d bytes): %s", size, filename)
            return False
        if not filename:
            return False
        ext = ""
        idx = filename.rfind(".")
        if idx != -1:
            ext = filename[idx:].lower()
        return ext in self._submit_extensions

    def submit_file(self, file_path: str | Path, filename: str = "") -> int:
        """Submit a file to CAPEv2.

        Returns the task ID.
        """
        file_path = Path(file_path)
        if not file_path.is_file():
            raise SandboxError(f"File not found: {file_path}")

        url = f"{self._base_url}/apiv2/tasks/create/file/"
        with open(file_path, "rb") as f:
            files = {"file": (filename or file_path.name, f)}
            resp = requests.post(
                url, headers=self._headers(), files=files, timeout=60,
            )

        if resp.status_code != 200:
            raise SandboxError(f"CAPE submit failed ({resp.status_code}): {resp.text[:200]}")

        data = resp.json()
        task_id = data.get("data", {}).get("task_ids", [None])[0]
        if task_id is None:
            # Fallback for different CAPE API versions
            task_id = data.get("task_id") or data.get("data", {}).get("task_id")
        if task_id is None:
            raise SandboxError(f"No task_id in CAPE response: {data}")

        logger.info("CAPE task submitted: id=%s file=%s", task_id, filename or file_path.name)
        return int(task_id)

    # ------------------------------------------------------------------
    # Polling / results
    # ------------------------------------------------------------------

    def wait_for_result(self, task_id: int) -> dict[str, Any]:
        """Poll CAPE until the task finishes or times out.

        Returns the task report summary.
        """
        url_status = f"{self._base_url}/apiv2/tasks/status/{task_id}/"
        url_report = f"{self._base_url}/apiv2/tasks/get/report/{task_id}/"
        deadline = time.monotonic() + self._timeout

        while time.monotonic() < deadline:
            try:
                resp = requests.get(url_status, headers=self._headers(), timeout=15)
                resp.raise_for_status()
                status = resp.json().get("data", resp.json().get("status", ""))
                if isinstance(status, dict):
                    status = status.get("status", "")
                status = str(status).lower()
            except Exception as exc:
                logger.warning("CAPE status poll error for task %d: %s", task_id, exc)
                time.sleep(self._poll_interval)
                continue

            if status in ("reported", "completed", "done"):
                break
            if status in ("failed_analysis", "failed_processing", "failed"):
                raise SandboxError(f"CAPE task {task_id} failed: {status}")

            logger.debug("CAPE task %d status: %s, waiting…", task_id, status)
            time.sleep(self._poll_interval)
        else:
            raise SandboxError(f"CAPE task {task_id} timed out after {self._timeout}s")

        # Fetch report summary
        try:
            resp = requests.get(url_report, headers=self._headers(), timeout=30)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            raise SandboxError(f"Failed to fetch report for task {task_id}: {exc}") from exc

    def extract_verdict(self, report: dict[str, Any]) -> SandboxVerdict:
        """Extract a simplified verdict from a CAPE report."""
        info = report.get("info", {})
        score = info.get("score", 0)
        malstatus = str(info.get("malscore", info.get("malfamily", ""))).lower()

        signatures = report.get("signatures", [])
        sig_names = [s.get("name", "") for s in signatures[:20]]

        if score >= 7 or "malicious" in malstatus:
            level = "malicious"
        elif score >= 4:
            level = "suspicious"
        else:
            level = "clean"

        return SandboxVerdict(
            task_id=info.get("id", 0),
            level=level,
            score=score,
            signatures=sig_names,
        )


class SandboxVerdict:
    """Simplified sandbox analysis result."""

    __slots__ = ("task_id", "level", "score", "signatures")

    def __init__(
        self,
        task_id: int = 0,
        level: str = "unknown",
        score: float = 0,
        signatures: Optional[list[str]] = None,
    ) -> None:
        self.task_id = task_id
        self.level = level          # "malicious", "suspicious", "clean", "unknown"
        self.score = score
        self.signatures = signatures or []

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "level": self.level,
            "score": self.score,
            "signatures": self.signatures[:10],
        }
