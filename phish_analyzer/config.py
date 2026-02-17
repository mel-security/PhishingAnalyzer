"""Configuration loader: settings.yaml + scoring_weights.yaml with env-var substitution."""

from __future__ import annotations

import copy
import logging
import os
import re
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

# ---------------------------------------------------------------------------
# Default scoring weights (used when no YAML is provided)
# ---------------------------------------------------------------------------
DEFAULT_WEIGHTS: dict[str, Any] = {
    "thresholds": {"likely_phishing": 60, "suspicious": 30},
    "authentication": {
        "spf_fail": 15, "spf_pass": -5,
        "dkim_fail": 15, "dkim_pass": -5,
        "dmarc_fail": 20, "dmarc_pass": -5,
        "auth_results_missing": 5,
    },
    "header_mismatch": {
        "return_path_mismatch": 10,
        "reply_to_mismatch": 10,
        "message_id_mismatch": 5,
    },
    "header_anomalies": {
        "no_date": 5, "empty_subject": 3, "no_mailer": 1,
        "short_received_chain": 5,
    },
    "urls": {
        "many_urls": 10, "several_urls": 5,
        "url_ip_host": 12, "url_punycode": 10,
        "url_at_sign": 8, "url_shortener": 8,
        "url_many_subdomains": 6, "url_suspect_tld": 4,
    },
    "html": {"html_form_or_password": 15, "html_misleading_link": 10},
    "keywords": {"per_match": 2, "cap": 10},
    "salutations": {"generic_salutation": 5},
    "attachments": {
        "dangerous_ext": 25, "shortcut_ext": 20, "macro_office": 15,
        "archive": 10, "html_file": 12, "classic_office": 8, "pdf": 3,
        "double_extension": 15, "content_type_mismatch": 8,
    },
    "sandbox": {"malicious": 30, "suspicious": 15, "clean": -5},
}

DEFAULT_SETTINGS: dict[str, Any] = {
    "azure": {
        "tenant_id": "", "client_id": "", "client_secret": "",
        "auth_mode": "client_credentials", "username": "", "password": "",
    },
    "mailbox": {
        "address": "", "folder": "Inbox",
        "poll_interval_seconds": 30,
        "mark_read_after_processing": True,
        "batch_size": 10,
    },
    "sandbox": {
        "enabled": False, "cape_url": "http://localhost:8000",
        "api_token": "", "timeout_seconds": 300, "poll_interval_seconds": 15,
        "submit_extensions": [], "max_file_size": 52428800,
    },
    "notification": {
        "enabled": False, "send_from": "", "notify_addresses": [],
        "reply_to_reporter": True, "notify_threshold": 0,
    },
    "n8n": {"enabled": False, "webhook_url": ""},
    "logging": {
        "level": "INFO", "file": "/var/log/phish-analyzer/phish-analyzer.log",
        "max_bytes": 10485760, "backup_count": 5,
    },
    "paths": {
        "work_dir": "/tmp/phish-analyzer/work",
        "archive_dir": "/tmp/phish-analyzer/archive",
        "scoring_weights": "",
    },
}


# ---------------------------------------------------------------------------
# Env-var substitution
# ---------------------------------------------------------------------------

def _substitute_env(value: Any) -> Any:
    """Recursively substitute ${VAR} references in string values."""
    if isinstance(value, str):
        def _replace(m: re.Match) -> str:
            var = m.group(1)
            env_val = os.environ.get(var, "")
            if not env_val:
                logger.debug("Environment variable %s is not set.", var)
            return env_val
        return _ENV_VAR_RE.sub(_replace, value)
    if isinstance(value, dict):
        return {k: _substitute_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute_env(item) for item in value]
    return value


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge *override* into *base* (in-place). Returns *base*."""
    for key, val in override.items():
        if key in base and isinstance(base[key], dict) and isinstance(val, dict):
            _deep_merge(base[key], val)
        else:
            base[key] = val
    return base


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def load_yaml(path: str | Path) -> dict[str, Any]:
    """Load a YAML file, return empty dict on failure."""
    path = Path(path)
    if not path.is_file():
        logger.warning("Config file not found: %s", path)
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.error("Failed to load %s: %s", path, exc)
        return {}


def load_settings(path: str | Path | None = None) -> dict[str, Any]:
    """Load main settings with env-var substitution.

    Falls back to defaults for any missing key.
    """
    base = copy.deepcopy(DEFAULT_SETTINGS)
    if path:
        override = load_yaml(path)
        _deep_merge(base, override)
    return _substitute_env(base)


def load_weights(path: str | Path | None = None) -> dict[str, Any]:
    """Load scoring weights.

    Falls back to defaults for any missing section.
    """
    base = copy.deepcopy(DEFAULT_WEIGHTS)
    if path:
        override = load_yaml(path)
        _deep_merge(base, override)
    return base


def w(weights: dict[str, Any], section: str, key: str) -> int:
    """Shorthand to read a weight value: ``w(weights, 'authentication', 'spf_fail')``."""
    return int(weights.get(section, {}).get(key, 0))
