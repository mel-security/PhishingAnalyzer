"""CLI entrypoint: python -m phish_analyzer <command> [options].

Commands:
    analyze   Analyse a single .eml file (offline, no Graph/sandbox required)
    serve     Start the mailbox listener service (polls O365, scores, notifies)
"""

from __future__ import annotations

import argparse
import json
import logging
import logging.handlers
import sys
from pathlib import Path

# Exit codes
EXIT_OK = 0
EXIT_PARSE_ERROR = 2
EXIT_FILE_ERROR = 3

logger = logging.getLogger("phish_analyzer")


def _setup_logging(level: str = "INFO", log_file: str | None = None,
                   max_bytes: int = 10_485_760, backup_count: int = 5) -> None:
    """Configure logging to stderr and optionally to a rotating file."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(fmt)
    root.addHandler(stderr_handler)

    if log_file:
        try:
            Path(log_file).parent.mkdir(parents=True, exist_ok=True)
            fh = logging.handlers.RotatingFileHandler(
                log_file, maxBytes=max_bytes, backupCount=backup_count,
            )
            fh.setFormatter(fmt)
            root.addHandler(fh)
        except Exception as exc:
            logger.warning("Cannot setup log file %s: %s", log_file, exc)


# -------------------------------------------------------------------------
# Subcommand: analyze
# -------------------------------------------------------------------------

def cmd_analyze(args: argparse.Namespace) -> int:
    """Analyse a single .eml file offline."""
    from .config import load_weights
    from .parser import parse_eml
    from .scoring import analyze

    weights = load_weights(args.weights) if args.weights else None

    try:
        parsed = parse_eml(args.eml_path)
    except FileNotFoundError as exc:
        logger.error("%s", exc)
        return EXIT_FILE_ERROR
    except ValueError as exc:
        logger.error("Parse error: %s", exc)
        return EXIT_PARSE_ERROR

    result = analyze(parsed, weights=weights)

    indent = 2 if args.pretty else None
    json_str = json.dumps(result, indent=indent, ensure_ascii=False)
    print(json_str)

    if args.json_out:
        try:
            with open(args.json_out, "w", encoding="utf-8") as f:
                f.write(json_str)
                f.write("\n")
            logger.info("JSON result written to %s", args.json_out)
        except OSError as exc:
            logger.error("Failed to write output file: %s", exc)

    return EXIT_OK


# -------------------------------------------------------------------------
# Subcommand: serve
# -------------------------------------------------------------------------

def cmd_serve(args: argparse.Namespace) -> int:
    """Start the mailbox listener service."""
    from .orchestrator import Orchestrator

    orch = Orchestrator(
        settings_path=args.config,
        weights_path=args.weights,
    )
    orch.run()
    return EXIT_OK


# -------------------------------------------------------------------------
# Argument parser
# -------------------------------------------------------------------------

def _build_parser() -> tuple[argparse.ArgumentParser, argparse._SubParsersAction]:
    p = argparse.ArgumentParser(
        prog="phish_analyzer",
        description="Email phishing analyzer — offline analysis and O365 listener service.",
    )
    sub = p.add_subparsers(dest="command")

    # --- analyze ---
    p_analyze = sub.add_parser("analyze", help="Analyse a single .eml file.")
    p_analyze.add_argument("eml_path", help="Path to the .eml file.")
    p_analyze.add_argument("--json-out", metavar="FILE", default=None,
                           help="Also write JSON result to this file.")
    p_analyze.add_argument("--pretty", action="store_true", default=False,
                           help="Pretty-print JSON output.")
    p_analyze.add_argument("--weights", metavar="FILE", default=None,
                           help="Path to scoring_weights.yaml.")
    p_analyze.add_argument("--debug", action="store_true", default=False)

    # --- serve ---
    p_serve = sub.add_parser("serve", help="Start the O365 mailbox listener service.")
    p_serve.add_argument("--config", "-c", required=True, metavar="FILE",
                         help="Path to settings.yaml.")
    p_serve.add_argument("--weights", "-w", metavar="FILE", default=None,
                         help="Path to scoring_weights.yaml (overrides settings.yaml value).")
    p_serve.add_argument("--debug", action="store_true", default=False)

    return p, sub


def main(argv: list[str] | None = None) -> int:
    p, sub = _build_parser()

    # Handle backward-compatible invocation: `python -m phish_analyzer file.eml`
    args, remaining = p.parse_known_args(argv)

    if args.command is None:
        # No subcommand: try backward-compatible single-file mode
        effective_argv = argv if argv is not None else sys.argv[1:]
        if effective_argv and not effective_argv[0].startswith("-"):
            new_argv = ["analyze"] + list(effective_argv)
            args = p.parse_args(new_argv)
        else:
            p.print_help()
            return EXIT_OK

    # Setup logging
    debug = getattr(args, "debug", False)
    log_level = "DEBUG" if debug else "INFO"

    if args.command == "serve":
        from .config import load_settings
        settings = load_settings(args.config)
        log_cfg = settings.get("logging", {})
        _setup_logging(
            level=log_cfg.get("level", log_level),
            log_file=log_cfg.get("file"),
            max_bytes=int(log_cfg.get("max_bytes", 10_485_760)),
            backup_count=int(log_cfg.get("backup_count", 5)),
        )
    else:
        _setup_logging(level=log_level)

    if args.command == "analyze":
        return cmd_analyze(args)
    elif args.command == "serve":
        return cmd_serve(args)
    else:
        p.print_help()
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
