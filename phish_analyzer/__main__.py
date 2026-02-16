"""CLI entrypoint: python -m phish_analyzer <path_to_eml> [options]."""

from __future__ import annotations

import argparse
import json
import logging
import sys

from .parser import parse_eml
from .scoring import analyze

# Exit codes
EXIT_OK = 0
EXIT_PARSE_ERROR = 2
EXIT_FILE_ERROR = 3

logger = logging.getLogger("phish_analyzer")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="phish_analyzer",
        description="Offline email phishing analyzer for .eml files.",
    )
    p.add_argument("eml_path", help="Path to the .eml file to analyze.")
    p.add_argument(
        "--json-out",
        metavar="FILE",
        default=None,
        help="Also write JSON result to this file.",
    )
    p.add_argument(
        "--pretty",
        action="store_true",
        default=False,
        help="Pretty-print JSON output.",
    )
    p.add_argument(
        "--offline",
        action="store_true",
        default=True,
        help="Offline mode (default, no network calls).",
    )
    p.add_argument(
        "--debug",
        action="store_true",
        default=False,
        help="Enable DEBUG-level logging.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    # Logging setup
    level = logging.DEBUG if args.debug else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )

    # Parse the EML
    try:
        parsed = parse_eml(args.eml_path)
    except FileNotFoundError as exc:
        logger.error("%s", exc)
        return EXIT_FILE_ERROR
    except ValueError as exc:
        logger.error("Parse error: %s", exc)
        return EXIT_PARSE_ERROR

    # Analyze
    result = analyze(parsed)

    # Output JSON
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
            logger.error("Failed to write JSON output file: %s", exc)

    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
