# phish_analyzer

Offline email phishing analysis tool for `.eml` files. Parses email headers, body content, and attachments to compute a phishing confidence score with detailed reasoning.

## Requirements

- Python 3.11+
- No external dependencies (stdlib only)

## Usage

```bash
# Basic analysis (JSON to stdout)
python -m phish_analyzer path/to/email.eml

# Pretty-printed output
python -m phish_analyzer path/to/email.eml --pretty

# Save JSON to file
python -m phish_analyzer path/to/email.eml --json-out result.json --pretty

# Enable debug logging
python -m phish_analyzer path/to/email.eml --debug
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 2 | EML parse error |
| 3 | File not found / invalid path |

## Output JSON format

```json
{
  "phishing_confidence": 72,
  "verdict": "likely_phishing",
  "reasons": [
    {
      "feature": "dmarc_fail",
      "points": 20,
      "reason": "DMARC policy check failed"
    },
    {
      "feature": "html_form_or_password",
      "points": 15,
      "reason": "HTML body contains a form or password/login input field"
    }
  ],
  "breakdown": {
    "dmarc_fail": 20,
    "spf_fail": 15,
    "dkim_fail": 15,
    "html_form_or_password": 15,
    "return_path_mismatch": 10,
    "reply_to_mismatch": 10,
    "phishing_keywords": 10,
    "url_shortener": 8,
    "generic_salutation": 5
  },
  "extracted": {
    "from": "security@fake-bank.com",
    "return_path": "<bounce@evil.com>",
    "reply_to": "steal@phish.top",
    "subject": "URGENT: Verify your account",
    "date": "Mon, 15 Jan 2024 10:00:00 +0000",
    "message_id": "<abc@fake-bank.com>",
    "from_domain": "fake-bank.com",
    "domains_in_urls": ["bit.ly", "evil.com"],
    "urls": ["https://bit.ly/abc123"],
    "attachment_types": [],
    "auth_results": ["spf=fail dkim=fail dmarc=fail"],
    "received_hops": 1
  }
}
```

## Verdict thresholds

| Score | Verdict |
|-------|---------|
| > 60 | `likely_phishing` |
| 30 - 60 | `suspicious` |
| < 30 | `likely_legit` |

## Adjusting scoring

All scoring weights are defined as constants in `phish_analyzer/features.py` (per-feature point values) and `phish_analyzer/scoring.py` (verdict thresholds). To tune the analyzer:

1. **Feature weights**: Modify the point values in each `FeatureHit(...)` call in `features.py`. For example, to make SPF failure more impactful, change `15` to `20` in `check_authentication_results`.

2. **Verdict thresholds**: Adjust `THRESHOLD_LIKELY_PHISHING` and `THRESHOLD_SUSPICIOUS` in `scoring.py`.

3. **Keyword list**: Add or remove patterns in the `PHISHING_KEYWORDS` list in `features.py`.

4. **URL shorteners / suspect TLDs**: Edit `URL_SHORTENERS` and `SUSPECT_TLDS` sets in `features.py`.

5. **Dangerous extensions**: Edit `DANGEROUS_EXTENSIONS` and related sets in `features.py`.

## Security notes

- **No attachment execution**: Attachments are never opened, executed, or decompressed. Only metadata (filename, content-type, size) is inspected.
- **No network calls**: The analyzer runs fully offline by default. No DNS, WHOIS, or API calls are made.
- **Size limits**: Body content is capped at 1 MB per part. Maximum 20 attachments are processed.
- **No secrets**: No API keys or credentials are required or stored.

## Running tests

```bash
python -m pytest tests/ -v
```

## Project structure

```
phish_analyzer/
  __init__.py        # Package metadata
  __main__.py        # CLI entrypoint
  parser.py          # EML parsing (headers, body, attachments)
  features.py        # Feature extraction and per-indicator scoring
  scoring.py         # Score aggregation, verdict, JSON output
  utils.py           # Domain parsing, URL helpers, safe decode
tests/
  test_scoring.py         # Unit tests for scoring and features
  test_parser_smoke.py    # Smoke tests with synthetic EML files
requirements.txt          # Dependencies (none required)
README.md                 # This file
```
