"""Smoke tests for the EML parser using synthetic .eml content."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders

from phish_analyzer.parser import parse_eml, ParsedEmail
from phish_analyzer.scoring import analyze


def _write_eml(content: str) -> str:
    """Write *content* to a temp .eml file and return the path."""
    fd, path = tempfile.mkstemp(suffix=".eml")
    os.write(fd, content.encode("utf-8"))
    os.close(fd)
    return path


def _make_simple_eml(
    from_: str = "sender@example.com",
    to: str = "recipient@example.com",
    subject: str = "Test Email",
    body_plain: str = "Hello, this is a test.",
    body_html: str = "",
    extra_headers: dict[str, str] | None = None,
) -> str:
    """Build a minimal EML string."""
    if body_html:
        msg = MIMEMultipart("alternative")
        msg.attach(MIMEText(body_plain, "plain", "utf-8"))
        msg.attach(MIMEText(body_html, "html", "utf-8"))
    else:
        msg = MIMEText(body_plain, "plain", "utf-8")

    msg["From"] = from_
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = "Mon, 15 Jan 2024 10:00:00 +0000"
    msg["Message-ID"] = f"<test123@{from_.split('@')[1]}>"

    if extra_headers:
        for k, v in extra_headers.items():
            msg[k] = v

    return msg.as_string()


def _make_eml_with_attachment(
    filename: str = "report.pdf",
    content_type: str = "application/pdf",
    payload: bytes = b"%PDF-1.4 fake",
) -> str:
    """Build an EML with one attachment."""
    msg = MIMEMultipart()
    msg["From"] = "sender@example.com"
    msg["To"] = "recipient@example.com"
    msg["Subject"] = "See attached"
    msg["Date"] = "Mon, 15 Jan 2024 10:00:00 +0000"
    msg["Message-ID"] = "<att123@example.com>"

    msg.attach(MIMEText("Please find attached.", "plain", "utf-8"))

    part = MIMEBase(*content_type.split("/", 1))
    part.set_payload(payload)
    encoders.encode_base64(part)
    part.add_header("Content-Disposition", "attachment", filename=filename)
    msg.attach(part)

    return msg.as_string()


class TestParseSimpleEml(unittest.TestCase):
    def test_basic_parse(self):
        eml_str = _make_simple_eml()
        path = _write_eml(eml_str)
        try:
            parsed = parse_eml(path)
            self.assertEqual(parsed.from_, "sender@example.com")
            self.assertEqual(parsed.subject, "Test Email")
            self.assertIn("Hello, this is a test.", parsed.body_plain)
            self.assertEqual(len(parsed.attachments), 0)
        finally:
            os.unlink(path)

    def test_multipart_alternative(self):
        eml_str = _make_simple_eml(
            body_plain="Plain text",
            body_html="<html><body><p>HTML text</p></body></html>",
        )
        path = _write_eml(eml_str)
        try:
            parsed = parse_eml(path)
            self.assertIn("Plain text", parsed.body_plain)
            self.assertIn("HTML text", parsed.body_html)
        finally:
            os.unlink(path)

    def test_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            parse_eml("/nonexistent/path/email.eml")

    def test_extra_headers(self):
        eml_str = _make_simple_eml(extra_headers={
            "Return-Path": "<bounce@other.com>",
            "Reply-To": "reply@other.com",
            "Authentication-Results": "mx.google.com; spf=pass; dkim=pass; dmarc=pass",
        })
        path = _write_eml(eml_str)
        try:
            parsed = parse_eml(path)
            self.assertIn("other.com", parsed.return_path)
            self.assertIn("other.com", parsed.reply_to)
            self.assertTrue(len(parsed.authentication_results) > 0)
        finally:
            os.unlink(path)


class TestParseWithAttachment(unittest.TestCase):
    def test_pdf_attachment(self):
        eml_str = _make_eml_with_attachment("report.pdf", "application/pdf")
        path = _write_eml(eml_str)
        try:
            parsed = parse_eml(path)
            self.assertEqual(len(parsed.attachments), 1)
            self.assertEqual(parsed.attachments[0].filename, "report.pdf")
            self.assertIn("pdf", parsed.attachments[0].content_type)
        finally:
            os.unlink(path)

    def test_exe_attachment(self):
        eml_str = _make_eml_with_attachment("malware.exe", "application/x-msdownload", b"\x4d\x5a\x90")
        path = _write_eml(eml_str)
        try:
            parsed = parse_eml(path)
            self.assertEqual(len(parsed.attachments), 1)
            self.assertEqual(parsed.attachments[0].filename, "malware.exe")
        finally:
            os.unlink(path)


class TestEndToEnd(unittest.TestCase):
    """End-to-end: parse EML -> analyze -> verify JSON structure."""

    def test_legit_email_end_to_end(self):
        eml_str = _make_simple_eml(
            subject="Team meeting tomorrow",
            body_plain="Hi everyone, reminder about our team meeting at 3pm. Regards, Alice.",
            extra_headers={
                "Return-Path": "<sender@example.com>",
                "Authentication-Results": "mx.example.com; spf=pass; dkim=pass; dmarc=pass",
                "Received": "from mail.example.com by mx.example.com",
            },
        )
        path = _write_eml(eml_str)
        try:
            parsed = parse_eml(path)
            result = analyze(parsed)
            # Validate JSON serializable
            json_str = json.dumps(result, ensure_ascii=False)
            loaded = json.loads(json_str)
            self.assertIn("phishing_confidence", loaded)
            self.assertIn("verdict", loaded)
            self.assertIn("reasons", loaded)
            self.assertIn("breakdown", loaded)
            self.assertIn("extracted", loaded)
            self.assertIsInstance(loaded["phishing_confidence"], int)
            self.assertGreaterEqual(loaded["phishing_confidence"], 0)
            self.assertLessEqual(loaded["phishing_confidence"], 100)
        finally:
            os.unlink(path)

    def test_phishing_email_end_to_end(self):
        eml_str = _make_simple_eml(
            from_="security@micros0ft-support.xyz",
            subject="URGENT: Your account has been suspended",
            body_plain="Dear customer, verify your password at https://bit.ly/phish123",
            body_html=(
                '<html><body>'
                '<p>Dear customer, your account has been locked.</p>'
                '<a href="https://evil.com">https://microsoft.com/verify</a>'
                '<form><input type="password" name="pwd"></form>'
                '</body></html>'
            ),
            extra_headers={
                "Return-Path": "<x@evil-domain.com>",
                "Reply-To": "steal@phishing.top",
                "Authentication-Results": "mx.google.com; spf=fail; dkim=fail; dmarc=fail",
            },
        )
        path = _write_eml(eml_str)
        try:
            parsed = parse_eml(path)
            result = analyze(parsed)
            self.assertGreater(result["phishing_confidence"], 60)
            self.assertEqual(result["verdict"], "likely_phishing")
        finally:
            os.unlink(path)

    def test_empty_body(self):
        """Parser should not crash on an email with empty body."""
        eml_content = (
            "From: sender@example.com\r\n"
            "To: recipient@example.com\r\n"
            "Subject: Empty\r\n"
            "Date: Mon, 15 Jan 2024 10:00:00 +0000\r\n"
            "\r\n"
        )
        path = _write_eml(eml_content)
        try:
            parsed = parse_eml(path)
            result = analyze(parsed)
            self.assertGreaterEqual(result["phishing_confidence"], 0)
        finally:
            os.unlink(path)


class TestUtilsIntegration(unittest.TestCase):
    """Quick integration tests for utility functions used by the pipeline."""

    def test_domain_from_email(self):
        from phish_analyzer.utils import domain_from_email
        self.assertEqual(domain_from_email("user@example.com"), "example.com")
        self.assertEqual(domain_from_email("Name <user@EXAMPLE.COM>"), "example.com")
        self.assertEqual(domain_from_email(""), "")

    def test_extract_urls(self):
        from phish_analyzer.utils import extract_urls
        text = "Visit https://example.com/path and http://test.org."
        urls = extract_urls(text)
        self.assertEqual(len(urls), 2)
        self.assertTrue(urls[0].startswith("https://"))

    def test_is_ip_address(self):
        from phish_analyzer.utils import is_ip_address
        self.assertTrue(is_ip_address("192.168.1.1"))
        self.assertFalse(is_ip_address("example.com"))

    def test_registrable_domain(self):
        from phish_analyzer.utils import registrable_domain
        self.assertEqual(registrable_domain("mail.example.com"), "example.com")
        self.assertEqual(registrable_domain("example.com"), "example.com")

    def test_safe_decode(self):
        from phish_analyzer.utils import safe_decode
        self.assertEqual(safe_decode(b"hello", "utf-8"), "hello")
        # Invalid charset falls back
        self.assertEqual(safe_decode(b"hello", "nonexistent-charset"), "hello")


if __name__ == "__main__":
    unittest.main()
