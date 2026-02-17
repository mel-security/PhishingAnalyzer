"""Tests for the scoring engine and feature extraction with configurable weights."""

from __future__ import annotations

import unittest

from phish_analyzer.config import DEFAULT_WEIGHTS
from phish_analyzer.features import (
    FeatureHit,
    check_attachments,
    check_authentication_results,
    check_generic_salutations,
    check_header_anomalies,
    check_header_domain_mismatches,
    check_html_content,
    check_phishing_keywords,
    check_urls,
    extract_all_features,
)
from phish_analyzer.parser import AttachmentInfo, ParsedEmail
from phish_analyzer.scoring import analyze, compute_verdict

W = DEFAULT_WEIGHTS


class TestComputeVerdict(unittest.TestCase):
    def test_likely_phishing(self):
        self.assertEqual(compute_verdict(61), "likely_phishing")
        self.assertEqual(compute_verdict(100), "likely_phishing")

    def test_suspicious(self):
        self.assertEqual(compute_verdict(30), "suspicious")
        self.assertEqual(compute_verdict(60), "suspicious")

    def test_likely_legit(self):
        self.assertEqual(compute_verdict(0), "likely_legit")
        self.assertEqual(compute_verdict(29), "likely_legit")

    def test_custom_thresholds(self):
        custom = {"thresholds": {"likely_phishing": 80, "suspicious": 50}}
        self.assertEqual(compute_verdict(70, custom), "suspicious")
        self.assertEqual(compute_verdict(81, custom), "likely_phishing")
        self.assertEqual(compute_verdict(40, custom), "likely_legit")


class TestAuthenticationResults(unittest.TestCase):
    def test_all_pass(self):
        pe = ParsedEmail(authentication_results=["spf=pass dkim=pass dmarc=pass"])
        hits = check_authentication_results(pe, W)
        total = sum(h.points for h in hits)
        self.assertEqual(total, -15)

    def test_all_fail(self):
        pe = ParsedEmail(authentication_results=["spf=fail dkim=fail dmarc=fail"])
        hits = check_authentication_results(pe, W)
        total = sum(h.points for h in hits)
        self.assertEqual(total, 50)

    def test_missing(self):
        pe = ParsedEmail()
        hits = check_authentication_results(pe, W)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].points, 5)


class TestHeaderDomainMismatches(unittest.TestCase):
    def test_matching_domains(self):
        pe = ParsedEmail(
            from_="user@example.com",
            return_path="<bounce@example.com>",
            reply_to="user@example.com",
            message_id="<abc@example.com>",
        )
        hits = check_header_domain_mismatches(pe, W)
        self.assertEqual(len(hits), 0)

    def test_return_path_mismatch(self):
        pe = ParsedEmail(
            from_="user@example.com",
            return_path="<bounce@evil.com>",
        )
        hits = check_header_domain_mismatches(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("return_path_mismatch", features)

    def test_reply_to_mismatch(self):
        pe = ParsedEmail(
            from_="user@example.com",
            reply_to="hacker@phishing.xyz",
        )
        hits = check_header_domain_mismatches(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("reply_to_mismatch", features)


class TestHeaderAnomalies(unittest.TestCase):
    def test_missing_date(self):
        pe = ParsedEmail(date="")
        hits = check_header_anomalies(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("no_date", features)

    def test_empty_subject(self):
        pe = ParsedEmail(subject="")
        hits = check_header_anomalies(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("empty_subject", features)

    def test_short_received(self):
        pe = ParsedEmail(received=["one hop"], date="Mon, 1 Jan 2024", subject="Hello")
        hits = check_header_anomalies(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("short_received_chain", features)


class TestURLChecks(unittest.TestCase):
    def test_ip_in_url(self):
        pe = ParsedEmail(body_plain="Visit http://192.168.1.1/login now!")
        hits = check_urls(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("url_ip_host", features)

    def test_shortener(self):
        pe = ParsedEmail(body_plain="Click https://bit.ly/abc123")
        hits = check_urls(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("url_shortener", features)

    def test_punycode(self):
        pe = ParsedEmail(body_plain="Go to https://xn--e1afmapc.xn--p1ai/test")
        hits = check_urls(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("url_punycode", features)

    def test_many_urls(self):
        urls = " ".join(f"https://example{i}.com/page" for i in range(12))
        pe = ParsedEmail(body_plain=urls)
        hits = check_urls(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("many_urls", features)

    def test_suspect_tld(self):
        pe = ParsedEmail(body_plain="https://malicious.xyz/steal")
        hits = check_urls(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("url_suspect_tld", features)


class TestHTMLContent(unittest.TestCase):
    def test_form_detected(self):
        pe = ParsedEmail(body_html='<html><body><form action="/steal"><input type="password"></form></body></html>')
        hits = check_html_content(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("html_form_or_password", features)

    def test_misleading_link(self):
        pe = ParsedEmail(
            body_html='<html><body><a href="https://evil.com/steal">https://bank.com/login</a></body></html>'
        )
        hits = check_html_content(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("html_misleading_link", features)

    def test_no_html(self):
        pe = ParsedEmail(body_html="")
        hits = check_html_content(pe, W)
        self.assertEqual(len(hits), 0)


class TestPhishingKeywords(unittest.TestCase):
    def test_keywords_detected(self):
        pe = ParsedEmail(body_plain="URGENT: Verify your account password immediately!")
        hits = check_phishing_keywords(pe, W)
        self.assertTrue(len(hits) > 0)
        self.assertTrue(hits[0].points <= 10)  # capped

    def test_no_keywords(self):
        pe = ParsedEmail(body_plain="Meeting at 3pm to discuss Q4 budget projections.")
        hits = check_phishing_keywords(pe, W)
        self.assertEqual(len(hits), 0)

    def test_custom_keywords(self):
        custom = dict(W)
        custom["phishing_keywords"] = ["banana"]
        custom["keywords"] = {"per_match": 5, "cap": 5}
        pe = ParsedEmail(body_plain="I love banana smoothies.")
        hits = check_phishing_keywords(pe, custom)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].points, 5)


class TestGenericSalutations(unittest.TestCase):
    def test_dear_customer(self):
        pe = ParsedEmail(body_plain="Dear customer, your account needs verification.")
        hits = check_generic_salutations(pe, W)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].points, 5)

    def test_cher_client(self):
        pe = ParsedEmail(body_plain="Cher client, veuillez vérifier votre compte.")
        hits = check_generic_salutations(pe, W)
        self.assertEqual(len(hits), 1)


class TestAttachmentChecks(unittest.TestCase):
    def test_exe_attachment(self):
        pe = ParsedEmail(attachments=[
            AttachmentInfo(filename="invoice.exe", content_type="application/x-msdownload", size=1024),
        ])
        hits = check_attachments(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("att_dangerous_ext", features)

    def test_double_extension(self):
        pe = ParsedEmail(attachments=[
            AttachmentInfo(filename="report.pdf.exe", content_type="application/x-msdownload", size=2048),
        ])
        hits = check_attachments(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("att_double_ext", features)
        self.assertIn("att_dangerous_ext", features)

    def test_macro_office(self):
        pe = ParsedEmail(attachments=[
            AttachmentInfo(filename="data.xlsm", content_type="application/vnd.ms-excel.sheet.macroEnabled.12", size=5000),
        ])
        hits = check_attachments(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("att_macro_office", features)

    def test_content_type_mismatch(self):
        pe = ParsedEmail(attachments=[
            AttachmentInfo(filename="image.jpg", content_type="application/pdf", size=500),
        ])
        hits = check_attachments(pe, W)
        features = [h.feature for h in hits]
        self.assertIn("att_ct_mismatch", features)

    def test_pdf_weak_signal(self):
        pe = ParsedEmail(attachments=[
            AttachmentInfo(filename="doc.pdf", content_type="application/pdf", size=10000),
        ])
        hits = check_attachments(pe, W)
        self.assertTrue(any(h.feature == "att_pdf" for h in hits))
        self.assertTrue(any(h.points == 3 for h in hits if h.feature == "att_pdf"))


class TestFullAnalysis(unittest.TestCase):
    def test_legit_email(self):
        pe = ParsedEmail(
            from_="ceo@company.com",
            return_path="<ceo@company.com>",
            reply_to="ceo@company.com",
            subject="Q4 Budget Meeting",
            date="Mon, 15 Jan 2024 10:00:00 +0000",
            message_id="<abc@company.com>",
            received=["hop1", "hop2", "hop3"],
            authentication_results=["spf=pass dkim=pass dmarc=pass"],
            body_plain="Hi team, let's meet at 3pm to discuss Q4 results. Best, CEO.",
        )
        result = analyze(pe)
        self.assertLessEqual(result["phishing_confidence"], 30)
        self.assertEqual(result["verdict"], "likely_legit")

    def test_obvious_phish(self):
        pe = ParsedEmail(
            from_="security@microsft-support.xyz",
            return_path="<bounce@evil-domain.com>",
            reply_to="hacker@phishing.top",
            subject="URGENT: Your account has been suspended",
            date="Mon, 15 Jan 2024 10:00:00 +0000",
            message_id="<x@unrelated.net>",
            received=["single hop"],
            authentication_results=["spf=fail dkim=fail dmarc=fail"],
            body_plain="Dear customer, click here to verify your password immediately: https://bit.ly/steal",
            body_html=(
                '<html><body>'
                '<p>Dear customer,</p>'
                '<p>Your account has been suspended. Click below:</p>'
                '<a href="https://evil.com/phish">https://microsoft.com/verify</a>'
                '<form action="https://evil.com/steal"><input type="password" name="pass"></form>'
                '</body></html>'
            ),
            attachments=[
                AttachmentInfo(filename="invoice.pdf.exe", content_type="application/x-msdownload", size=4096),
            ],
        )
        result = analyze(pe)
        self.assertGreater(result["phishing_confidence"], 60)
        self.assertEqual(result["verdict"], "likely_phishing")
        self.assertTrue(len(result["reasons"]) > 0)

    def test_score_clamped(self):
        pe = ParsedEmail()
        result = analyze(pe)
        self.assertGreaterEqual(result["phishing_confidence"], 0)
        self.assertLessEqual(result["phishing_confidence"], 100)

    def test_json_structure(self):
        pe = ParsedEmail(from_="a@b.com", subject="test")
        result = analyze(pe)
        self.assertIn("phishing_confidence", result)
        self.assertIn("verdict", result)
        self.assertIn("reasons", result)
        self.assertIn("breakdown", result)
        self.assertIn("extracted", result)
        self.assertIsInstance(result["reasons"], list)
        self.assertIsInstance(result["breakdown"], dict)
        self.assertIsInstance(result["extracted"], dict)

    def test_with_custom_weights(self):
        """Analysis works with custom weights."""
        import copy
        custom = copy.deepcopy(DEFAULT_WEIGHTS)
        custom["authentication"]["spf_fail"] = 30  # double weight
        pe = ParsedEmail(authentication_results=["spf=fail"])
        result = analyze(pe, weights=custom)
        # Should see the custom 30-pt SPF fail
        self.assertTrue(any(r["points"] == 30 for r in result["reasons"] if r["feature"] == "spf_fail"))


class TestConfigModule(unittest.TestCase):
    def test_load_weights_defaults(self):
        from phish_analyzer.config import load_weights
        w = load_weights(None)
        self.assertIn("thresholds", w)
        self.assertIn("authentication", w)
        self.assertEqual(w["authentication"]["spf_fail"], 15)

    def test_w_helper(self):
        from phish_analyzer.config import w
        self.assertEqual(w(DEFAULT_WEIGHTS, "authentication", "dmarc_fail"), 20)
        self.assertEqual(w(DEFAULT_WEIGHTS, "nonexistent", "key"), 0)

    def test_env_substitution(self):
        import os
        from phish_analyzer.config import _substitute_env
        os.environ["_TEST_PHISH_VAR"] = "my_secret"
        result = _substitute_env({"key": "${_TEST_PHISH_VAR}"})
        self.assertEqual(result["key"], "my_secret")
        del os.environ["_TEST_PHISH_VAR"]

    def test_deep_merge(self):
        from phish_analyzer.config import _deep_merge
        base = {"a": {"b": 1, "c": 2}, "d": 3}
        override = {"a": {"b": 99}, "e": 4}
        result = _deep_merge(base, override)
        self.assertEqual(result["a"]["b"], 99)
        self.assertEqual(result["a"]["c"], 2)
        self.assertEqual(result["e"], 4)


class TestSandboxVerdict(unittest.TestCase):
    def test_verdict_to_dict(self):
        from phish_analyzer.sandbox import SandboxVerdict
        sv = SandboxVerdict(task_id=42, level="malicious", score=9.5, signatures=["trojan", "keylogger"])
        d = sv.to_dict()
        self.assertEqual(d["task_id"], 42)
        self.assertEqual(d["level"], "malicious")
        self.assertEqual(d["score"], 9.5)

    def test_sandbox_scoring_in_analyze(self):
        from phish_analyzer.sandbox import SandboxVerdict
        pe = ParsedEmail(
            from_="a@b.com", subject="test",
            date="Mon, 1 Jan 2024", received=["h1", "h2"],
        )
        sv = SandboxVerdict(task_id=1, level="malicious", score=8.0)
        result = analyze(pe, sandbox_verdicts=[sv])
        self.assertIn("sandbox_results", result)
        self.assertTrue(any(r["feature"] == "sandbox_malicious" for r in result["reasons"]))


if __name__ == "__main__":
    unittest.main()
