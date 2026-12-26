#!/usr/bin/env python3
"""Unit tests for target-sensitivity.py parsing functions (stdlib unittest)."""

import importlib.util
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent

# Module name contains a hyphen, so load it by file path.
_spec = importlib.util.spec_from_file_location(
    "target_sensitivity", str(_HERE / "target-sensitivity.py"))
_target_sensitivity = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_target_sensitivity)

# Fixture module with real WAF header samples.
sys.path.insert(0, str(_HERE / "fixtures"))
from cloudflare_headers import (AWS_WAF_403, BENIGN_200, CAPTCHA_429,  # noqa: E402
                                CLOUDFLARE_403, IMPERVA_403, MODSEC_403)

classify_waf = _target_sensitivity.classify_waf
looks_like_captcha = _target_sensitivity.looks_like_captcha
build_verdict = _target_sensitivity.build_verdict
verdict = _target_sensitivity.verdict
from cloudflare_headers import (AWS_WAF_403, BENIGN_200, CAPTCHA_429,
                                CLOUDFLARE_403, IMPERVA_403, MODSEC_403)


class TestWafClassification(unittest.TestCase):
    def test_cloudflare(self):
        self.assertEqual(classify_waf(**CLOUDFLARE_403), "Cloudflare")

    def test_modsec(self):
        self.assertEqual(classify_waf(**MODSEC_403), "ModSecurity")

    def test_aws_waf(self):
        self.assertEqual(classify_waf(**AWS_WAF_403), "AWS WAF")

    def test_imperva(self):
        self.assertEqual(classify_waf(**IMPERVA_403), "Imperva")

    def test_benign_200(self):
        self.assertIsNone(classify_waf(**BENIGN_200))

    def test_403_without_signature_is_none(self):
        self.assertIsNone(classify_waf(403, {"Server": "nginx"}, "<html>denied</html>"))


class TestRateLimitSignals(unittest.TestCase):
    def test_captcha_detected(self):
        self.assertTrue(looks_like_captcha(CAPTCHA_429["body"]))

    def test_clean_body_no_captcha(self):
        self.assertFalse(looks_like_captcha(BENIGN_200["body"]))

    def test_empty_body(self):
        self.assertFalse(looks_like_captcha(""))


class TestVerdict(unittest.TestCase):
    def test_verdict_shape(self):
        v = verdict("high", "Cloudflare", "detected", "no", 2, 1500)
        self.assertEqual(set(v), {"sensitivity", "waf", "ratelimit", "honeypot",
                                  "recommended_concurrency", "recommended_delay_ms"})

    def test_high_when_waf(self):
        v = build_verdict("Cloudflare", {"ratelimit": "none"}, {"honeypot": "no"})
        self.assertEqual(v["sensitivity"], "high")
        self.assertEqual(v["recommended_concurrency"], 4)
        self.assertEqual(v["recommended_delay_ms"], 800)

    def test_medium_when_ratelimit_only(self):
        v = build_verdict(None, {"ratelimit": "detected"}, {"honeypot": "no"})
        self.assertEqual(v["sensitivity"], "medium")
        self.assertEqual(v["recommended_concurrency"], 4)

    def test_low_when_clean(self):
        v = build_verdict(None, {"ratelimit": "none"}, {"honeypot": "no"})
        self.assertEqual(v["sensitivity"], "low")
        self.assertEqual(v["recommended_concurrency"], 32)
        self.assertEqual(v["recommended_delay_ms"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
