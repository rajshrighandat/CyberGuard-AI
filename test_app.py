"""
CyberGuard AI — Comprehensive Backend Test Suite (Phase 2)
=========================================================
Automated test suite verifying input validation, JSON schema conformance,
multilingual processing (EN, MR, HI), URL security inspection, and error boundaries.
"""

import unittest
import json
from app import app, offline_heuristic_analyzer, parse_and_validate_ai_response, extract_and_analyze_urls

class CyberGuardTestCase(unittest.TestCase):
    def setUp(self):
        self.app = app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_health_endpoint(self):
        """Verify health check endpoint returns 200 and valid JSON metadata."""
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data.get("status"), "healthy")
        self.assertEqual(data.get("service"), "CyberGuard AI")
        self.assertIn("mr", data.get("supported_languages", []))
        self.assertIn("hi", data.get("supported_languages", []))

    def test_empty_input_rejected(self):
        """Test 1: Empty or whitespace-only input must return 400."""
        response = self.client.post(
            "/api/analyze",
            data=json.dumps({"message": "   "}),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("Please enter a message to analyze.", data.get("error", ""))

    def test_too_short_input_rejected(self):
        """Verify input below 3 characters is rejected."""
        response = self.client.post(
            "/api/analyze",
            data=json.dumps({"message": "hi"}),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("too short", data.get("error", ""))

    def test_oversized_input_rejected(self):
        """Test: Reject input exceeding 5,000 characters with 413."""
        long_message = "A" * 5001
        response = self.client.post(
            "/api/analyze",
            data=json.dumps({"message": long_message}),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 413)
        data = response.get_json()
        self.assertIn("exceeds the maximum permitted length", data.get("error", ""))

    def test_marathi_analysis(self):
        """Verify Marathi analysis returns proper Marathi localized strings."""
        marathi_msg = "तात्काळ: तुमचे SBI बँक खाते ब्लॉक झाले आहे. त्वरित OTP आणि पासवर्ड http://sbi-kyc.xyz वर पाठवा."
        result = offline_heuristic_analyzer(marathi_msg, language="mr")
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertIn("उच्च धोका", result["risk_label_localized"])
        self.assertIn("फिशिंग", result["threat_type"])
        self.assertEqual(result["language"], "mr")
        self.assertTrue(len(result["warning_signs"]) > 0)

    def test_hindi_analysis(self):
        """Verify Hindi analysis returns proper Hindi localized strings."""
        hindi_msg = "अति आवश्यक: आपका बैंक खाता निलंबित कर दिया गया है। तुरंत अपना पासवर्ड और OTP सत्यापित करें।"
        result = offline_heuristic_analyzer(hindi_msg, language="hi")
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertIn("उच्च जोखिम", result["risk_label_localized"])
        self.assertIn("फ़िशिंग", result["threat_type"])
        self.assertEqual(result["language"], "hi")

    def test_url_extractor_and_flags(self):
        """Verify URL extractor catches suspicious TLD and Shorteners."""
        sample_text = "Check this deal at http://chase-auth.xyz/login and short link bit.ly/free-card now."
        urls = extract_and_analyze_urls(sample_text, "en")
        self.assertEqual(len(urls), 2)
        
        # Check .xyz URL
        xyz_url = next(u for u in urls if "chase-auth.xyz" in u["domain"])
        self.assertEqual(xyz_url["risk_level"], "HIGH")
        self.assertTrue(any("TLD" in f for f in xyz_url["flags"]))

        # Check bit.ly URL
        short_url = next(u for u in urls if "bit.ly" in u["domain"])
        self.assertTrue(any("Shortener" in f for f in short_url["flags"]))

    def test_ai_response_parser_valid_json(self):
        """Verify parsing and normalization of structured AI responses."""
        valid_raw = """
        ```json
        {
            "risk_level": "HIGH",
            "risk_label_localized": "उच्च धोका",
            "threat_type": "Phishing",
            "confidence": 90,
            "summary": "या संदेशामध्ये फसवणुकीचे घटक आहेत.",
            "warning_signs": ["OTP मागितला आहे"],
            "recommended_actions": ["लिंक उघडू नका"],
            "educational_tip": "बँक कधीही पासवर्ड मागत नाही."
        }
        ```
        """
        data, err = parse_and_validate_ai_response(valid_raw, "mr")
        self.assertIsNone(err)
        self.assertIsNotNone(data)
        self.assertEqual(data["risk_level"], "HIGH")
        self.assertEqual(data["risk_label_localized"], "उच्च धोका")

    def test_non_json_content_type(self):
        """Verify non-JSON requests are rejected with 400."""
        response = self.client.post(
            "/api/analyze",
            data="raw text string",
            content_type="text/plain"
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
