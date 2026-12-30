import os
import unittest
from helpers import PHISH, make_email
from phishing_analyser.analysis.engine import analyse_email
from phishing_analyser.domain.scoring import severity_for, total_score, verdict_for_score
from phishing_analyser.domain.models import Finding
from phishing_analyser.services.parser import parse_email_bytes

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "sample-data")


def analyse(data, **kwargs):
    return analyse_email(parse_email_bytes(data), **kwargs)


class EngineTests(unittest.TestCase):
    def test_legitimate_email_low_risk(self):
        result = analyse(make_email())
        self.assertEqual(result.verdict, "Low risk")
        self.assertLess(result.score, 20)

    def test_phish_high_confidence_and_capped(self):
        result = analyse(PHISH)
        self.assertEqual(result.verdict, "High confidence phishing")
        self.assertLessEqual(result.score, 100)
        self.assertGreaterEqual(result.score, 70)

    def test_verdict_bands(self):
        self.assertEqual(verdict_for_score(0), "Low risk")
        self.assertEqual(verdict_for_score(19), "Low risk")
        self.assertEqual(verdict_for_score(20), "Suspicious")
        self.assertEqual(verdict_for_score(44), "Suspicious")
        self.assertEqual(verdict_for_score(45), "Likely phishing")
        self.assertEqual(verdict_for_score(69), "Likely phishing")
        self.assertEqual(verdict_for_score(70), "High confidence phishing")
        self.assertEqual(verdict_for_score(100), "High confidence phishing")

    def test_total_score_capped(self):
        findings = [Finding("x", "url", "critical", 60, "t", "d"),
                    Finding("y", "url", "critical", 60, "t", "d")]
        self.assertEqual(total_score(findings), 100)

    def test_severity_mapping(self):
        self.assertEqual(severity_for(35), "critical")
        self.assertEqual(severity_for(20), "high")
        self.assertEqual(severity_for(10), "medium")
        self.assertEqual(severity_for(3), "low")
        self.assertEqual(severity_for(0), "info")

    def test_allowlist_caps_score_but_keeps_findings(self):
        result = analyse(PHISH, allowlist={"paypa1-secure-verify.xyz"})
        self.assertLessEqual(result.score, 10)
        self.assertTrue(any(f.code == "auth_spf_fail" for f in result.findings))
        self.assertTrue(any(f.code == "list_allowlisted" for f in result.findings))

    def test_blocklist_floors_score(self):
        result = analyse(make_email(), blocklist={"examplebank.com.au"})
        self.assertGreaterEqual(result.score, 85)
        self.assertEqual(result.verdict, "High confidence phishing")

    def test_blocklist_beats_allowlist(self):
        result = analyse(make_email(), allowlist={"examplebank.com.au"},
                         blocklist={"examplebank.com.au"})
        self.assertGreaterEqual(result.score, 85)

    def test_blocklisted_url_domain(self):
        result = analyse(make_email("see https://evil.example.net/x"),
                         blocklist={"example.net"})
        self.assertGreaterEqual(result.score, 85)

    def test_findings_sorted_by_weight_desc(self):
        weights = [f.weight for f in analyse(PHISH).findings]
        self.assertEqual(weights, sorted(weights, reverse=True))

    def test_result_to_dict(self):
        data = analyse(PHISH).to_dict()
        self.assertIn("findings", data)
        self.assertTrue(all("[.]" in u["defanged"] for u in data["urls"]))

    def test_synthetic_samples_verdicts(self):
        expected = {
            "01-legitimate-newsletter.eml": "Low risk",
            "02-paypal-credential-phish.eml": "High confidence phishing",
            "04-delivery-scam-shortener.eml": "High confidence phishing",
        }
        for name, verdict in expected.items():
            with open(os.path.join(SAMPLES, name), "rb") as fh:
                self.assertEqual(analyse(fh.read()).verdict, verdict, name)

    def test_invoice_and_ceo_samples_are_risky(self):
        for name in ("03-invoice-macro-attachment.eml",
                     "05-ceo-gift-card-fraud.eml"):
            with open(os.path.join(SAMPLES, name), "rb") as fh:
                self.assertGreaterEqual(analyse(fh.read()).score, 45, name)


if __name__ == "__main__":
    unittest.main()
