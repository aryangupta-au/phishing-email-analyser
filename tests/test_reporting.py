import json
import unittest
from helpers import PHISH, make_email
from phishing_analyser.services.platform import Platform
from phishing_analyser.services.reporting import (case_report_html,
                                                  case_report_json,
                                                  summary_report_json)


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.platform = Platform(":memory:")
        self.case = self.platform.import_email(PHISH, "p.eml")["case"]

    def test_json_report_round_trip(self):
        data = json.loads(case_report_json(self.case))
        self.assertEqual(data["case"]["id"], self.case["id"])
        self.assertTrue(data["case"]["findings"])

    def test_html_report_defangs_urls(self):
        html = case_report_html(self.case)
        self.assertIn("hxxp", html)
        self.assertIn("[.]", html)
        self.assertNotIn('href="http://paypal', html)

    def test_html_report_escapes_subject(self):
        case = dict(self.case, subject="<script>alert(1)</script>")
        html = case_report_html(case)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_html_report_shows_findings_and_weights(self):
        html = case_report_html(self.case)
        self.assertIn("SPF fail", html)
        self.assertIn(str(self.case["score"]), html)

    def test_summary_report(self):
        self.platform.import_email(make_email(), "l.eml")
        data = json.loads(summary_report_json(self.platform.stats(),
                                              self.platform.list_cases()))
        self.assertEqual(data["stats"]["totals"]["cases"], 2)
        self.assertEqual(len(data["cases"]), 2)


if __name__ == "__main__":
    unittest.main()
