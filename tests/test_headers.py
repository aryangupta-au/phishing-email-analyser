import unittest
from helpers import LEGIT_HEADERS, make_email
from phishing_analyser.analysis.headers import analyse_headers, parse_authentication_results
from phishing_analyser.services.parser import parse_email_bytes


def codes(email_bytes):
    return {f.code: f for f in analyse_headers(parse_email_bytes(email_bytes))}


class HeaderTests(unittest.TestCase):
    def test_parse_authentication_results(self):
        result = parse_authentication_results(
            "mx.example; spf=fail smtp.mailfrom=x; dkim=pass; dmarc=none")
        self.assertEqual(result, {"spf": "fail", "dkim": "pass", "dmarc": "none"})

    def test_auth_pass_is_zero_weight_info(self):
        found = codes(make_email())
        for mech in ("spf", "dkim", "dmarc"):
            self.assertEqual(found[f"auth_{mech}_pass"].weight, 0)
            self.assertEqual(found[f"auth_{mech}_pass"].severity, "info")

    def test_spf_and_dmarc_fail_are_heavy(self):
        headers = LEGIT_HEADERS.replace("spf=pass; dkim=pass; dmarc=pass",
                                        "spf=fail; dkim=fail; dmarc=fail")
        found = codes(make_email(headers=headers))
        self.assertEqual(found["auth_spf_fail"].weight, 25)
        self.assertEqual(found["auth_dkim_fail"].weight, 20)
        self.assertEqual(found["auth_dmarc_fail"].weight, 25)

    def test_softfail_weighs_less_than_fail(self):
        headers = LEGIT_HEADERS.replace("spf=pass", "spf=softfail")
        self.assertLess(codes(make_email(headers=headers))["auth_spf_softfail"].weight, 25)

    def test_missing_auth_header_flagged(self):
        headers = "\n".join(l for l in LEGIT_HEADERS.splitlines()
                            if not l.startswith("Authentication-Results")) + "\n"
        found = codes(make_email(headers=headers))
        self.assertIn("auth_spf_missing", found)
        self.assertIn("auth_dmarc_missing", found)

    def test_reply_to_mismatch(self):
        headers = LEGIT_HEADERS + "Reply-To: help@other.example.net\n"
        self.assertEqual(codes(make_email(headers=headers))["reply_to_mismatch"].weight, 20)

    def test_reply_to_same_registrable_domain_ok(self):
        headers = LEGIT_HEADERS + "Reply-To: help@mail.examplebank.com.au\n"
        self.assertNotIn("reply_to_mismatch", codes(make_email(headers=headers)))

    def test_return_path_mismatch(self):
        headers = LEGIT_HEADERS + "Return-Path: <bounce@elsewhere.example.net>\n"
        self.assertIn("return_path_mismatch", codes(make_email(headers=headers)))

    def test_display_name_brand_spoof(self):
        headers = LEGIT_HEADERS.replace("Example Bank <news@examplebank.com.au>",
                                        "PayPal <news@examplebank.com.au>")
        self.assertIn("display_name_brand_spoof", codes(make_email(headers=headers)))

    def test_display_name_brand_on_legit_domain_ok(self):
        headers = LEGIT_HEADERS.replace("Example Bank <news@examplebank.com.au>",
                                        "PayPal <news@paypal.com>")
        self.assertNotIn("display_name_brand_spoof", codes(make_email(headers=headers)))

    def test_display_name_email_spoof(self):
        headers = LEGIT_HEADERS.replace("Example Bank <news@examplebank.com.au>",
                                        '"support@paypal.com" <news@evil.example.net>')
        self.assertIn("display_name_email_spoof", codes(make_email(headers=headers)))

    def test_no_received_chain_flagged(self):
        headers = "\n".join(l for l in LEGIT_HEADERS.splitlines()
                            if not l.startswith("Received:")) + "\n"
        self.assertIn("no_received_chain", codes(make_email(headers=headers)))

    def test_missing_message_id_and_date(self):
        headers = "\n".join(l for l in LEGIT_HEADERS.splitlines()
                            if not l.startswith(("Message-ID", "Date:"))) + "\n"
        found = codes(make_email(headers=headers))
        self.assertIn("missing_message_id", found)
        self.assertIn("missing_date", found)


if __name__ == "__main__":
    unittest.main()
