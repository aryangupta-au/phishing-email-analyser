import hashlib
import unittest
from helpers import LEGIT_HEADERS, make_email, make_email_with_attachment
from phishing_analyser.services.parser import MalformedEmailError, parse_email_bytes


class ParserTests(unittest.TestCase):
    def test_basic_fields(self):
        email = parse_email_bytes(make_email())
        self.assertEqual(email.from_address, "news@examplebank.com.au")
        self.assertEqual(email.from_display, "Example Bank")
        self.assertEqual(email.from_domain, "examplebank.com.au")
        self.assertEqual(email.subject, "Your statement is ready")
        self.assertEqual(email.to_addresses, ["customer@example.com"])

    def test_message_id_angle_brackets_stripped(self):
        self.assertEqual(parse_email_bytes(make_email()).message_id,
                         "abc@examplebank.com.au")

    def test_auth_results_parsed(self):
        email = parse_email_bytes(make_email())
        self.assertEqual(email.auth_results,
                         {"spf": "pass", "dkim": "pass", "dmarc": "pass"})

    def test_received_hops_collected(self):
        headers = LEGIT_HEADERS + "Received: from a.example by b.example\n"
        self.assertEqual(len(parse_email_bytes(make_email(headers=headers)).received_hops), 2)

    def test_received_spf_fallback(self):
        headers = LEGIT_HEADERS.replace(
            "Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass",
            "Received-SPF: softfail (mx.example.com: domain of x does not designate)")
        self.assertEqual(parse_email_bytes(make_email(headers=headers)).auth_results["spf"],
                         "softfail")

    def test_reply_to_and_return_path(self):
        headers = LEGIT_HEADERS + "Reply-To: Help <help@examplebank.com.au>\nReturn-Path: <bounce@examplebank.com.au>\n"
        email = parse_email_bytes(make_email(headers=headers))
        self.assertEqual(email.reply_to_domain, "examplebank.com.au")
        self.assertEqual(email.return_path, "bounce@examplebank.com.au")

    def test_urls_extracted_from_text(self):
        email = parse_email_bytes(make_email("See https://example.com/a and https://example.com/b."))
        self.assertEqual(email.urls, ["https://example.com/a", "https://example.com/b"])

    def test_urls_extracted_from_html_href(self):
        headers = LEGIT_HEADERS.replace("text/plain", "text/html")
        email = parse_email_bytes(make_email(
            '<a href="https://example.com/x?a=1&amp;b=2">open</a>', headers=headers))
        self.assertIn("https://example.com/x?a=1&b=2", email.urls)

    def test_duplicate_urls_deduped(self):
        email = parse_email_bytes(make_email("https://example.com https://example.com"))
        self.assertEqual(email.urls, ["https://example.com"])

    def test_attachment_metadata_and_hash(self):
        payload = b"hello attachment"
        email = parse_email_bytes(make_email_with_attachment(
            "report.pdf", "application/pdf", payload))
        self.assertEqual(len(email.attachments), 1)
        att = email.attachments[0]
        self.assertEqual(att.filename, "report.pdf")
        self.assertEqual(att.size, len(payload))
        self.assertEqual(att.sha256, hashlib.sha256(payload).hexdigest())
        self.assertEqual(att.extension, "pdf")

    def test_empty_message_is_malformed(self):
        with self.assertRaises(MalformedEmailError):
            parse_email_bytes(b"   ")

    def test_missing_from_is_malformed(self):
        with self.assertRaises(MalformedEmailError):
            parse_email_bytes(b"Subject: hi\n\nbody\n")

    def test_no_headers_is_malformed(self):
        with self.assertRaises(MalformedEmailError):
            parse_email_bytes(b"\n\nbody only\n")

    def test_summary_dict_shape(self):
        summary = parse_email_bytes(make_email()).to_summary_dict()
        self.assertEqual(summary["from_domain"], "examplebank.com.au")
        self.assertEqual(summary["received_hops"], 1)
        self.assertIn("auth_results", summary)


if __name__ == "__main__":
    unittest.main()
