import unittest
from helpers import make_email, make_email_with_attachment
from phishing_analyser.analysis.attachments import analyse_attachments
from phishing_analyser.analysis.content import analyse_content
from phishing_analyser.domain.models import AttachmentInfo
from phishing_analyser.services.parser import parse_email_bytes


def att_codes(filename, content_type="application/octet-stream", size=100):
    att = AttachmentInfo(filename, content_type, size, "0" * 64)
    return {f.code for f in analyse_attachments([att])}


def content_codes(body, subject="Hello"):
    email = parse_email_bytes(make_email(body))
    email.subject = subject
    return {f.code: f for f in analyse_content(email)}


class AttachmentTests(unittest.TestCase):
    def test_double_extension(self):
        self.assertIn("attachment_double_extension", att_codes("Invoice.pdf.exe"))

    def test_executable(self):
        self.assertIn("attachment_executable", att_codes("setup.scr"))
        self.assertIn("attachment_executable", att_codes("run.ps1"))

    def test_macro_office(self):
        self.assertIn("attachment_macro_office", att_codes("invoice.docm"))
        self.assertIn("attachment_macro_office", att_codes("sheet.xlsm"))

    def test_disk_image_and_archive(self):
        self.assertIn("attachment_disk_image", att_codes("photo.iso"))
        self.assertIn("attachment_archive", att_codes("files.zip"))

    def test_html_attachment(self):
        self.assertIn("attachment_html", att_codes("sign-in.html"))

    def test_type_mismatch(self):
        self.assertIn("attachment_type_mismatch",
                      att_codes("report.pdf", "application/x-msdownload"))

    def test_empty_attachment(self):
        self.assertIn("attachment_empty", att_codes("a.txt", "text/plain", size=0))

    def test_safe_pdf_is_clean(self):
        self.assertEqual(att_codes("statement.pdf", "application/pdf"), set())

    def test_many_attachments(self):
        atts = [AttachmentInfo(f"f{i}.txt", "text/plain", 10, "0" * 64)
                for i in range(4)]
        self.assertIn("attachment_many",
                      {f.code for f in analyse_attachments(atts)})

    def test_attachment_via_parser(self):
        email = parse_email_bytes(make_email_with_attachment(
            "Invoice.pdf.exe", "application/octet-stream"))
        found = {f.code for f in analyse_attachments(email.attachments)}
        self.assertIn("attachment_double_extension", found)


class ContentTests(unittest.TestCase):
    def test_urgency_language(self):
        self.assertIn("content_urgency",
                      content_codes("Act now, this is urgent, respond immediately"))

    def test_credential_language(self):
        self.assertIn("content_credential",
                      content_codes("Please verify your password to continue"))

    def test_payment_and_gift_card(self):
        self.assertIn("content_payment",
                      content_codes("Buy a gift card and send the codes"))

    def test_secrecy_language(self):
        self.assertIn("content_secrecy",
                      content_codes("Keep this confidential, do not tell anyone"))

    def test_threat_language(self):
        self.assertIn("content_threat",
                      content_codes("Legal action will follow, tax debt outstanding"))

    def test_generic_greeting(self):
        self.assertIn("content_generic_greeting",
                      content_codes("Dear customer, hello"))

    def test_archive_password_hint(self):
        self.assertIn("content_archive_password",
                      content_codes("The zip password is attached below"))

    def test_brand_impersonation_in_body(self):
        self.assertIn("content_brand_impersonation",
                      content_codes("Your PayPal account needs attention"))

    def test_click_prompt(self):
        self.assertIn("content_click_prompt", content_codes("Click here to open"))

    def test_category_weight_is_capped(self):
        body = " ".join(["urgent", "immediately", "act now", "final notice",
                         "last warning", "overdue", "respond now"])
        self.assertLessEqual(content_codes(body)["content_urgency"].weight, 18)

    def test_clean_content_has_no_findings(self):
        self.assertEqual(content_codes(
            "Hi Aryan, the team lunch is on Friday at noon. See you there."), {})


if __name__ == "__main__":
    unittest.main()
