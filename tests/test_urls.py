import unittest
from phishing_analyser.analysis.urls import analyse_url, extract_urls
from phishing_analyser.domain.domains import defang, registrable_domain, subdomain_of


def codes(url):
    _, findings = analyse_url(url)
    return {f.code for f in findings}


class UrlTests(unittest.TestCase):
    def test_extract_strips_trailing_punctuation(self):
        self.assertEqual(extract_urls("go to https://example.com/x.", ""),
                         ["https://example.com/x"])

    def test_defang(self):
        self.assertEqual(defang("https://paypal.com/login"),
                         "hxxps://paypal[.]com/login")
        self.assertEqual(defang("http://example.com"), "hxxp://example[.]com")

    def test_registrable_domain_australian(self):
        self.assertEqual(registrable_domain("mail.examplebank.com.au"),
                         "examplebank.com.au")
        self.assertEqual(registrable_domain("www.paypal.com"), "paypal.com")
        self.assertEqual(subdomain_of("paypal.com.evil.example.net"),
                         "paypal.com.evil")

    def test_ip_literal_host(self):
        self.assertIn("url_ip_literal", codes("http://198.51.100.7/login"))

    def test_punycode_host(self):
        self.assertIn("url_punycode", codes("https://xn--pypal-4ve.com/login"))

    def test_non_ascii_host(self):
        self.assertIn("url_non_ascii_host", codes("https://pаypal.com/login"))

    def test_shortener(self):
        self.assertIn("url_shortener", codes("https://bit.ly/3abc"))

    def test_userinfo_trick(self):
        self.assertIn("url_userinfo", codes("https://paypal.com@evil.example.net/"))

    def test_suspicious_tld(self):
        self.assertIn("url_suspicious_tld", codes("https://secure-login.xyz/"))

    def test_many_subdomains(self):
        self.assertIn("url_many_subdomains",
                      codes("https://a.b.c.d.example.com/login"))

    def test_hyphen_heavy(self):
        self.assertIn("url_hyphen_heavy",
                      codes("https://secure-account-verify-now.example.com/"))

    def test_plain_http(self):
        self.assertIn("url_plain_http", codes("http://example.com/login"))
        self.assertNotIn("url_plain_http", codes("https://example.com/login"))

    def test_odd_port(self):
        self.assertIn("url_odd_port", codes("https://example.com:8443/login"))
        self.assertNotIn("url_odd_port", codes("https://example.com:443/login"))

    def test_very_long_url(self):
        self.assertIn("url_very_long", codes("https://example.com/" + "a" * 150))

    def test_brand_in_subdomain(self):
        self.assertIn("url_brand_in_subdomain",
                      codes("https://paypal.com.secure-verify.example.net/"))

    def test_brand_lookalike_digit_swap(self):
        self.assertIn("url_brand_lookalike", codes("https://paypa1-secure.com/"))

    def test_brand_in_path(self):
        self.assertIn("url_brand_in_path",
                      codes("https://example.net/paypal/login"))

    def test_legit_brand_url_is_clean(self):
        self.assertEqual(codes("https://www.paypal.com/myaccount"), set())

    def test_url_info_defanged(self):
        info, _ = analyse_url("https://www.paypal.com/login")
        self.assertEqual(info.host, "www.paypal.com")
        self.assertEqual(info.registrable_domain, "paypal.com")
        self.assertIn("[.]", info.defanged)


if __name__ == "__main__":
    unittest.main()
