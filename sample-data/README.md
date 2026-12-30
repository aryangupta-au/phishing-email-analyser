# Synthetic sample messages

Every `.eml` file in this folder is **invented** for this portfolio project
(header `X-Synthetic-Sample: true`). Domains use reserved/example names or
obviously fake lookalikes, IP addresses are from the RFC 5737 documentation
ranges, and attachment payloads are plain-text placeholders — nothing here
is real mail, real malware, or a live phishing link. Do not visit any URL
in these files; the analyser defangs them in its output for exactly that
reason.

| File | Scenario | Expected verdict |
| --- | --- | --- |
| `01-legitimate-newsletter.eml` | Authenticated bank statement notice | Low risk |
| `02-paypal-credential-phish.eml` | Brand spoof, auth failures, lookalike + IP URLs | High confidence phishing |
| `03-invoice-macro-attachment.eml` | Macro-enabled invoice, payment pressure | Likely phishing or higher |
| `04-delivery-scam-shortener.eml` | Parcel scam, shortener, double-extension exe | High confidence phishing |
| `05-ceo-gift-card-fraud.eml` | BEC gift-card request, Reply-To mismatch | Suspicious or higher |
