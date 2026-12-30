"""Shared builders for synthetic test emails (all invented)."""
from __future__ import annotations
import base64

LEGIT_HEADERS = """From: Example Bank <news@examplebank.com.au>
To: customer@example.com
Subject: Your statement is ready
Date: Mon, 22 Dec 2026 09:00:00 +1100
Message-ID: <abc@examplebank.com.au>
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass
Received: from mail.examplebank.com.au by mx.example.com; Mon, 22 Dec 2026 09:00:05 +1100
Content-Type: text/plain; charset="utf-8"
"""


def make_email(body: str = "Hi Aryan, your statement is ready.", headers: str = LEGIT_HEADERS) -> bytes:
    return f"{headers}\n{body}\n".encode()


def make_email_with_attachment(filename: str, content_type: str,
                               payload: bytes = b"synthetic-bytes",
                               body: str = "Please see attached.",
                               headers: str = LEGIT_HEADERS) -> bytes:
    headers = headers.replace('Content-Type: text/plain; charset="utf-8"',
                              'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="BB"')
    encoded = base64.b64encode(payload).decode()
    return (f"{headers}\n--BB\nContent-Type: text/plain\n\n{body}\n\n"
            f"--BB\nContent-Type: {content_type}\n"
            f'Content-Disposition: attachment; filename="{filename}"\n'
            f"Content-Transfer-Encoding: base64\n\n{encoded}\n--BB--\n").encode()


PHISH = b"""From: PayPal Security <security@paypa1-secure-verify.xyz>
Reply-To: help@collect.example.net
To: victim@example.com
Subject: URGENT verify your password immediately
Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail
Received: from unknown by mx.example.com; Tue, 23 Dec 2026 03:14:02 +0000
Content-Type: text/plain; charset="utf-8"

Dear customer, your account suspended. Sign in to verify your password
within 24 hours: http://paypal.com.secure-login-verify.xyz/login
"""
