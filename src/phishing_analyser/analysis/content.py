"""Content heuristics: social-engineering language in subject and body."""
from __future__ import annotations
import re
from ..domain.brands import BRANDS
from ..domain.domains import registrable_domain
from ..domain.models import Finding, ParsedEmail
from ..domain.scoring import make_finding

# category -> (weight per matched phrase group, cap, phrases)
RULES: dict[str, tuple[int, int, tuple[str, ...]]] = {
    "urgency": (6, 18, (
        "urgent", "immediately", "act now", "within 24 hours", "expires today",
        "final notice", "last warning", "account will be closed",
        "account suspended", "limited time", "respond now", "overdue",
    )),
    "credential": (8, 24, (
        "verify your password", "confirm your password", "enter your password",
        "sign in to verify", "login to verify", "validate your account",
        "confirm your identity", "update your credentials", "reset your password now",
        "unusual sign-in", "security alert",
    )),
    "payment": (7, 21, (
        "gift card", "wire transfer", "bank transfer", "pay now",
        "payment failed", "update your payment", "billing problem",
        "refund pending", "cryptocurrency", "bitcoin", "invoice attached",
        "remittance",
    )),
    "threat": (7, 14, (
        "legal action", "arrest warrant", "tax debt", "court summons",
        "penalty will apply", "fine will", "prosecution",
    )),
    "secrecy": (8, 16, (
        "do not tell", "keep this confidential", "between us",
        "do not call", "handle this quietly",
    )),
}

GENERIC_GREETINGS = ("dear customer", "dear user", "dear account holder",
                     "dear valued", "hello customer")


def _matches(text: str, phrases: tuple[str, ...]) -> list[str]:
    return [p for p in phrases if p in text]


def analyse_content(email: ParsedEmail) -> list[Finding]:
    text = f"{email.subject}\n{email.body_text}".lower()
    findings: list[Finding] = []
    for category, (per, cap, phrases) in RULES.items():
        hits = _matches(text, phrases)
        if hits:
            weight = min(cap, per * len(hits))
            findings.append(make_finding(
                f"content_{category}", "content", weight,
                f"{category.capitalize()} language",
                f"Message uses {category} phrasing typical of social "
                "engineering.",
                evidence=", ".join(hits[:4])))
    if any(g in text for g in GENERIC_GREETINGS):
        findings.append(make_finding(
            "content_generic_greeting", "content", 6,
            "Generic greeting",
            "The message does not address the recipient by name, unlike "
            "genuine account mail."))
    if "password" in text and ("attached" in text or "zip" in text):
        findings.append(make_finding(
            "content_archive_password", "content", 12,
            "Password supplied for an attachment",
            "Giving the archive password in the body defeats gateway "
            "scanning of the payload."))
    from_reg = registrable_domain(email.from_domain)
    for brand, legit in BRANDS.items():
        if len(brand) >= 5 and brand in text and from_reg not in legit:
            findings.append(make_finding(
                "content_brand_impersonation", "content", 15,
                "Body impersonates a known brand",
                f"The message talks about '{brand}' but was sent from "
                f"'{email.from_domain}'.",
                evidence=brand))
            break
    if re.search(r"\b(click here|tap here|open the attached)\b", text):
        findings.append(make_finding(
            "content_click_prompt", "content", 4,
            "Generic click prompt",
            "The call to action hides where the link actually goes."))
    return findings
