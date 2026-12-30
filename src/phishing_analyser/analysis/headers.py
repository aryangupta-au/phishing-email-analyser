"""Header analysis: authentication results, alignment, spoofing signals."""
from __future__ import annotations
import re
from ..domain.brands import BRANDS
from ..domain.domains import domain_of_address, normalise_for_brand_match, registrable_domain
from ..domain.models import Finding, ParsedEmail
from ..domain.scoring import make_finding

AUTH_WEIGHTS = {
    ("spf", "fail"): 25, ("spf", "softfail"): 10, ("spf", "none"): 6,
    ("spf", "neutral"): 4, ("spf", "temperror"): 3, ("spf", "permerror"): 8,
    ("dkim", "fail"): 20, ("dkim", "none"): 5,
    ("dmarc", "fail"): 25, ("dmarc", "none"): 6,
}


def parse_authentication_results(value: str) -> dict[str, str]:
    """Parse 'mx.example; spf=pass ...; dkim=fail ...; dmarc=pass'."""
    results: dict[str, str] = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}\s*=\s*([a-z]+)", value or "", re.I)
        if m:
            results[mech] = m.group(1).lower()
    return results


def brand_in_display_name(display: str) -> str | None:
    normalised = normalise_for_brand_match(display)
    for brand in BRANDS:
        if len(brand) >= 4 and brand in normalised:
            return brand
    return None


def analyse_headers(email: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    auth = email.auth_results
    for mech in ("spf", "dkim", "dmarc"):
        result = auth.get(mech)
        if result is None:
            findings.append(make_finding(
                f"auth_{mech}_missing", "headers", 4,
                f"No {mech.upper()} result recorded",
                f"The Authentication-Results header carries no {mech.upper()} "
                "outcome, so sender authentication could not be confirmed."))
            continue
        weight = AUTH_WEIGHTS.get((mech, result), 0)
        if weight:
            findings.append(make_finding(
                f"auth_{mech}_{result}", "headers", weight,
                f"{mech.upper()} {result}",
                f"Receiving server recorded {mech.upper()}={result} for this message.",
                evidence=f"{mech}={result}"))
        else:
            findings.append(make_finding(
                f"auth_{mech}_pass", "headers", 0,
                f"{mech.upper()} passed",
                f"Receiving server recorded {mech.upper()}={result}.",
                evidence=f"{mech}={result}"))

    from_reg = registrable_domain(email.from_domain)
    if email.reply_to_domain:
        reply_reg = registrable_domain(email.reply_to_domain)
        if reply_reg and from_reg and reply_reg != from_reg:
            findings.append(make_finding(
                "reply_to_mismatch", "headers", 20,
                "Reply-To domain differs from From domain",
                "Replies would go to a different organisation than the "
                "apparent sender — a classic business-email-compromise setup.",
                evidence=f"from={email.from_domain} reply-to={email.reply_to_domain}"))
    if email.return_path:
        rp_domain = domain_of_address(email.return_path)
        if rp_domain and registrable_domain(rp_domain) != from_reg:
            findings.append(make_finding(
                "return_path_mismatch", "headers", 10,
                "Return-Path domain differs from From domain",
                "Bounce handling points at a different domain than the sender.",
                evidence=f"from={email.from_domain} return-path={rp_domain}"))

    brand = brand_in_display_name(email.from_display)
    if brand and from_reg not in BRANDS[brand]:
        findings.append(make_finding(
            "display_name_brand_spoof", "headers", 25,
            "Display name impersonates a known brand",
            f"The display name invokes '{brand}' but the sending domain "
            f"'{email.from_domain}' is not one of its legitimate domains.",
            evidence=email.from_display))

    display_email = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", email.from_display or "")
    if display_email and registrable_domain(display_email.group(1).lower()) != from_reg:
        findings.append(make_finding(
            "display_name_email_spoof", "headers", 20,
            "Display name contains a different email address",
            "The display name shows an address from another domain, hiding "
            "the real sender in most mail clients.",
            evidence=email.from_display))

    hops = len(email.received_hops)
    if hops == 0:
        findings.append(make_finding(
            "no_received_chain", "headers", 5,
            "No Received headers",
            "There is no delivery chain to inspect; legitimate internet "
            "mail almost always carries at least one Received hop."))
    else:
        findings.append(make_finding(
            "received_chain", "headers", 0,
            f"{hops} Received hop(s)",
            "Delivery chain recorded for analyst review.",
            evidence=email.received_hops[-1][:160] if email.received_hops else ""))

    if not email.message_id:
        findings.append(make_finding(
            "missing_message_id", "headers", 5,
            "Missing Message-ID header",
            "Well-behaved mail software adds a Message-ID; bulk phishing "
            "kits often omit it."))
    if not email.date:
        findings.append(make_finding(
            "missing_date", "headers", 3,
            "Missing Date header",
            "The message carries no Date header."))
    return findings
