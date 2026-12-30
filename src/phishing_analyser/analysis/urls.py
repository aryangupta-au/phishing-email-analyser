"""URL extraction and offline URL risk analysis.

No URL is ever fetched and no DNS lookup is performed — analysis is purely
lexical, which keeps the tool safe to run on hostile samples.
"""
from __future__ import annotations
import html as html_lib
import re
from urllib.parse import urlparse
from ..domain.brands import BRANDS, SUSPICIOUS_TLDS, URL_SHORTENERS
from ..domain.domains import (defang, is_ip_literal, normalise_for_brand_match,
                              registrable_domain, subdomain_of, tld_of)
from ..domain.models import Finding, UrlInfo
from ..domain.scoring import make_finding

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.I)
TRAILING = ".,;:!?"


def extract_urls(body_text: str, body_html: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    candidates = URL_RE.findall(body_text or "")
    for href in HREF_RE.findall(body_html or ""):
        candidates.append(html_lib.unescape(href))
    candidates += URL_RE.findall(re.sub(r"<[^>]+>", " ", body_html or ""))
    for raw in candidates:
        url = raw.strip().rstrip(TRAILING)
        if not url.lower().startswith(("http://", "https://")):
            continue
        if url not in seen:
            seen.add(url)
            found.append(url)
    return found


def describe_url(url: str) -> UrlInfo:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return UrlInfo(url=url, defanged=defang(url), scheme=parsed.scheme.lower(),
                   host=host, registrable_domain=registrable_domain(host),
                   path=parsed.path or "")


def analyse_url(url: str) -> tuple[UrlInfo, list[Finding]]:
    info = describe_url(url)
    findings: list[Finding] = []
    host, reg = info.host, info.registrable_domain
    ev = info.defanged

    if is_ip_literal(host):
        findings.append(make_finding(
            "url_ip_literal", "url", 25, "URL host is a raw IP address",
            "Legitimate services link by hostname; IP-literal links hide "
            "who operates the destination.", ev))
    if "xn--" in host:
        findings.append(make_finding(
            "url_punycode", "url", 20, "Punycode (xn--) hostname",
            "Internationalised domain names can render as lookalikes of "
            "trusted brands (homograph attack).", ev))
    elif any(ord(c) > 127 for c in host):
        findings.append(make_finding(
            "url_non_ascii_host", "url", 20, "Non-ASCII hostname",
            "Hostname contains non-ASCII characters that may imitate a "
            "trusted brand.", ev))
    if reg in URL_SHORTENERS or host in URL_SHORTENERS:
        findings.append(make_finding(
            "url_shortener", "url", 15, "URL shortener link",
            "Shortened links hide the real destination from the reader.", ev))
    if "@" in urlparse(url).netloc:
        findings.append(make_finding(
            "url_userinfo", "url", 20, "URL contains userinfo (@)",
            "Text before the @ is ignored by browsers, so the visible "
            "'domain' is not the real destination.", ev))
    if tld_of(host) in SUSPICIOUS_TLDS and not is_ip_literal(host):
        findings.append(make_finding(
            "url_suspicious_tld", "url", 12, "Frequently abused TLD",
            f"The .{tld_of(host)} TLD is cheap and heavily used for "
            "short-lived phishing sites.", ev))
    labels = host.split(".") if host else []
    if len(labels) >= 5:
        findings.append(make_finding(
            "url_many_subdomains", "url", 10, "Excessive subdomains",
            "Deep subdomain chains are used to push the real domain out "
            "of sight on small screens.", ev))
    if host.count("-") >= 3:
        findings.append(make_finding(
            "url_hyphen_heavy", "url", 8, "Hyphen-heavy hostname",
            "Multiple hyphens are typical of keyword-stuffed lookalike "
            "domains.", ev))
    if info.scheme == "http":
        findings.append(make_finding(
            "url_plain_http", "url", 8, "Plain HTTP link",
            "The link is not encrypted; credential pages should be HTTPS.", ev))
    port = urlparse(url).port
    if port and port not in (80, 443):
        findings.append(make_finding(
            "url_odd_port", "url", 10, "Non-standard port in URL",
            f"Port {port} is unusual for a customer-facing link.", ev))
    if len(url) > 140:
        findings.append(make_finding(
            "url_very_long", "url", 5, "Very long URL",
            "Long URLs can bury the real destination and tracking payloads.", ev))

    subdomain = subdomain_of(host)
    normalised_host = normalise_for_brand_match(host)
    for brand, legit in BRANDS.items():
        if len(brand) < 4 or reg in legit:
            continue
        if brand in normalise_for_brand_match(subdomain):
            findings.append(make_finding(
                "url_brand_in_subdomain", "url", 30,
                "Brand name in subdomain of unrelated domain",
                f"'{brand}' appears in the subdomain, but the registrable "
                f"domain is '{reg}', which the brand does not own.", ev))
            break
        if brand in normalised_host and brand not in host.replace("-", ""):
            findings.append(make_finding(
                "url_brand_lookalike", "url", 30,
                "Lookalike brand hostname",
                f"The hostname imitates '{brand}' (including digit-for-"
                f"letter swaps) but resolves under '{reg}'.", ev))
            break
        if brand in normalise_for_brand_match(info.path):
            findings.append(make_finding(
                "url_brand_in_path", "url", 10,
                "Brand name in URL path of unrelated domain",
                f"'{brand}' appears in the path of '{reg}', which the "
                "brand does not own.", ev))
            break
    return info, findings


def analyse_urls(urls: list[str]) -> tuple[list[UrlInfo], list[Finding]]:
    infos, findings = [], []
    for url in urls:
        info, found = analyse_url(url)
        infos.append(info)
        findings.extend(found)
    return infos, findings
