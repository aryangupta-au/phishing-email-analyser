"""Analysis engine: combine every signal into an explainable verdict."""
from __future__ import annotations
from ..domain.domains import registrable_domain
from ..domain.models import AnalysisResult, Finding, ParsedEmail
from ..domain.scoring import make_finding, total_score, verdict_for_score
from .attachments import analyse_attachments
from .content import analyse_content
from .headers import analyse_headers
from .urls import analyse_urls


def analyse_email(email: ParsedEmail, allowlist: set[str] | None = None,
                  blocklist: set[str] | None = None) -> AnalysisResult:
    allowlist = {v.lower() for v in (allowlist or set())}
    blocklist = {v.lower() for v in (blocklist or set())}
    findings: list[Finding] = []
    findings += analyse_headers(email)
    url_infos, url_findings = analyse_urls(email.urls)
    findings += url_findings
    findings += analyse_attachments(email.attachments)
    findings += analyse_content(email)

    sender_reg = registrable_domain(email.from_domain)
    url_domains = {u.registrable_domain for u in url_infos}
    blocklisted = sender_reg in blocklist or email.from_address.lower() in blocklist         or bool(url_domains & blocklist)
    allowlisted = sender_reg in allowlist or email.from_address.lower() in allowlist

    score = total_score(findings)
    if blocklisted:
        findings.append(make_finding(
            "list_blocklisted", "list", 0, "On analyst blocklist",
            "Sender or a linked domain is on the local blocklist; score "
            "floored at 85.", evidence=sender_reg))
        score = max(score, 85)
    elif allowlisted:
        findings.append(make_finding(
            "list_allowlisted", "list", 0, "On analyst allowlist",
            "Sender is on the local allowlist; score capped at 10. "
            "Findings are still shown for transparency.", evidence=sender_reg))
        score = min(score, 10)

    findings.sort(key=lambda f: (-f.weight, f.category, f.code))
    return AnalysisResult(score=score, verdict=verdict_for_score(score),
                          findings=findings, urls=url_infos, email=email)
