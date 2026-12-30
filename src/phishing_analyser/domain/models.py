"""Core dataclasses shared across layers."""
from __future__ import annotations
from dataclasses import asdict, dataclass, field


@dataclass
class Finding:
    code: str
    category: str          # headers | url | attachment | content | list
    severity: str          # info | low | medium | high | critical
    weight: int            # contribution to the 0-100 risk score
    title: str
    detail: str
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str
    size: int
    sha256: str

    @property
    def extensions(self) -> list[str]:
        parts = self.filename.lower().rsplit(".", 2)
        if len(parts) == 1:
            return []
        return parts[1:]

    @property
    def extension(self) -> str:
        exts = self.extensions
        return exts[-1] if exts else ""

    def to_dict(self) -> dict:
        return {**asdict(self), "extensions": self.extensions}


@dataclass
class UrlInfo:
    url: str
    defanged: str
    scheme: str
    host: str
    registrable_domain: str
    path: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ParsedEmail:
    message_id: str
    subject: str
    from_address: str
    from_display: str
    from_domain: str
    reply_to: str
    reply_to_domain: str
    return_path: str
    to_addresses: list[str] = field(default_factory=list)
    date: str = ""
    headers: dict[str, list[str]] = field(default_factory=dict)
    received_hops: list[str] = field(default_factory=list)
    auth_results: dict[str, str] = field(default_factory=dict)
    body_text: str = ""
    body_html: str = ""
    urls: list[str] = field(default_factory=list)
    attachments: list[AttachmentInfo] = field(default_factory=list)

    def to_summary_dict(self) -> dict:
        return {
            "message_id": self.message_id,
            "subject": self.subject,
            "from_address": self.from_address,
            "from_display": self.from_display,
            "from_domain": self.from_domain,
            "reply_to": self.reply_to,
            "date": self.date,
            "received_hops": len(self.received_hops),
            "auth_results": self.auth_results,
            "attachment_count": len(self.attachments),
            "url_count": len(self.urls),
        }


@dataclass
class AnalysisResult:
    score: int
    verdict: str
    findings: list[Finding]
    urls: list[UrlInfo]
    email: ParsedEmail

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "verdict": self.verdict,
            "email": self.email.to_summary_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "urls": [u.to_dict() for u in self.urls],
            "attachments": [a.to_dict() for a in self.email.attachments],
        }
